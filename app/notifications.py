"""Shop and library notifications (Telegram)."""
import logging
import os
import re
import threading
import time

import requests

from app.constants import APP_TYPE_BASE, APP_TYPE_UPD, APP_TYPE_DLC, DEFAULT_SETTINGS, NOTIFICATION_CONTENT_TYPES

logger = logging.getLogger('main')

TELEGRAM_API_BASE = 'https://api.telegram.org'
TELEGRAM_TIMEOUT_S = 10
# Telegram rejects messages longer than 4096 characters.
TELEGRAM_MAX_MESSAGE_LENGTH = 4096
# Photo captions are limited to 1024 characters.
TELEGRAM_MAX_CAPTION_LENGTH = 1024
# Telegram accepts uploaded photos up to 10 MB.
TELEGRAM_MAX_PHOTO_BYTES = 10 * 1024 * 1024
IMAGE_DOWNLOAD_TIMEOUT_S = 10

CONTENT_TYPE_BY_APP_TYPE = {
    APP_TYPE_BASE: 'base',
    APP_TYPE_UPD: 'update',
    APP_TYPE_DLC: 'dlc',
}
CONTENT_TYPE_LABELS = {
    'base': 'Base',
    'update': 'Update',
    'dlc': 'DLC',
}

_TIME_VARIABLES = ('date', 'time', 'datetime')
TEMPLATE_VARIABLES = (
    'username', 'title_name', 'title_id', 'app_id', 'dlc_name', 'content_type',
    'version', 'filename', 'size', 'remote_addr', 'user_agent',
    *_TIME_VARIABLES,
)
SUMMARY_TEMPLATE_VARIABLES = ('items', 'count', *_TIME_VARIABLES)

_PLACEHOLDER_RE = re.compile(r"\{([a-z_][a-z0-9_]*)\}")


def get_telegram_config(settings):
    return dict(((settings or {}).get('notifications') or {}).get('telegram') or {})


def is_telegram_configured(config):
    config = config or {}
    return bool(config.get('enabled') and config.get('bot_token') and config.get('chat_id'))


def content_type_from_app_type(app_type):
    return CONTENT_TYPE_BY_APP_TYPE.get(str(app_type or '').strip().upper())


def format_size(num_bytes):
    try:
        value = float(num_bytes)
    except (TypeError, ValueError):
        return ''
    if value < 0:
        return ''
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if value < 1024 or unit == 'TB':
            if unit == 'B':
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return ''


def select_primary_app(apps, wanted_types=None):
    """Pick the app that best describes a (possibly multi-content) file.

    ``apps`` is a list of dicts with ``app_type``, ``app_id`` and ``app_version``.
    When ``wanted_types`` is given, only those content types are considered.
    Base content wins over updates, which win over DLC.
    """
    priority = {'base': 0, 'update': 1, 'dlc': 2}
    wanted = set(wanted_types) if wanted_types is not None else set(priority)
    candidates = [
        a for a in (apps or [])
        if content_type_from_app_type(a.get('app_type')) in wanted
    ]
    if not candidates:
        return None
    return sorted(candidates, key=lambda a: priority[content_type_from_app_type(a.get('app_type'))])[0]


def download_notifications_enabled(config):
    return is_telegram_configured(config) and config.get('downloads_enabled', True)


def should_notify(config, apps):
    """Return True when at least one of the file's content types is selected."""
    if not download_notifications_enabled(config):
        return False
    wanted = set(config.get('content_types') or [])
    for app in apps or []:
        if content_type_from_app_type(app.get('app_type')) in wanted:
            return True
    return False


def build_template_values(event, now_ts=None):
    """Build template values from a download event dict."""
    event = event or {}
    now_ts = time.time() if now_ts is None else now_ts
    now_struct = time.localtime(now_ts)
    content_type = event.get('content_type') or ''
    values = {
        'username': str(event.get('username') or 'anonymous'),
        'title_name': str(event.get('title_name') or event.get('title_id') or 'Unknown title'),
        'title_id': str(event.get('title_id') or ''),
        'app_id': str(event.get('app_id') or ''),
        'dlc_name': str(event.get('dlc_name') or ''),
        'content_type': CONTENT_TYPE_LABELS.get(content_type, str(content_type or '')),
        'version': str(event.get('version') if event.get('version') is not None else ''),
        'filename': str(event.get('filename') or ''),
        'size': format_size(event.get('size')) if event.get('size') is not None else '',
        'remote_addr': str(event.get('remote_addr') or ''),
        'user_agent': str(event.get('user_agent') or ''),
        'date': time.strftime('%Y-%m-%d', now_struct),
        'time': time.strftime('%H:%M:%S', now_struct),
        'datetime': time.strftime('%Y-%m-%d %H:%M:%S', now_struct),
    }
    return values


def render_template(template, values):
    """Replace ``{name}`` placeholders; unknown placeholders are left untouched."""
    text = str(template or '')
    values = values or {}
    rendered = _PLACEHOLDER_RE.sub(
        lambda m: str(values[m.group(1)]) if m.group(1) in values else m.group(0),
        text,
    )
    if len(rendered) > TELEGRAM_MAX_MESSAGE_LENGTH:
        rendered = rendered[:TELEGRAM_MAX_MESSAGE_LENGTH - 3] + '...'
    return rendered


def _redact(text, secret):
    text = str(text or '')
    if secret:
        text = text.replace(secret, '<redacted>')
    return text


def _check_credentials(bot_token, chat_id):
    if not bot_token:
        return 'Missing bot token.'
    if not chat_id:
        return 'Missing chat ID.'
    return None


def _call_telegram(bot_token, method, timeout=TELEGRAM_TIMEOUT_S, **request_kwargs):
    """POST to a Bot API method. Returns ``(ok, error_message)``."""
    url = f"{TELEGRAM_API_BASE}/bot{bot_token}/{method}"
    try:
        response = requests.post(url, timeout=timeout, **request_kwargs)
    except requests.RequestException as exc:
        # Request exceptions embed the URL, which contains the bot token.
        return False, _redact(f"Telegram request failed: {exc}", bot_token)
    try:
        payload = response.json()
    except ValueError:
        payload = {}
    if response.status_code == 200 and payload.get('ok'):
        return True, None
    description = payload.get('description') or f"HTTP {response.status_code}"
    return False, _redact(f"Telegram API error: {description}", bot_token)


def send_telegram_message(bot_token, chat_id, text, timeout=TELEGRAM_TIMEOUT_S):
    """Send a plain-text message. Returns ``(ok, error_message)``."""
    bot_token = str(bot_token or '').strip()
    chat_id = str(chat_id or '').strip()
    error = _check_credentials(bot_token, chat_id)
    if error:
        return False, error
    if not str(text or '').strip():
        return False, 'Message is empty.'
    return _call_telegram(
        bot_token, 'sendMessage', timeout=timeout,
        json={'chat_id': chat_id, 'text': text, 'disable_web_page_preview': True},
    )


def send_telegram_photo(bot_token, chat_id, photo_bytes, filename='image.jpg', caption=None,
                        timeout=TELEGRAM_TIMEOUT_S):
    """Upload a photo with an optional plain-text caption. Returns ``(ok, error_message)``."""
    bot_token = str(bot_token or '').strip()
    chat_id = str(chat_id or '').strip()
    error = _check_credentials(bot_token, chat_id)
    if error:
        return False, error
    if not photo_bytes:
        return False, 'Image is empty.'
    data = {'chat_id': chat_id}
    if caption:
        data['caption'] = caption
    return _call_telegram(
        bot_token, 'sendPhoto', timeout=timeout,
        data=data, files={'photo': (filename or 'image.jpg', photo_bytes)},
    )


def load_image(path=None, url=None, max_bytes=TELEGRAM_MAX_PHOTO_BYTES):
    """Load image bytes from a local file, else download ``url``.

    Returns ``(bytes, filename)`` or ``None`` when no usable image is found.
    """
    if path:
        try:
            if os.path.isfile(path) and 0 < os.path.getsize(path) <= max_bytes:
                with open(path, 'rb') as handle:
                    return handle.read(), os.path.basename(path)
        except OSError:
            pass
    url = str(url or '').strip()
    if url.startswith('//'):
        url = 'https:' + url
    if not url.lower().startswith(('http://', 'https://')) or 'placehold.it' in url:
        return None
    response = None
    try:
        response = requests.get(url, timeout=IMAGE_DOWNLOAD_TIMEOUT_S, stream=True)
        if response.status_code != 200:
            return None
        chunks = []
        total = 0
        for chunk in response.iter_content(64 * 1024):
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
        content = b''.join(chunks)
    except requests.RequestException:
        return None
    finally:
        # Release the streamed connection, including on early returns.
        if response is not None:
            try:
                response.close()
            except Exception:
                pass
    if not content:
        return None
    filename = os.path.basename(url.split('?', 1)[0]) or 'image.jpg'
    return content, filename


def send_telegram_notification(bot_token, chat_id, text, image=None):
    """Send ``text``, with ``image`` (``(bytes, filename)``) attached when given.

    The image is dropped when ``text`` is too long for a photo caption, and a
    text-only message is sent if the photo cannot be uploaded, so a bad image
    never loses the notification. Returns ``(ok, error_message)``.
    """
    if image and len(text or '') <= TELEGRAM_MAX_CAPTION_LENGTH:
        photo_bytes, filename = image
        ok, error = send_telegram_photo(bot_token, chat_id, photo_bytes, filename, caption=text)
        if ok:
            return True, None
        logger.warning('Telegram photo upload failed, sending text only: %s', error)
    return send_telegram_message(bot_token, chat_id, text)


def render_library_summary(config, group, lines):
    key = group + '_message_template'
    template = config.get(key) or DEFAULT_SETTINGS['notifications']['telegram'][key]
    values = build_template_values({})
    values = {name: values[name] for name in _TIME_VARIABLES}
    values.update(count=len(lines), items='')
    # Reserve room for the admin's header and footer, even on large scans.
    available = TELEGRAM_MAX_MESSAGE_LENGTH - len(render_template(template, values))
    budget = available // max(1, template.count('{items}'))
    items = []
    for index, line in enumerate(lines):
        remaining = f'... and {len(lines) - index} more'
        cost = len(line) + bool(items)
        if cost + (len(remaining) + 1 if index + 1 < len(lines) else 0) > budget:
            items.append(remaining)
            break
        items.append(line)
        budget -= cost
    values['items'] = '\n'.join(items)
    return render_template(template, values)


def dispatch_library_summary(config, group, lines, image_url=None):
    def _run():
        try:
            text = render_library_summary(config, group, lines)
            image = None
            if image_url and len(text) <= TELEGRAM_MAX_CAPTION_LENGTH:
                image = load_image(url=image_url)
            ok, error = send_telegram_notification(config['bot_token'], config['chat_id'], text, image=image)
            if not ok:
                logger.warning('Telegram library summary failed: %s', error)
        except Exception as exc:
            logger.warning('Telegram library summary failed: %s', _redact(str(exc), config['bot_token']))

    thread = threading.Thread(target=_run, name='telegram-library', daemon=True)
    thread.start()
    return thread


def dispatch_download_notification(config, event_builder):
    """Send a download notification in a background thread.

    ``event_builder`` is a callable returning the event dict; it runs in the
    background thread so slow lookups (TitleDB names, images) never delay the
    transfer. An optional ``image`` entry (``{'path': ..., 'url': ...}``) in the
    event attaches the game image.
    """
    config = dict(config or {})

    def _run():
        try:
            event = event_builder() if callable(event_builder) else dict(event_builder or {})
            text = render_template(config.get('message_template'), build_template_values(event))
            image = None
            image_source = event.get('image')
            if isinstance(image_source, dict):
                image = load_image(path=image_source.get('path'), url=image_source.get('url'))
            ok, error = send_telegram_notification(
                config.get('bot_token'), config.get('chat_id'), text, image=image,
            )
            if not ok:
                logger.warning('Telegram download notification failed: %s', error)
        except Exception as exc:
            logger.warning(
                'Telegram download notification failed: %s',
                _redact(str(exc), config.get('bot_token')),
            )

    thread = threading.Thread(target=_run, name='telegram-notify', daemon=True)
    thread.start()
    return thread


__all__ = [
    'NOTIFICATION_CONTENT_TYPES',
    'TEMPLATE_VARIABLES',
    'SUMMARY_TEMPLATE_VARIABLES',
    'build_template_values',
    'content_type_from_app_type',
    'dispatch_library_summary',
    'dispatch_download_notification',
    'download_notifications_enabled',
    'format_size',
    'get_telegram_config',
    'is_telegram_configured',
    'load_image',
    'render_library_summary',
    'render_template',
    'select_primary_app',
    'send_telegram_message',
    'send_telegram_notification',
    'send_telegram_photo',
    'should_notify',
]
