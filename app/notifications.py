"""Download notifications (Telegram)."""
import logging
import re
import threading
import time

import requests

from app.constants import APP_TYPE_BASE, APP_TYPE_UPD, APP_TYPE_DLC, NOTIFICATION_CONTENT_TYPES

logger = logging.getLogger('main')

TELEGRAM_API_BASE = 'https://api.telegram.org'
TELEGRAM_TIMEOUT_S = 10
# Telegram rejects messages longer than 4096 characters.
TELEGRAM_MAX_MESSAGE_LENGTH = 4096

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

TEMPLATE_VARIABLES = (
    'username', 'title_name', 'title_id', 'app_id', 'dlc_name', 'content_type',
    'version', 'filename', 'size', 'remote_addr', 'user_agent',
    'date', 'time', 'datetime',
)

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


def should_notify(config, apps):
    """Return True when at least one of the file's content types is selected."""
    if not is_telegram_configured(config):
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


def send_telegram_message(bot_token, chat_id, text, timeout=TELEGRAM_TIMEOUT_S):
    """Send a plain-text message. Returns ``(ok, error_message)``."""
    bot_token = str(bot_token or '').strip()
    chat_id = str(chat_id or '').strip()
    if not bot_token:
        return False, 'Missing bot token.'
    if not chat_id:
        return False, 'Missing chat ID.'
    if not str(text or '').strip():
        return False, 'Message is empty.'
    url = f"{TELEGRAM_API_BASE}/bot{bot_token}/sendMessage"
    try:
        response = requests.post(
            url,
            json={'chat_id': chat_id, 'text': text, 'disable_web_page_preview': True},
            timeout=timeout,
        )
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


def dispatch_download_notification(config, event_builder):
    """Send a download notification in a background thread.

    ``event_builder`` is a callable returning the event dict; it runs in the
    background thread so slow lookups (TitleDB names) never delay the transfer.
    """
    config = dict(config or {})

    def _run():
        try:
            event = event_builder() if callable(event_builder) else dict(event_builder or {})
            text = render_template(config.get('message_template'), build_template_values(event))
            ok, error = send_telegram_message(config.get('bot_token'), config.get('chat_id'), text)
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
    'build_template_values',
    'content_type_from_app_type',
    'dispatch_download_notification',
    'format_size',
    'get_telegram_config',
    'is_telegram_configured',
    'render_template',
    'select_primary_app',
    'send_telegram_message',
    'should_notify',
]
