"""Shop and library notifications (Telegram)."""
import logging
import os
import queue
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


class _Delivery:
    """A completion handle for callers that previously joined a sender thread."""

    def __init__(self):
        self.done = threading.Event()

    def join(self, timeout=None):
        self.done.wait(timeout)


class _DeliveryQueue:
    def __init__(self, capacity=100):
        self._jobs = queue.Queue(maxsize=capacity)
        self._lock = threading.Lock()
        self._worker = None
        self._closed = False
        self._stop = threading.Event()
        self._resume_at = 0.0

    def submit(self, build, config):
        handle = _Delivery()
        with self._lock:
            if self._closed:
                logger.warning('Telegram delivery stopped; dropping notification.')
                return None
            if self._worker is None:
                worker = threading.Thread(target=self._run, name='telegram-delivery', daemon=True)
                worker.start()
                self._worker = worker
            try:
                self._jobs.put_nowait((build, config, handle))
            except queue.Full:
                logger.warning('Telegram delivery queue full; dropping newest notification.')
                return None
        return handle

    def _run(self):
        while True:
            job = self._jobs.get()
            try:
                if job is None:
                    return
                self._process(*job)
            finally:
                self._jobs.task_done()
                del job  # Do not retain the last event and credentials while idle.
            with self._lock:
                if self._closed and self._jobs.empty():
                    return

    def _process(self, build, config, handle):
        try:
            if not self._stop.is_set():
                self._deliver(build, config)
        except Exception as exc:
            logger.warning('Telegram notification failed: %s', _redact(exc, config.get('bot_token')))
        finally:
            handle.done.set()

    def _deliver(self, build, config):
        # Resolve metadata and artwork once, even when Telegram needs a retry.
        text, image = build()
        ok, error = send_telegram_notification(
            config.get('bot_token'), config.get('chat_id'), text, image=image, delivery=self,
        )
        if not ok:
            logger.warning('Telegram notification failed: %s', error)

    def wait_for_send(self):
        delay = max(0, self._resume_at - time.monotonic())
        if self._stop.wait(min(delay, threading.TIMEOUT_MAX)):
            raise RuntimeError('Telegram delivery stopped.')

    def defer(self, seconds):
        self._resume_at = time.monotonic() + seconds

    def shutdown(self, timeout=5):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._worker is None:
                return
            try:
                self._jobs.put_nowait(None)
            except queue.Full:
                pass  # The worker exits when it drains the closed queue.
        self._worker.join(timeout)
        if self._worker.is_alive():
            self._stop.set()
            logger.warning('Telegram shutdown timed out; abandoning remaining notifications.')


_delivery_queue = _DeliveryQueue()


def shutdown_telegram_delivery(timeout=5):
    _delivery_queue.shutdown(timeout)


def _retry_after(response, payload):
    parameters = payload.get('parameters')
    seconds = parameters.get('retry_after') if isinstance(parameters, dict) else None
    if seconds is None:
        seconds = getattr(response, 'headers', {}).get('Retry-After')
    try:
        return max(0, int(str(seconds)))
    except (ValueError, TypeError):
        return 0


def _call_telegram(bot_token, method, timeout=TELEGRAM_TIMEOUT_S, delivery=None, **request_kwargs):
    """Retry transient failures only for background delivery, never admin tests."""
    url = f"{TELEGRAM_API_BASE}/bot{bot_token}/{method}"
    attempts = 3 if delivery else 1
    for attempt in range(attempts):
        if delivery:
            delivery.wait_for_send()
        delay = 2 ** attempt
        try:
            response = requests.post(url, timeout=timeout, **request_kwargs)
        except requests.RequestException as exc:
            # Request exceptions embed the URL, which contains the bot token.
            error = _redact(f"Telegram request failed: {exc}", bot_token)
            retryable = isinstance(exc, (requests.ConnectionError, requests.Timeout))
        else:
            try:
                payload = response.json()
            except ValueError:
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
            status = response.status_code
            if status == 200 and payload.get('ok'):
                return True, None
            description = payload.get('description') or f"HTTP {status}"
            error = _redact(f"Telegram API error: {description}", bot_token)
            if status == 200 and isinstance(payload.get('error_code'), int):
                status = payload['error_code']
            if not delivery or status == 400:
                # A rejected image can still be delivered as plain text.
                return False, error
            retryable = status in (408, 429) or 500 <= status < 600
            if status == 429:
                delay = max(delay, _retry_after(response, payload))
                if attempt + 1 == attempts:
                    delivery.defer(delay)  # Also cool down the next notification.
        if not delivery:
            return False, error
        if not retryable or attempt + 1 == attempts:
            # Do not bypass a rate limit or duplicate an ambiguous photo send
            # by immediately falling back to a second Bot API method.
            raise RuntimeError(error)
        logger.warning('Telegram %s failed; retrying in %s seconds (attempt %s/%s).',
                       method, delay, attempt + 2, attempts)
        delivery.defer(delay)


def send_telegram_message(bot_token, chat_id, text, timeout=TELEGRAM_TIMEOUT_S, *, delivery=None):
    """Send a plain-text message. Returns ``(ok, error_message)``."""
    bot_token = str(bot_token or '').strip()
    chat_id = str(chat_id or '').strip()
    error = _check_credentials(bot_token, chat_id)
    if error:
        return False, error
    if not str(text or '').strip():
        return False, 'Message is empty.'
    return _call_telegram(
        bot_token, 'sendMessage', timeout=timeout, delivery=delivery,
        json={'chat_id': chat_id, 'text': text, 'disable_web_page_preview': True},
    )


def send_telegram_photo(bot_token, chat_id, photo_bytes, filename='image.jpg', caption=None,
                        timeout=TELEGRAM_TIMEOUT_S, *, delivery=None):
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
        bot_token, 'sendPhoto', timeout=timeout, delivery=delivery,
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


def send_telegram_notification(bot_token, chat_id, text, image=None, *, delivery=None):
    """Send ``text``, with ``image`` (``(bytes, filename)``) attached when given.

    Use plain text for long captions and rejected images. Background delivery
    stops on exhausted retries instead of sending a second message.
    """
    options = {'delivery': delivery} if delivery is not None else {}
    if image and len(text or '') <= TELEGRAM_MAX_CAPTION_LENGTH:
        photo_bytes, filename = image
        ok, error = send_telegram_photo(bot_token, chat_id, photo_bytes, filename, caption=text, **options)
        if ok:
            return True, None
        logger.warning('Telegram photo upload failed, sending text only: %s', error)
    return send_telegram_message(bot_token, chat_id, text, **options)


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
    config = dict(config)
    lines = tuple(lines)

    def build():
        text = render_library_summary(config, group, lines)
        image = None
        if image_url and len(text) <= TELEGRAM_MAX_CAPTION_LENGTH:
            image = load_image(url=image_url)
        return text, image

    return _delivery_queue.submit(build, config)


def dispatch_download_notification(config, event_builder):
    """Defer slow TitleDB and artwork lookups until the worker takes this event."""
    config = dict(config or {})

    def build():
        event = event_builder() if callable(event_builder) else dict(event_builder or {})
        text = render_template(config.get('message_template'), build_template_values(event))
        image = None
        source = event.get('image')
        if isinstance(source, dict) and len(text) <= TELEGRAM_MAX_CAPTION_LENGTH:
            image = load_image(path=source.get('path'), url=source.get('url'))
        return text, image

    return _delivery_queue.submit(build, config)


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
    'shutdown_telegram_delivery',
    'should_notify',
]
