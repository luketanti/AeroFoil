from app.constants import *
import copy
import tempfile
from contextlib import contextmanager

import yaml
import os
from urllib.parse import urlparse
import time
import hashlib
import ipaddress
import threading
from Crypto.PublicKey import RSA

import logging

# Retrieve main logger
logger = logging.getLogger('main')

# Cache for settings
_settings_cache = None
_settings_cache_time = 0
_settings_cache_ttl = 5  # Cache for 5 seconds
_settings_cache_signature = None
_settings_cache_lock = threading.Lock()

# Cache key validation results by absolute path + file checksum to avoid
# re-running nsz Keys.load() on every settings refresh.
_keys_validation_cache = {}
_keys_validation_lock = threading.Lock()
_keys_validation_cache_max = 16
_DOCKER_CONVERSION_STAGING_DIR = '/app/conversion-tmp'


def _get_config_signature():
    try:
        stat = os.stat(CONFIG_FILE)
        return (stat.st_ino, stat.st_mtime_ns, stat.st_size)
    except OSError:
        return None


def _get_keys_signature():
    try:
        stat = os.stat(KEYS_FILE)
        return (int(stat.st_mtime_ns), int(stat.st_size))
    except OSError:
        return None


def _get_settings_signature():
    return (_get_config_signature(), _get_keys_signature(),
            _security_overrides(), _resolve_env_conversion_staging_dir())


def _is_settings_cache_valid(current_signature, current_time):
    if _settings_cache is None:
        return False
    if _settings_cache_signature is not None and current_signature == _settings_cache_signature:
        return True
    if current_signature is None and (current_time - _settings_cache_time) < _settings_cache_ttl:
        return True
    return False


def _invalidate_settings_cache():
    global _settings_cache, _settings_cache_time, _settings_cache_signature
    _settings_cache = None
    _settings_cache_time = 0
    _settings_cache_signature = None


def _hash_file_sha256(path):
    hasher = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 64), b''):
            hasher.update(chunk)
    return hasher.hexdigest()


def _collect_keys_revisions(keys_module):
    incorrect = []
    loaded = []
    try:
        getter = getattr(keys_module, 'getIncorrectKeysRevisions', None)
        if callable(getter):
            incorrect = list(getter() or [])
    except Exception:
        incorrect = []
    try:
        getter = getattr(keys_module, 'getLoadedKeysRevisions', None)
        if callable(getter):
            loaded = list(getter() or [])
    except Exception:
        loaded = []
    return loaded, incorrect


def _resolve_keys_validation_result(valid_flag, loaded_revisions, incorrect_revisions, log_warnings=True):
    valid = bool(valid_flag)
    loaded = list(loaded_revisions or [])
    incorrect = list(incorrect_revisions or [])
    if valid:
        return True, []
    if loaded:
        if log_warnings:
            logger.warning(
                "Keys loaded with warnings. Loaded revisions: %s, incorrect revisions: %s",
                loaded,
                incorrect,
            )
        return True, []
    errors = []
    if incorrect:
        errors.extend([f"incorrect_{rev}" for rev in incorrect])
    if not errors:
        errors.append('no_valid_master_keys')
    return False, errors


def _cache_keys_validation_result(cache_key, value):
    _keys_validation_cache[cache_key] = value
    while len(_keys_validation_cache) > _keys_validation_cache_max:
        _keys_validation_cache.pop(next(iter(_keys_validation_cache)))

def _normalize_titles_manual_overrides(raw_overrides):
    if not isinstance(raw_overrides, dict):
        return {}

    out = {}
    for key, value in raw_overrides.items():
        title_id = str(key or '').strip().upper()
        if not title_id:
            continue
        if not isinstance(value, dict):
            continue
        screenshots = value.get('screenshots') or []
        if not isinstance(screenshots, list):
            screenshots = []
        screenshots = [str(u).strip() for u in screenshots if str(u or '').strip()]
        out[title_id] = {
            'name': str(value.get('name') or '').strip(),
            'description': str(value.get('description') or '').strip(),
            'iconUrl': str(value.get('iconUrl') or '').strip(),
            'bannerUrl': str(value.get('bannerUrl') or '').strip(),
            'category': str(value.get('category') or '').strip(),
            'nsuId': str(value.get('nsuId') or '').strip(),
            'rating': str(value.get('rating') or '').strip(),
            'screenshots': screenshots[:12],
        }
    return out


def _get_built_in_titles_manual_overrides():
    return _normalize_titles_manual_overrides(BUILTIN_TITLE_MANUAL_OVERRIDES)


def _merge_titles_manual_overrides(raw_overrides):
    merged = _get_built_in_titles_manual_overrides()
    merged.update(_normalize_titles_manual_overrides(raw_overrides))
    return merged


def _normalize_titles_settings(raw_titles):
    defaults = DEFAULT_SETTINGS.get('titles', {}) or {}
    merged = defaults.copy()
    if isinstance(raw_titles, dict):
        merged.update(raw_titles)

    region = str(merged.get('region') or defaults.get('region') or 'US').strip()
    language = str(merged.get('language') or defaults.get('language') or 'en').strip()
    merged['region'] = region or 'US'
    merged['language'] = language or 'en'
    merged['prefer_english_metadata'] = _coerce_bool(
        merged.get('prefer_english_metadata'),
        default=defaults.get('prefer_english_metadata', False),
    )
    user_overrides = _normalize_titles_manual_overrides(merged.get('manual_overrides'))
    merged['manual_overrides'] = user_overrides
    merged['effective_manual_overrides'] = _merge_titles_manual_overrides(user_overrides)
    return merged

def _nup_template(template):
    defaults = DEFAULT_SETTINGS['library']['naming_templates']['templates']['default']['nup']
    section = template.get('nup')
    if not isinstance(section, dict):
        section = {}
    # Flat presets saved before NUP support have no pack section.
    flat = all(isinstance(template.get(key), dict) and template[key].get('folder') in ('.', './')
               for key in ('base', 'update', 'dlc', 'other'))
    return {
        'folder': str(section.get('folder') or ('.' if flat else defaults['folder'])),
        'filename': str(section.get('filename') or defaults['filename']),
    }


def _normalize_library_naming_templates(raw_templates):
    default_templates = (
        DEFAULT_SETTINGS.get('library', {})
        .get('naming_templates', {})
        .get('templates', {})
    )
    default_active = (
        DEFAULT_SETTINGS.get('library', {})
        .get('naming_templates', {})
        .get('active', 'default')
    )

    templates = {}
    if isinstance(raw_templates, dict):
        templates = raw_templates.get('templates', {}) or {}
        active = raw_templates.get('active') or default_active
    else:
        active = default_active

    if not isinstance(templates, dict) or not templates:
        templates = default_templates
        active = default_active

    normalized = {}
    for name, cfg in templates.items():
        if not isinstance(cfg, dict):
            continue
        clean = {}
        for section in ('base', 'update', 'dlc', 'other'):
            sec = cfg.get(section) or {}
            if not isinstance(sec, dict):
                sec = {}
            fallback = (default_templates.get('default') or {}).get(section, {})
            clean[section] = {
                'folder': str(sec.get('folder') or fallback.get('folder') or ''),
                'filename': str(sec.get('filename') or fallback.get('filename') or ''),
            }
        clean['nup'] = _nup_template(cfg)
        legacy_update_filename = clean.get('update', {}).get('filename')
        if legacy_update_filename == "{title} [{title_id}] [UPDATE][v{version}].{ext}":
            clean['update']['filename'] = "{title} [{app_id}] [UPDATE][v{version}].{ext}"
        clean_name = str(name or '').strip() or 'default'
        normalized[clean_name] = clean

    if not normalized:
        normalized = default_templates
        active = default_active

    if active not in normalized:
        active = next(iter(normalized.keys()))

    return {
        'active': active,
        'templates': normalized,
    }

def _normalize_conversion_staging_dir(raw_path):
    text = str(raw_path or '').strip()
    if not text:
        return ''
    return os.path.abspath(os.path.expanduser(text))


def _normalize_download_search_char_replacements(raw_rules):
    default_rules = (
        DEFAULT_SETTINGS.get('downloads', {})
        .get('search_char_replacements', [])
    )
    rules_source = raw_rules if isinstance(raw_rules, list) else default_rules
    normalized = []
    seen_from = set()
    for entry in rules_source:
        if isinstance(entry, dict):
            from_text = str(entry.get('from') or '')
            to_text = str(entry.get('to') or '')
        elif isinstance(entry, str):
            from_text = entry
            to_text = ''
        else:
            continue
        if not from_text:
            continue
        if from_text in seen_from:
            continue
        normalized.append({'from': from_text, 'to': to_text})
        seen_from.add(from_text)
    return normalized


def _normalize_download_client_config(raw_client, defaults, allow_credentials=True, allow_download_path=True, allow_api_key=False, shared_category=None):
    merged = (defaults or {}).copy()
    if isinstance(raw_client, dict):
        merged.update(raw_client)

    raw_category = ''
    if isinstance(raw_client, dict):
        raw_category = str(raw_client.get('category') or '').strip()
    resolved_category = str(
        raw_category
        or shared_category
        or defaults.get('category')
        or 'aerofoil'
    ).strip()
    normalized = {
        'type': str(merged.get('type') or defaults.get('type') or '').strip().lower(),
        'url': str(merged.get('url') or '').strip(),
        'category': resolved_category,
    }
    if allow_credentials:
        normalized['username'] = str(merged.get('username') or '').strip()
        normalized['password'] = str(merged.get('password') or '')
    if allow_download_path:
        normalized['download_path'] = str(merged.get('download_path') or '').strip()
    if allow_api_key or normalized['type'] == 'qbittorrent':
        normalized['api_key'] = str(merged.get('api_key') or '').strip()
    return normalized


def _normalize_download_settings(downloads):
    defaults = DEFAULT_SETTINGS.get('downloads', {}) or {}
    raw_downloads = downloads if isinstance(downloads, dict) else {}
    merged = defaults.copy()
    merged.update(raw_downloads)
    required_terms_match = str(merged.get('required_terms_match') or 'all').strip().lower()
    merged['required_terms_match'] = required_terms_match if required_terms_match in ('all', 'any') else 'all'
    legacy_min_seeders = raw_downloads.get('min_seeders')
    shared_category = str(
        merged.get('category')
        or (merged.get('torrent_client') or {}).get('category')
        or (merged.get('usenet_client') or {}).get('category')
        or defaults.get('category')
        or 'aerofoil'
    ).strip()
    merged['category'] = shared_category

    prowlarr_defaults = defaults.get('prowlarr', {})
    merged_prowlarr = prowlarr_defaults.copy()
    merged_prowlarr.update(merged.get('prowlarr') or {})
    merged['prowlarr'] = merged_prowlarr
    merged['search_char_replacements'] = _normalize_download_search_char_replacements(
        merged.get('search_char_replacements')
    )
    raw_torrent_client = dict(raw_downloads.get('torrent_client') or {})
    if 'min_seeders' not in raw_torrent_client and legacy_min_seeders is not None:
        raw_torrent_client['min_seeders'] = legacy_min_seeders
    merged['torrent_client'] = _normalize_download_client_config(
        raw_torrent_client,
        defaults.get('torrent_client', {}),
        allow_credentials=True,
        allow_download_path=True,
        allow_api_key=False,
        shared_category=shared_category,
    )
    merged['torrent_client']['min_seeders'] = _coerce_int(
        raw_torrent_client.get('min_seeders'),
        default=(defaults.get('torrent_client', {}) or {}).get('min_seeders', 2),
        minimum=0,
        maximum=100000,
    )
    merged['torrent_client']['remove_completed_torrents_on_finish'] = _coerce_bool(
        raw_torrent_client.get('remove_completed_torrents_on_finish'),
        default=(defaults.get('torrent_client', {}) or {}).get('remove_completed_torrents_on_finish', True),
    )
    merged['torrent_client']['use_hardlinks_when_seeding'] = _coerce_bool(
        raw_torrent_client.get('use_hardlinks_when_seeding'),
        default=(defaults.get('torrent_client', {}) or {}).get('use_hardlinks_when_seeding', False),
    )
    merged['torrent_client']['wait_for_unpackerr'] = _coerce_bool(
        raw_torrent_client.get('wait_for_unpackerr'),
        default=(defaults.get('torrent_client', {}) or {}).get('wait_for_unpackerr', False),
    )
    merged['torrent_client']['unpackerr_timeout_minutes'] = _coerce_int(
        raw_torrent_client.get('unpackerr_timeout_minutes'),
        default=(defaults.get('torrent_client', {}) or {}).get('unpackerr_timeout_minutes', 60),
        minimum=1,
        maximum=10080,
    )
    raw_usenet_client = dict(raw_downloads.get('usenet_client') or {})
    merged['usenet_client'] = _normalize_download_client_config(
        raw_usenet_client,
        defaults.get('usenet_client', {}),
        allow_credentials=True,
        allow_download_path=False,
        allow_api_key=True,
        shared_category=shared_category,
    )
    merged['usenet_client']['min_age_minutes'] = _coerce_int(
        raw_usenet_client.get('min_age_minutes'),
        default=(defaults.get('usenet_client', {}) or {}).get('min_age_minutes', 0),
        minimum=0,
        maximum=10000000,
    )
    merged.pop('min_seeders', None)
    return merged

def _read_env_bool(key):
    raw = os.environ.get(key)
    if raw is None:
        return None
    lowered = str(raw).strip().lower()
    if lowered in ('1', 'true', 'yes', 'on'):
        return True
    if lowered in ('0', 'false', 'no', 'off'):
        return False
    return None


def _read_env_csv(key):
    raw = os.environ.get(key)
    if raw is None:
        return None
    raw = str(raw).strip()
    if not raw:
        return []
    return [item.strip() for item in raw.split(',') if item.strip()]

def _read_env_trust_proxy_headers():
    value = _read_env_bool('AEROFOIL_TRUST_PROXY_HEADERS')
    if value is None:
        value = _read_env_bool('OWNFOIL_TRUST_PROXY_HEADERS')
    return value

def _read_env_trusted_proxies():
    value = _read_env_csv('AEROFOIL_TRUSTED_PROXIES')
    if value is None:
        value = _read_env_csv('OWNFOIL_TRUSTED_PROXIES')
    return value

def get_security_env_overrides():
    """Report which proxy trust settings are forced by environment variables."""
    return {
        'trust_proxy_headers': _read_env_trust_proxy_headers() is not None,
        'trusted_proxies': _read_env_trusted_proxies() is not None,
    }

def _resolve_env_conversion_staging_dir():
    enabled = _read_env_bool('AEROFOIL_CONVERSION_STAGING_ENABLED')
    if enabled is None:
        enabled = _read_env_bool('OWNFOIL_CONVERSION_STAGING_ENABLED')

    env_dir = os.environ.get('AEROFOIL_CONVERSION_STAGING_DIR')
    if env_dir is None:
        env_dir = os.environ.get('OWNFOIL_CONVERSION_STAGING_DIR')

    if enabled is False:
        return ''
    if env_dir is not None:
        return env_dir
    if enabled is True:
        return _DOCKER_CONVERSION_STAGING_DIR
    return None

def _coerce_bool(value, default=False):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ('1', 'true', 'yes', 'on'):
            return True
        if lowered in ('0', 'false', 'no', 'off'):
            return False
    return bool(default)

def _coerce_int(value, default=0, minimum=None, maximum=None):
    try:
        out = int(value)
    except Exception:
        out = int(default)
    if minimum is not None:
        out = max(int(minimum), out)
    if maximum is not None:
        out = min(int(maximum), out)
    return out

def _normalize_ip_entries(raw):
    if raw is None:
        return []

    entries = []
    if isinstance(raw, str):
        entries = [raw]
    elif isinstance(raw, (list, tuple, set)):
        entries = list(raw)

    out = []
    seen = set()
    for item in entries:
        text = str(item or '').strip()
        if not text:
            continue
        # Accept comma and newline separated input.
        for segment in text.replace('\r', '\n').replace(',', '\n').split('\n'):
            candidate = str(segment or '').strip()
            if not candidate:
                continue
            key = candidate.lower()
            if key in seen:
                continue
            seen.add(key)
            out.append(candidate)
    return out

def _normalize_country_codes(raw):
    if raw is None:
        return []

    entries = []
    if isinstance(raw, str):
        entries = [raw]
    elif isinstance(raw, (list, tuple, set)):
        entries = list(raw)

    out = []
    seen = set()
    for item in entries:
        text = str(item or '').strip()
        if not text:
            continue
        for segment in text.replace('\r', '\n').replace(',', '\n').split('\n'):
            candidate = str(segment or '').strip().upper()
            if not candidate:
                continue
            if len(candidate) != 2 or not candidate.isalpha():
                continue
            if candidate in seen:
                continue
            seen.add(candidate)
            out.append(candidate)
    return out

def _normalize_security_settings(raw_security):
    defaults = DEFAULT_SETTINGS.get('security', {}) or {}
    merged = defaults.copy()
    if isinstance(raw_security, dict):
        merged.update(raw_security)

    merged['trust_proxy_headers'] = _coerce_bool(
        merged.get('trust_proxy_headers'),
        default=defaults.get('trust_proxy_headers', False),
    )
    merged['trusted_proxies'] = _normalize_ip_entries(merged.get('trusted_proxies'))
    merged['auth_ip_lockout_enabled'] = _coerce_bool(
        merged.get('auth_ip_lockout_enabled'),
        default=defaults.get('auth_ip_lockout_enabled', True),
    )
    merged['auth_ip_lockout_threshold'] = _coerce_int(
        merged.get('auth_ip_lockout_threshold'),
        default=defaults.get('auth_ip_lockout_threshold', 5),
        minimum=1,
        maximum=1000,
    )
    merged['auth_ip_lockout_window_seconds'] = _coerce_int(
        merged.get('auth_ip_lockout_window_seconds'),
        default=defaults.get('auth_ip_lockout_window_seconds', 600),
        minimum=10,
        maximum=86400,
    )
    merged['auth_ip_lockout_duration_seconds'] = _coerce_int(
        merged.get('auth_ip_lockout_duration_seconds'),
        default=defaults.get('auth_ip_lockout_duration_seconds', 1800),
        minimum=10,
        maximum=604800,
    )
    merged['auth_permanent_ip_blacklist'] = _normalize_ip_entries(
        merged.get('auth_permanent_ip_blacklist')
    )
    merged['auth_blocked_country_codes'] = _normalize_country_codes(
        merged.get('auth_blocked_country_codes')
    )
    merged['auth_allowed_country_codes'] = _normalize_country_codes(
        merged.get('auth_allowed_country_codes')
    )
    return merged


def _normalize_shop_settings(raw_shop):
    defaults = DEFAULT_SETTINGS.get('shop', {}) or {}
    merged = defaults.copy()
    if isinstance(raw_shop, dict):
        merged.update(raw_shop)

    merged['discovery_enabled'] = _coerce_bool(merged.get('discovery_enabled'), default=False)
    merged['discovery_name'] = str(merged.get('discovery_name') or 'AeroFoil').strip()[:100] or 'AeroFoil'
    try:
        discovery_port = int(merged.get('discovery_http_port', 0))
    except (TypeError, ValueError):
        discovery_port = 0
    merged['discovery_http_port'] = discovery_port if 0 <= discovery_port <= 65535 else 0

    merged['motd_enabled'] = _coerce_bool(
        merged.get('motd_enabled'),
        default=defaults.get('motd_enabled', True),
    )
    merged['motd'] = str(merged.get('motd') or defaults.get('motd') or '').strip()
    merged['motd_api_url'] = str(merged.get('motd_api_url') or defaults.get('motd_api_url') or '').strip()
    merged['public'] = _coerce_bool(
        merged.get('public'),
        default=defaults.get('public', False),
    )
    merged['external_tinfoil_only'] = _coerce_bool(
        merged.get('external_tinfoil_only'),
        default=defaults.get('external_tinfoil_only', False),
    )
    merged['encrypt'] = _coerce_bool(
        merged.get('encrypt'),
        default=defaults.get('encrypt', True),
    )
    merged['fast_transfer_mode'] = _coerce_bool(
        merged.get('fast_transfer_mode'),
        default=defaults.get('fast_transfer_mode', False),
    )
    merged['cyberfoil_virtual_compressed_stream'] = _coerce_bool(
        merged.get('cyberfoil_virtual_compressed_stream'),
        default=defaults.get('cyberfoil_virtual_compressed_stream', True),
    )
    merged['tinfoil_only_mode'] = _coerce_bool(
        merged.get('tinfoil_only_mode'),
        default=defaults.get('tinfoil_only_mode', False),
    )
    merged['public_key'] = str(merged.get('public_key') or '').strip()
    merged['clientCertPub'] = str(merged.get('clientCertPub') or defaults.get('clientCertPub') or '').strip()
    merged['clientCertKey'] = str(merged.get('clientCertKey') or defaults.get('clientCertKey') or '').strip()
    merged['host'] = str(merged.get('host') or '').strip()
    merged['hauth'] = str(merged.get('hauth') or '').strip()

    if merged['tinfoil_only_mode']:
        merged['encrypt'] = True

    return merged


def _normalize_content_filter_settings(raw_content_filter):
    defaults = DEFAULT_SETTINGS.get('content_filter', {}) or {}
    merged = defaults.copy()
    if isinstance(raw_content_filter, dict):
        merged.update(raw_content_filter)
    merged['block_unrated'] = _coerce_bool(
        merged.get('block_unrated'),
        default=defaults.get('block_unrated', True),
    )
    return merged


def _normalize_cheats_settings(raw_cheats):
    defaults = DEFAULT_SETTINGS.get('cheats', {}) or {}
    merged = defaults.copy()
    if isinstance(raw_cheats, dict):
        merged.update(raw_cheats)
    merged['enabled'] = _coerce_bool(merged.get('enabled'), default=defaults.get('enabled', True))
    merged['sync_url'] = str(merged.get('sync_url') or '').strip()
    return merged


def _normalize_notifications_settings(raw_notifications):
    defaults = (DEFAULT_SETTINGS.get('notifications', {}) or {}).get('telegram', {}) or {}
    raw_telegram = {}
    if isinstance(raw_notifications, dict) and isinstance(raw_notifications.get('telegram'), dict):
        raw_telegram = raw_notifications.get('telegram')
    merged = dict(defaults)
    merged.update(raw_telegram)

    merged['enabled'] = _coerce_bool(merged.get('enabled'), default=defaults.get('enabled', False))
    for key in ('downloads_enabled', 'library_enabled', 'availability_enabled'):
        merged[key] = _coerce_bool(merged.get(key), default=True)
    merged['bot_token'] = str(merged.get('bot_token') or '').strip()
    merged['chat_id'] = str(merged.get('chat_id') or '').strip()
    for prefix in ('', 'library_', 'availability_'):
        template_key = prefix + 'message_template'
        template = merged.get(template_key)
        if not isinstance(template, str) or not template.strip():
            merged[template_key] = defaults[template_key]
        image_key = prefix + 'image'
        image = str(merged.get(image_key) or '').strip().lower()
        merged[image_key] = image if image in NOTIFICATION_IMAGE_TYPES else 'none'

    for key, allowed in (
        ('content_types', NOTIFICATION_CONTENT_TYPES),
        ('availability_types', NOTIFICATION_AVAILABILITY_TYPES),
        ('library_types', NOTIFICATION_CONTENT_TYPES),
    ):
        raw_types = merged.get(key)
        if isinstance(raw_types, str):
            raw_types = raw_types.split(',')
        if not isinstance(raw_types, (list, tuple)):
            raw_types = defaults.get(key) or []
        values = [str(item or '').strip().lower() for item in raw_types]
        merged[key] = list(dict.fromkeys(value for value in values if value in allowed))
    return {'telegram': merged}


def _validate_shop_public_key(public_key_pem):
    key_text = str(public_key_pem or '').strip()
    if not key_text:
        return True, None
    try:
        key = RSA.import_key(key_text)
    except Exception as exc:
        return False, f'Invalid public key: {exc}'
    if getattr(key, 'has_private', lambda: False)():
        return False, 'Invalid public key: expected a public key, not a private key.'
    return True, None


def _validate_shop_motd_api_url(value):
    raw = str(value or '').strip()
    if not raw:
        return True, None
    if len(raw) > 2048:
        return False, 'MOTD API URL is too long.'
    try:
        parsed = urlparse(raw)
    except Exception:
        return False, 'Invalid MOTD API URL.'
    scheme = str(parsed.scheme or '').lower()
    if scheme not in ('http', 'https'):
        return False, 'MOTD API URL must use http or https.'
    if not parsed.netloc:
        return False, 'MOTD API URL must include a host.'
    return True, None

def _validate_trusted_proxy_entries(raw_entries):
    for entry in _normalize_ip_entries(raw_entries):
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return False, f'Invalid trusted proxy "{entry}". Use an IP address or CIDR range.'
        if network.prefixlen == 0:
            return False, (
                f'Trusting "{entry}" would let any client spoof its IP address. '
                'List only your reverse proxy IPs or subnets.'
            )
    return True, ''

def load_keys(key_file=KEYS_FILE):
    try:
        file_path = os.path.abspath(str(key_file or KEYS_FILE))
    except Exception:
        file_path = os.path.abspath(str(KEYS_FILE))
    if not os.path.isfile(file_path):
        return False
    valid, _ = validate_keys_file(file_path)
    return valid


def validate_keys_file(key_file=KEYS_FILE):
    """
    Validate a keys file and return (is_valid, errors).
    Accept partially-valid key sets when at least one master key revision
    was loaded, which is sufficient for many metadata operations.
    """
    valid = False
    errors = []
    file_path = os.path.abspath(str(key_file or KEYS_FILE))
    if not os.path.isfile(file_path):
        logger.debug(f'Keys file {key_file} does not exist.')
        return valid, []

    try:
        checksum = _hash_file_sha256(file_path)
    except Exception as e:
        logger.error(f'Failed to hash keys file {file_path}: {e}')
        return False, [str(e)]

    cache_key = (file_path, checksum)
    with _keys_validation_lock:
        cached = _keys_validation_cache.get(cache_key)
        if cached is not None:
            return cached

    try:
        from nsz.nut import Keys
    except Exception as e:
        msg = f'nsz_keys_module_unavailable: {e}'
        logger.debug(msg)
        return valid, [msg]
    with _keys_validation_lock:
        cached = _keys_validation_cache.get(cache_key)
        if cached is not None:
            return cached
        try:
            loaded_checksum = None
            getter = getattr(Keys, 'getLoadedKeysChecksum', None)
            if callable(getter):
                loaded_checksum = getter()

            can_reuse_loaded_state = (
                bool(loaded_checksum)
                and str(loaded_checksum).strip().lower() == checksum.lower()
                and getattr(Keys, 'keys_loaded', None) is not None
            )

            if can_reuse_loaded_state:
                loaded, incorrect = _collect_keys_revisions(Keys)
                result = _resolve_keys_validation_result(
                    getattr(Keys, 'keys_loaded', False),
                    loaded,
                    incorrect,
                    log_warnings=False,
                )
                _cache_keys_validation_result(cache_key, result)
                return result

            valid = bool(Keys.load(file_path))
            loaded, incorrect = _collect_keys_revisions(Keys)
            result = _resolve_keys_validation_result(valid, loaded, incorrect, log_warnings=True)
            _cache_keys_validation_result(cache_key, result)
            return result
        except Exception as e:
            logger.error(f'Provided keys file {key_file} is invalid: {e}')
            return False, [str(e)]

@contextmanager
def _config_writer():
    """Serialize writers across processes, even when the YAML inode is replaced."""
    with open(f'{CONFIG_FILE}.lock', 'a+b') as handle:
        if os.name == 'nt':
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX)
        # Closing the descriptor releases the lock on both platforms.
        yield


def _atomic_write(path, content):
    directory = os.path.dirname(os.path.abspath(path))
    temp = tempfile.NamedTemporaryFile(dir=directory, prefix='.settings-', delete=False)
    try:
        with temp:
            temp.write(content)
            temp.flush()
            os.fsync(temp.fileno())
        os.replace(temp.name, path)
    finally:
        if os.path.exists(temp.name):
            os.unlink(temp.name)


def _read_config(path):
    with open(path, 'rb') as handle:
        content = handle.read()
    settings = yaml.safe_load(content)
    if not isinstance(settings, dict):
        raise ValueError('Expected a YAML settings mapping')
    return settings, content


def _serialize_config(settings):
    # Older releases wrote these derived values into settings.yaml.
    titles = settings.get('titles')
    if isinstance(titles, dict):
        titles.pop('valid_keys', None)
        titles.pop('effective_manual_overrides', None)
    return yaml.safe_dump(settings, sort_keys=False).encode('utf-8')


def _read_or_restore_config():
    """Called under the writer lock. Never rotate damaged data into the backup."""
    try:
        return _read_config(CONFIG_FILE)
    except (FileNotFoundError, yaml.YAMLError, ValueError) as error:
        missing = isinstance(error, FileNotFoundError)

    try:
        settings, content = _read_config(f'{CONFIG_FILE}.bak')
    except FileNotFoundError:
        if not missing:
            raise ValueError('Invalid settings.yaml and no recovery backup available') from None
        settings = copy.deepcopy(DEFAULT_SETTINGS)
        content = _serialize_config(settings)
    except (yaml.YAMLError, ValueError):
        raise ValueError('Cannot recover settings.yaml from invalid backup') from None
    else:
        logger.warning('Restoring missing or invalid settings.yaml from settings.yaml.bak')
    _atomic_write(CONFIG_FILE, content)
    return settings, content


@contextmanager
def _edit_settings():
    """Edit a private disk snapshot. Runtime overrides never enter the transaction."""
    with _settings_cache_lock, _config_writer():
        settings, previous = _read_or_restore_config()
        original = copy.deepcopy(settings)
        # Match load_settings when a hand-edited section is empty or not a mapping.
        for key, default in DEFAULT_SETTINGS.items():
            if isinstance(default, dict) and key in settings and not isinstance(settings[key], dict):
                settings[key] = copy.deepcopy(default)
        yield settings
        if settings == original:
            return
        content = _serialize_config(settings)
        _atomic_write(f'{CONFIG_FILE}.bak', previous)
        _atomic_write(CONFIG_FILE, content)
        _invalidate_settings_cache()


def _security_overrides():
    overrides = {
        'trust_proxy_headers': _read_env_trust_proxy_headers(),
        'trusted_proxies': _read_env_trusted_proxies(),
    }
    for key in ('auth_blocked_country_codes', 'auth_allowed_country_codes'):
        value = _read_env_csv('AEROFOIL_' + key.upper())
        if value is None:
            value = _read_env_csv('OWNFOIL_' + key.upper())
        overrides[key] = value
    return {key: value for key, value in overrides.items() if value is not None}


def load_settings(force_reload=False):
    global _settings_cache, _settings_cache_time, _settings_cache_signature

    with _settings_cache_lock:
        current_time = time.time()
        current_signature = _get_settings_signature()
        if not force_reload and _is_settings_cache_valid(current_signature, current_time):
            return _settings_cache

        try:
            settings, _ = _read_config(CONFIG_FILE)
        except (FileNotFoundError, yaml.YAMLError, ValueError):
            with _config_writer():
                settings, _ = _read_or_restore_config()
                current_signature = _get_settings_signature()

        def _merge_section(name):
            defaults = DEFAULT_SETTINGS.get(name, {})
            merged = defaults.copy()
            raw_section = settings.get(name, {})
            if isinstance(raw_section, dict):
                merged.update(raw_section)
            settings[name] = merged

        _merge_section('security')
        _merge_section('shop')
        _merge_section('titles')
        _merge_section('metadata_sources')
        _merge_section('library')
        _merge_section('cheats')
        _merge_section('content_filter')

        _, _, security_overrides, env_conversion_staging_dir = current_signature
        settings['security'].update(security_overrides)
        if env_conversion_staging_dir is not None:
            settings['library']['conversion_staging_dir'] = env_conversion_staging_dir

        settings['security'] = _normalize_security_settings(settings.get('security'))
        settings['downloads'] = _normalize_download_settings(settings.get('downloads'))
        settings['titles'] = _normalize_titles_settings(settings.get('titles'))
        settings['metadata_sources'] = _normalize_metadata_sources_settings(settings.get('metadata_sources'))
        settings['shop'] = _normalize_shop_settings(settings.get('shop'))
        settings['cheats'] = _normalize_cheats_settings(settings.get('cheats'))
        settings['content_filter'] = _normalize_content_filter_settings(settings.get('content_filter'))
        settings['notifications'] = _normalize_notifications_settings(settings.get('notifications'))
        settings['library']['conversion_staging_dir'] = _normalize_conversion_staging_dir(
            settings['library'].get('conversion_staging_dir')
        )
        settings['library']['naming_templates'] = _normalize_library_naming_templates(
            settings['library'].get('naming_templates')
        )

        settings['titles']['valid_keys'] = load_keys()

        _settings_cache = settings
        _settings_cache_time = current_time
        _settings_cache_signature = current_signature
        return settings


def _update_security(settings, data):
    overrides = _security_overrides()
    security = _normalize_security_settings(settings.get('security'))
    security.update({key: value for key, value in (data or {}).items() if key not in overrides})
    settings['security'] = _normalize_security_settings(security)


def add_permanent_ip_blacklist_entry(ip_value):
    with _edit_settings() as settings:
        security = _normalize_security_settings(settings.get('security'))
        entries = security['auth_permanent_ip_blacklist']
        security['auth_permanent_ip_blacklist'] = _normalize_ip_entries(entries + [ip_value])
        settings['security'] = security
        return security['auth_permanent_ip_blacklist']


def set_security_settings(data):
    with _edit_settings() as settings:
        _update_security(settings, data)


def set_cheats_settings(data):
    with _edit_settings() as settings:
        settings.setdefault('cheats', {}).update(data or {})
        settings['cheats'] = _normalize_cheats_settings(settings['cheats'])


def verify_settings(section, data):
    success = True
    errors = []
    if section == 'library':
        library_paths = list(data.get('paths') or [])
        validate_paths = bool(data.get('_validate_paths', True))
        if validate_paths:
            for dir in library_paths:
                if not os.path.exists(dir):
                    success = False
                    errors.append({
                        'path': 'library/path',
                        'error': f"Path {dir} does not exists."
                    })
                    break
        raw_conversion_staging_dir = str(data.get('conversion_staging_dir') or '').strip()
        conversion_staging_dir = _normalize_conversion_staging_dir(raw_conversion_staging_dir)
        if conversion_staging_dir:
            if not os.path.isabs(raw_conversion_staging_dir):
                success = False
                errors.append({
                    'path': 'library/conversion_staging_dir',
                    'error': 'Conversion staging directory must be an absolute path.'
                })
            elif not os.path.isdir(conversion_staging_dir):
                success = False
                errors.append({
                    'path': 'library/conversion_staging_dir',
                    'error': f"Path {conversion_staging_dir} does not exist."
                })
            elif not os.access(conversion_staging_dir, os.W_OK):
                success = False
                errors.append({
                    'path': 'library/conversion_staging_dir',
                    'error': f"Path {conversion_staging_dir} is not writable."
                })
            else:
                for library_path in library_paths:
                    abs_library_path = os.path.abspath(os.path.expanduser(str(library_path or '').strip()))
                    if not abs_library_path:
                        continue
                    try:
                        common = os.path.commonpath([conversion_staging_dir, abs_library_path])
                    except ValueError:
                        continue
                    if common == abs_library_path:
                        success = False
                        errors.append({
                            'path': 'library/conversion_staging_dir',
                            'error': 'Conversion staging directory must not be inside a configured library path.'
                        })
                        break
    elif section == 'shop':
        try:
            discovery_port = int(data.get('discovery_http_port', 0))
            valid_discovery_port = (
                not isinstance(data.get('discovery_http_port'), bool)
                and str(data.get('discovery_http_port', 0)).strip() == str(discovery_port)
                and 0 <= discovery_port <= 65535
            )
        except (TypeError, ValueError):
            valid_discovery_port = False
        if not valid_discovery_port:
            success = False
            errors.append({'path': 'shop/discovery_http_port', 'error': 'Discovery web port must be 0 (automatic) or an integer from 1 to 65535.'})
        normalized = _normalize_shop_settings(data)
        public_key_ok, public_key_error = _validate_shop_public_key(normalized.get('public_key'))
        if not public_key_ok:
            success = False
            errors.append({
                'path': 'shop/public_key',
                'error': public_key_error,
            })
        motd_api_ok, motd_api_error = _validate_shop_motd_api_url(normalized.get('motd_api_url'))
        if not motd_api_ok:
            success = False
            errors.append({
                'path': 'shop/motd_api_url',
                'error': motd_api_error,
            })
    elif section == 'security':
        if 'trusted_proxies' in data:
            proxies_ok, proxies_error = _validate_trusted_proxy_entries(data.get('trusted_proxies'))
            if not proxies_ok:
                success = False
                errors.append({
                    'path': 'security/trusted_proxies',
                    'error': proxies_error,
                })
    return success, errors

def add_library_path_to_settings(path):
    if not os.path.exists(path):
        return False, [{'path': 'library/paths', 'error': f"Path {path} does not exists."}]

    with _edit_settings() as settings:
        library = settings.setdefault('library', {})
        paths = list(library.get('paths', DEFAULT_SETTINGS['library']['paths']) or [])
        if path in paths:
            return False, [{'path': 'library/paths', 'error': f"Path {path} already configured."}]
        library['paths'] = paths + [path]
    return True, []


def delete_library_path_from_settings(path):
    with _edit_settings() as settings:
        library = settings.setdefault('library', {})
        paths = list(library.get('paths', DEFAULT_SETTINGS['library']['paths']) or [])
        if paths:
            if path not in paths:
                return False, [{'path': 'library/paths', 'error': f"Path {path} not configured."}]
            paths.remove(path)
            library['paths'] = paths
    return True, []


def _normalize_metadata_sources_settings(data):
    data = data if isinstance(data, dict) else {}
    return {'nx_versions_enabled': _coerce_bool(data.get('nx_versions_enabled'), default=True)}


def set_metadata_sources_settings(data):
    with _edit_settings() as settings:
        settings['metadata_sources'] = _normalize_metadata_sources_settings(data)


def set_titles_settings(region, language, prefer_english_metadata=False):
    with _edit_settings() as settings:
        settings.setdefault('titles', {}).update({
            'region': region,
            'language': language,
            'prefer_english_metadata': prefer_english_metadata,
        })
        settings['titles'] = _normalize_titles_settings(settings['titles'])


def set_manual_title_override(title_id, data):
    title_id = str(title_id or '').strip().upper()
    if not title_id:
        return False

    payload = _normalize_titles_manual_overrides({title_id: data}).get(title_id)
    if not payload:
        return False

    has_value = any([
        payload.get('name'),
        payload.get('description'),
        payload.get('iconUrl'),
        payload.get('bannerUrl'),
        payload.get('category'),
        payload.get('nsuId'),
        payload.get('rating'),
        bool(payload.get('screenshots')),
    ])
    with _edit_settings() as settings:
        titles = settings.setdefault('titles', {})
        overrides = _normalize_titles_manual_overrides(titles.get('manual_overrides'))
        if has_value:
            overrides[title_id] = payload
        else:
            overrides.pop(title_id, None)
        titles['manual_overrides'] = overrides
    return True


def initialize_shop_hauth(host, hauth):
    # A concurrent admin request may have changed the host or already set the value.
    with _edit_settings() as settings:
        shop = _normalize_shop_settings(settings.get('shop'))
        if shop['host'] != host:
            return False
        if shop['hauth']:
            return shop['hauth'] == hauth
        shop['hauth'] = hauth or ''
        settings['shop'] = shop
        return True


def set_shop_settings(data, security_data=None):
    incoming = dict(data)
    incoming['host'] = incoming['host'].split('://')[-1]
    with _edit_settings() as settings:
        settings.setdefault('shop', {}).update(incoming)
        settings['shop'] = _normalize_shop_settings(settings['shop'])
        if security_data:
            _update_security(settings, security_data)


def set_content_filter_settings(data):
    with _edit_settings() as settings:
        settings.setdefault('content_filter', {}).update(data or {})
        settings['content_filter'] = _normalize_content_filter_settings(settings['content_filter'])


def set_telegram_notification_settings(data):
    """Keep the saved token unless a new token or an explicit clear is supplied."""
    incoming = dict(data or {})
    clear_token = incoming.pop('clear_bot_token', False)
    if not str(incoming.get('bot_token') or '').strip():
        incoming.pop('bot_token', None)
    with _edit_settings() as settings:
        current = _normalize_notifications_settings(settings.get('notifications'))['telegram']
        current.update(incoming)
        if clear_token is True:
            current['bot_token'] = ''
        settings['notifications'] = _normalize_notifications_settings({'telegram': current})


def set_download_settings(data):
    with _edit_settings() as settings:
        current = _normalize_download_settings(settings.get('downloads'))
        current.update(data or {})
        settings['downloads'] = _normalize_download_settings(current)


def set_library_settings(data):
    incoming = dict(data or {})
    if 'naming_templates' in incoming:
        incoming['naming_templates'] = _normalize_library_naming_templates(incoming['naming_templates'])
    if _resolve_env_conversion_staging_dir() is not None:
        incoming.pop('conversion_staging_dir', None)
    elif 'conversion_staging_dir' in incoming:
        incoming['conversion_staging_dir'] = _normalize_conversion_staging_dir(incoming['conversion_staging_dir'])
    with _edit_settings() as settings:
        settings.setdefault('library', {}).update(incoming)
