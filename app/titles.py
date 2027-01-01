import os
import sys
import re
import json
import sqlite3
import gc
import ctypes
import unicodedata
import threading
import time
import shutil
from contextlib import contextmanager
from contextvars import ContextVar

from app import titledb
from app import media_cache
from app import metadata_sources
from app.addons import addons
from app.constants import *
from app.utils import *
from app.settings import *
from pathlib import Path
import logging

# Retrieve main logger
logger = logging.getLogger('main')


class _KeysPlaceholder:
    keys_loaded = False


# Keep module-level names for compatibility with other modules (e.g. library.py),
# but delay nsz import until needed so app startup does not invoke nsz.
Keys = _KeysPlaceholder()
Pfs0 = None
Xci = None
Nsp = None
Nca = None
Type = None
factory = None
_nsz_import_attempted = False
_nsz_import_ok = False
_nsz_import_last_attempt_ts = 0.0
_NSZ_IMPORT_RETRY_INTERVAL_S = 5


def _ensure_nsz_loaded(require_fs=False):
    global Keys
    global Pfs0
    global Xci
    global Nsp
    global Nca
    global Type
    global factory
    global _nsz_import_attempted
    global _nsz_import_ok
    global _nsz_import_last_attempt_ts

    if _nsz_import_ok and (not require_fs or factory is not None):
        return True

    now = time.time()
    if (
        _nsz_import_attempted
        and not _nsz_import_ok
        and (now - float(_nsz_import_last_attempt_ts or 0.0)) < _NSZ_IMPORT_RETRY_INTERVAL_S
    ):
        return False

    _nsz_import_attempted = True
    _nsz_import_last_attempt_ts = now
    try:
        from nsz.nut import Keys as _Keys
        Keys = _Keys
        if require_fs:
            from nsz.Fs import Pfs0 as _Pfs0, Xci as _Xci, Nsp as _Nsp, Nca as _Nca, Type as _Type, factory as _factory
            Pfs0 = _Pfs0
            Xci = _Xci
            Nsp = _Nsp
            Nca = _Nca
            Type = _Type
            factory = _factory
            try:
                Pfs0.Print.silent = True
            except Exception:
                pass
        _nsz_import_ok = True
        return True
    except Exception as e:
        logger.warning(f"NSZ modules are not available yet: {e}")
        _nsz_import_ok = False
        return False


def keys_loaded():
    if not _ensure_nsz_loaded(require_fs=False):
        return False
    return bool(getattr(Keys, 'keys_loaded', False))

app_id_regex = r"\[([0-9A-Fa-f]{16})\]"
version_regex = r"\[v(\d+)\]"
update_tag_regex = r"\[UPDATE\]"

# Global variables for TitleDB data
identification_in_progress_count = 0
_titles_db_loaded = False
_cnmts_db = None
_titles_db = None
_titles_by_title_id = None
_versions_db = None
_versions_txt_db = None
_cnmts_index_ready = False
_titles_index_ready = False
_versions_index_ready = False
_versions_index_file = os.path.join(TITLEDB_DIR, 'versions.index.sqlite3')
_cnmts_default_index_file = os.path.join(TITLEDB_DIR, 'cnmts.index.sqlite3')
_cnmts_fixed_index_file = os.path.join(TITLEDB_DIR, 'cnmts-fixed.index.sqlite3')
_cnmts_index_file = _cnmts_default_index_file
_titles_index_file = os.path.join(TITLEDB_DIR, 'titles.index.sqlite3')
_english_titles_index_file = os.path.join(TITLEDB_DIR, 'titles.english.index.sqlite3')
_titledb_lock = threading.Lock()
_missing_titledb_log_lock = threading.Lock()
_missing_titledb_last_log = {}
_MISSING_TITLE_LOG_TTL_S = 3600
_TITLEDB_STATE_WARN_TTL_S = 60
_titledb_state_warn_last_log = {}
_MISSING_FILES_RECOVERY_COOLDOWN_S = 60
_missing_files_recovery_last_attempt_ts = 0.0
_missing_files_recovery_in_progress = False
_titledb_data_signature = None
_title_lookup_cache = {}
_title_lookup_cache_lock = threading.Lock()
_english_title_lookup_cache = {}
_english_title_lookup_cache_lock = threading.Lock()
_TITLE_LOOKUP_CACHE_MAX = 4096
_english_titles_index_ready = False
_local_file_metadata_cache = {}
_local_file_metadata_cache_lock = threading.Lock()
_LOCAL_FILE_METADATA_CACHE_MAX = 2048

try:
    _libc = ctypes.CDLL("libc.so.6")
    _malloc_trim = getattr(_libc, "malloc_trim", None)
    if _malloc_trim is not None:
        _malloc_trim.argtypes = [ctypes.c_size_t]
        _malloc_trim.restype = ctypes.c_int
except Exception:
    _malloc_trim = None

class CorruptedTitleDBFileError(Exception):
    def __init__(self, file_path, label, original_error):
        self.file_path = file_path
        self.label = label
        self.original_error = original_error
        super().__init__(f"Invalid JSON in {label} ({file_path}): {original_error}")

def _reset_titledb_state():
    global _cnmts_db
    global _titles_db
    global _titles_by_title_id
    global _versions_db
    global _versions_txt_db
    global _cnmts_index_ready
    global _titles_index_ready
    global _versions_index_ready
    global _cnmts_index_file
    global _titles_db_loaded
    global _english_titles_index_ready

    _cnmts_db = None
    _titles_db = None
    _titles_by_title_id = None
    _versions_db = None
    _versions_txt_db = None
    _cnmts_index_ready = False
    _titles_index_ready = False
    _versions_index_ready = False
    _cnmts_index_file = _cnmts_default_index_file
    _english_titles_index_ready = False
    _titles_db_loaded = False
    with _title_lookup_cache_lock:
        _title_lookup_cache.clear()
    with _english_title_lookup_cache_lock:
        _english_title_lookup_cache.clear()
    with _local_file_metadata_cache_lock:
        _local_file_metadata_cache.clear()

def _load_json_file(path, label):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except json.JSONDecodeError as e:
        raise CorruptedTitleDBFileError(path, label, e) from e

def _versions_source_signature(path):
    stat = os.stat(path)
    mtime_ns = getattr(stat, 'st_mtime_ns', int(stat.st_mtime * 1e9))
    return f"{int(stat.st_size)}:{int(mtime_ns)}"

def _titles_sources_signature(paths):
    # Prefix with the index schema version so a column change forces a one-time
    # rebuild even when the underlying source files are unchanged.
    parts = [f"schema:{TITLES_INDEX_SCHEMA_VERSION}"]
    for path in (paths or []):
        parts.append(f"{os.path.basename(path)}:{_versions_source_signature(path)}")
    return "|".join(parts)

def _should_prefer_english_metadata(app_settings=None):
    settings = app_settings or _batch_settings.get() or load_settings()
    titles_settings = (settings or {}).get('titles') or {}
    return bool(titles_settings.get('prefer_english_metadata'))

def _get_local_preferred_english_titles_files(app_settings=None):
    if not _should_prefer_english_metadata(app_settings):
        return []
    try:
        current_files = os.listdir(TITLEDB_DIR)
    except FileNotFoundError:
        return []
    preferred_files = titledb.get_preferred_english_titles_files(app_settings or load_settings(), available_files=current_files)
    out = []
    for file_name in preferred_files:
        path = os.path.join(TITLEDB_DIR, file_name)
        if os.path.isfile(path):
            out.append(path)
    return out

def _open_versions_index_db(path):
    conn = sqlite3.connect(path, timeout=30)
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn

def _release_process_memory():
    try:
        gc.collect()
    except Exception:
        pass
    if _malloc_trim is not None:
        try:
            _malloc_trim(0)
        except Exception:
            pass

def _coerce_rating(value):
    """Coerce a TitleDB `rating` value to an int age, or None if unknown.

    TitleDB stores the eShop minimum-age recommendation as an integer. Negative
    sentinels (e.g. -1) and blanks are treated as "unrated".
    """
    if value is None:
        return None
    try:
        rating = int(value)
    except (TypeError, ValueError):
        return None
    return rating if rating >= 0 else None

def _normalize_title_search_text(value):
    text = strip_search_trademarks(value)
    try:
        text = unicodedata.normalize('NFKD', text)
        text = text.encode('ascii', 'ignore').decode('ascii')
    except Exception:
        pass
    text = re.sub(r"[^A-Za-z0-9\s]+", " ", text)
    return re.sub(r"\s+", " ", text).strip().lower()

def _read_versions_index_meta(conn, key):
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (str(key),)).fetchone()
    return row[0] if row else None

def _ensure_versions_index(versions_file):
    global _versions_index_ready
    expected_signature = _versions_source_signature(versions_file)

    conn = None
    try:
        conn = _open_versions_index_db(_versions_index_file)
        with conn:
            conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS versions ("
                "title_id TEXT NOT NULL, "
                "version INTEGER NOT NULL, "
                "release_date TEXT, "
                "PRIMARY KEY (title_id, version))"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_versions_title_id ON versions(title_id)")
            signature = _read_versions_index_meta(conn, "source_signature")
            rows_count = _read_versions_index_meta(conn, "rows_count")
            if signature == expected_signature and rows_count is not None:
                _versions_index_ready = True
                return True
    except Exception as e:
        logger.warning(f"Failed to validate versions index, rebuilding: {e}")
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    logger.info("Building versions index from versions.json...")
    data = _load_json_file(versions_file, 'versions')
    if not isinstance(data, dict):
        raise ValueError("Invalid versions.json structure: expected object at root")

    tmp_db = _versions_index_file + ".tmp"
    try:
        if os.path.exists(tmp_db):
            os.remove(tmp_db)
    except Exception:
        pass

    rows_count = 0
    conn = _open_versions_index_db(tmp_db)
    try:
        with conn:
            conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            conn.execute(
                "CREATE TABLE versions ("
                "title_id TEXT NOT NULL, "
                "version INTEGER NOT NULL, "
                "release_date TEXT, "
                "PRIMARY KEY (title_id, version))"
            )
            conn.execute("CREATE INDEX idx_versions_title_id ON versions(title_id)")

            batch = []
            batch_size = 5000
            for title_id, versions in data.items():
                if not isinstance(versions, dict):
                    continue
                title_key = str(title_id or '').strip().lower()
                if not title_key:
                    continue
                for version_key, release_date in versions.items():
                    try:
                        version_int = int(version_key)
                    except Exception:
                        continue
                    batch.append((title_key, version_int, release_date))
                    if len(batch) >= batch_size:
                        conn.executemany(
                            "INSERT OR REPLACE INTO versions (title_id, version, release_date) VALUES (?, ?, ?)",
                            batch,
                        )
                        rows_count += len(batch)
                        batch.clear()
            if batch:
                conn.executemany(
                    "INSERT OR REPLACE INTO versions (title_id, version, release_date) VALUES (?, ?, ?)",
                    batch,
                )
                rows_count += len(batch)

            conn.executemany(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                [
                    ("source_signature", expected_signature),
                    ("rows_count", str(int(rows_count))),
                ],
            )
    finally:
        try:
            conn.close()
        except Exception:
            pass

    os.replace(tmp_db, _versions_index_file)
    _versions_index_ready = True
    logger.info("Versions index ready with %s rows.", rows_count)
    _release_process_memory()
    return True

def _versions_index_row_count():
    if not _versions_index_ready:
        return 0
    try:
        conn = _open_versions_index_db(_versions_index_file)
        try:
            value = _read_versions_index_meta(conn, "rows_count")
            return int(value) if value is not None else 0
        finally:
            conn.close()
    except Exception:
        return 0

def _ensure_cnmts_index(cnmts_file):
    global _cnmts_index_ready
    expected_signature = _versions_source_signature(cnmts_file)

    conn = None
    try:
        conn = _open_versions_index_db(_cnmts_index_file)
        with conn:
            conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS cnmts ("
                "app_id TEXT NOT NULL, "
                "version_key TEXT NOT NULL, "
                "sort_order INTEGER NOT NULL, "
                "version_int INTEGER, "
                "title_type INTEGER, "
                "other_application_id TEXT, "
                "PRIMARY KEY (app_id, version_key))"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_cnmts_app_sort ON cnmts(app_id, sort_order DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_cnmts_title_type_other ON cnmts(title_type, other_application_id)")
            signature = _read_versions_index_meta(conn, "source_signature")
            rows_count = _read_versions_index_meta(conn, "rows_count")
            if signature == expected_signature and rows_count is not None:
                _cnmts_index_ready = True
                return True
    except Exception as e:
        logger.warning(f"Failed to validate cnmts index, rebuilding: {e}")
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    logger.info("Building cnmts index from cnmts.json...")
    data = _load_json_file(cnmts_file, 'cnmts')
    if not isinstance(data, dict):
        raise ValueError("Invalid cnmts.json structure: expected object at root")

    tmp_db = _cnmts_index_file + ".tmp"
    try:
        if os.path.exists(tmp_db):
            os.remove(tmp_db)
    except Exception:
        pass

    conn = _open_versions_index_db(tmp_db)
    try:
        with conn:
            conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            conn.execute(
                "CREATE TABLE cnmts ("
                "app_id TEXT NOT NULL, "
                "version_key TEXT NOT NULL, "
                "sort_order INTEGER NOT NULL, "
                "version_int INTEGER, "
                "title_type INTEGER, "
                "other_application_id TEXT, "
                "PRIMARY KEY (app_id, version_key))"
            )
            conn.execute("CREATE INDEX idx_cnmts_app_sort ON cnmts(app_id, sort_order DESC)")
            conn.execute("CREATE INDEX idx_cnmts_title_type_other ON cnmts(title_type, other_application_id)")

            batch = []
            batch_size = 5000
            for app_id, versions in data.items():
                if not isinstance(versions, dict):
                    continue
                app_key = str(app_id or '').strip().lower()
                if not app_key:
                    continue
                order = 0
                for version_key, version_desc in versions.items():
                    order += 1
                    version_key_str = str(version_key or '').strip()
                    if not version_key_str:
                        continue
                    try:
                        version_int = int(version_key_str)
                    except Exception:
                        version_int = None
                    title_type = None
                    other_application_id = None
                    if isinstance(version_desc, dict):
                        try:
                            title_type = int(version_desc.get('titleType'))
                        except Exception:
                            title_type = None
                        other_value = str(version_desc.get('otherApplicationId') or '').strip().lower()
                        if other_value:
                            other_application_id = other_value
                    batch.append((app_key, version_key_str, int(order), version_int, title_type, other_application_id))
                    if len(batch) >= batch_size:
                        conn.executemany(
                            "INSERT OR REPLACE INTO cnmts "
                            "(app_id, version_key, sort_order, version_int, title_type, other_application_id) "
                            "VALUES (?, ?, ?, ?, ?, ?)",
                            batch,
                        )
                        batch.clear()

            if batch:
                conn.executemany(
                    "INSERT OR REPLACE INTO cnmts "
                    "(app_id, version_key, sort_order, version_int, title_type, other_application_id) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    batch,
                )

            row_count = conn.execute("SELECT COUNT(*) FROM cnmts").fetchone()[0]
            app_count = conn.execute("SELECT COUNT(DISTINCT app_id) FROM cnmts").fetchone()[0]
            conn.executemany(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                [
                    ("source_signature", expected_signature),
                    ("rows_count", str(int(row_count))),
                    ("apps_count", str(int(app_count))),
                ],
            )
    finally:
        try:
            conn.close()
        except Exception:
            pass

    os.replace(tmp_db, _cnmts_index_file)
    _cnmts_index_ready = True
    logger.info("cnmts index ready with %s rows.", row_count)
    _release_process_memory()
    return True

def _normalize_screenshots(value):
    if not isinstance(value, list):
        return []
    return [url.strip() for url in value if isinstance(url, str) and url.strip()][:12]


def _ensure_titles_index_from_sources(source_files, index_file, log_label='titles'):
    source_files = [path for path in (source_files or []) if path]
    if not source_files:
        return False

    expected_signature = _titles_sources_signature(source_files)

    conn = None
    try:
        conn = _open_versions_index_db(index_file)
        with conn:
            conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS titles ("
                "title_id TEXT PRIMARY KEY, "
                "name TEXT, "
                "banner_url TEXT, "
                "icon_url TEXT, "
                "category TEXT, "
                "nsu_id TEXT, "
                "description TEXT, "
                "rating INTEGER, "
                "screenshots TEXT, "
                "search_hay TEXT, "
                "sort_order INTEGER NOT NULL)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_titles_sort_order ON titles(sort_order)")
            signature = _read_versions_index_meta(conn, "source_signature")
            rows_count = _read_versions_index_meta(conn, "rows_count")
            if signature == expected_signature and rows_count is not None:
                return True
    except Exception as e:
        logger.warning(f"Failed to validate {log_label} titles index, rebuilding: {e}")
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    logger.info("Building %s titles index from %s file(s)...", log_label, len(source_files))
    tmp_db = index_file + ".tmp"
    try:
        if os.path.exists(tmp_db):
            os.remove(tmp_db)
    except Exception:
        pass

    conn = _open_versions_index_db(tmp_db)
    try:
        with conn:
            conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            conn.execute(
                "CREATE TABLE titles ("
                "title_id TEXT PRIMARY KEY, "
                "name TEXT, "
                "banner_url TEXT, "
                "icon_url TEXT, "
                "category TEXT, "
                "nsu_id TEXT, "
                "description TEXT, "
                "rating INTEGER, "
                "screenshots TEXT, "
                "search_hay TEXT, "
                "sort_order INTEGER NOT NULL)"
            )
            conn.execute("CREATE INDEX idx_titles_sort_order ON titles(sort_order)")

            batch = []
            batch_size = 5000
            order = 0
            seen_title_ids = set()
            for source_file in source_files:
                data = _load_json_file(source_file, 'region_titles')
                if not isinstance(data, dict):
                    raise ValueError("Invalid region titles file: expected object at root")
                for item in data.values():
                    if not isinstance(item, dict):
                        continue
                    title_id = str(item.get('id') or '').strip().upper()
                    if not title_id or title_id in seen_title_ids:
                        continue
                    seen_title_ids.add(title_id)
                    order += 1
                    name = str(item.get('name') or '').strip()
                    banner_url = str(item.get('bannerUrl') or '').strip()
                    icon_url = str(item.get('iconUrl') or '').strip()
                    category = str(item.get('category') or '').strip()
                    nsu_id_raw = item.get('nsuId')
                    nsu_id = None if nsu_id_raw is None else str(nsu_id_raw)
                    description = str(item.get('description') or '').strip() or None
                    rating = _coerce_rating(item.get('rating'))
                    screenshots = json.dumps(_normalize_screenshots(item.get('screenshots')))
                    search_hay = _normalize_title_search_text(f"{title_id} {name}")
                    batch.append((
                        title_id,
                        name,
                        banner_url,
                        icon_url,
                        category,
                        nsu_id,
                        description,
                        rating,
                        screenshots,
                        search_hay,
                        int(order),
                    ))
                    if len(batch) >= batch_size:
                        conn.executemany(
                            "INSERT OR REPLACE INTO titles "
                            "(title_id, name, banner_url, icon_url, category, nsu_id, description, rating, screenshots, search_hay, sort_order) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            batch,
                        )
                        batch.clear()
            if batch:
                conn.executemany(
                    "INSERT OR REPLACE INTO titles "
                    "(title_id, name, banner_url, icon_url, category, nsu_id, description, rating, screenshots, search_hay, sort_order) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    batch,
                )

            row_count = conn.execute("SELECT COUNT(*) FROM titles").fetchone()[0]
            conn.executemany(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                [
                    ("source_signature", expected_signature),
                    ("rows_count", str(int(row_count))),
                ],
            )
    finally:
        try:
            conn.close()
        except Exception:
            pass

    os.replace(tmp_db, index_file)
    logger.info("%s titles index ready with %s rows.", log_label, row_count)
    _release_process_memory()
    return True

def _ensure_titles_index(region_titles_file):
    global _titles_index_ready
    _titles_index_ready = bool(_ensure_titles_index_from_sources([region_titles_file], _titles_index_file, log_label='primary'))
    if _titles_index_ready:
        with _title_lookup_cache_lock:
            _title_lookup_cache.clear()
    return _titles_index_ready

def _ensure_english_titles_index(region_titles_files):
    global _english_titles_index_ready
    _english_titles_index_ready = bool(
        _ensure_titles_index_from_sources(region_titles_files, _english_titles_index_file, log_label='english')
    )
    if _english_titles_index_ready:
        with _english_title_lookup_cache_lock:
            _english_title_lookup_cache.clear()
    return _english_titles_index_ready

def _cnmts_index_row_count():
    if not _cnmts_index_ready:
        return 0
    try:
        conn = _open_versions_index_db(_cnmts_index_file)
        try:
            value = _read_versions_index_meta(conn, "rows_count")
            return int(value) if value is not None else 0
        finally:
            conn.close()
    except Exception:
        return 0

def _cnmts_index_app_count():
    if not _cnmts_index_ready:
        return 0
    try:
        conn = _open_versions_index_db(_cnmts_index_file)
        try:
            value = _read_versions_index_meta(conn, "apps_count")
            return int(value) if value is not None else 0
        finally:
            conn.close()
    except Exception:
        return 0

def _titles_index_row_count():
    if not _titles_index_ready:
        return 0
    try:
        conn = _open_versions_index_db(_titles_index_file)
        try:
            value = _read_versions_index_meta(conn, "rows_count")
            return int(value) if value is not None else 0
        finally:
            conn.close()
    except Exception:
        return 0

def _recover_corrupted_titledb_file(app_settings, file_path, label):
    rel_path = os.path.relpath(file_path, start=APP_DIR) if os.path.isabs(file_path) else file_path
    logger.warning(
        "Detected corrupted TitleDB file (%s: %s). Removing file and forcing re-download.",
        label,
        rel_path
    )
    try:
        if os.path.isfile(file_path):
            os.remove(file_path)
    except Exception as e:
        logger.warning("Failed to remove corrupted TitleDB file %s: %s", rel_path, e)
    titledb.update_titledb(app_settings)

def _required_titledb_files(app_settings):
    cnmts_fixed_path = os.path.join(TITLEDB_DIR, 'cnmts-fixed.json')
    cnmts_path = cnmts_fixed_path if os.path.isfile(cnmts_fixed_path) else os.path.join(TITLEDB_DIR, 'cnmts.json')
    return [
        ('cnmts', cnmts_path),
        ('region_titles', os.path.join(TITLEDB_DIR, titledb.get_region_titles_file(app_settings))),
        ('versions', os.path.join(TITLEDB_DIR, 'versions.json')),
        ('versions_txt', os.path.join(TITLEDB_DIR, 'versions.txt')),
    ]

def _missing_titledb_files(required_files):
    return [(label, path) for label, path in (required_files or []) if not os.path.isfile(path)]

def _build_titledb_data_signature(required_files):
    parts = []
    for label, path in (required_files or []):
        try:
            stat = os.stat(path)
            parts.append(f"{label}:{os.path.basename(path)}:{int(stat.st_size)}:{int(getattr(stat, 'st_mtime_ns', int(stat.st_mtime * 1e9)))}")
        except Exception:
            parts.append(f"{label}:{os.path.basename(path)}:missing")
    return "|".join(parts)

def _warn_titledb_state_once(key, message, *args):
    now = time.time()
    should_log = False
    with _missing_titledb_log_lock:
        last_logged = float(_titledb_state_warn_last_log.get(key, 0.0))
        if (now - last_logged) >= _TITLEDB_STATE_WARN_TTL_S:
            _titledb_state_warn_last_log[key] = now
            should_log = True
        if len(_titledb_state_warn_last_log) > 128:
            cutoff = now - (_TITLEDB_STATE_WARN_TTL_S * 2)
            stale_keys = [k for k, ts in _titledb_state_warn_last_log.items() if ts < cutoff]
            for stale_key in stale_keys:
                _titledb_state_warn_last_log.pop(stale_key, None)
    if should_log:
        logger.warning(message, *args)

def _recover_missing_titledb_files_background(app_settings):
    global _missing_files_recovery_in_progress
    try:
        titledb.update_titledb(app_settings)
    except Exception as e:
        logger.warning(f"Failed to recover missing TitleDB files: {e}")
    finally:
        with _titledb_lock:
            _missing_files_recovery_in_progress = False

def get_titledb_cache_token():
    with _titledb_lock:
        return str(_titledb_data_signature or 'missing')


def getDirsAndFiles(path):
    entries = os.listdir(path)
    allFiles = []
    allDirs = []

    for entry in entries:
        fullPath = os.path.join(path, entry)
        if os.path.isdir(fullPath):
            allDirs.append(fullPath)
            dirs, files = getDirsAndFiles(fullPath)
            allDirs += dirs
            allFiles += files
        elif is_supported_content_path(fullPath):
            allFiles.append(fullPath)
    return allDirs, allFiles

def get_app_id_from_filename(filename):
    app_id_match = re.search(app_id_regex, filename)
    return app_id_match[1] if app_id_match is not None else None

def get_version_from_filename(filename):
    version_match = re.search(version_regex, filename)
    return version_match[1] if version_match is not None else None

def get_title_id_from_app_id(app_id, app_type):
    base_id = app_id[:-3]
    if app_type == APP_TYPE_UPD:
        title_id = base_id + '000'
    elif app_type == APP_TYPE_DLC:
        title_id = hex(int(base_id, base=16) - 1)[2:].rjust(len(base_id), '0') + '000'
    return title_id.upper()

def get_file_size(filepath):
    return os.path.getsize(filepath)

def get_file_info(filepath):
    filedir, filename = os.path.split(filepath)
    extension = filename.split('.')[-1]
    if get_supported_content_extension(filename) == 'nup':
        extension = 'nup'
    
    compressed = False
    if extension in ['nsz', 'xcz']:
        compressed = True

    return {
        'filepath': filepath,
        'filedir': filedir,
        'filename': filename,
        'extension': extension,
        'compressed': compressed,
        'size': get_file_size(filepath),
    }

def identify_appId(app_id):
    app_id = app_id.lower()

    def _fallback_identification():
        logger.warning(f'{app_id} not in cnmts index, fallback to default identification.')
        if app_id.endswith('000'):
            app_type_local = APP_TYPE_BASE
            title_id_local = app_id
        elif app_id.endswith('800'):
            app_type_local = APP_TYPE_UPD
            title_id_local = get_title_id_from_app_id(app_id, app_type_local)
        else:
            app_type_local = APP_TYPE_DLC
            title_id_local = get_title_id_from_app_id(app_id, app_type_local)
        return title_id_local.upper(), app_type_local

    global _cnmts_index_ready
    if not _cnmts_index_ready:
        _warn_titledb_state_once('cnmts_not_loaded', "cnmts index is not loaded. Call load_titledb first.")
        return None, None

    try:
        conn = _open_versions_index_db(_cnmts_index_file)
        try:
            row = conn.execute(
                "SELECT title_type, other_application_id "
                "FROM cnmts WHERE app_id = ? "
                "ORDER BY sort_order DESC LIMIT 1",
                (app_id,),
            ).fetchone()
        finally:
            conn.close()
    except Exception as e:
        logger.warning(f"Failed querying cnmts index for {app_id.upper()}: {e}")
        return _fallback_identification()

    if not row:
        return _fallback_identification()

    title_type, other_application_id = row
    if title_type == 128:
        return app_id.upper(), APP_TYPE_BASE
    if title_type == 129:
        app_type = APP_TYPE_UPD
        if other_application_id:
            return str(other_application_id).upper(), app_type
        return get_title_id_from_app_id(app_id, app_type).upper(), app_type
    if title_type == 130:
        app_type = APP_TYPE_DLC
        if other_application_id:
            return str(other_application_id).upper(), app_type
        return get_title_id_from_app_id(app_id, app_type).upper(), app_type

    logger.warning(f'{app_id} has unknown title type in cnmts index, fallback to default identification.')
    return _fallback_identification()

def load_titledb():
    global _cnmts_db
    global _titles_db
    global _titles_by_title_id
    global _versions_db
    global _versions_txt_db
    global _cnmts_index_ready
    global _titles_index_ready
    global _versions_index_ready
    global _cnmts_index_file
    global _english_titles_index_ready
    global identification_in_progress_count
    global _titles_db_loaded
    global _missing_files_recovery_last_attempt_ts
    global _missing_files_recovery_in_progress
    global _titledb_data_signature
    with _titledb_lock:
        app_settings = load_settings()
        required_files = _required_titledb_files(app_settings)

        if _titles_db_loaded:
            # Refresh in-memory indexes when TitleDB files changed on disk so
            # previously unresolved titles can pick up new metadata.
            missing_files = _missing_titledb_files(required_files)
            if missing_files:
                identification_in_progress_count += 1
                return True
            current_signature = _build_titledb_data_signature(required_files)
            if (
                current_signature == str(_titledb_data_signature or '')
                or identification_in_progress_count > 0
            ):
                identification_in_progress_count += 1
                return True
            logger.info("Detected updated TitleDB files on disk. Reloading indexes.")
            _reset_titledb_state()

        logger.info("Loading TitleDBs into memory...")

        # Ensure directory exists before any recovery attempt.
        if not os.path.isdir(TITLEDB_DIR):
            try:
                os.makedirs(TITLEDB_DIR, exist_ok=True)
            except Exception:
                pass

        missing_files = _missing_titledb_files(required_files)
        if missing_files:
            missing_parts = [f"{label}:{os.path.basename(path)}" for label, path in missing_files]
            _titledb_data_signature = "missing|" + ",".join(sorted(missing_parts))
            missing_names = ", ".join([os.path.basename(path) for _, path in missing_files])
            _warn_titledb_state_once('missing_required_files', "Missing required TitleDB file(s): %s", missing_names)
            now = time.time()
            should_attempt_recovery = (
                not _missing_files_recovery_in_progress and
                (now - float(_missing_files_recovery_last_attempt_ts or 0.0))
                >= float(_MISSING_FILES_RECOVERY_COOLDOWN_S)
            )
            if should_attempt_recovery:
                _missing_files_recovery_last_attempt_ts = now
                _missing_files_recovery_in_progress = True
                try:
                    threading.Thread(
                        target=_recover_missing_titledb_files_background,
                        args=(app_settings,),
                        daemon=True
                    ).start()
                except Exception:
                    _missing_files_recovery_in_progress = False
            return False

        cnmts_file = dict(required_files).get('cnmts')
        region_titles_file = dict(required_files).get('region_titles')
        versions_file = dict(required_files).get('versions')
        versions_txt_file = dict(required_files).get('versions_txt')
        english_titles_files = _get_local_preferred_english_titles_files(app_settings)
        _cnmts_index_file = (
            _cnmts_fixed_index_file
            if os.path.basename(str(cnmts_file or '')).lower() == 'cnmts-fixed.json'
            else _cnmts_default_index_file
        )

        for attempt in range(2):
            try:
                _versions_db = None
                _cnmts_index_ready = False
                _titles_index_ready = False
                _versions_index_ready = False
                _english_titles_index_ready = False
                _ensure_versions_index(versions_file)
                _ensure_cnmts_index(cnmts_file)
                _ensure_titles_index(region_titles_file)
                if english_titles_files:
                    _ensure_english_titles_index(english_titles_files)

                _cnmts_db = None
                _titles_db = None
                _titles_by_title_id = None

                _versions_txt_db = {}
                with open(versions_txt_file, encoding="utf-8") as f:
                    for line in f:
                        line_strip = line.rstrip("\n")
                        app_id, _, version = line_strip.split('|')
                        if not version:
                            version = "0"
                        _versions_txt_db[app_id] = version

                _titles_db_loaded = True
                _titledb_data_signature = _build_titledb_data_signature(required_files)
                identification_in_progress_count += 1
                logger.info("TitleDBs loaded.")
                _release_process_memory()
                return True
            except CorruptedTitleDBFileError as e:
                _reset_titledb_state()
                if attempt == 0:
                    try:
                        _recover_corrupted_titledb_file(app_settings, e.file_path, e.label)
                    except Exception as recovery_error:
                        logger.error(f"Failed to recover corrupted TitleDB files: {recovery_error}")
                        return False
                    continue
                logger.error(f"Failed to load TitleDB files after recovery attempt: {e}")
                return False
            except Exception as e:
                _reset_titledb_state()
                logger.error(f"Failed to load TitleDB files: {e}")
                return False

def release_titledb():
    global identification_in_progress_count

    with _titledb_lock:
        if identification_in_progress_count <= 0:
            if identification_in_progress_count < 0:
                logger.warning("TitleDB refcount was negative, resetting to 0.")
            identification_in_progress_count = 0
        else:
            identification_in_progress_count -= 1

    unload_titledb()

@contextmanager
def titledb_session():
    loaded = load_titledb()
    try:
        yield loaded
    finally:
        if loaded:
            release_titledb()

def get_titledb_diagnostics():
    with _titledb_lock:
        return {
            'loaded': bool(_titles_db_loaded),
            'cache_token': str(_titledb_data_signature or 'missing'),
            'refcount': int(identification_in_progress_count or 0),
            'sizes': {
                'cnmts': _cnmts_index_app_count() if _cnmts_index_ready else (len(_cnmts_db) if isinstance(_cnmts_db, dict) else 0),
                'cnmts_index_rows': _cnmts_index_row_count(),
                'cnmts_index_apps': _cnmts_index_app_count(),
                'cnmts_index_ready': bool(_cnmts_index_ready),
                'titles_by_title_id': _titles_index_row_count() if _titles_index_ready else (len(_titles_by_title_id) if isinstance(_titles_by_title_id, dict) else 0),
                'titles_index_rows': _titles_index_row_count(),
                'titles_index_ready': bool(_titles_index_ready),
                'english_titles_index_ready': bool(_english_titles_index_ready),
                'versions': _versions_index_row_count(),
                'versions_index_ready': bool(_versions_index_ready),
                'versions_txt': len(_versions_txt_db) if isinstance(_versions_txt_db, dict) else 0,
            }
        }

@debounce(30)
def unload_titledb():
    global _cnmts_db
    global _titles_db
    global _titles_by_title_id
    global _versions_db
    global _versions_txt_db
    global _cnmts_index_ready
    global _titles_index_ready
    global _versions_index_ready
    global _english_titles_index_ready
    global identification_in_progress_count
    global _titles_db_loaded

    with _titledb_lock:
        if identification_in_progress_count > 0:
            logger.debug('Identification still in progress, not unloading TitleDB.')
            return
        if not _titles_db_loaded:
            return

        logger.info("Unloading TitleDBs from memory...")
        _cnmts_db = None
        _titles_db = None
        _titles_by_title_id = None
        _versions_db = None
        _versions_txt_db = None
        _cnmts_index_ready = False
        _titles_index_ready = False
        _versions_index_ready = False
        _english_titles_index_ready = False
        _titles_db_loaded = False
        with _title_lookup_cache_lock:
            _title_lookup_cache.clear()
        with _english_title_lookup_cache_lock:
            _english_title_lookup_cache.clear()
        with _local_file_metadata_cache_lock:
            _local_file_metadata_cache.clear()
        logger.info("TitleDBs unloaded.")

def identify_file_from_filename(filename):
    title_id = None
    app_id = None
    app_type = None
    version = None
    errors = []

    app_id = get_app_id_from_filename(filename)
    if app_id is None:
        errors.append('Could not determine App ID from filename, pattern [APPID] not found. Title ID and Type cannot be derived.')
    else:
        title_id, app_type = identify_appId(app_id)
        # Legacy update names sometimes contain the base title ID (ending in
        # 000) together with an explicit [UPDATE] tag. An Update app ID is the
        # only type that can be derived safely from that base ID: it ends in 800.
        # Do not infer DLC IDs from tags because a base title ID does not contain
        # enough information to identify a specific DLC package.
        if app_type == APP_TYPE_BASE and re.search(update_tag_regex, filename, re.IGNORECASE):
            app_id = f'{app_id[:-3]}800'
            title_id = f'{app_id[:-3]}000'
            app_type = APP_TYPE_UPD

    version = get_version_from_filename(filename)
    if version is None:
        errors.append('Could not determine version from filename, pattern [vVERSION] not found.')
    
    error = ' '.join(errors)
    return app_id, title_id, app_type, version, error

def get_cnmts(container):
    if not _ensure_nsz_loaded(require_fs=True):
        return []
    cnmts = []
    if isinstance(container, Nsp.Nsp):
        try:
            cnmt = container.cnmt()
            cnmts.append(cnmt)
        except Exception:
            logger.warning('CNMT section not found in Nsp.')
    elif isinstance(container, Xci.Xci):
        secure_partition = container.hfs0['secure']
        for nspf in secure_partition:
            if isinstance(nspf, Nca.Nca) and nspf.header.contentType == Type.Content.META:
                cnmts.append(nspf)
    return cnmts

def extract_meta_from_cnmt(cnmt_sections):
    if not _ensure_nsz_loaded(require_fs=True):
        return []
    contents = []
    for section in cnmt_sections:
        if isinstance(section, Pfs0.Pfs0):
            cnmt = section.getCnmt()
            title_type = APP_TYPE_MAP[cnmt.titleType]
            title_id = cnmt.titleId.upper()
            version = cnmt.version
            contents.append((title_type, title_id, version))
    return contents

def identify_file_from_cnmt(filepath):
    if not _ensure_nsz_loaded(require_fs=True):
        raise RuntimeError('NSZ modules are not available.')
    contents = []
    container = factory(Path(filepath).resolve())
    try:
        container.open(filepath, 'rb', meta_only=True)
    except TypeError as e:
        # Backward compatibility: some nsz builds do not support meta_only.
        if 'meta_only' not in str(e):
            raise
        logger.debug('meta_only is not supported by this nsz build; using full container open.')
        container.open(filepath, 'rb')
    try:
        for cnmt_sections in get_cnmts(container):
            contents += extract_meta_from_cnmt(cnmt_sections)
    finally:
        container.close()

    return contents

def _identify_file_from_local_metadata(filepath):
    try:
        from app import local_file_metadata
    except Exception:
        return []

    try:
        parsed = local_file_metadata.extract_local_metadata(filepath)
    except Exception:
        return []
    if not isinstance(parsed, dict) or not parsed:
        return []

    app_id = str(parsed.get('title_id') or '').strip().upper()
    if not app_id:
        return []
    try:
        version = int(parsed.get('version') or 0)
    except Exception:
        version = 0

    title_id, app_type = identify_appId(app_id)
    if not title_id:
        title_id = app_id
    if app_type is None:
        app_type = APP_TYPE_BASE
    return [(title_id, app_type, app_id, version)]

def _identify_nup(filepath):
    from app.nup import read_packages

    with open(filepath, 'rb') as stream:
        packages = read_packages(stream)
    base = next((p.title_id for p in packages if p.kind == APP_TYPE_BASE), None)
    contents = []
    seen = {}
    for package in packages:
        app_id = package.title_id
        kind = package.kind
        if kind == APP_TYPE_BASE:
            title_id = app_id
        elif kind == APP_TYPE_UPD:
            # Unpacked programs can carry the base ID instead of the patch ID.
            title_id = base or get_title_id_from_app_id(app_id, kind)
            if app_id == title_id:
                app_id = title_id[:-3] + '800'
        elif base:
            title_id = base
        else:
            title_id, known_kind = identify_appId(app_id)
            if not title_id or known_kind != kind:
                title_id = get_title_id_from_app_id(app_id, kind)
        if not re.fullmatch(r'[0-9A-F]{16}', title_id):
            raise ValueError('Invalid NUP application ID')
        # Multiple content indexes can represent the same DLC version.
        key = (app_id, package.version)
        if key in seen:
            if kind == seen[key] == APP_TYPE_DLC:
                continue
            raise ValueError('Duplicate NUP application')
        seen[key] = kind
        contents.append((title_id, kind, app_id, package.version))
        if package.inferred_base:
            contents.append((title_id, APP_TYPE_BASE, title_id, 0))
    return contents


def identify_file(filepath):
    filename = os.path.split(filepath)[-1]
    contents = []
    success = True
    error = ''
    if get_supported_content_extension(filename) == 'nup':
        identification = 'nup'
        try:
            contents = _identify_nup(filepath)
        except (OSError, ValueError) as exc:
            return identification, False, [], str(exc)
    elif keys_loaded():
        identification = 'cnmt'
        try:
            cnmt_contents = identify_file_from_cnmt(filepath)
            if not cnmt_contents:
                local_contents = _identify_file_from_local_metadata(filepath)
                if local_contents:
                    contents += local_contents
                else:
                    error = 'No content found in NCA containers.'
                    success = False
            else:
                for content in cnmt_contents:
                    app_type, app_id, version = content
                    if app_type != APP_TYPE_BASE:
                        # need to get the title ID from cnmts
                        title_id, app_type = identify_appId(app_id)
                    else:
                        title_id = app_id
                    contents.append((title_id, app_type, app_id, version))
        except Exception as e:
            logger.error(f'Could not identify file {filepath} from metadata: {e}')
            local_contents = _identify_file_from_local_metadata(filepath)
            if local_contents:
                contents += local_contents
            else:
                error = str(e)
                success = False

    else:
        identification = 'filename'
        app_id, title_id, app_type, version, error = identify_file_from_filename(filename)
        if not error:
            contents.append((title_id, app_type, app_id, version))
        else:
            success = False

    if contents:
        contents = [{
            'title_id': c[0],
            'app_id': c[2],
            'type': c[1],
            'version': c[3],
            } for c in contents]
    return identification, success, contents, error

def _get_manual_title_override(title_id):
    try:
        settings = _batch_settings.get() or load_settings()
        title_settings = settings.get('titles') or {}
        overrides = title_settings.get('effective_manual_overrides')
        if not isinstance(overrides, dict):
            overrides = {}
            for raw_overrides in (
                BUILTIN_TITLE_MANUAL_OVERRIDES,
                title_settings.get('manual_overrides') or {},
            ):
                if not isinstance(raw_overrides, dict):
                    continue
                for key, value in raw_overrides.items():
                    normalized_key = str(key or '').strip().upper()
                    if normalized_key and isinstance(value, dict):
                        overrides[normalized_key] = value
        return overrides.get(str(title_id or '').strip().upper()) or {}
    except Exception:
        return {}

def _apply_manual_title_override(title_id, info):
    out = dict(info or {})
    addons.enrich_metadata(title_id, out)
    override = _get_manual_title_override(title_id)
    if not isinstance(override, dict) or not override:
        return out

    for key in ('name', 'description', 'iconUrl', 'bannerUrl', 'category', 'nsuId'):
        value = str(override.get(key) or '').strip()
        if value:
            out[key] = value
    if str(override.get('rating') or '').strip():
        out['rating'] = _coerce_rating(override.get('rating'))
    screenshots = override.get('screenshots')
    if isinstance(screenshots, list) and screenshots:
        out['screenshots'] = [str(u).strip() for u in screenshots if str(u or '').strip()][:12]
    return out

_batch_settings = ContextVar('batch_settings', default=None)
_batch_indexes = ContextVar('batch_indexes', default=None)
_TITLE_SELECT = (
    "SELECT name, banner_url, icon_url, title_id, category, nsu_id, description, rating, screenshots "
    "FROM titles WHERE title_id "
)


def _decode_title_row(row, title_key):
    return {
        'name': row[0] or '',
        'bannerUrl': row[1] or '',
        'iconUrl': row[2] or '',
        'id': row[3] or title_key,
        'category': row[4] or '',
        'nsuId': row[5],
        'description': row[6],
        'rating': row[7],
        'screenshots': _normalize_screenshots(json.loads(row[8] or '[]')),
    }


def _read_title_batch(keys, path, cache, lock):
    with lock:
        results = {key: cache.get(key) for key in keys}
    missing = [key for key, value in results.items() if value is None]
    if not missing:
        return results
    # Keep misses local to this batch, including titles absent from the English index.
    conn = _open_versions_index_db(path)
    try:
        for start in range(0, len(missing), 500):
            chunk = missing[start:start + 500]
            placeholders = ','.join('?' for _ in chunk)
            for row in conn.execute(_TITLE_SELECT + f"IN ({placeholders})", chunk):
                results[row[3]] = _decode_title_row(row, row[3])
    finally:
        conn.close()
    with lock:
        cache.update((key, results[key]) for key in missing if results[key] is not None)
        while len(cache) > _TITLE_LOOKUP_CACHE_MAX:
            cache.pop(next(iter(cache)))
    return results


def get_game_info_batch(title_ids):
    """Resolve a batch within a TitleDB session using the normal fallback and override rules."""
    ids = list(dict.fromkeys(title_ids))
    if not ids:
        return {}
    keys = {str(tid).strip().upper() for tid in ids}
    settings = load_settings()
    indexes = {}
    try:
        if _titles_index_ready:
            indexes[_titles_index_file] = _read_title_batch(
                keys, _titles_index_file, _title_lookup_cache, _title_lookup_cache_lock)
        if _english_titles_index_ready and _should_prefer_english_metadata(settings):
            indexes[_english_titles_index_file] = _read_title_batch(
                keys, _english_titles_index_file, _english_title_lookup_cache, _english_title_lookup_cache_lock)
    except (OSError, sqlite3.Error, ValueError, TypeError):
        logger.warning('Title batch unavailable, falling back to individual lookups', exc_info=True)
    index_token = _batch_indexes.set(indexes)
    settings_token = _batch_settings.set(settings)
    try:
        return {tid: get_game_info(tid) or {} for tid in ids}
    finally:
        _batch_settings.reset(settings_token)
        _batch_indexes.reset(index_token)


def _get_title_info_from_index_file(title_key, index_file, cache_store, cache_lock):
    batch = (_batch_indexes.get() or {}).get(index_file)
    if batch is not None and title_key in batch:
        return dict(batch[title_key]) if batch[title_key] else None
    with cache_lock:
        cached = cache_store.get(title_key)
        if isinstance(cached, dict):
            return dict(cached)

    try:
        conn = _open_versions_index_db(index_file)
        try:
            row = conn.execute(
                _TITLE_SELECT + "= ? LIMIT 1",
                (title_key,),
            ).fetchone()
        finally:
            conn.close()
    except Exception as e:
        logger.warning(f"Failed querying titles index for {title_key}: {e}")
        return None

    if not row:
        return None

    info = _decode_title_row(row, title_key)
    with cache_lock:
        cache_store[title_key] = info
        if len(cache_store) > _TITLE_LOOKUP_CACHE_MAX:
            try:
                cache_store.pop(next(iter(cache_store)))
            except Exception:
                cache_store.clear()
    return dict(info)

def _get_title_info_from_index(title_key):
    return _get_title_info_from_index_file(
        title_key,
        _titles_index_file,
        _title_lookup_cache,
        _title_lookup_cache_lock,
    )

def _get_english_title_info_from_index(title_key):
    return _get_title_info_from_index_file(
        title_key,
        _english_titles_index_file,
        _english_title_lookup_cache,
        _english_title_lookup_cache_lock,
    )

def _merge_preferred_title_info(base_info, preferred_info):
    merged = dict(base_info or {})
    if not isinstance(preferred_info, dict):
        return merged
    for key in ('name', 'bannerUrl', 'iconUrl', 'id', 'category', 'nsuId', 'description', 'rating'):
        value = preferred_info.get(key)
        if value is None:
            continue
        if isinstance(value, str) and not value.strip():
            continue
        merged[key] = value
    screenshots = _normalize_screenshots(preferred_info.get('screenshots'))
    if screenshots:
        merged['screenshots'] = screenshots
    return merged


def _set_local_file_metadata_cache(cache_key, value):
    with _local_file_metadata_cache_lock:
        _local_file_metadata_cache[cache_key] = value
        if len(_local_file_metadata_cache) > _LOCAL_FILE_METADATA_CACHE_MAX:
            try:
                _local_file_metadata_cache.pop(next(iter(_local_file_metadata_cache)))
            except Exception:
                _local_file_metadata_cache.clear()


def _get_local_metadata_language_preferences(app_settings=None):
    settings = app_settings or load_settings()
    titles_settings = (settings or {}).get("titles") or {}
    language = str(titles_settings.get("language") or "en").strip().lower()
    region = str(titles_settings.get("region") or "US").strip().upper()
    return language, region


def _candidate_paths_for_local_metadata_lookup(lookup_id):
    key = str(lookup_id or "").strip().upper()
    if not key:
        return []
    try:
        from sqlalchemy import or_
        from app.db import db, Titles, Apps, Files, app_files
    except Exception:
        return []

    try:
        rows = (
            db.session.query(Files.filepath, Files.extension, Files.id)
            .join(app_files, app_files.c.file_id == Files.id)
            .join(Apps, Apps.id == app_files.c.app_id)
            .join(Titles, Titles.id == Apps.title_id)
            .filter(or_(Titles.title_id == key, Apps.app_id == key))
            .order_by(Files.id.desc())
            .limit(12)
            .all()
        )
    except Exception:
        return []

    seen = set()
    out = []
    preferred_exts = {f".{ext}" for ext in ALLOWED_EXTENSIONS}
    for row in rows:
        filepath = str(getattr(row, "filepath", "") or "").strip()
        if not filepath or filepath in seen:
            continue
        seen.add(filepath)
        ext = str(getattr(row, "extension", "") or "").strip().lower()
        if not ext:
            ext = Path(filepath).suffix.lower().lstrip(".")
        if ext and f".{ext}" not in preferred_exts:
            continue
        if os.path.isfile(filepath):
            out.append(filepath)
    return out


def _related_title_ids_for_lookup(lookup_id):
    key = str(lookup_id or "").strip().upper()
    if not key:
        return []
    try:
        from app.db import db, Titles, Apps
    except Exception:
        return []
    try:
        rows = (
            db.session.query(Titles.title_id)
            .join(Apps, Apps.title_id == Titles.id)
            .filter(Apps.app_id == key)
            .distinct()
            .all()
        )
    except Exception:
        return []
    out = []
    for row in rows:
        tid = str(getattr(row, "title_id", "") or "").strip().upper()
        if tid and tid != key and tid not in out:
            out.append(tid)
    return out


def _cache_local_media(title_key, icon_bytes):
    if not icon_bytes:
        return False, False
    icon_cached = False
    safe_key = str(title_key or "").strip().upper()
    if not safe_key:
        return False, False

    try:
        icon_dir = os.path.join(CACHE_DIR, "icons")
        os.makedirs(icon_dir, exist_ok=True)
        icon_path = os.path.join(icon_dir, f"{safe_key}.jpg")
        with media_cache.atomic_path(icon_path) as temporary:
            with open(temporary, "wb") as handle:
                handle.write(icon_bytes)
        icon_cached = True
    except Exception:
        icon_cached = False

    # control.nacp exposes per-language icon assets; there is no reliable
    # equivalent local "banner" image in package metadata for most titles.
    return icon_cached, False


def _find_cached_media_path(title_key, media_kind):
    key = str(title_key or "").strip().upper()
    if not key:
        return None
    cache_dir = os.path.join(CACHE_DIR, media_kind)
    try:
        for name in os.listdir(cache_dir):
            if str(name).upper().startswith(f"{key}."):
                path = os.path.join(cache_dir, name)
                if os.path.isfile(path):
                    return path
    except Exception:
        return None
    return None


def _alias_cached_media(source_key, target_key):
    src = str(source_key or "").strip().upper()
    dst = str(target_key or "").strip().upper()
    if not src or not dst or src == dst:
        return False, False

    icon_ok = False
    banner_ok = False
    for media_kind in ("icons", "banners"):
        source_path = _find_cached_media_path(src, media_kind)
        if not source_path:
            continue
        _, ext = os.path.splitext(source_path)
        ext = ext or ".jpg"
        cache_dir = os.path.join(CACHE_DIR, media_kind)
        target_path = os.path.join(cache_dir, f"{dst}{ext}")
        try:
            os.makedirs(cache_dir, exist_ok=True)
            if os.path.abspath(source_path) != os.path.abspath(target_path):
                with media_cache.atomic_path(target_path) as temporary:
                    shutil.copy2(source_path, temporary)
            if media_kind == "icons":
                icon_ok = True
            else:
                banner_ok = True
        except Exception:
            continue
    return icon_ok, banner_ok


def _build_local_fallback_info(lookup_id, _seen=None, preferred_language=None, preferred_region=None):
    key = str(lookup_id or "").strip().upper()
    if not key:
        return None
    language = str(preferred_language or "").strip().lower()
    region = str(preferred_region or "").strip().upper()
    if not language or not region:
        settings_language, settings_region = _get_local_metadata_language_preferences()
        if not language:
            language = settings_language
        if not region:
            region = settings_region
    seen = set(_seen or set())
    if key in seen:
        return None
    seen.add(key)
    cache_key = f"local_fallback:{key}:{region}:{language}"
    with _local_file_metadata_cache_lock:
        cached = _local_file_metadata_cache.get(cache_key)
    if cached is not None:
        if isinstance(cached, dict) and cached:
            return dict(cached)
        return None

    metadata = None
    try:
        from app import local_file_metadata
        for filepath in _candidate_paths_for_local_metadata_lookup(key):
            parsed = local_file_metadata.extract_local_metadata(
                filepath,
                preferred_language=language,
                preferred_region=region,
            )
            if isinstance(parsed, dict) and parsed:
                metadata = parsed
                break
    except Exception as e:
        logger.debug("Local fallback metadata extraction failed for %s: %s", key, e)

    if not isinstance(metadata, dict) or not metadata:
        for related_title_id in _related_title_ids_for_lookup(key):
            related_info = None
            related_info = _build_local_fallback_info(
                related_title_id,
                _seen=seen,
                preferred_language=language,
                preferred_region=region,
            )
            if not related_info:
                try:
                    related_info = _get_title_info_from_index(related_title_id) if _titles_index_ready else None
                except Exception:
                    related_info = None
            if not isinstance(related_info, dict) or not related_info:
                continue
            _alias_cached_media(related_title_id, key)
            bridged = {
                "name": str(related_info.get("name") or "Unrecognized"),
                "bannerUrl": f"/api/shop/banner/{key}",
                "iconUrl": f"/api/shop/icon/{key}",
                "id": key,
                "category": str(related_info.get("category") or ""),
                "nsuId": related_info.get("nsuId"),
                "description": related_info.get("description"),
                "screenshots": list(related_info.get("screenshots") or []),
            }
            _set_local_file_metadata_cache(cache_key, bridged)
            return dict(bridged)
        return None

    title_name = str(metadata.get("name") or "").strip()
    publisher = str(metadata.get("publisher") or "").strip()
    display_version = str(metadata.get("display_version") or "").strip()
    icon_bytes = metadata.get("icon_bytes")
    extracted_title_key = str(metadata.get("title_id") or "").strip().upper()
    extracted_keys = [key]
    if extracted_title_key and extracted_title_key not in extracted_keys:
        extracted_keys.append(extracted_title_key)

    icon_cached = False
    banner_cached = False
    for media_key in extracted_keys:
        i_ok, b_ok = _cache_local_media(media_key, icon_bytes)
        if media_key == key:
            icon_cached = i_ok
            banner_cached = b_ok
    if (not icon_cached or not banner_cached) and len(extracted_keys) > 1:
        for media_key in extracted_keys:
            if media_key == key:
                continue
            i_ok, b_ok = _alias_cached_media(media_key, key)
            icon_cached = icon_cached or i_ok
            banner_cached = banner_cached or b_ok

    description_parts = []
    if publisher:
        description_parts.append(f"Publisher: {publisher}")
    if display_version:
        description_parts.append(f"Display Version: {display_version}")
    description = "\n".join(description_parts) if description_parts else None

    info = {
        "name": title_name or "Unrecognized",
        "bannerUrl": f"/api/shop/banner/{key}" if banner_cached else "//placehold.it/400x200",
        "iconUrl": f"/api/shop/icon/{key}" if icon_cached else "",
        "id": key,
        "category": "",
        "nsuId": None,
        "description": description,
        "screenshots": [],
    }
    _set_local_file_metadata_cache(cache_key, info)
    return dict(info)

def get_game_info(title_id):
    global _titles_db
    global _titles_by_title_id
    global _titles_index_ready
    global _english_titles_index_ready
    title_key = str(title_id or '').strip().upper()
    if not _titles_index_ready and _titles_db is None and _titles_by_title_id is None:
        _warn_titledb_state_once('titles_not_loaded', "titles index is not loaded. Call load_titledb first.")
        local_info = _build_local_fallback_info(title_key)
        if isinstance(local_info, dict) and local_info:
            return _apply_manual_title_override(title_id, local_info)
        # Return default structure so games can still be displayed
        return _apply_manual_title_override(title_id, {
            'name': 'Unrecognized',
            'bannerUrl': '//placehold.it/400x200',
            'iconUrl': '',
            'id': title_id,
            'category': '',
            'nsuId': None,
            'description': None,
            'rating': None,
            'screenshots': [],
        })

    try:
        title_info = _get_title_info_from_index(title_key) if _titles_index_ready else (_titles_by_title_id or {}).get(title_key)
        if title_info is None and isinstance(_titles_db, dict):
            for item in _titles_db.values():
                if not isinstance(item, dict):
                    continue
                if (item.get('id') or '').strip().upper() == title_key:
                    title_info = item
                    break
        preferred_title_info = None
        if _english_titles_index_ready and _should_prefer_english_metadata():
            preferred_title_info = _get_english_title_info_from_index(title_key)

        resolved_title_info = _merge_preferred_title_info(title_info, preferred_title_info)
        if not resolved_title_info:
            raise KeyError(title_id)

        description = (resolved_title_info.get('description') or '').strip() or None
        screenshots = _normalize_screenshots(resolved_title_info.get('screenshots'))
        merged_title_info = dict(resolved_title_info or {})
        needs_local_backfill = not str(merged_title_info.get('name') or '').strip()
        if needs_local_backfill:
            local_info = _build_local_fallback_info(title_key)
            if isinstance(local_info, dict) and local_info:
                for key in ('name', 'bannerUrl', 'iconUrl', 'category', 'nsuId'):
                    current_value = merged_title_info.get(key)
                    if isinstance(current_value, str):
                        if current_value.strip():
                            continue
                    elif current_value is not None:
                        continue
                    fallback_value = local_info.get(key)
                    if isinstance(fallback_value, str):
                        if fallback_value.strip():
                            merged_title_info[key] = fallback_value
                    elif fallback_value is not None:
                        merged_title_info[key] = fallback_value
                if not description:
                    fallback_description = local_info.get('description')
                    if isinstance(fallback_description, str) and fallback_description.strip():
                        description = fallback_description
                if not screenshots:
                    fallback_screenshots = local_info.get('screenshots')
                    if isinstance(fallback_screenshots, list):
                        screenshots = [str(u).strip() for u in fallback_screenshots if str(u or '').strip()][:12]
        return _apply_manual_title_override(title_id, {
            'name': merged_title_info.get('name') or 'Unrecognized',
            'bannerUrl': merged_title_info.get('bannerUrl') or '//placehold.it/400x200',
            'iconUrl': merged_title_info.get('iconUrl') or '',
            'id': merged_title_info.get('id') or title_key,
            'category': merged_title_info.get('category') or '',
            'nsuId': merged_title_info.get('nsuId'),
            'description': description,
            'rating': resolved_title_info.get('rating'),
            'screenshots': screenshots,
        })
    except Exception:
        normalized_title_id = str(title_id or '').strip().upper()
        now = time.time()
        should_log = False
        with _missing_titledb_log_lock:
            last_logged = float(_missing_titledb_last_log.get(normalized_title_id, 0.0))
            if (now - last_logged) >= _MISSING_TITLE_LOG_TTL_S:
                _missing_titledb_last_log[normalized_title_id] = now
                should_log = True
            if len(_missing_titledb_last_log) > 5000:
                cutoff = now - (_MISSING_TITLE_LOG_TTL_S * 2)
                stale_keys = [k for k, ts in _missing_titledb_last_log.items() if ts < cutoff]
                for key in stale_keys:
                    _missing_titledb_last_log.pop(key, None)
        if should_log:
            logger.warning("Title ID not found in titledb: %s", normalized_title_id or title_id)
        local_info = _build_local_fallback_info(title_key)
        if isinstance(local_info, dict) and local_info:
            return _apply_manual_title_override(title_id, local_info)
        return _apply_manual_title_override(title_id, {
            'name': 'Unrecognized',
            'bannerUrl': '//placehold.it/400x200',
            'iconUrl': '',
            'id': title_id + ' not found in titledb',
            'category': '',
            'nsuId': None,
            'description': None,
            'rating': None,
            'screenshots': [],
        })


def _base_catalog_rows(path):
    conn = _open_versions_index_db(path)
    try:
        for tid, name, category, rating in conn.execute(
            "SELECT title_id, name, category, rating FROM titles "
            "WHERE length(title_id) = 16 AND title_id LIKE '%000'"
        ):
            if re.fullmatch(r'[0-9A-F]{16}', tid):
                yield tid, {'name': name, 'category': category, 'rating': rating}
    finally:
        conn.close()


def base_catalog():
    """Read the selected region's base games without loading artwork or descriptions."""
    if not _titles_index_ready:
        raise RuntimeError('TitleDB index unavailable')
    settings = load_settings()
    english = {}
    if _english_titles_index_ready and _should_prefer_english_metadata(settings):
        english = dict(_base_catalog_rows(_english_titles_index_file))
    token = _batch_settings.set(settings)
    try:
        for tid, info in _base_catalog_rows(_titles_index_file):
            if tid in english:
                info = _merge_preferred_title_info(info, english[tid])
            info = _apply_manual_title_override(tid, info)
            if info.get('name'):
                yield tid, info
    finally:
        _batch_settings.reset(token)


def search_titles(query, limit=20):
    """Search the loaded TitleDB by name or title id.

    Returns a list of lightweight title dicts suitable for UI autocomplete.
    """
    global _titles_db
    global _titles_by_title_id
    global _titles_index_ready
    if not _titles_index_ready and _titles_db is None and _titles_by_title_id is None:
        _warn_titledb_state_once('titles_not_loaded', "titles index is not loaded. Call load_titledb first.")
        return []

    q = _normalize_title_search_text(query)
    if not q:
        return []

    try:
        limit = int(limit)
    except Exception:
        limit = 20
    limit = max(1, min(limit, 100))

    if _titles_index_ready:
        like_query = f"%{q}%"
        try:
            conn = _open_versions_index_db(_titles_index_file)
            try:
                rows = conn.execute(
                    "SELECT title_id, name, category, icon_url, banner_url "
                    "FROM titles "
                    "WHERE search_hay LIKE ? "
                    "ORDER BY sort_order ASC "
                    "LIMIT ?",
                    (like_query, int(limit)),
                ).fetchall()
            finally:
                conn.close()
        except Exception as e:
            logger.warning(f"Failed searching titles index for '{q}': {e}")
            rows = []

        out = []
        for row in rows:
            out.append({
                'id': (row[0] or '').upper(),
                'name': (row[1] or '').strip() or 'Unrecognized',
                'category': row[2] or '',
                'iconUrl': row[3] or '',
                'bannerUrl': row[4] or '',
            })
        return out

    out = []
    seen_ids = set()
    source = _titles_by_title_id if isinstance(_titles_by_title_id, dict) else _titles_db
    for item in (source or {}).values():
        try:
            tid = (item.get('id') or '').upper()
            name = (item.get('name') or '').strip()
        except Exception:
            continue
        if not tid or tid in seen_ids:
            continue
        hay = _normalize_title_search_text(f"{tid} {name}")
        if q not in hay:
            continue
        out.append({
            'id': tid,
            'name': name or 'Unrecognized',
            'category': item.get('category') or '',
            'iconUrl': item.get('iconUrl') or '',
            'bannerUrl': item.get('bannerUrl') or '',
        })
        seen_ids.add(tid)
        if len(out) >= limit:
            break
    return out

def get_update_number(version):
    return int(version)//65536

def get_game_latest_version(all_existing_versions):
    return max(v['version'] for v in all_existing_versions)

def get_all_existing_versions(titleid):
    out = _get_titledb_existing_versions(titleid)
    if not re.fullmatch(r'[0-9a-fA-F]{16}', str(titleid or '')):
        return out
    app_settings = load_settings()
    update_id = str(titleid)[:-3] + '800'
    latest = metadata_sources.get_latest_version(update_id, app_settings)
    if latest and all(item['version'] != latest for item in out):
        out.append({'version': latest, 'update_number': get_update_number(latest), 'release_date': 'Unknown'})
    dates = metadata_sources.get_version_dates(update_id, app_settings)
    for item in out:
        if str(item.get('release_date') or '').strip().lower() in ('', 'unknown'):
            item['release_date'] = dates.get(item['version'], 'Unknown')
    return sorted(out, key=lambda item: item['version'])


def _get_titledb_existing_versions(titleid):
    global _versions_index_ready
    if not _versions_index_ready:
        _warn_titledb_state_once('versions_not_loaded', "versions index is not loaded. Call load_titledb first.")
        return []

    if not titleid:
        logger.warning("get_all_existing_versions called with None or empty titleid")
        return []

    titleid = titleid.lower()
    try:
        conn = _open_versions_index_db(_versions_index_file)
        try:
            rows = conn.execute(
                "SELECT version, release_date FROM versions WHERE title_id = ? ORDER BY version ASC",
                (titleid,),
            ).fetchall()
        finally:
            conn.close()
    except Exception as e:
        logger.warning(f"Failed querying versions index for {titleid.upper()}: {e}")
        return []

    out = []
    for version, release_date in rows:
        try:
            version_int = int(version)
        except Exception:
            continue
        out.append(
            {
                'version': version_int,
                'update_number': get_update_number(version_int),
                'release_date': release_date,
            }
        )
    return out

def get_all_app_existing_versions(app_id):
    versions = _get_titledb_app_existing_versions(app_id) or []
    latest = metadata_sources.get_latest_version(app_id, load_settings())
    if latest is not None and str(latest) not in versions:
        versions.append(str(latest))
    return sorted(versions) if versions else None


def _get_titledb_app_existing_versions(app_id):
    global _cnmts_index_ready
    if not _cnmts_index_ready:
        _warn_titledb_state_once('cnmts_not_loaded', "cnmts index is not loaded. Call load_titledb first.")
        return None

    if not app_id:
        logger.warning("get_all_app_existing_versions called with None or empty app_id")
        return None

    app_id = app_id.lower()
    try:
        conn = _open_versions_index_db(_cnmts_index_file)
        try:
            rows = conn.execute(
                "SELECT version_key FROM cnmts WHERE app_id = ?",
                (app_id,),
            ).fetchall()
        finally:
            conn.close()
    except Exception as e:
        logger.warning(f"Failed querying cnmts index for app versions {app_id.upper()}: {e}")
        return None
    if not rows:
        return None
    versions = [str(r[0]) for r in rows if r and r[0] is not None]
    return sorted(versions) if versions else None
    
def get_app_id_version_from_versions_txt(app_id):
    global _versions_txt_db
    if _versions_txt_db is None:
        _warn_titledb_state_once('versions_txt_not_loaded', "versions_txt_db is not loaded. Call load_titledb first.")
        return None
    if not app_id:
        logger.warning("get_app_id_version_from_versions_txt called with None or empty app_id")
        return None
    return _versions_txt_db.get(app_id, None)
    
def get_all_existing_dlc(title_id):
    global _cnmts_index_ready
    if not _cnmts_index_ready:
        _warn_titledb_state_once('cnmts_not_loaded', "cnmts index is not loaded. Call load_titledb first.")
        return []

    if not title_id:
        logger.warning("get_all_existing_dlc called with None or empty title_id")
        return []

    title_id = title_id.lower()
    try:
        conn = _open_versions_index_db(_cnmts_index_file)
        try:
            rows = conn.execute(
                "SELECT DISTINCT app_id FROM cnmts "
                "WHERE title_type = 130 AND other_application_id = ? "
                "ORDER BY app_id ASC",
                (title_id,),
            ).fetchall()
        finally:
            conn.close()
    except Exception as e:
        logger.warning(f"Failed querying cnmts DLC entries for {title_id.upper()}: {e}")
        return []
    return [str(r[0]).upper() for r in rows if r and r[0]]
