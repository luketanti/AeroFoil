"""Browsable catalog of TitleDB base games for the Requests page."""
import logging
import os
import re
import threading

from app import titles as titles_lib
from app.constants import LIVE_SERVICE_TITLES, TITLEDB_DIR
from app.settings import load_settings

logger = logging.getLogger('main')

CATALOG_SCHEMA_VERSION = 'catalog-v2'
CATALOG_INDEX_FILE = os.path.join(TITLEDB_DIR, 'catalog.index.sqlite3')
PAGE_SIZE = 48
ENGLISH_REGIONS = ('US', 'GB', 'AU', 'NZ', 'CA')
APP_GENRES = frozenset({'Video', 'Utility', 'Practical', 'Communication'})
GENRES = (
    'Action', 'Adventure', 'Arcade', 'Board Game', 'Communication', 'Education', 'Fighting',
    'First-Person Shooter', 'Lifestyle', 'Multiplayer', 'Music', 'Other', 'Party', 'Platformer',
    'Practical', 'Puzzle', 'Racing', 'RPG', 'Shooter', 'Simulation', 'Sports', 'Strategy', 'Study',
    'Training', 'Utility', 'Video',
)
GENRE_ALIASES = {
    # Japanese
    'アクション': 'Action', 'アドベンチャー': 'Adventure', 'アーケード': 'Arcade', 'テーブル': 'Board Game',
    'コミュニケーション': 'Communication', '格闘': 'Fighting', '音楽': 'Music', 'その他': 'Other',
    'パーティー': 'Party', '実用': 'Practical', 'パズル': 'Puzzle', 'レース': 'Racing', 'ロールプレイング': 'RPG',
    'シューティング': 'Shooter', 'シミュレーション': 'Simulation', 'スポーツ': 'Sports', 'ストラテジー': 'Strategy',
    '学習': 'Study', 'トレーニング': 'Training',
    # Korean
    '액션': 'Action', '어드벤처': 'Adventure', '아케이드': 'Arcade', '보드': 'Board Game', '커뮤니케이션': 'Communication',
    '격투': 'Fighting', '음악': 'Music', '기타': 'Other', '파티': 'Party', '실용': 'Practical', '퍼즐': 'Puzzle',
    '레이싱': 'Racing', '슈팅': 'Shooter', '시뮬레이션': 'Simulation', '스포츠': 'Sports', '전략': 'Strategy',
    '학습': 'Study', '트레이닝': 'Training',
    # Chinese
    '動作': 'Action', '动作': 'Action', '冒險': 'Adventure', '冒险': 'Adventure', '街機': 'Arcade', '街机': 'Arcade',
    '桌上遊戲': 'Board Game', '桌游': 'Board Game', '交流': 'Communication', '教育': 'Education', '格鬥': 'Fighting',
    '格斗': 'Fighting', '生活方式': 'Lifestyle', '多人': 'Multiplayer', '合作': 'Multiplayer', '音樂': 'Music',
    '音乐': 'Music', '其他': 'Other', '家庭': 'Party', '派對': 'Party', '派对': 'Party', '平台跳跃': 'Platformer',
    '實用': 'Practical', '实用': 'Practical', '益智': 'Puzzle', '競速': 'Racing', '竞速': 'Racing', '角色扮演': 'RPG',
    '射擊': 'Shooter', '射击': 'Shooter', '模擬': 'Simulation', '模拟': 'Simulation', '体育': 'Sports', '策略': 'Strategy',
    '學習': 'Study', '学习': 'Study', '訓練': 'Training', '训练': 'Training',
    # European
    'Jeu de société': 'Board Game', 'Jeu de plateau': 'Board Game', 'Éducation': 'Education', 'Educativo': 'Education',
    'FPS (tir en vue subjective)': 'First-Person Shooter', 'Style de vie': 'Lifestyle', 'Multijoueur': 'Multiplayer',
    'Multijugador': 'Multiplayer', 'Musique': 'Music', 'Música': 'Music', 'Autre': 'Other', 'Fiesta': 'Party',
    'Réflexion': 'Puzzle', 'Rennspiel': 'Racing', 'Sport': 'Sports', 'Hilfsanwendung': 'Utility',
}
SORTS = {
    'name_asc': 'sort_name ASC, title_id',
    'name_desc': 'sort_name DESC, title_id',
    'release_desc': 'release_date IS NULL, release_date DESC, sort_name',
    'release_asc': 'release_date IS NULL, release_date ASC, sort_name',
    'size_asc': 'size IS NULL, size ASC, sort_name',
    'size_desc': 'size IS NULL, size DESC, sort_name',
    'publisher': "COALESCE(publisher, '') = '', publisher COLLATE NOCASE, sort_name",
    'shuffle': '(rowid * :shuffle_mult + :shuffle_add) % 1000003, title_id',
}
_SHUFFLE_PRIME = 1000003
_build_lock = threading.Lock()
_COLUMNS = (
    'title_id', 'name', 'sort_name', 'search_hay', 'region', 'publisher', 'release_date', 'year',
    'size', 'players', 'rating', 'languages', 'genres', 'is_app',
)


def canonical_genres(categories):
    out = []
    for category in categories or []:
        name = str(category or '').strip()
        genre = name if name in GENRES else GENRE_ALIASES.get(name)
        if genre and genre not in out:
            out.append(genre)
    return out or ['Other']


def _int_or_none(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


# TitleDB leaves isDemo unset on some kiosk, cloud and trial builds.
_DEMO_NAME = re.compile(r'\bdemo\b|体験版|체험판|\b(?:free|special) trial\b|\btrial version\b|\bcloud version trial\b', re.IGNORECASE)


def catalog_row(item):
    if not isinstance(item, dict):
        return None
    title_id = str(item.get('id') or '').strip().upper()
    name = str(item.get('name') or '').strip()
    if len(title_id) != 16 or not title_id.endswith('000') or title_id.startswith('04') or not name:
        return None
    if str(item.get('isDemo')).strip().lower() == 'true' or _DEMO_NAME.search(name):
        return None
    genres = canonical_genres(item.get('category'))
    release_date = _int_or_none(item.get('releaseDate'))
    if release_date is not None and not 19000101 <= release_date <= 29991231:
        release_date = None
    publisher = str(item.get('publisher') or '').strip() or None
    languages = [str(code).strip().lower() for code in (item.get('languages') or []) if str(code).strip()]
    return (
        title_id,
        name,
        titles_lib._normalize_title_search_text(name),
        titles_lib._normalize_title_search_text(f"{title_id} {name} {publisher or ''}"),
        str(item.get('region') or '').strip().upper() or None,
        publisher,
        release_date,
        release_date // 10000 if release_date else None,
        _int_or_none(item.get('size')) or None,
        _int_or_none(item.get('numberOfPlayers')),
        titles_lib._coerce_rating(item.get('rating')),
        f",{','.join(languages)}," if languages else '',
        f"|{'|'.join(genres)}|",
        int(set(genres) <= APP_GENRES),
    )


def _source_file():
    return dict(titles_lib._required_titledb_files(load_settings())).get('region_titles')


def _signature(source_file):
    return f"{CATALOG_SCHEMA_VERSION}|{os.path.basename(source_file)}:{titles_lib._versions_source_signature(source_file)}"


def _read_signature(index_file):
    if not os.path.isfile(index_file):
        return None
    conn = titles_lib._open_versions_index_db(index_file)
    try:
        return titles_lib._read_versions_index_meta(conn, 'source_signature')
    except Exception:
        return None
    finally:
        conn.close()


def _build(source_file, index_file, signature):
    logger.info("Building request catalog from %s...", os.path.basename(source_file))
    data = titles_lib._load_json_file(source_file, 'region_titles')
    if not isinstance(data, dict):
        raise ValueError("Invalid region titles file: expected object at root")
    rows = {}
    for item in data.values():
        row = catalog_row(item)
        if row and row[0] not in rows:
            rows[row[0]] = row
    del data
    tmp_file = index_file + '.tmp'
    if os.path.exists(tmp_file):
        os.remove(tmp_file)
    conn = titles_lib._open_versions_index_db(tmp_file)
    try:
        with conn:
            conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            conn.execute(
                "CREATE TABLE catalog (title_id TEXT PRIMARY KEY, name TEXT NOT NULL, sort_name TEXT, search_hay TEXT, "
                "region TEXT, publisher TEXT, release_date INTEGER, year INTEGER, size INTEGER, players INTEGER, "
                "rating INTEGER, languages TEXT, genres TEXT, is_app INTEGER NOT NULL DEFAULT 0)"
            )
            conn.executemany(f"INSERT INTO catalog ({', '.join(_COLUMNS)}) VALUES ({', '.join('?' * len(_COLUMNS))})", rows.values())
            for column in ('region', 'release_date', 'sort_name'):
                conn.execute(f"CREATE INDEX idx_catalog_{column} ON catalog({column})")
            conn.executemany("INSERT INTO meta (key, value) VALUES (?, ?)", [
                ('source_signature', signature), ('rows_count', str(len(rows))),
            ])
    finally:
        conn.close()
    os.replace(tmp_file, index_file)
    titles_lib._release_process_memory()
    logger.info("Request catalog ready with %s titles.", len(rows))


def ensure_catalog(index_file=CATALOG_INDEX_FILE, source_file=None):
    """Return the catalog index path, building it when TitleDB changed; None when TitleDB is missing."""
    source_file = source_file or _source_file()
    if not source_file or not os.path.isfile(source_file):
        return None
    signature = _signature(source_file)
    if _read_signature(index_file) == signature:
        return index_file
    with _build_lock:
        if _read_signature(index_file) != signature:
            _build(source_file, index_file, signature)
    return index_file


def _flag(value, default=False):
    if value is None or value == '':
        return default
    return str(value).strip().lower() in ('1', 'true', 'yes', 'on')


def parse_filters(args):
    """Normalize request args (a werkzeug MultiDict or a dict) into catalog filters."""
    def get(key):
        value = args.get(key)
        return value.strip() if isinstance(value, str) else value

    def get_list(key):
        values = args.getlist(key) if hasattr(args, 'getlist') else args.get(key) or []
        if isinstance(values, str):
            values = values.split(',')
        out = []
        for value in values:
            out.extend(part.strip() for part in str(value).split(',') if part.strip())
        return out

    def get_float(key):
        try:
            value = float(get(key))
        except (TypeError, ValueError):
            return None
        return value if value > 0 else None

    region = str(get('region') or 'us').lower()
    sort = str(get('sort') or 'name_asc')
    return {
        'q': get('q') or '',
        'genres': [genre for genre in get_list('genre') if genre in GENRES],
        'genre_mode': 'all' if get('genre_mode') == 'all' else 'any',
        'region': region if region in ('us', 'en', 'all') else 'us',
        'players': _int_or_none(get('players')),
        'rating': _int_or_none(get('rating')),
        'year_from': _int_or_none(get('year_from')),
        'year_to': _int_or_none(get('year_to')),
        'publisher': get('publisher') or '',
        'max_size_gb': get_float('max_size_gb'),
        'english': _flag(get('english')),
        'hide_owned': _flag(get('hide_owned'), True),
        'hide_requested': _flag(get('hide_requested')),
        'hide_apps': _flag(get('hide_apps'), True),
        'hide_online': _flag(get('hide_online'), True),
        'sort': sort if sort in SORTS else 'name_asc',
        'seed': _int_or_none(get('seed')) or 1,
        'page': max(_int_or_none(get('page')) or 1, 1),
    }


def _where(filters, cap=None, block_unrated=False, include_genres=True):
    clauses, params = [], {}
    region = filters.get('region') or 'us'
    if region == 'us':
        clauses.append("region = 'US'")
    elif region == 'en':
        clauses.append(f"region IN ({', '.join(repr(code) for code in ENGLISH_REGIONS)})")
    for index, token in enumerate(titles_lib._normalize_title_search_text(filters.get('q')).split()):
        clauses.append(f"search_hay LIKE :q{index}")
        params[f'q{index}'] = f"%{token}%"
    genres = filters.get('genres') or []
    if include_genres and genres:
        joiner = ' AND ' if filters.get('genre_mode') == 'all' else ' OR '
        parts = []
        for index, genre in enumerate(genres):
            parts.append(f"genres LIKE :g{index}")
            params[f'g{index}'] = f"%|{genre}|%"
        clauses.append(f"({joiner.join(parts)})")
    if filters.get('players'):
        clauses.append("players >= :players")
        params['players'] = int(filters['players'])
    if filters.get('rating') is not None:
        clauses.append("rating <= :rating")
        params['rating'] = int(filters['rating'])
    if cap is not None:
        clauses.append("(rating <= :cap OR rating IS NULL)" if not block_unrated else "rating <= :cap")
        params['cap'] = int(cap)
    if filters.get('year_from'):
        clauses.append("year >= :year_from")
        params['year_from'] = int(filters['year_from'])
    if filters.get('year_to'):
        clauses.append("year <= :year_to")
        params['year_to'] = int(filters['year_to'])
    if filters.get('publisher'):
        clauses.append("publisher LIKE :publisher")
        params['publisher'] = f"%{filters['publisher']}%"
    if filters.get('max_size_gb'):
        clauses.append("size <= :max_size")
        params['max_size'] = int(float(filters['max_size_gb']) * 1e9)
    if filters.get('english'):
        clauses.append("languages LIKE '%,en,%'")
    if filters.get('hide_apps', True):
        clauses.append("is_app = 0")
    clauses.append("title_id NOT IN (SELECT title_id FROM temp.excluded)")
    return ' AND '.join(clauses), params


def _connect(index_file, filters, exclude_ids):
    conn = titles_lib._open_versions_index_db(index_file)
    excluded = {str(title_id).upper() for title_id in (exclude_ids or ())}
    if filters.get('hide_online', True):
        excluded.update(LIVE_SERVICE_TITLES)
    conn.execute("CREATE TEMP TABLE excluded (title_id TEXT PRIMARY KEY)")
    conn.executemany("INSERT OR IGNORE INTO temp.excluded VALUES (?)", [(title_id,) for title_id in excluded])
    return conn


def _row_dict(row):
    item = dict(zip(('title_id', 'name', 'publisher', 'release_date', 'year', 'size', 'players', 'rating', 'region', 'genres', 'languages'), row))
    date = item['release_date']
    item['release_date'] = f"{date // 10000:04d}-{date // 100 % 100:02d}-{date % 100:02d}" if date else None
    item['genres'] = [genre for genre in (item['genres'] or '').split('|') if genre]
    item['languages'] = [code for code in (item['languages'] or '').split(',') if code]
    return item


def query_catalog(index_file, filters, exclude_ids=(), cap=None, block_unrated=False, page_size=PAGE_SIZE):
    """Return (items, total) for one page of the catalog."""
    where, params = _where(filters, cap=cap, block_unrated=block_unrated)
    sort = SORTS.get(filters.get('sort'), SORTS['name_asc'])
    seed = int(filters.get('seed') or 1)
    params.update(
        shuffle_mult=seed % (_SHUFFLE_PRIME - 1) + 1,
        shuffle_add=seed * 7919 % _SHUFFLE_PRIME,
        limit=int(page_size),
        offset=(max(int(filters.get('page') or 1), 1) - 1) * int(page_size),
    )
    conn = _connect(index_file, filters, exclude_ids)
    try:
        total = conn.execute(f"SELECT COUNT(*) FROM catalog WHERE {where}", params).fetchone()[0]
        rows = conn.execute(
            "SELECT title_id, name, publisher, release_date, year, size, players, rating, region, genres, languages "
            f"FROM catalog WHERE {where} ORDER BY {sort} LIMIT :limit OFFSET :offset",
            params,
        ).fetchall()
    finally:
        conn.close()
    return [_row_dict(row) for row in rows], int(total)


def genre_counts(index_file, filters, exclude_ids=(), cap=None, block_unrated=False):
    """Count titles per genre for the current filters, ignoring the genre selection itself."""
    where, params = _where(filters, cap=cap, block_unrated=block_unrated, include_genres=False)
    conn = _connect(index_file, filters, exclude_ids)
    try:
        counts = dict.fromkeys(GENRES, 0)
        for (genres,) in conn.execute(f"SELECT genres FROM catalog WHERE {where}", params):
            for genre in (genres or '').split('|'):
                if genre in counts:
                    counts[genre] += 1
    finally:
        conn.close()
    return [{'genre': genre, 'count': count} for genre, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])) if count]


def lookup_titles(title_ids, index_file=CATALOG_INDEX_FILE):
    """Name and region per title ID from the catalog: {title_id: {'name', 'region'}}."""
    ids = sorted({str(title_id or '').strip().upper() for title_id in title_ids or [] if title_id})
    if not ids or not ensure_catalog(index_file):
        return {}
    conn = titles_lib._open_versions_index_db(index_file)
    try:
        rows = conn.execute(
            f"SELECT title_id, name, region FROM catalog WHERE title_id IN ({', '.join('?' * len(ids))})", ids,
        ).fetchall()
    finally:
        conn.close()
    return {row[0]: {'name': row[1], 'region': row[2]} for row in rows}
