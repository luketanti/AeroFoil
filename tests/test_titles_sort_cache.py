import ast
import json
import shutil
import subprocess
from collections import Counter
from contextlib import nullcontext
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
import threading
import unittest
from unittest.mock import Mock, patch

from app.addons import Addons
from app.utils import strip_search_trademarks

from flask import Flask, jsonify, request
from sqlalchemy import and_, case, event, func, or_
from app.constants import APP_TYPE_BASE, APP_TYPE_DLC, APP_TYPE_UPD
from app.db import Apps, Files, Titles, app_files, db


class TitlesSortCacheTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
        db.init_app(self.app)
        self.context = self.app.app_context()
        self.context.push()
        self.addCleanup(self.context.pop)
        self.addCleanup(db.session.remove)
        db.create_all()
        self.addCleanup(db.drop_all)
        self.names = {}
        self.ids = []
        for index, suffix in enumerate(('Delta', 'Alpha', 'Charlie', 'Bravo')):
            tid = f'010000000000{index:04X}'
            self.ids.append(tid)
            self.names[tid] = 'Example Title ' + suffix
            title = Titles(title_id=tid)
            db.session.add(title)
            db.session.flush()
            db.session.add(Apps(title_id=title.id, app_id=tid, app_type=APP_TYPE_BASE,
                                app_version='0', owned=index % 2 == 0))
        db.session.commit()
        self.info = Mock(side_effect=lambda tid: {'id': tid, 'name': self.names[tid]})
        self.clock = Mock(return_value=1000.0)
        self.state = Mock(return_value='fixture-library::fixture-titledb')
        self.ns = dict(
            addons=Addons(), Apps=Apps, Files=Files, Titles=Titles, app_files=app_files, db=db,
            APP_TYPE_BASE=APP_TYPE_BASE, APP_TYPE_DLC=APP_TYPE_DLC, APP_TYPE_UPD=APP_TYPE_UPD,
            func=func, and_=and_, or_=or_, case=case, request=request, jsonify=jsonify,
            time=SimpleNamespace(time=self.clock), unicodedata=__import__('unicodedata'),
            re=__import__('re'), strip_search_trademarks=strip_search_trademarks,
            titles=SimpleNamespace(titledb_session=lambda: nullcontext(True),
                                   get_game_info_batch=lambda ids: {tid: self.info(tid) for tid in ids},
                                   get_all_existing_versions=lambda tid: []),
            TITLES_TOTAL_CACHE_TTL_S=300, TITLES_TOTAL_CACHE_MAX_ENTRIES=256,
            titles_total_cache={}, titles_sorted_cache={},
            titles_metadata_cache={}, titles_metadata_cache_lock=threading.Lock(),
            invalidate_library_cache_state_token=Mock(),
            library_browse_revision=0, library_cards_cache={}, library_cards_lock=threading.Lock(),
            titles_total_cache_lock=threading.Lock(), titles_sorted_cache_lock=threading.Lock(),
            _user_rating_cap=lambda: (None, True), _get_titledb_aware_state_token=self.state,
            _get_cached_titles_metadata=lambda: {'title_name_map': {k: v.lower() for k, v in self.names.items()}},
            _get_discovery_sections=lambda **kwargs: ([], []),
            _get_cached_library_genres=lambda: [], _is_cyberfoil_request=lambda: False,
        )
        source = ast.parse(Path('app/app.py').read_text(encoding='utf-8'))
        wanted = {'_invalidate_library_browse_caches', 'get_all_titles_api', '_library_filter_index', '_cached_library_cards', '_get_cached_titles_sorted', '_store_titles_sorted',
                  '_get_cached_titles_total', '_store_titles_total',
                  '_normalize_library_search_text', '_search_matches_normalized_text', '_matches_library_name'}
        nodes = [n for n in source.body if isinstance(n, ast.FunctionDef) and n.name in wanted]
        nodes.append(next(n for n in ast.walk(source)
                          if isinstance(n, ast.FunctionDef) and n.name == 'update_titledb_job'))
        self.metadata_node = next(n for n in source.body
                                  if isinstance(n, ast.FunctionDef) and n.name == '_get_cached_titles_metadata')
        for node in nodes:
            node.decorator_list = []
        # Execute the actual route and cache helpers without app startup/background jobs.
        exec(compile(ast.Module(body=nodes, type_ignores=[]), 'app/app.py', 'exec'), self.ns)

    def get(self, args=''):
        with self.app.test_request_context('/api/titles?per_page=2&' + args):
            return self.ns['get_all_titles_api']().get_json()

    def test_ascending_and_descending_pagination(self):
        first = self.get('page=1')
        second = self.get('page=2')
        descending = self.get('sort=title_desc&page=1')
        self.assertEqual([g['name'] for g in first['games']], ['Example Title Alpha', 'Example Title Bravo'])
        self.assertEqual([g['name'] for g in second['games']], ['Example Title Charlie', 'Example Title Delta'])
        self.assertEqual([g['name'] for g in descending['games']], ['Example Title Delta', 'Example Title Charlie'])
        self.assertEqual(first['total'], 4)

    def test_cards_reuse_only_matching_filtered_rows(self):
        result = self.get('lite=1')
        self.info.reset_mock()
        self.assertEqual(self.get('lite=1'), result)
        self.info.assert_not_called()
        entry = Apps.query.filter_by(app_id=self.ids[1]).one()
        entry.owned = True
        db.session.commit()
        self.assertTrue(self.get('lite=1')['games'][0]['owned'])
        self.info.assert_called_once_with(self.ids[1])
        self.assertEqual(self.get('owned=missing&lite=1')['total'], 1)
        self.info.reset_mock()
        self.get()
        self.assertEqual(self.info.call_count, 2)

    def test_card_cache_invalidation_and_dynamic_metadata(self):
        self.get('lite=1')
        self.names[self.ids[1]] = 'Example Title A'
        self.state.return_value = 'changed'
        self.assertEqual(self.get('lite=1')['games'][0]['name'], 'Example Title A')
        self.clock.return_value += 301
        self.names[self.ids[1]] = 'Example Title AA'
        self.assertEqual(self.get('lite=1')['games'][0]['name'], 'Example Title AA')
        self.ns['addons'].metadata = [lambda tid, info: {}]
        self.names[self.ids[1]] = 'Example Title Z'
        self.assertEqual(self.get('lite=1')['games'][0]['app_id'], self.ids[3])

    def test_scheduled_refresh_invalidates_all_browse_caches(self):
        self.ns.update(titles_metadata_cache={'old': True}, titles_metadata_cache_lock=threading.Lock(),
                       invalidate_library_cache_state_token=Mock(), library_rebuild_lock=threading.Lock(),
                       library_rebuild_status={}, titledb_update_lock=threading.Lock(), logger=Mock(),
                       load_settings=Mock(return_value={}), titledb=Mock())
        self.get('lite=1')
        self.names[self.ids[1]] = 'Example Title Zulu'
        self.ns['update_titledb_job']()
        self.ns['titledb'].update_titledb.assert_called_once_with({})
        self.ns['logger'].error.assert_not_called()
        self.assertFalse(self.ns['is_titledb_update_running'])
        self.assertEqual(self.ns['library_rebuild_status']['updated_at'], self.clock.return_value)
        for key in ('titles_sorted_cache', 'titles_total_cache', 'library_cards_cache', 'titles_metadata_cache'):
            self.assertEqual(self.ns[key], {})
        self.assertEqual(self.get('lite=1')['games'][0]['app_id'], self.ids[3])
        self.ns['titledb'].update_titledb.side_effect = OSError('fixture')
        self.ns['update_titledb_job']()
        self.assertTrue(self.ns['library_cards_cache'])
        self.assertFalse(self.ns['is_titledb_update_running'])

    def test_new_sort_does_not_display_stale_card_names(self):
        self.get('lite=1')
        self.names[self.ids[1]] = 'Example Title Zulu'
        result = self.get('lite=1&types=BASE&page=2')
        self.assertEqual([g['name'] for g in result['games']], ['Example Title Delta', 'Example Title Zulu'])
        self.assertEqual(self.get('lite=1')['games'][0]['app_id'], self.ids[3])

    def test_metadata_is_immutable_on_cold_and_warm_reads(self):
        tid = self.ids[0]
        build = Mock(return_value={
            'genres': ['Example'], 'genre_title_ids': {'example': {tid}},
            'unrecognized_title_ids': {tid}, 'title_name_map': {tid: 'title'},
            'rating_by_title_id': {tid: 10},
        })
        self.ns.update(_build_titles_metadata_cache=build, MappingProxyType=MappingProxyType,
                       titles_metadata_cache={}, titles_metadata_cache_lock=threading.Lock(),
                       _TITLES_METADATA_CACHE_VERSION=4)
        exec(compile(ast.Module(body=[self.metadata_node], type_ignores=[]), 'app/app.py', 'exec'), self.ns)
        metadata = self.ns['_get_cached_titles_metadata']()
        with self.assertRaises(TypeError):
            metadata['title_name_map'][tid] = 'changed'
        with self.assertRaises(TypeError):
            metadata['rating_by_title_id'][tid] = 100
        with self.assertRaises(AttributeError):
            metadata['genre_title_ids']['example'].clear()
        with self.assertRaises(AttributeError):
            metadata['unrecognized_title_ids'].clear()
        self.assertIs(metadata, self.ns['_get_cached_titles_metadata']())
        build.assert_called_once_with()

    def test_card_cache_respects_rating_filter_and_collection(self):
        self.get('lite=1')
        self.ns['_user_rating_cap'] = lambda: (10, True)
        self.ns['_allowed_title_ids_for_cap'] = lambda cap: {self.ids[1]}
        self.assertEqual([g['app_id'] for g in self.get('lite=1')['games']], [self.ids[1]])
        with patch('app.addon_ui.library_filter', return_value=[self.ids[0]]):
            self.assertEqual(self.get('lite=1&addon_filter=example')['games'], [])

    def test_local_index_requires_complete_authorized_results(self):
        self.assertNotIn('local_index', self.get('lite=1&local_index=1'))
        self.assertNotIn('local_index', self.get('lite=1&owned=owned'))
        self.ns['_user_rating_cap'] = lambda: (10, True)
        self.ns['_allowed_title_ids_for_cap'] = lambda cap: {self.ids[1]}
        args = 'lite=1&local_index=1'
        result = self.get(args)
        self.assertEqual(list(result['local_index']['titles']), [self.ids[1]])
        with patch('app.addon_ui.library_filter', return_value=self.ids):
            self.assertNotIn('local_index', self.get(args + '&addon_filter=example'))
        self.assertNotIn('local_index', self.get(args + '&format=nup'))
        hooks = SimpleNamespace(filters={'library.search': [str.upper]})
        self.ns['addons'].registrations['example'] = SimpleNamespace(hooks=hooks)
        self.assertNotIn('local_index', self.get(args))

    @unittest.skipUnless(shutil.which('node'), 'Node.js is required for browser logic tests')
    def test_local_filters_match_server(self):
        base = Apps.query.filter_by(app_id=self.ids[0]).one()
        Apps.query.filter_by(app_id=self.ids[1]).one().owned = None
        dlc = '0100000000001001'
        self.names[dlc] = 'Example Expansion'
        self.names[self.ids[0]] = 'Exámple™ Quest'
        self.names[self.ids[1]] = '例題'
        db.session.add(Apps(title_id=base.title_id, app_id=dlc, app_type=APP_TYPE_DLC,
                            app_version='0', owned=False))
        db.session.commit()
        self.ns['_get_cached_titles_metadata'] = lambda: {
            'title_name_map': {tid: self.ns['_normalize_library_search_text'](self.names[tid])
                               for tid in self.ids},
            'genre_title_ids': {'action': {self.ids[0]}},
            'unrecognized_title_ids': {self.ids[2]},
        }
        def request_data(query):
            with self.app.test_request_context('/api/titles?' + query):
                return self.ns['get_all_titles_api']().get_json()

        prefix = 'page=1&per_page=100&lite=1&'
        cases = ['sort=title_asc', 'sort=title_desc', 'sort=newest', 'types=DLC',
                 'owned=owned', 'owned=missing&types=BASE', 'updates=outdated',
                 'updates=up_to_date', 'completion=complete', 'completion=missing_dlc',
                 'updates=outdated&completion=missing_dlc', 'genre=Action',
                 'recognized=unrecognized', 'search=ExampleQuest', 'search=Quest Example',
                 'search=Exámple™', 'search=例題', 'search=Expansion', 'search=1001',
                 'search=Quest&types=DLC&sort=newest', 'search=no-results']
        query = prefix + 'local_index=1&sort=title_desc'
        fixture = {'query': query, 'response': request_data(query),
                   'expected': {prefix + case: request_data(prefix + case)['games'] for case in cases}}
        script = Path('app/static/library-filter.js').resolve()
        harness = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {query, response, expected} = JSON.parse(fs.readFileSync(0, 'utf8'));
global.window = {};
let now = 0;
global.performance = {now: () => now};
require(process.argv[1]);
const filter = window.libraryFilter;
filter.remember(query, response);
for (const [q, rows] of Object.entries(expected)) assert.deepEqual(filter.select(q), rows, q);
for (const extra of ['format=nup', 'addon_filter=example', 'search=Ж']) {
    assert.equal(filter.select(query + '&' + extra), null);
}
assert.equal(filter.select(query.replace('page=1', 'page=2')), null);
now = 31000;
assert.equal(filter.select(query), null);
const renewal = filter.begin(query + '&search=Quest', true);
assert.equal(renewal.query, query);
const retry = filter.begin(query + '&search=Quest+Example', true);
assert.equal(retry.query, query);
filter.remember(renewal.query, response, renewal.revision);
assert.equal(filter.select(query), null);
filter.remember(retry.query, response, retry.revision);
assert.equal(filter.select(query + '&search=Quest').length, 2);
assert.equal(filter.select(query + '&search=Bravo').length, 1);
const stale = filter.begin(query, false);
filter.reset();
filter.remember(query, response, stale.revision);
assert.equal(filter.select(query), null);
filter.remember(query + '&types=BASE', response);
assert.equal(filter.select(query), null);
filter.remember(query + '&updates=outdated', response);
assert.equal(filter.select(query + '&updates=outdated&completion=missing_dlc'), null);
filter.remember(query, {...response, total: 999});
assert.equal(filter.select(query), null);
filter.remember(query, response);
filter.reset();
assert.equal(filter.select(query), null);
"""
        subprocess.run(['node', '-e', harness, str(script)], input=json.dumps(fixture),
                       text=True, check=True)

    def test_warm_page_only_looks_up_page_metadata(self):
        self.get('page=1')
        self.info.reset_mock()
        self.get('page=2')
        self.assertEqual(set(call.args[0] for call in self.info.call_args_list), {self.ids[0], self.ids[2]})
        self.assertEqual(self.info.call_count, 2)

    def test_cold_page_does_not_repeat_library_metadata_lookups(self):
        self.get('page=1')
        counts = Counter(call.args[0] for call in self.info.call_args_list)
        self.assertEqual(dict(counts), {tid: 1 for tid in self.ids})

    def test_lite_cards_skip_version_queries_but_keep_status(self):
        base = Apps.query.filter_by(app_id=self.ids[1]).one()
        dlc_id = '0100000000001001'
        self.names[dlc_id] = 'Example Title Alpha DLC'
        db.session.add_all([
            Apps(title_id=base.title_id, app_id='0100000000000800', app_type=APP_TYPE_UPD,
                 app_version='65536', owned=False),
            Apps(title_id=base.title_id, app_id=dlc_id, app_type=APP_TYPE_DLC,
                 app_version='0', owned=True),
        ])
        db.session.commit()
        versions = Mock(return_value=[{'version': 65536, 'release_date': '2025-01-01'}])
        self.ns['titles'].get_all_existing_versions = versions
        statements = []

        def capture(conn, cursor, statement, parameters, context, executemany):
            statements.append(statement)

        event.listen(db.engine, 'before_cursor_execute', capture)
        try:
            lite = self.get('lite=1')
            self.assertEqual(len(statements), 1)
            statements.clear()
            self.assertEqual(self.get('lite=1'), lite)
            self.assertEqual(len(statements), 1)
        finally:
            event.remove(db.engine, 'before_cursor_execute', capture)
        versions.assert_not_called()
        full = self.get()
        versions.assert_called_once_with(self.ids[1])
        self.assertEqual(full['games'][0]['version'][0]['release_date'], '2025-01-01')
        self.assertEqual(full['games'][1]['version'][0]['version'], 0)
        for game in full['games']:
            for key in ('version', 'description', 'screenshots'):
                game.pop(key)
        self.assertEqual(lite, full)

    def test_cold_descending_does_not_reverse_cached_order(self):
        descending = self.get('sort=title_desc&page=2&lite=1')
        self.assertEqual([g['app_id'] for g in descending['games']], [self.ids[3], self.ids[1]])
        self.assertEqual(self.get()['games'][0]['app_id'], self.ids[1])
        self.assertEqual(self.get('sort=newest')['total'], 4)

    def test_owned_filter_has_separate_cached_order(self):
        self.get()
        owned = self.get('owned=owned')
        missing = self.get('owned=missing')
        self.assertEqual([g['name'] for g in owned['games']], ['Example Title Charlie', 'Example Title Delta'])
        self.assertEqual([g['name'] for g in missing['games']], ['Example Title Alpha', 'Example Title Bravo'])
        self.assertEqual(owned['total'], 2)
        self.assertEqual(missing['total'], 2)

    def test_nup_format_has_separate_count_and_sorted_cache(self):
        entry = Apps.query.filter_by(app_id=self.ids[0]).one()
        update = Apps(title_id=entry.title_id, app_id='0100000000000800', app_version='65536',
                      app_type=APP_TYPE_UPD, owned=True)
        update.files.append(Files(library_id=1, filename='Example.NUP', filepath='Example.NUP'))
        db.session.add(update)
        db.session.commit()
        self.assertEqual(self.get()['total'], 4)
        filtered = self.get('format=nup')
        self.assertEqual(filtered['total'], 1)
        self.assertEqual([g['name'] for g in filtered['games']], ['Example Title Delta'])
        self.assertEqual(self.get()['total'], 4)

    def test_collection_applies_before_paging_and_bypasses_shared_caches(self):
        self.get()
        with patch("app.addon_ui.library_filter", side_effect=[self.ids[:3], [], self.ids[3:]]):
            args = "addon_filter=example.collection"
            second = self.get(args + "&page=2")
            self.assertEqual(second["total"], 3)
            self.assertEqual(len(second["games"]), 1)
            self.assertEqual(self.get(args)["total"], 0)
            self.assertEqual(self.get(args)["total"], 1)
        self.assertEqual(self.get()["total"], 4)

    def test_library_search_ignores_trademarks_in_titles_and_queries(self):
        name = 'Ex\u00e1mple\u2122 Quest'
        self.names[self.ids[0]] = name
        for query in ('ExampleQuest', 'Example Quest', 'Example\u2120Quest', 'Example\u00aeQuest'):
            with self.subTest(query=query):
                result = self.get('search=' + query)
                self.assertEqual([game['name'] for game in result['games']], [name])

    def test_library_search_preserves_non_latin_letters(self):
        name = '\u4f8b\u2122\u984c'
        self.names[self.ids[0]] = name
        result = self.get('search=\u4f8b\u984c')
        self.assertEqual([game['name'] for game in result['games']], [name])

    def test_search_has_separate_cached_order(self):
        self.get()
        result = self.get('search=Alpha')
        self.assertEqual(result['total'], 1)
        self.assertEqual(result['games'][0]['name'], 'Example Title Alpha')

    def test_state_token_change_rebuilds_order(self):
        self.get()
        self.names[self.ids[0]] = 'Example Title Aardvark'
        self.state.return_value = 'fixture-library-updated::fixture-titledb'
        self.assertEqual(self.get()['games'][0]['name'], 'Example Title Aardvark')

    def test_ttl_expiration_rebuilds_order(self):
        self.get()
        self.names[self.ids[0]] = 'Example Title Aardvark'
        self.clock.return_value = 1301.0
        self.assertEqual(self.get()['games'][0]['name'], 'Example Title Aardvark')

    def test_cache_disabled_does_not_store_order(self):
        self.ns['TITLES_TOTAL_CACHE_TTL_S'] = 0
        self.get()
        self.assertEqual(self.ns['titles_sorted_cache'], {})

    def test_empty_page_returns_total_and_no_games(self):
        self.get()
        result = self.get('page=10')
        self.assertEqual(result['total'], 4)
        self.assertEqual(result['games'], [])