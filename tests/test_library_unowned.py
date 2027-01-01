from contextlib import nullcontext
from pathlib import Path
import shutil
import sqlite3
import subprocess
import unittest
from unittest.mock import patch

from flask import Flask

from app import app as routes
from app import titles
from app.db import Apps, Titles, db


class UnownedCatalogTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite://'
        db.init_app(self.app)
        self.enterContext(self.app.app_context())
        db.create_all()
        self.addCleanup(db.engine.dispose)
        self.addCleanup(db.session.remove)
        self.ids = [f'01000000000{i:02X}000' for i in range(5)]
        for i, kind in enumerate(('BASE', 'UPDATE', 'DLC', 'BASE')):
            tid = self.ids[i]
            row = Titles(title_id=tid)
            db.session.add(row)
            db.session.flush()
            suffix = {'BASE': '000', 'UPDATE': '800', 'DLC': '001'}[kind]
            db.session.add(Apps(title_id=row.id, app_id=tid[:-3] + suffix,
                                app_type=kind, app_version='0', owned=i != 3))
        db.session.commit()
        self.enterContext(patch.object(routes, '_base_catalog_cache', {}))
        self.enterContext(patch.object(routes, '_get_titledb_aware_state_token', return_value='fixture'))
        self.cap = self.enterContext(patch.object(routes, '_user_rating_cap', return_value=(None, True)))
        self.session = self.enterContext(patch.object(titles, 'titledb_session', side_effect=lambda: nullcontext(True)))
        self.enterContext(patch.multiple(titles, _titles_index_ready=True, _english_titles_index_ready=False))
        self.enterContext(patch.object(titles, 'load_settings', return_value={'titles': {
            'effective_manual_overrides': {self.ids[3]: {'name': 'Edited Title', 'rating': 18}}
        }}))
        self.enterContext(patch.object(routes.addons, 'metadata', []))
        self.opened = self.enterContext(patch.object(titles, '_open_versions_index_db', side_effect=self.open_index))

    def open_index(self, path):
        conn = sqlite3.connect(':memory:')
        conn.execute('CREATE TABLE titles(title_id, name, category, rating)')
        conn.executemany('INSERT INTO titles VALUES (?, ?, ?, ?)', [
            (self.ids[0], 'Owned Title', 'Owned genre', 3),
            (self.ids[1], 'Example Quest', 'Adventure, Puzzle', 7),
            (self.ids[2], 'Example Puzzle', 'Puzzle', None),
            (self.ids[3], 'Example Title', 'Restricted genre', 7),
            (self.ids[4], 'Another Title', 'Adventure', 3),
            (self.ids[1][:-3] + '800', 'Example Update', '', 3),
            (self.ids[1][:-3] + '001', 'Example DLC', '', 3),
        ])
        return conn

    def browse(self, query=''):
        with self.app.test_request_context('/api/titles?lite=1&owned=unowned&' + query):
            return routes.get_all_titles_api.__wrapped__().get_json()

    def test_only_owned_base_is_excluded_and_browsing_does_not_import(self):
        result = self.browse()
        self.assertEqual([g['app_id'] for g in result['games']], [self.ids[i] for i in (4, 3, 2, 1)])
        self.assertTrue(all(g['catalog_only'] and not g['owned'] for g in result['games']))
        self.assertNotIn('Owned genre', result['genres'])
        self.assertEqual(Titles.query.count(), 4)
        self.assertEqual(Apps.query.count(), 4)
        Apps.query.filter_by(app_id=self.ids[3]).one().owned = True
        db.session.commit()
        self.assertEqual(self.browse()['total'], 3)
        self.opened.assert_called_once()

    def test_rating_and_genre_filters_apply_before_pagination_even_after_cache_hit(self):
        self.browse()
        self.cap.return_value = (10, True)
        result = self.browse('per_page=1&page=2')
        self.assertEqual(result['total'], 2)
        self.assertEqual(result['games'][0]['title_id'], self.ids[1])
        self.assertNotIn('Restricted genre', result['genres'])
        self.cap.return_value = (10, False)
        self.assertEqual(self.browse('genre=puzzle&initial=E')['total'], 2)
        self.assertEqual(self.browse('search=quest+example')['total'], 1)
        self.assertEqual(self.browse('search=' + self.ids[4])['total'], 1)
        self.assertEqual(self.browse('sort=title_desc&per_page=1')['games'][0]['title_id'], self.ids[1])
        self.assertEqual(self.browse('search=absent')['total'], 0)

    def test_unavailable_index_is_distinct_from_empty_catalog(self):
        self.session.side_effect = lambda: nullcontext(False)
        with self.app.test_request_context('/api/titles?owned=unowned'), self.assertLogs(routes.logger):
            response, status = routes.get_all_titles_api.__wrapped__()
        self.assertEqual(status, 503)
        self.assertEqual(response.get_json()['error'], 'catalog_unavailable')

    @unittest.skipUnless(shutil.which('node'), 'Node.js required')
    def test_catalog_never_filters_the_local_library_snapshot(self):
        script = Path('app/static/library-filter.js').resolve()
        template = Path('app/templates/index.html').resolve()
        harness = r"""
const assert = require('node:assert/strict');
global.window = {};
require(process.argv[1]);
const f = window.libraryFilter;
const q = 'page=1&per_page=100&sort=title_asc';
f.remember(q, {page: 1, total: 0, games: [], local_index: {titles: {}, newest: []}});
assert.deepEqual(f.select(q + '&owned=missing'), []);
assert.equal(f.select(q + '&owned=unowned'), null);
const source = require('node:fs').readFileSync(process.argv[2], 'utf8');
const activeFilters = {ownership: 'unowned', type: 'DLC', format: 'nup', updates: 'outdated'};
const currentPage = 1, itemsPerPage = 100, currentSort = 'newest', selectedGenre = 'Adventure';
const $ = selector => ({val: () => selector === '#textFilter' ? 'Quest' : 'example.collection'});
const build = eval(source.slice(source.indexOf('let catalogInitial'), source.indexOf('function fetchGames')) +
    'buildTitlesQuery');
const params = new URLSearchParams(build());
assert.equal(params.get('owned'), 'unowned');
assert.equal(params.get('sort'), 'title_asc');
assert.equal(params.get('search'), 'Quest');
assert.equal(params.get('genre'), 'Adventure');
for (const key of ['addon_filter', 'types', 'updates', 'format']) assert.ok(!params.has(key));
activeFilters.ownership = 'missing';
const tracked = new URLSearchParams(build());
assert.equal(tracked.get('types'), 'DLC');
assert.equal(tracked.get('format'), 'nup');
assert.equal(tracked.get('addon_filter'), 'example.collection');
"""
        subprocess.run(['node', '-e', harness, str(script), str(template)], check=True)
