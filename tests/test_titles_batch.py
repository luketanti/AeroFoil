import sqlite3
import unittest
from unittest.mock import patch

from app import titles


class TitlesBatchTests(unittest.TestCase):
    def test_batch_reads_each_index_once_and_preserves_overrides(self):
        ids = [f'010000000000{i:04X}' for i in range(501)]
        queries = []

        def open_index(path):
            conn = sqlite3.connect(':memory:')
            conn.execute('CREATE TABLE titles (title_id TEXT PRIMARY KEY, name, banner_url, '
                         'icon_url, category, nsu_id, description, rating, screenshots)')
            if path == titles._english_titles_index_file:
                conn.execute('INSERT INTO titles (title_id, name) VALUES (?, ?)', (ids[1], 'English Title'))
            else:
                conn.executemany('INSERT INTO titles (title_id, name) VALUES (?, ?)',
                                 [(tid, 'Example Title') for tid in ids])
            conn.set_trace_callback(queries.append)
            return conn

        settings = {'titles': {'prefer_english_metadata': True,
                               'effective_manual_overrides': {ids[0]: {'name': 'Edited Title'}}}}
        with (
            patch.multiple(titles, _titles_index_ready=True, _english_titles_index_ready=True,
                           _title_lookup_cache={}, _english_title_lookup_cache={}),
            patch.object(titles, '_open_versions_index_db', side_effect=open_index) as opened,
            patch.object(titles, 'load_settings', return_value=settings) as loaded,
            patch.object(titles.addons, 'enrich_metadata') as enrich,
        ):
            result = titles.get_game_info_batch(ids + [ids[0]])
            self.assertEqual(opened.call_count, 2)
            self.assertEqual(len(queries), 4)
            loaded.assert_called_once_with()
            self.assertEqual(enrich.call_count, len(ids))
            self.assertEqual(result[ids[0]]['name'], 'Edited Title')
            self.assertEqual(result[ids[1]]['name'], 'English Title')
            self.assertEqual(result[ids[-1]]['name'], 'Example Title')
            self.assertIsNone(titles._batch_indexes.get())
            self.assertIsNone(titles._batch_settings.get())

    def test_index_failure_uses_normal_lookup(self):
        with (
            patch.multiple(titles, _titles_index_ready=True, _english_titles_index_ready=False,
                           _title_lookup_cache={}),
            patch.object(titles, 'load_settings', return_value={'titles': {}}),
            patch.object(titles, '_open_versions_index_db', side_effect=sqlite3.Error),
            patch.object(titles, 'get_game_info', return_value={'name': 'Example Title'}),
            self.assertLogs(titles.logger, level='WARNING'),
        ):
            self.assertEqual(titles.get_game_info_batch(['A']), {'A': {'name': 'Example Title'}})
