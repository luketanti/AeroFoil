import os
import unittest
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import patch

from app import library
from app.constants import APP_TYPE_BASE, APP_TYPE_DLC, APP_TYPE_UPD, DEFAULT_SETTINGS


class LibraryNameReplacementTests(unittest.TestCase):
    def setUp(self):
        self.settings = deepcopy(DEFAULT_SETTINGS)
        self.config = self.settings['library']
        self.enterContext(patch('app.settings.load_settings', return_value=self.settings))
        self.enterContext(patch.object(library.titles_lib, 'get_app_id_version_from_versions_txt', return_value=None))
        self.title_id = '0100000000001000'
        self.app_id = '0100000000002001'

    def destination(self, kind=APP_TYPE_BASE, ext='nsp', title='Examplé™ Title', dlc='Pack®'):
        app = SimpleNamespace(title=SimpleNamespace(title_id=self.title_id), app_id=self.app_id,
                              app_type=kind, app_version='7')
        entry = SimpleNamespace(extension=ext, filename='fixture.' + ext)
        return library._build_destination('root', entry, app, title, dlc)

    def test_disabled_by_default_and_for_existing_configs(self):
        self.assertIs(self.config['apply_download_replacements'], False)
        for setting in (False, None, 'false'):
            if setting is None:
                self.config.pop('apply_download_replacements')
            else:
                self.config['apply_download_replacements'] = setting
            folder, filename = self.destination(APP_TYPE_DLC)
            for value in (folder, filename):
                self.assertIn('Examplé™ Title', value)
                self.assertIn('Pack®', value)

    def test_default_rules_apply_to_all_types_and_leave_settings_unchanged(self):
        self.config['apply_download_replacements'] = True
        original = deepcopy(self.settings)
        for kind, ext in [(APP_TYPE_BASE, 'xci'), (APP_TYPE_UPD, 'nsp'),
                          (APP_TYPE_DLC, 'nsz'), (APP_TYPE_BASE, 'nup')]:
            with self.subTest(kind=kind, ext=ext):
                folder, filename = self.destination(kind, ext)
                self.assertIn('Example Title', folder)
                self.assertTrue(filename.startswith('Example Title'))
                self.assertTrue(filename.endswith('.' + ext))
                if kind == APP_TYPE_DLC:
                    self.assertIn('Pack [', folder)
                    self.assertIn('Pack [', filename)
        self.assertEqual(self.settings, original)

    def test_ordered_custom_rules_only_change_names_and_cannot_create_subfolders(self):
        self.config['apply_download_replacements'] = True
        self.config['naming_templates']['templates']['default']['dlc'] = {
            'folder': 'Example/{title}/{dlc_name}',
            'filename': '{title}-{dlc_name}-{title_id}-{app_id}-{version}.{ext}',
        }
        self.settings['downloads']['search_char_replacements'] = [
            {'from': 'Example', 'to': 'Sample'}, {'from': 'Sample', 'to': 'One/Two'},
            {'from': '0', 'to': 'X'}, {'from': '7', 'to': 'Y'}, {'from': 'nsp', 'to': 'Z'},
        ]
        folder, filename = self.destination(APP_TYPE_DLC, title='Example', dlc='Example 7')
        self.assertEqual(folder, os.path.join('root', 'Example', 'OneTwo', 'OneTwo Y'))
        self.assertEqual(filename, f'OneTwo-OneTwo Y-{self.title_id}-{self.app_id}-7.nsp')

    def test_empty_rules_and_missing_or_removed_names(self):
        self.config['apply_download_replacements'] = True
        self.settings['downloads']['search_char_replacements'] = []
        self.assertIn('Examplé™ Title', self.destination()[1])
        self.settings['downloads']['search_char_replacements'] = [
            {'from': '0', 'to': 'X'}, {'from': '™', 'to': ''},
        ]
        for title, dlc in [(None, None), (self.title_id, self.app_id), ('™', '™')]:
            _, filename = self.destination(APP_TYPE_DLC, title=title, dlc=dlc)
            self.assertTrue(filename.startswith(f'{self.title_id} - {self.app_id} '))
