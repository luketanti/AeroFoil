"""Each user's saves stay in a folder of their own."""
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_save_sync_types import ROOT, TITLE, load_save_routes


class SaveFolderTests(unittest.TestCase):
    def setUp(self):
        scratch_root = ROOT / '.tmp'
        scratch_root.mkdir(exist_ok=True)
        scratch = tempfile.TemporaryDirectory(prefix='save-folders-', dir=scratch_root)
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.users = []
        self.ns = load_save_routes()
        self.ns.update(SAVE_SYNC_DIR=scratch.name,
                       User=SimpleNamespace(query=SimpleNamespace(all=lambda: self.users)))

    def add_user(self, name, user_id):
        user = SimpleNamespace(user=name, id=user_id, addon_key=f'{len(self.users) + 1:032x}')
        self.users.append(user)
        return user

    def user_dir(self, user):
        return Path(self.ns['_save_sync_user_dir'](user))

    def add_save(self, folder):
        path = self.root / folder / TITLE / 'example.zip'
        path.parent.mkdir(parents=True)
        path.write_bytes(b'save')
        return path

    def migrate(self):
        self.ns['_save_sync_migrate_folders']()

    def test_rename_and_recreated_account(self):
        user = self.add_user('example-user', 1)
        original = self.user_dir(user)
        user.user = 'Renamed User'
        self.assertEqual(self.user_dir(user), original)
        replacement = self.add_user('example-user', 1)
        self.assertNotEqual(self.user_dir(replacement), original)

    def test_names_that_sanitize_alike_get_separate_folders(self):
        for first, second in [('Example User', 'Example_User'), ('', '1'),
                              ('Ив1', 'Ол1'), ('Example', 'example')]:
            with self.subTest(names=(first, second)):
                self.assertNotEqual(self.user_dir(self.add_user(first, 1)),
                                    self.user_dir(self.add_user(second, 2)))

    def test_existing_saves_follow_their_only_owner(self):
        for i, (name, folder) in enumerate([('example', 'example'), ('Example User', 'Example_User'),
                                            ('例', '3')], start=1):
            self.add_user(name, i)
            self.add_save(folder)
        self.migrate()
        for user in self.users:
            self.assertEqual((self.user_dir(user) / TITLE / 'example.zip').read_bytes(), b'save')
        self.assertEqual(os.listdir(self.root), ['.accounts'])

    def test_shared_folders_are_never_claimed_even_after_account_deletion(self):
        first = self.add_user('Example User', 1)
        second = self.add_user('Example_User', 2)
        save = self.add_save('Example_User')
        with self.assertLogs(level='WARNING'):
            self.migrate()
        self.users.remove(first)
        self.migrate()
        self.assertTrue(save.is_file())
        self.assertFalse(self.user_dir(first).exists())
        self.assertFalse(self.user_dir(second).exists())

    def test_case_collisions_and_unknown_owners_require_review(self):
        self.add_user('Example', 1)
        self.add_user('example', 2)
        saves = [self.add_save(name) for name in ('Example', 'unclaimed')]
        with self.assertLogs(level='WARNING'):
            self.migrate()
        self.add_user('unclaimed', 3)
        self.migrate()
        self.assertTrue(all(save.is_file() for save in saves))
        self.assertFalse(any(self.user_dir(user).exists() for user in self.users))

    def test_failed_move_never_serves_the_legacy_folder(self):
        user = self.add_user('Example User', 1)
        save = self.add_save('Example_User')
        with patch.object(os, 'rename', side_effect=PermissionError('denied')), self.assertLogs(level='WARNING'):
            self.migrate()
        self.assertTrue(save.is_file())
        self.assertFalse(self.user_dir(user).exists())

    def test_invalid_key_never_falls_back_to_username(self):
        user = self.add_user('example', 1)
        user.addon_key = None
        with self.assertRaises(ValueError):
            self.user_dir(user)


if __name__ == '__main__':
    unittest.main()
