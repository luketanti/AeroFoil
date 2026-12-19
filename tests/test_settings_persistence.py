from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

import yaml

from app import settings


class SettingsPersistenceTests(unittest.TestCase):
    def setUp(self):
        Path('.tmp').mkdir(exist_ok=True)
        stack = self.enterContext(ExitStack())
        self.root = Path(stack.enter_context(TemporaryDirectory(dir='.tmp'))).resolve()
        self.path = self.root / 'settings.yaml'
        self.backup = self.root / 'settings.yaml.bak'
        stack.enter_context(patch.object(settings, 'CONFIG_FILE', str(self.path)))
        stack.enter_context(patch.object(settings, 'KEYS_FILE', str(self.root / 'keys.txt')))
        stack.enter_context(patch.object(settings, 'load_keys', return_value=True))
        stack.enter_context(patch.dict(os.environ, {}, clear=True))
        settings._invalidate_settings_cache()
        self.addCleanup(settings._invalidate_settings_cache)

    def saved(self):
        return yaml.safe_load(self.path.read_bytes())

    def test_write_failures_leave_original_and_cached_settings_intact(self):
        settings.set_telegram_notification_settings({'chat_id': '100'})
        cached = settings.load_settings()
        original = self.path.read_bytes()
        replace = os.replace

        def fail_primary(source, target):
            if Path(target) == self.path:
                raise PermissionError('synthetic replacement failure')
            replace(source, target)

        for failure in (
            patch.object(settings.yaml, 'safe_dump', side_effect=yaml.YAMLError('synthetic error')),
            patch.object(os, 'fsync', side_effect=OSError('synthetic full disk')),
            patch.object(os, 'replace', side_effect=fail_primary),
        ):
            with self.subTest(failure=failure), failure:
                with self.assertRaises((OSError, yaml.YAMLError)):
                    settings.set_telegram_notification_settings({'chat_id': '200'})
                self.assertEqual(self.path.read_bytes(), original)
                self.assertEqual(cached['notifications']['telegram']['chat_id'], '100')
                self.assertEqual(settings.load_settings()['notifications']['telegram']['chat_id'], '100')
                self.assertEqual(list(self.root.glob('.settings-*')), [])

    def test_concurrent_section_and_partial_updates_survive(self):
        settings.load_settings()
        barrier = threading.Barrier(4, timeout=10)

        def save(func, data):
            barrier.wait()
            func(data)

        calls = [
            (settings.set_telegram_notification_settings, {'chat_id': '123'}),
            (settings.set_telegram_notification_settings, {'library_types': ['update']}),
            (settings.set_metadata_sources_settings, {'nx_versions_enabled': False}),
            (settings.set_security_settings, {'setup_complete': True}),
        ]
        with ThreadPoolExecutor(max_workers=4) as executor:
            futures = [executor.submit(save, *call) for call in calls]
            for future in futures:
                future.result(timeout=15)

        saved = settings.load_settings()
        self.assertEqual(saved['notifications']['telegram']['chat_id'], '123')
        self.assertEqual(saved['notifications']['telegram']['library_types'], ['update'])
        self.assertFalse(saved['metadata_sources']['nx_versions_enabled'])
        self.assertTrue(saved['security']['setup_complete'])

    def test_concurrent_blacklist_appends_and_duplicate_entries(self):
        addresses = ['192.0.2.1', '192.0.2.2', '192.0.2.1']
        with ThreadPoolExecutor(max_workers=3) as executor:
            list(executor.map(settings.add_permanent_ip_blacklist_entry, addresses))
        self.assertCountEqual(self.saved()['security']['auth_permanent_ip_blacklist'], set(addresses))

    def test_shop_initialization_preserves_newer_edits_and_rejects_stale_hosts(self):
        settings.set_shop_settings({'host': 'example.invalid', 'discovery_enabled': True})
        cached = settings.load_settings()
        self.assertFalse(settings.initialize_shop_hauth('old.invalid', 'fixture'))
        self.assertTrue(settings.initialize_shop_hauth('example.invalid', 'fixture'))
        self.assertFalse(settings.initialize_shop_hauth('example.invalid', 'other'))
        self.assertEqual(cached['shop']['hauth'], '')
        self.assertEqual(self.saved()['shop']['hauth'], 'fixture')
        self.assertTrue(self.saved()['shop']['discovery_enabled'])

    def test_runtime_changes_are_reflected_without_persisting_them(self):
        self.path.write_text('security: null\nlibrary: null\n', encoding='utf-8')
        settings.set_library_settings({'auto_maintenance': True})
        self.assertFalse(settings.load_settings()['security']['trust_proxy_headers'])
        with patch.dict(os.environ, {'AEROFOIL_TRUST_PROXY_HEADERS': '1'}):
            self.assertTrue(settings.load_settings()['security']['trust_proxy_headers'])
        self.assertFalse(settings.load_settings()['security']['trust_proxy_headers'])

    def test_backup_recovers_previous_complete_save(self):
        settings.set_shop_settings({'host': 'example.invalid'}, security_data={'setup_complete': True})
        previous = self.path.read_bytes()
        settings.set_metadata_sources_settings({'nx_versions_enabled': False})
        self.assertEqual(self.backup.read_bytes(), previous)
        for damaged in (b'', b'shop: [', b'[]', None):
            with self.subTest(damaged=damaged):
                if damaged is None:
                    self.path.unlink()
                else:
                    self.path.write_bytes(damaged)
                with self.assertLogs('main', level='WARNING'):
                    recovered = settings.load_settings()
                self.assertEqual(recovered['shop']['host'], 'example.invalid')
                self.assertTrue(recovered['security']['setup_complete'])
                self.assertEqual(self.path.read_bytes(), previous)
                self.assertEqual(self.backup.read_bytes(), previous)

    def test_no_reset_when_primary_and_backup_are_unusable(self):
        self.path.write_bytes(b'broken: [')
        for backup in (None, b'', b'['):
            with self.subTest(backup=backup):
                if backup is not None:
                    self.backup.write_bytes(backup)
                with self.assertRaises(ValueError):
                    settings.load_settings(force_reload=True)
                with self.assertRaises(ValueError):
                    settings.set_security_settings({'setup_complete': True})
                self.assertEqual(self.path.read_bytes(), b'broken: [')

    def test_runtime_overrides_never_enter_yaml_or_backup(self):
        env = {
            'AEROFOIL_TRUST_PROXY_HEADERS': '1',
            'OWNFOIL_TRUSTED_PROXIES': '192.0.2.1',
            'AEROFOIL_AUTH_BLOCKED_COUNTRY_CODES': 'US',
            'OWNFOIL_AUTH_ALLOWED_COUNTRY_CODES': 'GB',
            'AEROFOIL_CONVERSION_STAGING_DIR': str(self.root / 'override'),
        }
        with patch.dict(os.environ, env):
            runtime = settings.load_settings()
            self.assertTrue(runtime['security']['trust_proxy_headers'])
            self.assertEqual(runtime['security']['auth_blocked_country_codes'], ['US'])
            self.assertEqual(runtime['security']['auth_allowed_country_codes'], ['GB'])
            self.assertEqual(runtime['library']['conversion_staging_dir'], env['AEROFOIL_CONVERSION_STAGING_DIR'])
            self.assertTrue(runtime['titles']['valid_keys'])
            settings.set_security_settings({**runtime['security'], 'setup_complete': True})
            settings.set_library_settings({'conversion_staging_dir': runtime['library']['conversion_staging_dir']})
            settings.set_telegram_notification_settings({'chat_id': '123'})
            for stored in (self.saved(), yaml.safe_load(self.backup.read_bytes())):
                self.assertFalse(stored['security']['trust_proxy_headers'])
                self.assertEqual(stored['security']['trusted_proxies'], [])
                self.assertEqual(stored['security']['auth_blocked_country_codes'], [])
                self.assertEqual(stored['security']['auth_allowed_country_codes'], [])
                self.assertEqual(stored['library']['conversion_staging_dir'], '')
                self.assertNotIn('valid_keys', stored['titles'])
                self.assertNotIn('effective_manual_overrides', stored['titles'])
        self.assertTrue(settings.load_settings()['security']['setup_complete'])

    def test_existing_file_values_survive_overrides_and_unrelated_saves(self):
        self.path.write_text('security:\n  auth_blocked_country_codes: [DE]\nextra: keep\n', encoding='utf-8')
        with patch.dict(os.environ, {'AEROFOIL_AUTH_BLOCKED_COUNTRY_CODES': 'FR'}):
            current = settings.load_settings()
            self.assertEqual(current['security']['auth_blocked_country_codes'], ['FR'])
            settings.set_shop_settings({'host': 'example.invalid'}, security_data=current['security'])
            settings.set_cheats_settings({'enabled': False})
        self.assertEqual(self.saved()['extra'], 'keep')
        self.assertEqual(settings.load_settings()['security']['auth_blocked_country_codes'], ['DE'])

    def test_library_path_edits_do_not_mutate_cached_snapshot_or_defaults(self):
        original = settings.load_settings()
        paths = list(original['library']['paths'])
        path = str(self.root)
        self.assertTrue(settings.add_library_path_to_settings(path)[0])
        self.assertEqual(original['library']['paths'], paths)
        self.assertEqual(settings.DEFAULT_SETTINGS['library']['paths'], paths)
        self.assertIn(path, settings.load_settings()['library']['paths'])
        self.assertFalse(settings.add_library_path_to_settings(path)[0])
        self.assertTrue(settings.delete_library_path_from_settings(path)[0])
        self.assertEqual(settings.load_settings()['library']['paths'], paths)

