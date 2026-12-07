import os
import unittest
from contextlib import contextmanager
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

import requests

from app import notifications
from app import settings

BOT_TOKEN = '123456:EXAMPLE_secret-token'

CONFIGURED = {
    'enabled': True,
    'bot_token': BOT_TOKEN,
    'chat_id': '-1001234567890',
    'message_template': '{username} -> {title_name} [{content_type}] {dlc_name}',
    'content_types': ['base', 'dlc'],
}


class TelegramSettingsNormalizationTests(unittest.TestCase):
    def test_defaults_when_missing(self):
        telegram = settings._normalize_notifications_settings(None)['telegram']
        self.assertFalse(telegram['enabled'])
        self.assertEqual(telegram['bot_token'], '')
        self.assertEqual(telegram['chat_id'], '')
        self.assertEqual(telegram['content_types'], ['base', 'update', 'dlc'])
        self.assertTrue(telegram['message_template'].strip())

    def test_coerces_values_and_filters_unknown_types(self):
        telegram = settings._normalize_notifications_settings({'telegram': {
            'enabled': 'true',
            'bot_token': '  ' + BOT_TOKEN + ' ',
            'chat_id': 42,
            'message_template': '   ',
            'content_types': ['DLC', 'other', 'dlc', 'update'],
        }})['telegram']
        self.assertTrue(telegram['enabled'])
        self.assertEqual(telegram['bot_token'], BOT_TOKEN)
        self.assertEqual(telegram['chat_id'], '42')
        self.assertEqual(telegram['content_types'], ['dlc', 'update'])
        # Blank templates fall back to the default.
        self.assertIn('{filename}', telegram['message_template'])

    def test_empty_content_types_list_is_preserved(self):
        telegram = settings._normalize_notifications_settings({'telegram': {'content_types': []}})['telegram']
        self.assertEqual(telegram['content_types'], [])


class TelegramSettingsPersistenceTests(unittest.TestCase):
    def setUp(self):
        os.makedirs('.tmp', exist_ok=True)
        self.temp = TemporaryDirectory(dir='.tmp')
        self.addCleanup(self.temp.cleanup)

    @contextmanager
    def _config(self):
        config = os.path.join(self.temp.name, 'config.yaml')
        with patch.object(settings, 'CONFIG_FILE', config), \
                patch.object(settings, 'KEYS_FILE', config + '.keys'), \
                patch.object(settings, 'load_keys', return_value=False):
            settings._invalidate_settings_cache()
            try:
                yield
            finally:
                settings._invalidate_settings_cache()

    def _telegram(self):
        return settings.load_settings(force_reload=True)['notifications']['telegram']

    def test_blank_token_keeps_saved_token_and_clear_removes_it(self):
        with self._config():
            settings.set_telegram_notification_settings({'bot_token': BOT_TOKEN, 'chat_id': '42', 'enabled': True})
            self.assertEqual(self._telegram()['bot_token'], BOT_TOKEN)

            settings.set_telegram_notification_settings({'bot_token': '', 'content_types': ['update']})
            telegram = self._telegram()
            self.assertEqual(telegram['bot_token'], BOT_TOKEN)
            self.assertEqual(telegram['content_types'], ['update'])
            self.assertTrue(telegram['enabled'])

            settings.set_telegram_notification_settings({'bot_token': '', 'clear_bot_token': True})
            self.assertEqual(self._telegram()['bot_token'], '')
            self.assertNotIn('clear_bot_token', self._telegram())


class TelegramTemplateTests(unittest.TestCase):
    def test_render_replaces_known_and_keeps_unknown_placeholders(self):
        values = notifications.build_template_values({
            'username': 'player1',
            'title_name': 'Example Title',
            'content_type': 'update',
            'version': 65536,
            'size': 1536,
        })
        text = notifications.render_template('{username}: {title_name} {content_type} v{version} {size} {nope}', values)
        self.assertEqual(text, 'player1: Example Title Update v65536 1.50 KB {nope}')

    def test_missing_values_use_fallbacks(self):
        values = notifications.build_template_values({'title_id': '0100000000010000'})
        self.assertEqual(values['username'], 'anonymous')
        self.assertEqual(values['title_name'], '0100000000010000')
        self.assertEqual(values['size'], '')

    def test_render_truncates_to_telegram_limit(self):
        text = notifications.render_template('x' * 5000, {})
        self.assertEqual(len(text), notifications.TELEGRAM_MAX_MESSAGE_LENGTH)

    def test_format_size(self):
        self.assertEqual(notifications.format_size(512), '512 B')
        self.assertEqual(notifications.format_size(1610612736), '1.50 GB')
        self.assertEqual(notifications.format_size(None), '')


class TelegramFilterTests(unittest.TestCase):
    def test_should_notify_respects_content_types_and_configuration(self):
        base = [{'app_type': 'BASE'}]
        update = [{'app_type': 'UPDATE'}]
        self.assertTrue(notifications.should_notify(CONFIGURED, base))
        self.assertFalse(notifications.should_notify(CONFIGURED, update))
        self.assertFalse(notifications.should_notify(CONFIGURED, []))
        self.assertFalse(notifications.should_notify(dict(CONFIGURED, enabled=False), base))
        self.assertFalse(notifications.should_notify(dict(CONFIGURED, chat_id=''), base))

    def test_select_primary_app_prefers_wanted_types(self):
        apps = [
            {'app_type': 'DLC', 'app_id': 'D'},
            {'app_type': 'UPDATE', 'app_id': 'U'},
            {'app_type': 'BASE', 'app_id': 'B'},
        ]
        self.assertEqual(notifications.select_primary_app(apps)['app_id'], 'B')
        self.assertEqual(notifications.select_primary_app(apps, ['dlc', 'update'])['app_id'], 'U')
        self.assertIsNone(notifications.select_primary_app(apps, []))


class TelegramSendTests(unittest.TestCase):
    def test_success(self):
        response = Mock(status_code=200)
        response.json.return_value = {'ok': True}
        with patch.object(notifications.requests, 'post', return_value=response) as post:
            ok, error = notifications.send_telegram_message(BOT_TOKEN, '42', 'hello')
        self.assertTrue(ok)
        self.assertIsNone(error)
        url = post.call_args.args[0]
        self.assertEqual(url, f'https://api.telegram.org/bot{BOT_TOKEN}/sendMessage')
        self.assertEqual(post.call_args.kwargs['json']['chat_id'], '42')
        self.assertEqual(post.call_args.kwargs['json']['text'], 'hello')

    def test_api_error_is_reported(self):
        response = Mock(status_code=400)
        response.json.return_value = {'ok': False, 'description': 'Bad Request: chat not found'}
        with patch.object(notifications.requests, 'post', return_value=response):
            ok, error = notifications.send_telegram_message(BOT_TOKEN, '42', 'hello')
        self.assertFalse(ok)
        self.assertIn('chat not found', error)

    def test_network_error_redacts_token(self):
        exc = requests.ConnectionError(f'Failed for url /bot{BOT_TOKEN}/sendMessage')
        with patch.object(notifications.requests, 'post', side_effect=exc):
            ok, error = notifications.send_telegram_message(BOT_TOKEN, '42', 'hello')
        self.assertFalse(ok)
        self.assertNotIn(BOT_TOKEN, error)
        self.assertIn('<redacted>', error)

    def test_missing_credentials_skip_request(self):
        with patch.object(notifications.requests, 'post') as post:
            self.assertFalse(notifications.send_telegram_message('', '42', 'hello')[0])
            self.assertFalse(notifications.send_telegram_message(BOT_TOKEN, '', 'hello')[0])
        post.assert_not_called()


class TelegramAppIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app import app as app_module
        cls.module = app_module

    def _patch_file_rows(self, rows):
        query = Mock()
        query.return_value.select_from.return_value.outerjoin.return_value.outerjoin.return_value \
            .filter.return_value.all.return_value = rows
        return patch.object(self.module.db.session, 'query', query)

    def _notify(self, **overrides):
        kwargs = dict(
            user='player1', remote_addr='192.0.2.10', user_agent='Tinfoil',
            title_id='0100000000010000', file_id=7,
            filename='Example Title DLC.nsp', resp_status_code=206,
        )
        kwargs.update(overrides)
        self.module._maybe_notify_download_started(**kwargs)

    def test_dispatches_for_selected_type_and_builds_event(self):
        module = self.module
        rows = [SimpleNamespace(app_type='DLC', app_id='0100000000011001', app_version='0', size=2048)]
        app_settings = {'notifications': {'telegram': dict(CONFIGURED)}}

        @contextmanager
        def _fake_session():
            yield True

        def _fake_info(title_id):
            return {'name': 'Example DLC' if title_id.endswith('1001') else 'Example Title'}

        with patch.object(module, 'app_settings', app_settings), self._patch_file_rows(rows), \
                patch.object(module.notifications, 'dispatch_download_notification') as dispatch:
            with module.app.app_context():
                self._notify()
        dispatch.assert_called_once()
        config, builder = dispatch.call_args.args
        self.assertEqual(config['chat_id'], CONFIGURED['chat_id'])
        with patch.object(module.titles, 'titledb_session', _fake_session), \
                patch.object(module.titles, 'get_game_info', side_effect=_fake_info):
            event = builder()
        self.assertEqual(event['content_type'], 'dlc')
        self.assertEqual(event['title_name'], 'Example Title')
        self.assertEqual(event['dlc_name'], 'Example DLC')
        self.assertEqual(event['size'], 2048)
        self.assertEqual(event['username'], 'player1')

        # Unknown DLC IDs resolve to the base title name; do not repeat it.
        with patch.object(module.titles, 'titledb_session', _fake_session), \
                patch.object(module.titles, 'get_game_info', return_value={'name': 'Example Title'}):
            event = builder()
        self.assertEqual(event['title_name'], 'Example Title')
        self.assertIsNone(event['dlc_name'])

    def test_skips_unselected_types_disabled_config_and_errors(self):
        module = self.module
        update_rows = [SimpleNamespace(app_type='UPDATE', app_id='0100000000010800', app_version='65536', size=1)]
        base_rows = [SimpleNamespace(app_type='BASE', app_id='0100000000010000', app_version='0', size=1)]
        cases = [
            ('unselected type', CONFIGURED, update_rows, {}),
            ('disabled', dict(CONFIGURED, enabled=False), base_rows, {}),
            ('http error', CONFIGURED, base_rows, {'resp_status_code': 404}),
            ('unidentified', CONFIGURED, [SimpleNamespace(app_type=None, app_id=None, app_version=None, size=1)], {}),
        ]
        for label, config, rows, overrides in cases:
            with self.subTest(label), \
                    patch.object(module, 'app_settings', {'notifications': {'telegram': dict(config)}}), \
                    self._patch_file_rows(rows), \
                    patch.object(module.notifications, 'dispatch_download_notification') as dispatch:
                with module.app.app_context():
                    self._notify(**overrides)
                dispatch.assert_not_called()


class TelegramApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app import app as app_module
        cls.module = app_module

    def test_get_settings_masks_bot_token(self):
        module = self.module
        fake_settings = {'notifications': {'telegram': dict(CONFIGURED)}, 'shop': {}}
        with module.app.test_request_context('/api/settings'), \
                patch.object(module, 'reload_conf'), \
                patch.object(module, 'app_settings', fake_settings), \
                patch.object(module.metadata_sources, 'get_metadata_source_status', return_value={}):
            response = module.get_settings_api.__wrapped__()
        telegram = response.get_json()['notifications']['telegram']
        self.assertEqual(telegram['bot_token'], '')
        self.assertTrue(telegram['bot_token_set'])
        self.assertNotIn(BOT_TOKEN, response.get_data(as_text=True))

    def test_save_validates_payload_without_saving(self):
        module = self.module
        invalid_payloads = [
            {'bot_token': 'not-a-token'},
            {'chat_id': 'abc def'},
            {'message_template': '   '},
            {'content_types': ['base', 'other']},
            {'content_types': 'base'},
        ]
        for payload in invalid_payloads:
            with self.subTest(payload=payload), module.app.test_request_context(
                '/api/settings/notifications/telegram', method='POST', json=payload
            ), patch.object(module, 'set_telegram_notification_settings') as save:
                response, status = module.set_telegram_notification_settings_api.__wrapped__()
                self.assertEqual(status, 400)
                self.assertFalse(response.get_json()['success'])
                save.assert_not_called()

    def test_save_passes_updates(self):
        module = self.module
        payload = {
            'enabled': True,
            'bot_token': BOT_TOKEN,
            'chat_id': '-1001234567890',
            'message_template': '{username}',
            'content_types': ['dlc'],
        }
        with module.app.test_request_context('/api/settings/notifications/telegram', method='POST', json=payload), \
                patch.object(module, 'set_telegram_notification_settings') as save, \
                patch.object(module, 'reload_conf'), \
                patch.object(module, 'app_settings', {'notifications': {'telegram': dict(CONFIGURED)}}):
            response = module.set_telegram_notification_settings_api.__wrapped__()
        self.assertTrue(response.get_json()['success'])
        save.assert_called_once_with(payload)

    def test_test_endpoint_uses_saved_token_when_blank(self):
        module = self.module
        with module.app.test_request_context(
            '/api/settings/notifications/telegram/test', method='POST',
            json={'bot_token': '', 'chat_id': '', 'message_template': 'Hi {username}'},
        ), patch.object(module, 'app_settings', {'notifications': {'telegram': dict(CONFIGURED)}}), \
                patch.object(module, '_get_request_user', return_value='admin'), \
                patch.object(module.notifications, 'send_telegram_message', return_value=(True, None)) as send:
            response = module.test_telegram_notification_api.__wrapped__()
        self.assertTrue(response.get_json()['success'])
        send.assert_called_once_with(BOT_TOKEN, CONFIGURED['chat_id'], 'Hi admin')

    def test_non_admin_cannot_save(self):
        module = self.module
        user = Mock(is_authenticated=True)
        user.has_access.return_value = False
        with module.app.test_request_context('/api/settings/notifications/telegram', method='POST', json={'enabled': True}), \
                patch('app.auth.admin_account_created', return_value=True), \
                patch('app.auth.current_user', user), \
                patch.object(module, 'set_telegram_notification_settings') as save:
            _, status = module.set_telegram_notification_settings_api()
            self.assertEqual(status, 403)
            save.assert_not_called()


if __name__ == '__main__':
    unittest.main()
