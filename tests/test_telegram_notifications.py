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


class TelegramSettingsTemplateTests(unittest.TestCase):
    def test_group_test_buttons_and_status_are_outside_details(self):
        import re
        from pathlib import Path
        from jinja2 import Template

        source = (Path(__file__).resolve().parents[1] / 'app/templates/settings.html').read_text(encoding='utf-8')
        section = source.split('<!-- Notifications Section -->', 1)[1].split('id="telegramStatus"', 1)[0]
        html = Template(section).render()
        visible = re.sub(r'<details\b.*?</details>', '', html, flags=re.DOTALL)
        for group in ('library', 'availability', 'downloads'):
            self.assertEqual(visible.count(f"testTelegramNotification('{group}')"), 1)
            self.assertIn(f'id="telegram-{group}-status"', visible)
            self.assertNotIn(f'id="telegram-{group}-template"', visible)


class TelegramLibraryAdditionTests(unittest.TestCase):
    def test_independent_selections_and_duplicate_files(self):
        from flask import Flask
        from app import library
        from app.db import Apps, Files, Libraries, Titles, db

        title_id = '0100000000001000'
        update_id = '0100000000001800'
        dlc_id = '0100000000002001'
        contents = [
            dict(title_id=title_id, app_id=title_id, type='BASE', version=0),
            dict(title_id=title_id, app_id=update_id, type='UPDATE', version=10),
            dict(title_id=title_id, app_id=dlc_id, type='DLC', version=0),
        ]
        for enabled, selected, expected in [
            (True, ['base'], ['Game: Example Title']),
            (True, ['update'], ['Update: Example Title v10']),
            (True, ['dlc'], ['DLC: Example Title - Example DLC v0']),
            (True, [], []),
            (False, ['base', 'update', 'dlc'], []),
        ]:
            app = Flask(__name__)
            app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite://'
            db.init_app(app)
            config = dict(CONFIGURED, downloads_enabled=False, availability_enabled=False,
                          library_enabled=enabled, library_types=selected)
            with (
                self.subTest(selected=selected),
                app.app_context(),
                patch.object(library, 'load_settings', return_value={'notifications': {'telegram': config}}),
                patch.object(library.titles_lib, 'keys_loaded', return_value=False),
                patch.object(library.titles_lib, 'identify_file', return_value=('cnmt', True, contents, None)),
                patch.object(library.titles_lib, 'get_game_info', side_effect=lambda key: {
                    'name': 'Example DLC' if key == dlc_id else 'Example Title',
                }),
                patch.object(library.os.path, 'exists', return_value=True),
                patch.object(notifications, 'dispatch_library_summary') as dispatch,
            ):
                db.create_all()
                lib = Libraries(path='fixture-root')
                title = Titles(title_id=title_id)
                db.session.add_all([lib, title, Apps(
                    title=title, app_id=update_id, app_version='10', app_type='UPDATE', owned=False,
                )])
                db.session.flush()
                for filename in ['Example.nsp', 'Copy.nsp']:
                    db.session.add(Files(library_id=lib.id, filepath=filename, filename=filename))
                db.session.commit()
                library.identify_library_files(lib.id)
                self.assertEqual(Apps.query.filter_by(owned=True).count(), 3)
                if expected:
                    dispatch.assert_called_once_with(config, 'library', expected, image_url=None)
                else:
                    dispatch.assert_not_called()


class TelegramAvailabilityTests(unittest.TestCase):
    def test_scan_groups_new_versions_and_skips_repeats(self):
        from flask import Flask
        from app import library

        app = Flask(__name__)
        app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite://'
        db = library.db
        db.init_app(app)
        title_id = '0100000000001000'
        update_id = '0100000000001800'
        dlc_id = '0100000000002001'
        config = dict(CONFIGURED, downloads_enabled=False, library_enabled=False,
                      availability_types=['update', 'dlc', 'dlc_update'])
        with (
            app.app_context(),
            patch.object(library, 'load_settings', return_value={'notifications': {'telegram': config}}),
            patch.object(library.titles_lib, 'get_game_info', return_value={'name': 'Example Title'}),
            patch.object(library.titles_lib, 'get_all_existing_versions', return_value=[
                {'version': 2}, {'version': 10}, {'version': 9},
            ]),
            patch.object(library.titles_lib, 'get_all_existing_dlc', return_value=[dlc_id]),
            patch.object(library.titles_lib, 'get_all_app_existing_versions', return_value=[0, 1]) as versions,
            patch.object(notifications, 'dispatch_library_summary') as dispatch,
        ):
            db.create_all()
            title = library.Titles(title_id=title_id)
            db.session.add_all([
                library.Apps(title=title, app_id=title_id, app_version='0', app_type=library.APP_TYPE_BASE, owned=True),
                library.Apps(title=title, app_id=update_id, app_version='5', app_type=library.APP_TYPE_UPD, owned=True),
            ])
            db.session.commit()
            library.add_missing_apps_to_db()
            library.add_missing_apps_to_db()
            dispatch.assert_called_once_with(config, 'availability', [
                'Game update: Example Title v10',
                'New DLC: Example Title - Example Title v1',
            ], image_url=None)
            dispatch.reset_mock()
            versions.return_value = [0, 1, 2]
            library.add_missing_apps_to_db()
            dispatch.assert_called_once_with(config, 'availability', ['DLC update: Example Title - Example Title v2'], image_url=None)
            dispatch.reset_mock()
            config['availability_types'] = ['dlc']
            versions.return_value = [3]
            library.add_missing_apps_to_db()
            dispatch.assert_not_called()
            config.update(availability_enabled=False, availability_types=['dlc_update'])
            versions.return_value = [4]
            library.add_missing_apps_to_db()
            dispatch.assert_not_called()

    def test_group_templates_and_artwork(self):
        from app import library

        config = dict(CONFIGURED, library_image='icon', availability_image='banner',
                      library_message_template='Added {count}\n{items}',
                      availability_message_template='Available {count}\n{items}')
        info = {'iconUrl': 'https://example.com/icon.png', 'bannerUrl': 'https://example.com/banner.png'}
        for group, image, heading in [('library', 'icon', 'Added'), ('availability', 'banner', 'Available')]:
            with (
                self.subTest(group=group),
                patch.object(library.titles_lib, 'get_game_info', return_value=info),
                patch.object(notifications, 'load_image', return_value=(b'photo', 'art.png')) as load,
                patch.object(notifications, 'send_telegram_photo', return_value=(True, None)) as photo,
                patch.object(notifications.threading.Thread, 'start', autospec=True, side_effect=lambda thread: thread.run()),
            ):
                library._send_library_summary(config, group, ['Example Title', 'Example DLC'], '0100000000010000')
                load.assert_called_once_with(url=info[image + 'Url'])
                self.assertEqual(photo.call_args.kwargs['caption'], heading + ' 2\nExample Title\nExample DLC')

    def test_summary_without_usable_artwork_sends_text(self):
        with patch.object(notifications, 'load_image', return_value=None) as load, \
                patch.object(notifications, 'send_telegram_message', return_value=(True, None)) as send:
            for title in ['Example Title', 'x' * 1100]:
                notifications.dispatch_library_summary(
                    CONFIGURED, 'library', [title], image_url='https://example.com/icon.png'
                ).join()
                self.assertEqual(send.call_args.args[2], 'Added to the library\n' + title)
            load.assert_called_once()

    def test_summary_is_bounded(self):
        with patch.object(notifications, 'send_telegram_message', return_value=(True, None)) as send:
            notifications.dispatch_library_summary(CONFIGURED, 'availability', ['Example Title'] * 500).join()
        send.assert_called_once()
        text = send.call_args.args[2]
        self.assertLessEqual(len(text), notifications.TELEGRAM_MAX_MESSAGE_LENGTH)
        self.assertTrue(text.endswith('more'))


class TelegramSettingsNormalizationTests(unittest.TestCase):
    def test_defaults_when_missing(self):
        telegram = settings._normalize_notifications_settings(None)['telegram']
        self.assertFalse(telegram['enabled'])
        self.assertTrue(telegram['downloads_enabled'])
        self.assertEqual(telegram['availability_types'], [])
        self.assertEqual(telegram['library_types'], [])
        self.assertEqual(telegram['bot_token'], '')
        self.assertEqual(telegram['chat_id'], '')
        self.assertEqual(telegram['content_types'], ['base', 'update', 'dlc'])
        self.assertTrue(telegram['message_template'].strip())

    def test_coerces_values_and_filters_unknown_types(self):
        telegram = settings._normalize_notifications_settings({'telegram': {
            'enabled': 'true',
            'bot_token': '  ' + BOT_TOKEN + ' ',
            'downloads_enabled': 'false',
            'chat_id': 42,
            'message_template': '   ',
            'content_types': ['DLC', 'other', 'dlc', 'update'],
        }})['telegram']
        self.assertTrue(telegram['enabled'])
        self.assertEqual(telegram['bot_token'], BOT_TOKEN)
        self.assertEqual(telegram['chat_id'], '42')
        self.assertFalse(telegram['downloads_enabled'])
        self.assertEqual(telegram['content_types'], ['dlc', 'update'])
        # Blank templates fall back to the default.
        self.assertIn('{filename}', telegram['message_template'])

    def test_empty_content_types_list_is_preserved(self):
        telegram = settings._normalize_notifications_settings({'telegram': {'content_types': []}})['telegram']
        self.assertEqual(telegram['content_types'], [])

    def test_image_choice_defaults_to_none_and_is_validated(self):
        normalize = settings._normalize_notifications_settings
        self.assertEqual(normalize({})['telegram']['image'], 'none')
        self.assertEqual(normalize({'telegram': {'image': 'BANNER'}})['telegram']['image'], 'banner')
        self.assertEqual(normalize({'telegram': {'image': 'icon'}})['telegram']['image'], 'icon')
        self.assertEqual(normalize({'telegram': {'image': 'poster'}})['telegram']['image'], 'none')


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

    def test_group_formats_survive_partial_saves(self):
        with self._config():
            settings.set_telegram_notification_settings({'image': 'banner', 'message_template': 'Download {filename}'})
            settings.set_telegram_notification_settings({
                'library_image': 'icon', 'library_message_template': 'Added {items}',
                'availability_image': 'none', 'availability_message_template': 'Found {count}',
            })
            saved = self._telegram()
            self.assertEqual(saved['image'], 'banner')
            self.assertEqual(saved['message_template'], 'Download {filename}')
            self.assertEqual(saved['library_image'], 'icon')
            self.assertEqual(saved['library_message_template'], 'Added {items}')
            self.assertEqual(saved['availability_image'], 'none')
            self.assertEqual(saved['availability_message_template'], 'Found {count}')

    def test_group_switches_preserve_choices_across_reload(self):
        with self._config():
            choices = {
                'library_types': ['base', 'dlc'],
                'availability_types': ['dlc_update'],
                'content_types': ['update'],
            }
            settings.set_telegram_notification_settings(choices)
            switches = ['library_enabled', 'availability_enabled', 'downloads_enabled']
            for key in switches:
                with self.subTest(key=key):
                    settings.set_telegram_notification_settings({key: False})
                    saved = self._telegram()
                    for switch in switches:
                        self.assertEqual(saved[switch], switch != key)
                    settings.set_telegram_notification_settings({key: True})
                    restored = self._telegram()
                    self.assertTrue(restored[key])
                    for name, selected in choices.items():
                        self.assertEqual(saved[name], selected)
                        self.assertEqual(restored[name], selected)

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
            self.assertFalse(notifications.send_telegram_photo(BOT_TOKEN, '', b'img')[0])
        post.assert_not_called()


def _ok_response():
    response = Mock(status_code=200)
    response.json.return_value = {'ok': True}
    return response


def _error_response(description='Bad Request: wrong file'):
    response = Mock(status_code=400)
    response.json.return_value = {'ok': False, 'description': description}
    return response


class TelegramPhotoTests(unittest.TestCase):
    def test_send_photo_uploads_multipart_with_caption(self):
        with patch.object(notifications.requests, 'post', return_value=_ok_response()) as post:
            ok, error = notifications.send_telegram_photo(BOT_TOKEN, '42', b'img-bytes', 'icon.jpg', caption='hi')
        self.assertTrue(ok)
        self.assertIsNone(error)
        self.assertTrue(post.call_args.args[0].endswith('/sendPhoto'))
        self.assertEqual(post.call_args.kwargs['data'], {'chat_id': '42', 'caption': 'hi'})
        self.assertEqual(post.call_args.kwargs['files'], {'photo': ('icon.jpg', b'img-bytes')})

    def test_notification_with_image_sends_single_photo(self):
        with patch.object(notifications.requests, 'post', return_value=_ok_response()) as post:
            ok, _ = notifications.send_telegram_notification(BOT_TOKEN, '42', 'hello', image=(b'img', 'a.jpg'))
        self.assertTrue(ok)
        self.assertEqual(post.call_count, 1)
        self.assertTrue(post.call_args.args[0].endswith('/sendPhoto'))

    def test_notification_falls_back_to_text_when_photo_fails(self):
        with patch.object(notifications.requests, 'post',
                          side_effect=[_error_response(), _ok_response()]) as post:
            ok, _ = notifications.send_telegram_notification(BOT_TOKEN, '42', 'hello', image=(b'img', 'a.jpg'))
        self.assertTrue(ok)
        methods = [call.args[0].rsplit('/', 1)[-1] for call in post.call_args_list]
        self.assertEqual(methods, ['sendPhoto', 'sendMessage'])
        self.assertEqual(post.call_args.kwargs['json']['text'], 'hello')

    def test_long_text_drops_the_photo(self):
        text = 'x' * (notifications.TELEGRAM_MAX_CAPTION_LENGTH + 1)
        with patch.object(notifications.requests, 'post', return_value=_ok_response()) as post:
            ok, _ = notifications.send_telegram_notification(BOT_TOKEN, '42', text, image=(b'img', 'a.jpg'))
        self.assertTrue(ok)
        self.assertEqual(post.call_count, 1)
        self.assertTrue(post.call_args.args[0].endswith('/sendMessage'))
        self.assertEqual(post.call_args.kwargs['json']['text'], text)

    def test_text_at_caption_limit_keeps_the_photo(self):
        text = 'x' * notifications.TELEGRAM_MAX_CAPTION_LENGTH
        with patch.object(notifications.requests, 'post', return_value=_ok_response()) as post:
            notifications.send_telegram_notification(BOT_TOKEN, '42', text, image=(b'img', 'a.jpg'))
        self.assertEqual(post.call_count, 1)
        self.assertTrue(post.call_args.args[0].endswith('/sendPhoto'))

    def test_notification_without_image_sends_text(self):
        with patch.object(notifications.requests, 'post', return_value=_ok_response()) as post:
            notifications.send_telegram_notification(BOT_TOKEN, '42', 'hello', image=None)
        self.assertTrue(post.call_args.args[0].endswith('/sendMessage'))


class TelegramLoadImageTests(unittest.TestCase):
    def setUp(self):
        os.makedirs('.tmp', exist_ok=True)
        self.temp = TemporaryDirectory(dir='.tmp')
        self.addCleanup(self.temp.cleanup)

    def test_reads_local_file(self):
        path = os.path.join(self.temp.name, '0100000000010000.jpg')
        with open(path, 'wb') as handle:
            handle.write(b'jpeg-bytes')
        with patch.object(notifications.requests, 'get') as get:
            self.assertEqual(notifications.load_image(path=path, url='https://example.com/x.jpg'),
                             (b'jpeg-bytes', '0100000000010000.jpg'))
        get.assert_not_called()

    def test_downloads_url_when_no_local_file(self):
        response = Mock(status_code=200)
        response.iter_content.return_value = [b'abc', b'def']
        with patch.object(notifications.requests, 'get', return_value=response) as get:
            image = notifications.load_image(path=os.path.join(self.temp.name, 'missing.jpg'),
                                             url='//example.com/media/icon.jpg?w=200')
        self.assertEqual(image, (b'abcdef', 'icon.jpg'))
        self.assertEqual(get.call_args.args[0], 'https://example.com/media/icon.jpg?w=200')

    def test_rejects_placeholder_unsupported_and_oversized(self):
        with patch.object(notifications.requests, 'get') as get:
            self.assertIsNone(notifications.load_image(url='//placehold.it/400x200'))
            self.assertIsNone(notifications.load_image(url='ftp://example.com/a.jpg'))
            self.assertIsNone(notifications.load_image())
        get.assert_not_called()
        response = Mock(status_code=200)
        response.iter_content.return_value = [b'x' * 8, b'x' * 8]
        with patch.object(notifications.requests, 'get', return_value=response):
            self.assertIsNone(notifications.load_image(url='https://example.com/a.jpg', max_bytes=10))

    def test_download_errors_return_none(self):
        with patch.object(notifications.requests, 'get', side_effect=requests.ConnectionError('down')):
            self.assertIsNone(notifications.load_image(url='https://example.com/a.jpg'))
        with patch.object(notifications.requests, 'get', return_value=Mock(status_code=404)):
            self.assertIsNone(notifications.load_image(url='https://example.com/a.jpg'))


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

    def test_event_includes_image_source_when_enabled(self):
        module = self.module
        rows = [SimpleNamespace(app_type='BASE', app_id='0100000000010000', app_version='0', size=1)]
        config = dict(CONFIGURED, image='banner')

        @contextmanager
        def _fake_session():
            yield True

        with patch.object(module, 'app_settings', {'notifications': {'telegram': config}}), \
                self._patch_file_rows(rows), \
                patch.object(module.notifications, 'dispatch_download_notification') as dispatch:
            with module.app.app_context():
                self._notify()
        builder = dispatch.call_args.args[1]
        info = {'name': 'Example Title', 'bannerUrl': 'https://example.com/banner.jpg'}
        with patch.object(module.titles, 'titledb_session', _fake_session), \
                patch.object(module.titles, 'get_game_info', return_value=info), \
                patch.object(module, 'CACHE_DIR', os.path.join('.tmp', 'missing-cache-dir')):
            event = builder()
        self.assertEqual(event['image'], {'url': 'https://example.com/banner.jpg'})

        # Image disabled: no image lookup at all.
        with patch.object(module, 'app_settings', {'notifications': {'telegram': dict(CONFIGURED, image='none')}}), \
                self._patch_file_rows(rows), \
                patch.object(module.notifications, 'dispatch_download_notification') as dispatch:
            with module.app.app_context():
                self._notify()
        with patch.object(module.titles, 'titledb_session', _fake_session), \
                patch.object(module.titles, 'get_game_info', return_value=info):
            event = dispatch.call_args.args[1]()
        self.assertIsNone(event['image'])

    def test_resolve_image_prefers_cache_then_dlc_then_title_url(self):
        module = self.module
        os.makedirs('.tmp', exist_ok=True)
        temp = TemporaryDirectory(dir='.tmp')
        self.addCleanup(temp.cleanup)
        icons_dir = os.path.join(temp.name, 'icons')
        os.makedirs(icons_dir)
        base_id, dlc_id = '0100000000020000', '0100000000021001'
        infos = {
            base_id: {'iconUrl': 'https://example.com/base.jpg'},
            dlc_id: {'iconUrl': 'https://example.com/dlc.jpg'},
        }
        with patch.object(module, 'CACHE_DIR', temp.name):
            resolve = module._resolve_notification_image
            # No cache: DLC uses its own icon URL, base content the title's.
            self.assertEqual(resolve('icon', base_id, dlc_id, 'dlc', infos), {'url': 'https://example.com/dlc.jpg'})
            self.assertEqual(resolve('icon', base_id, base_id, 'base', infos), {'url': 'https://example.com/base.jpg'})
            # Unknown DLC artwork falls back to the base title.
            self.assertEqual(resolve('icon', base_id, dlc_id, 'dlc', {base_id: infos[base_id]}),
                             {'url': 'https://example.com/base.jpg'})
            # Unknown DLC IDs get a relative shop URL from TitleDB lookups: skip it.
            relative = {base_id: infos[base_id], dlc_id: {'iconUrl': f'/api/shop/icon/{dlc_id}'}}
            self.assertEqual(resolve('icon', base_id, dlc_id, 'dlc', relative),
                             {'url': 'https://example.com/base.jpg'})
            # Placeholder URLs are ignored.
            self.assertIsNone(resolve('icon', base_id, base_id, 'base', {base_id: {'iconUrl': '//placehold.it/1'}}))
            # A cached shop icon wins over the remote URL.
            cached = os.path.join(icons_dir, f'{base_id}.jpg')
            with open(cached, 'wb') as handle:
                handle.write(b'jpeg')
            self.assertEqual(resolve('icon', base_id, base_id, 'base', infos), {'path': cached})

    def test_skips_unselected_types_disabled_config_and_errors(self):
        module = self.module
        update_rows = [SimpleNamespace(app_type='UPDATE', app_id='0100000000010800', app_version='65536', size=1)]
        base_rows = [SimpleNamespace(app_type='BASE', app_id='0100000000010000', app_version='0', size=1)]
        cases = [
            ('unselected type', CONFIGURED, update_rows, {}),
            ('downloads paused', dict(CONFIGURED, downloads_enabled=False), base_rows, {}),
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
        groups = telegram['template_variables_by_group']
        self.assertEqual(groups['downloads'], telegram['template_variables'])
        self.assertIn('filename', groups['downloads'])
        for group in ('library', 'availability'):
            self.assertCountEqual(groups[group], ['items', 'count', 'date', 'time', 'datetime'])

    def test_telegram_flags_preserve_explicit_booleans_and_omissions(self):
        for value in (True, False):
            payload = {'enabled': value, 'clear_bot_token': value}
            updates, errors = self.module._parse_telegram_settings_payload(payload)
            self.assertEqual(errors, [])
            self.assertEqual(updates, payload)
        self.assertEqual(self.module._parse_telegram_settings_payload({}), ({}, []))

    def test_save_validates_payload_without_saving(self):
        module = self.module
        invalid_payloads = [
            {'bot_token': 'not-a-token'},
            {'chat_id': 'abc def'},
            {'message_template': '   '},
            {'content_types': ['base', 'other']},
            {'content_types': 'base'},
            {'availability_types': ['base']},
            {'availability_types': 'update'},
            {'library_types': ['dlc_update']},
            {'library_types': 'base'},
            {'enabled': 'false'},
            {'enabled': 0},
            {'enabled': None},
            {'clear_bot_token': 'false'},
            {'clear_bot_token': 1},
            {'clear_bot_token': None},
            {'downloads_enabled': 'false'},
            {'library_enabled': 'true'},
            {'availability_enabled': 1},
            {'library_message_template': ' '},
            {'availability_message_template': 'x' * 4097},
            {'library_image': 'poster'},
            {'availability_image': 'poster'},
            {'image': 'poster'},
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
            'availability_types': ['update', 'dlc_update'],
            'library_types': ['base', 'dlc'],
            'library_message_template': 'Added {items}',
            'availability_message_template': 'New {count}',
            'library_image': 'banner',
            'availability_image': 'none',
            'downloads_enabled': False,
            'library_enabled': True,
            'availability_enabled': False,
            'image': 'icon',
        }
        with module.app.test_request_context('/api/settings/notifications/telegram', method='POST', json=payload), \
                patch.object(module, 'set_telegram_notification_settings') as save, \
                patch.object(module, 'reload_conf'), \
                patch.object(module, 'app_settings', {'notifications': {'telegram': dict(CONFIGURED)}}):
            response = module.set_telegram_notification_settings_api.__wrapped__()
        self.assertTrue(response.get_json()['success'])
        save.assert_called_once_with(payload)

    def test_summary_preview_uses_selected_group(self):
        module = self.module
        saved = dict(CONFIGURED, image='icon', library_image='banner', library_message_template='Saved {items}')
        for group, expected in [('library', 'Game: Example Title'), ('availability', 'Game update: Example Title v65536')]:
            payload = {'group': group, group + '_message_template': 'Preview {count} {items}', group + '_image': 'none'}
            with (
                module.app.test_request_context('/api/settings/notifications/telegram/test', method='POST', json=payload),
                patch.object(module, 'app_settings', {'notifications': {'telegram': saved}}),
                patch.object(module, '_get_request_user', return_value='admin'),
                patch.object(notifications, 'send_telegram_message', return_value=(True, None)) as send,
                patch.object(notifications, 'load_image') as load,
            ):
                response = module.test_telegram_notification_api.__wrapped__()
                self.assertTrue(response.get_json()['success'])
                send.assert_called_once_with(BOT_TOKEN, CONFIGURED['chat_id'], 'Preview 1 ' + expected)
                load.assert_not_called()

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

    def test_test_endpoint_sends_sample_photo_when_image_selected(self):
        module = self.module
        with module.app.test_request_context(
            '/api/settings/notifications/telegram/test', method='POST',
            json={'message_template': 'Hi {username}', 'image': 'banner'},
        ), patch.object(module, 'app_settings', {'notifications': {'telegram': dict(CONFIGURED)}}), \
                patch.object(module, '_get_request_user', return_value='admin'), \
                patch.object(module.notifications, 'send_telegram_photo',
                             return_value=(False, 'Telegram API error: wrong type')) as send_photo, \
                patch.object(module.notifications, 'send_telegram_message') as send_message:
            response, status = module.test_telegram_notification_api.__wrapped__()
        # Photo errors are reported, not hidden behind a text-only fallback.
        self.assertEqual(status, 400)
        self.assertIn('wrong type', response.get_json()['error'])
        send_message.assert_not_called()
        args = send_photo.call_args
        self.assertEqual(args.args[:2], (BOT_TOKEN, CONFIGURED['chat_id']))
        self.assertEqual(args.args[3], 'banner-400.png')
        self.assertEqual(args.kwargs['caption'], 'Hi admin')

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
