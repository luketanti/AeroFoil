import os
import unittest
from unittest.mock import patch

from flask import Flask
from sqlalchemy.exc import OperationalError

from app import app as routes
from app import healthcheck


class ProbeTests(unittest.TestCase):
    def test_public_probes_skip_user_settings_and_activity(self):
        client = routes.app.test_client()
        with (
            patch.object(routes, 'load_settings') as settings,
            patch.object(routes, '_touch_client') as touch,
            patch.object(routes, '_is_shop_client_request') as shop,
            patch.object(routes.db.session, 'query') as query,
        ):
            live = client.get('/healthz')
            self.assertEqual(live.status_code, 200)
            self.assertEqual(live.get_json(), {'status': 'ok'})
            query.assert_not_called()
            ready = client.get('/readyz')
            self.assertEqual(ready.status_code, 200)
            self.assertEqual(ready.get_json(), {'status': 'ready'})
            query.return_value.first.assert_called_once()
            for response in (live, ready):
                self.assertEqual(response.headers['Cache-Control'], 'no-store')
            touch.assert_not_called()
            settings.assert_not_called()
            shop.assert_not_called()

    def test_db_failure_is_private_and_does_not_break_liveness(self):
        error = OperationalError('fixture statement', {}, Exception('private fixture path'))
        with patch.object(routes.db.session, 'query', side_effect=error):
            client = routes.app.test_client()
            failed = client.get('/readyz')
            self.assertEqual(failed.status_code, 503)
            self.assertEqual(failed.get_json(), {'status': 'not_ready'})
            self.assertEqual(failed.headers['Cache-Control'], 'no-store')
            self.assertEqual(client.get('/healthz').status_code, 200)

    def test_missing_table_then_empty_library(self):
        app = Flask(__name__)
        app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite://'
        routes.db.init_app(app)
        app.add_url_rule('/readyz', view_func=routes.readyz)
        client = app.test_client()
        self.assertEqual(client.get('/readyz').status_code, 503)
        with app.app_context():
            routes.db.create_all()
        self.assertEqual(client.get('/readyz').status_code, 200)


class ContainerHealthTests(unittest.TestCase):
    def test_bind_defaults_and_legacy_settings(self):
        cases = [
            ({}, ('0.0.0.0', 8465)),
            ({'OWNFOIL_HOST': '127.0.0.1', 'OWNFOIL_PORT': '8123'}, ('127.0.0.1', 8123)),
            ({'AEROFOIL_PORT': 'invalid', 'OWNFOIL_PORT': '8123'}, ('0.0.0.0', 8123)),
            ({'AEROFOIL_PORT': '8466', 'OWNFOIL_PORT': '8123'}, ('0.0.0.0', 8466)),
            ({'AEROFOIL_PORT': '70000'}, ('0.0.0.0', 65535)),
        ]
        for env, expected in cases:
            with self.subTest(env=env), patch.dict(os.environ, env, clear=True):
                self.assertEqual(healthcheck.server_address(), expected)

    @patch.object(healthcheck.http.client, 'HTTPConnection')
    def test_probe_uses_loopback_for_wildcards_and_configured_port(self, connect):
        response = connect.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"status":"ready"}'
        for bind, expected in [('0.0.0.0', '127.0.0.1'), ('::', '::1'), ('127.0.0.2', '127.0.0.2')]:
            with self.subTest(bind=bind), patch.dict(os.environ, AEROFOIL_HOST=bind, AEROFOIL_PORT='8765'):
                self.assertTrue(healthcheck.check_ready())
                connect.assert_called_with(expected, 8765, timeout=3)
                connect.return_value.request.assert_called_with('GET', '/readyz')
                connect.return_value.close.assert_called()

    @patch.object(healthcheck.http.client, 'HTTPConnection')
    def test_probe_rejects_redirects_errors_wrong_service_and_timeout(self, connect):
        response = connect.return_value.getresponse.return_value
        for status, body in [(302, b''), (503, b''), (200, b'<html>'), (200, b'{"status":"ok"}')]:
            response.status = status
            response.read.return_value = body
            self.assertFalse(healthcheck.check_ready())
        connect.return_value.request.side_effect = TimeoutError()
        self.assertFalse(healthcheck.check_ready())
