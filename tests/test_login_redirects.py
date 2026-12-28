import unittest
from types import SimpleNamespace
from unittest.mock import patch

from flask import Flask

from app import auth


class LoginRedirectTests(unittest.TestCase):
    def setUp(self):
        app = Flask(__name__)
        app.testing = True
        app.register_blueprint(auth.auth_blueprint)
        self.client = app.test_client()

    def assert_login_redirects(self, **request_options):
        for target, expected in [
            (None, '/'),
            ('', '/'),
            ('/profile', '/profile'),
            ('/library?q=Example%20Title#files', '/library?q=Example%20Title#files'),
            ('https://example.invalid/', '/'),
            ('//example.invalid/', '/'),
            ('///example.invalid/', '/'),
            ('/\\example.invalid/', '/'),
            ('/\t/example.invalid/', '/'),
            ('/%2Fexample.invalid/', '/'),
            ('/%5Cexample.invalid/', '/'),
            ('profile', '/'),
        ]:
            with self.subTest(target=target):
                params = {} if target is None else {'next': target}
                if request_options:
                    response = self.client.post('/login', data={**request_options, **params})
                else:
                    response = self.client.get('/login', query_string=params)
                self.assertEqual(response.status_code, 302)
                self.assertEqual(response.location, expected)

    def test_authenticated_get(self):
        with patch.object(auth, 'current_user', SimpleNamespace(is_authenticated=True)):
            self.assert_login_redirects()

    def test_successful_post(self):
        user = SimpleNamespace(password='fixture-hash', frozen=False)
        with (
            patch.object(auth, 'User') as users,
            patch.object(auth, 'load_settings', return_value={}),
            patch.object(auth, '_is_ip_blocked', return_value=(False, None, 0)),
            patch.object(auth, '_clear_auth_failures'),
            patch.object(auth, '_log_login_event'),
            patch.object(auth, 'check_password_hash', return_value=True),
            patch.object(auth, 'login_user') as login_user,
        ):
            users.query.filter_by.return_value.first.return_value = user
            self.assert_login_redirects(user='example', password='fixture-password')
            login_user.assert_called_with(user, remember=False)
