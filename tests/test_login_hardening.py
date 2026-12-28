import base64
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from werkzeug.security import generate_password_hash


_IMPORT_ERROR = None
flask_app = None
appmod = None
authmod = None
User = None
try:
    from app import app as appmod
    from app import auth as authmod
    from app.app import app as flask_app
    from app.db import User
except ModuleNotFoundError as exc:
    _IMPORT_ERROR = exc


PASSWORD = 'example-password'
# Documentation ranges (203.0.113.0/24 etc.) count as private in ipaddress,
# so use a globally routable address for the "public client" fixture.
PUBLIC_IP = '8.8.8.8'


def _basic_header(username, password):
    token = base64.b64encode(f'{username}:{password}'.encode()).decode()
    return {'Authorization': f'Basic {token}'}


def _make_user(username='example-user', *, admin=False, shop=True, backup=True, frozen=False, frozen_message=None):
    return User(
        id=7,
        user=username,
        password=generate_password_hash(PASSWORD, method='pbkdf2:sha256:1000'),
        admin_access=admin,
        shop_access=shop,
        backup_access=backup,
        cheat_access=True,
        frozen=frozen,
        frozen_message=frozen_message,
    )


class _UserQueryStub:
    def __init__(self, users):
        self._users = {u.user: u for u in users}

    def filter_by(self, **kwargs):
        user = self._users.get(kwargs.get('user'))
        return SimpleNamespace(first=lambda: user)


def _user_model(*users):
    return SimpleNamespace(query=_UserQueryStub(users))


class _AnonymousUser:
    is_authenticated = False


class LoginHardeningTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if _IMPORT_ERROR is not None:
            raise unittest.SkipTest(f'Missing dependency for login hardening tests: {_IMPORT_ERROR}')

    def setUp(self):
        self._clear_auth_state()
        self.addCleanup(self._clear_auth_state)
        self.enterContext(patch('app.auth.load_settings', return_value={}))
        self.enterContext(patch('app.auth._log_login_event'))

    @staticmethod
    def _clear_auth_state():
        authmod._auth_failed_attempts.clear()
        authmod._auth_ip_lockouts.clear()
        authmod._auth_failure_burst.clear()
        authmod._invalidate_admin_exists_cache()

    def use_users(self, *users):
        self.enterContext(patch('app.auth.User', _user_model(*users)))

    def request_context(self, path='/', headers=None, **kwargs):
        kwargs.setdefault('environ_base', {'REMOTE_ADDR': PUBLIC_IP})
        return flask_app.test_request_context(path, headers=headers or {}, **kwargs)


class CredentialFailureTests(LoginHardeningTestCase):
    def shop_login(self, headers):
        with self.request_context(headers=headers):
            return authmod.basic_auth(appmod.request)

    def web_login(self, **form):
        with self.request_context('/login', method='POST', data=form):
            return authmod.login().status_code

    def test_shop_answers_unknown_user_and_wrong_password_alike(self):
        self.use_users(_make_user())
        expected = (False, 'Invalid username or password.', False)
        self.assertEqual(self.shop_login(_basic_header('missing-user', PASSWORD)), expected)
        self.assertEqual(self.shop_login(_basic_header('example-user', 'wrong-password')), expected)

    def test_unknown_user_costs_one_password_check(self):
        self.use_users(_make_user())
        with patch('app.auth.check_password_hash', return_value=False) as check:
            self.shop_login(_basic_header('missing-user', PASSWORD))
            self.assertEqual(check.call_count, 1)
            self.web_login(user='missing-user', password=PASSWORD)
            self.assertEqual(check.call_count, 2)

    def test_missing_password_does_not_crash_for_known_users(self):
        self.use_users(_make_user())
        digest = {'Authorization': 'Digest username="example-user", realm="example"'}
        self.assertEqual(self.shop_login(digest), (False, 'Invalid username or password.', False))
        self.assertEqual(self.web_login(user='example-user'), 302)


class SaveSyncAuthTests(LoginHardeningTestCase):
    def resolve(self, username, password):
        with self.request_context('/api/saves/list', headers=_basic_header(username, password)):
            with patch('app.app.current_user', _AnonymousUser()):
                return appmod._resolve_save_sync_user()

    def test_save_sync_events_are_distinct_from_shop_events(self):
        self.use_users(_make_user())
        with patch('app.auth._log_login_event') as log:
            self.resolve('example-user', 'wrong-password')
            self.resolve('example-user', PASSWORD)
            with self.request_context(headers=_basic_header('example-user', PASSWORD)):
                authmod.basic_auth(appmod.request)
        self.assertEqual([event.args[0] for event in log.call_args_list], [
            'save_sync_auth_failed_bad_password', 'save_sync_auth_success', 'shop_auth_success',
        ])

    def test_backup_denial_is_not_logged_as_success(self):
        self.use_users(_make_user(backup=False))
        with patch('app.auth._log_login_event') as log:
            self.assertEqual(self.resolve('example-user', PASSWORD)[2], 403)
        log.assert_called_once_with('save_sync_auth_denied_no_backup', username='example-user',
                                    ok=False, status_code=403, window_s=60)

    def test_wrong_password_and_unknown_user_get_identical_401(self):
        self.use_users(_make_user(frozen=True, frozen_message='Frozen notice'))
        wrong = self.resolve('example-user', 'wrong-password')
        unknown = self.resolve('missing-user', 'wrong-password')
        self.assertEqual(wrong, (None, 'Invalid username or password.', 401))
        self.assertEqual(unknown, wrong)

    def test_no_backup_access_is_only_reported_after_password_verifies(self):
        self.use_users(_make_user(backup=False))
        self.assertEqual(self.resolve('example-user', 'wrong-password')[2], 401)
        user, error, status = self.resolve('example-user', PASSWORD)
        self.assertIsNone(user)
        self.assertEqual(status, 403)
        self.assertEqual(error, 'Backup access is required for save sync.')

    def test_frozen_state_is_only_reported_after_password_verifies(self):
        self.use_users(_make_user(frozen=True, frozen_message='Frozen notice'))
        self.assertEqual(self.resolve('example-user', PASSWORD), (None, 'Frozen notice', 403))

    def test_failures_count_towards_ip_lockout_and_block_later_attempts(self):
        self.use_users(_make_user())
        for attempt in range(5):
            self.resolve('example-user', f'wrong-password-{attempt}')
        self.assertIn(PUBLIC_IP, authmod._auth_ip_lockouts)

        user, error, status = self.resolve('example-user', PASSWORD)
        self.assertIsNone(user)
        self.assertIn('Too many failed attempts', error)
        self.assertEqual(status, 401)

    def test_valid_credentials_with_access_succeed(self):
        stored = _make_user()
        self.use_users(stored)
        self.assertEqual(self.resolve('example-user', PASSWORD), (stored, None, None))


class FrozenDisclosureTests(LoginHardeningTestCase):
    def setUp(self):
        super().setUp()
        frozen_user = _make_user(frozen=True, frozen_message='Frozen notice')
        self.use_users(frozen_user)
        self.enterContext(patch('app.app.User', _user_model(frozen_user)))
        self.enterContext(patch('app.app.current_user', _AnonymousUser()))
        self.enterContext(patch('app.app._maybe_sync_request_settings'))

    def call_shop(self, password, public):
        endpoint = appmod.tinfoil_access(lambda: appmod.jsonify(served=True))
        headers = {**_basic_header('example-user', password), 'User-Agent': 'Tinfoil/1.0'}
        shop = {'public': public, 'encrypt': False}
        with patch('app.app.app_settings', {'shop': shop}), self.request_context(headers=headers):
            return endpoint().get_json()

    def test_frozen_check_reuses_verified_and_rejected_basic_auth_results(self):
        for frozen, password, expected in [
            (True, PASSWORD, True),
            (False, PASSWORD, False),
            (True, 'wrong-password', False),
        ]:
            user = _make_user(frozen=frozen)
            with (
                self.subTest(frozen=frozen, expected=expected),
                self.request_context(headers=_basic_header(user.user, password)),
                patch('app.auth.User', _user_model(user)),
                patch('app.app.User') as model,
            ):
                authmod.basic_auth(appmod.request)
                self.assertIs(appmod._get_frozen_request_user(), user if expected else None)
                model.query.filter_by.assert_not_called()

    def test_wrong_password_does_not_reveal_frozen_state(self):
        self.assertEqual(self.call_shop('wrong-password', public=False), {'error': 'Invalid username or password.'})
        self.assertEqual(self.call_shop('wrong-password', public=True), {'served': True})

    def test_correct_password_shows_frozen_notice(self):
        for public in (False, True):
            self.assertEqual(self.call_shop(PASSWORD, public)['error'], 'Frozen notice')

    def test_web_index_checks_password_before_showing_frozen_notice(self):
        with patch('app.app.app_settings', {'shop': {'public': False}}), \
                patch('app.app.access_shop_auth', return_value='login'), \
                patch('app.app.render_template', return_value='frozen'):
            for password, expected in (('wrong-password', 'login'), (PASSWORD, 'frozen')):
                with self.request_context(headers=_basic_header('example-user', password)):
                    self.assertEqual(appmod.index(), expected)


class FrozenAccessTests(LoginHardeningTestCase):
    def test_only_unfrozen_admin_has_access(self):
        for frozen in (False, True):
            user = _make_user(admin=True, frozen=frozen)
            for access in ('admin', 'shop', 'backup', 'cheats'):
                self.assertIs(user.has_access(access), not frozen, access)
            self.assertIs(user.is_admin, not frozen)


class SetupAndSignupTests(LoginHardeningTestCase):
    def test_admin_check_fails_closed_on_database_error(self):
        with patch('app.auth.User') as user, self.assertLogs('main', 'ERROR'):
            user.query.filter_by.side_effect = RuntimeError('database unavailable')
            self.assertTrue(authmod.admin_account_created())

    def test_duplicate_signup_returns_conflict(self):
        self.use_users(_make_user())
        payload = {'user': 'example-user', 'password': PASSWORD, 'admin_access': True}
        with self.request_context('/api/user/signup', method='POST', json=payload):
            response, status = authmod.signup_post.__wrapped__()
        self.assertEqual(status, 409)
        self.assertFalse(response.get_json()['success'])


if __name__ == '__main__':
    unittest.main()
