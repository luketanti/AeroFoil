import os
import unittest
from unittest.mock import patch

from app.settings import get_security_env_overrides, verify_settings


PROXY_ENV_KEYS = (
    'AEROFOIL_TRUST_PROXY_HEADERS',
    'OWNFOIL_TRUST_PROXY_HEADERS',
    'AEROFOIL_TRUSTED_PROXIES',
    'OWNFOIL_TRUSTED_PROXIES',
)


def _env_without_proxy_overrides(**extra):
    env = {key: value for key, value in os.environ.items() if key not in PROXY_ENV_KEYS}
    env.update(extra)
    return env


class TrustedProxyValidationTests(unittest.TestCase):
    def test_accepts_ipv4_ipv6_and_cidr_entries(self):
        success, errors = verify_settings('security', {
            'trusted_proxies': ['172.16.0.0/12', '192.0.2.10', '2001:db8::/32', '::1'],
        })
        self.assertTrue(success)
        self.assertEqual(errors, [])

    def test_accepts_empty_list(self):
        success, errors = verify_settings('security', {'trusted_proxies': []})
        self.assertTrue(success)
        self.assertEqual(errors, [])

    def test_rejects_invalid_entry(self):
        success, errors = verify_settings('security', {'trusted_proxies': ['192.0.2.10', 'not-an-ip']})
        self.assertFalse(success)
        self.assertEqual(errors[0]['path'], 'security/trusted_proxies')
        self.assertIn('not-an-ip', errors[0]['error'])

    def test_rejects_trust_everything_ranges(self):
        for entry in ('0.0.0.0/0', '::/0'):
            with self.subTest(entry=entry):
                success, errors = verify_settings('security', {'trusted_proxies': [entry]})
                self.assertFalse(success)
                self.assertEqual(errors[0]['path'], 'security/trusted_proxies')

    def test_ignores_payload_without_trusted_proxies(self):
        success, errors = verify_settings('security', {'auth_ip_lockout_enabled': True})
        self.assertTrue(success)
        self.assertEqual(errors, [])


class SecurityEnvOverridesTests(unittest.TestCase):
    def test_reports_no_overrides_when_env_is_unset(self):
        with patch.dict(os.environ, _env_without_proxy_overrides(), clear=True):
            self.assertEqual(
                get_security_env_overrides(),
                {'trust_proxy_headers': False, 'trusted_proxies': False},
            )

    def test_reports_aerofoil_overrides(self):
        env = _env_without_proxy_overrides(
            AEROFOIL_TRUST_PROXY_HEADERS='true',
            AEROFOIL_TRUSTED_PROXIES='172.16.0.0/12',
        )
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(
                get_security_env_overrides(),
                {'trust_proxy_headers': True, 'trusted_proxies': True},
            )

    def test_reports_legacy_overrides(self):
        env = _env_without_proxy_overrides(
            OWNFOIL_TRUST_PROXY_HEADERS='0',
            OWNFOIL_TRUSTED_PROXIES='',
        )
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(
                get_security_env_overrides(),
                {'trust_proxy_headers': True, 'trusted_proxies': True},
            )

    def test_unparsable_bool_is_not_an_override(self):
        env = _env_without_proxy_overrides(AEROFOIL_TRUST_PROXY_HEADERS='maybe')
        with patch.dict(os.environ, env, clear=True):
            self.assertFalse(get_security_env_overrides()['trust_proxy_headers'])


class ShopSettingsProxyApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app import app as app_module
        cls.app_module = app_module

    def _post_shop_settings(self, payload, env_overrides=None):
        module = self.app_module
        overrides = env_overrides or {'trust_proxy_headers': False, 'trusted_proxies': False}
        with module.app.test_request_context('/api/settings/shop', method='POST', json=payload), \
                patch.object(module, 'load_settings', return_value={'shop': {}}), \
                patch.object(module, 'get_security_env_overrides', return_value=overrides), \
                patch.object(module, 'set_shop_settings') as save_shop, \
                patch.object(module, 'set_security_settings') as save_security, \
                patch.object(module.discovery, 'reconcile'), \
                patch.object(module, 'reload_conf'), \
                patch.object(module, '_invalidate_shop_root_cache'):
            result = module.set_shop_settings_api.__wrapped__()
        return result, save_shop, save_security

    def test_saves_proxy_settings_as_security_settings(self):
        response, save_shop, save_security = self._post_shop_settings({
            'host': '',
            'trust_proxy_headers': True,
            'trusted_proxies': ['172.16.0.0/12'],
        })
        self.assertTrue(response.get_json()['success'])
        save_security.assert_not_called()
        self.assertEqual(save_shop.call_args.kwargs['security_data'], {
            'trust_proxy_headers': True,
            'trusted_proxies': ['172.16.0.0/12'],
        })
        shop_payload = save_shop.call_args.args[0]
        self.assertNotIn('trusted_proxies', shop_payload)
        self.assertNotIn('trust_proxy_headers', shop_payload)

    def test_rejects_invalid_trusted_proxy_without_saving(self):
        (response, status), save_shop, save_security = self._post_shop_settings({
            'host': '',
            'trusted_proxies': ['0.0.0.0/0'],
        })
        self.assertEqual(status, 400)
        body = response.get_json()
        self.assertFalse(body['success'])
        self.assertEqual(body['errors'][0]['path'], 'security/trusted_proxies')
        save_shop.assert_not_called()
        save_security.assert_not_called()

    def test_env_pinned_proxy_values_are_not_saved(self):
        response, save_shop, save_security = self._post_shop_settings(
            {
                'host': '',
                'trust_proxy_headers': False,
                'trusted_proxies': ['not-an-ip'],
                'auth_ip_lockout_enabled': True,
            },
            env_overrides={'trust_proxy_headers': True, 'trusted_proxies': True},
        )
        self.assertTrue(response.get_json()['success'])
        save_security.assert_not_called()
        self.assertEqual(save_shop.call_args.kwargs['security_data'], {'auth_ip_lockout_enabled': True})

    def test_settings_payload_exposes_env_overrides_and_request_diagnostics(self):
        module = self.app_module
        settings = {
            'shop': {},
            'security': {'trust_proxy_headers': True, 'trusted_proxies': ['172.16.0.0/12']},
        }
        overrides = {'trust_proxy_headers': True, 'trusted_proxies': False}
        with module.app.test_request_context(
            '/api/settings',
            environ_base={'REMOTE_ADDR': '172.20.0.10'},
            headers={'X-Forwarded-For': '203.0.113.42'},
        ), patch.object(module, 'app_settings', settings), \
                patch.object(module, 'reload_conf'), \
                patch.object(module, 'get_security_env_overrides', return_value=overrides), \
                patch.object(module.metadata_sources, 'get_metadata_source_status', return_value={}):
            body = module.get_settings_api.__wrapped__().get_json()
        self.assertEqual(body['security']['env_overrides'], overrides)
        self.assertEqual(body['security']['request_diagnostics'], {
            'peer_addr': '172.20.0.10',
            'x_forwarded_for': '203.0.113.42',
            'effective_client_ip': '203.0.113.42',
        })
        self.assertNotIn('env_overrides', settings['security'])


if __name__ == '__main__':
    unittest.main()
