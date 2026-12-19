from pathlib import Path
import re
import unittest

from flask import Flask, render_template


APP = Path(__file__).resolve().parents[1] / 'app'


class FrontendDependencyTests(unittest.TestCase):
    def test_base_loads_local_assets_under_application_prefix(self):
        app = Flask(__name__, template_folder=str(APP / 'templates'), static_folder=str(APP / 'static'))
        with app.test_request_context('/', environ_overrides={'SCRIPT_NAME': '/fixture'}):
            html = render_template('base.html')
        urls = re.findall(r'<(?:script|link)\b[^>]*?\b(?:src|href)="([^"]+)"', html)
        self.assertTrue(urls)
        for url in urls:
            with self.subTest(url=url):
                self.assertTrue(url.startswith('/fixture/static/'))
                path = APP / 'static' / url.removeprefix('/fixture/static/').split('?')[0]
                self.assertTrue(path.is_file())
                if path.name == 'bootstrap-icons.min.css':
                    fonts = re.findall(r'url\(["\']?([^"\'?)]+)', path.read_text(encoding='utf-8'))
                    self.assertTrue(fonts)
                    for font in fonts:
                        self.assertTrue((path.parent / font).is_file())

    def test_flag_icons_are_local_and_shared(self):
        for page in ('activity', 'settings', 'users'):
            source = (APP / 'templates' / f'{page}.html').read_text(encoding='utf-8')
            self.assertIn('countryFlagUrl(', source)
            self.assertNotIn('cdn.jsdelivr.net', source)
        flags = list((APP / 'static/vendor').glob('flag-icons-*/4x3'))
        self.assertEqual(len(flags), 1)
        for name in ('us.svg', 'gb.svg', 'xx.svg'):
            self.assertTrue((flags[0] / name).is_file())

