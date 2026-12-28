from html.parser import HTMLParser
from pathlib import Path
import unittest

from jinja2 import DictLoader, Environment


class ManageControls(HTMLParser):
    def __init__(self):
        super().__init__()
        self.controls = {}
        self.labels = set()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'label':
            self.labels.add(attrs.get('for'))
        if 'id' in attrs:
            if attrs['id'] in self.controls:
                raise ValueError(f"Duplicate ID {attrs['id']}")
            self.controls[attrs['id']] = attrs


class ManageTemplateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(__file__).resolve().parents[1] / 'app/templates/manage.html'
        env = Environment(loader=DictLoader({
            'base.html': '{% block content %}{% endblock %}',
            'nav.html': '',
        }))
        cls.page = ManageControls()
        cls.page.feed(env.from_string(path.read_text(encoding='utf-8')).render())

    def test_maintenance_defaults_and_confirmation_handlers(self):
        controls = self.page.controls
        for prefix in ('organize', 'deleteUpdates', 'deleteOrphaned', 'deleteDuplicates'):
            self.assertIn('checked', controls[prefix + 'DryRun'])
            self.assertNotIn('checked', controls[prefix + 'Verbose'])
        for button, handler in {
            'deleteUpdatesBtn': 'promptDeleteOlderUpdates()',
            'deleteOrphanedAddonsBtn': 'promptDeleteOrphanedAddons()',
            'deleteDuplicatesBtn': 'promptDeleteDuplicates()',
        }.items():
            self.assertEqual(controls[button]['onclick'], handler)

    def test_conversion_tabs_have_separate_labeled_controls(self):
        controls = self.page.controls
        for mode, prefix in [('single', 'convertSingle'), ('batch', 'convert')]:
            tab = controls[mode + 'Tab']
            self.assertEqual(tab['data-bs-target'], '#' + mode + 'Conversion')
            self.assertEqual(controls[mode + 'Conversion']['aria-labelledby'], mode + 'Tab')
            for name in ('ThreadsInput', 'TimeoutInput', 'Verbose', 'DryRun', 'Verify', 'DeleteOriginal'):
                self.assertIn(prefix + name, self.page.labels)
                self.assertEqual('checked' in controls[prefix + name], name in ('DryRun', 'Verify', 'DeleteOriginal'))
