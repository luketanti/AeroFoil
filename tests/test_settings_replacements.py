import json
import shutil
import subprocess
import unittest
from pathlib import Path

from jinja2 import Environment

from app.constants import DEFAULT_SETTINGS

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / 'app/templates/settings.html').read_text(encoding='utf-8')


class SharedReplacementEditorTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('node'), 'Node.js required for preview tests')
    def test_preview_and_validation(self):
        script = PAGE[PAGE.index('function replacementError'):PAGE.index('function refreshReplacements')]
        script += """
            const assert = require('node:assert/strict');
            const rules = [{from: 'Example', to: 'Title'}, {from: 'Title', to: '$&'}, {from: '!', to: ''}];
            assert.equal(previewReplacements('Example! Example!', rules), '$& $&');
            assert.equal(replacementError(rules), '');
            assert.match(replacementError([...rules, rules[0]]), /Duplicate/);
            assert.ok(replacementError([{from: '', to: 'x'}]));
            assert.equal(previewReplacements('Example', []), 'Example');
        """
        subprocess.run(['node', '-'], input=script, text=True, check=True)

    @unittest.skipUnless(shutil.which('node'), 'Node.js required for browser tests')
    def test_editors_share_rules_and_save_only_changed_fields(self):
        if subprocess.run(['node', '-e', "require.resolve('jsdom')"], cwd=ROOT,
                          stderr=subprocess.DEVNULL).returncode:
            self.skipTest('jsdom required for browser tests')
        env = Environment(autoescape=True)
        env.parse(PAGE)
        macro = PAGE[PAGE.index('{% macro replacement_editor'):PAGE.index('{% block content')]
        self.assertEqual(PAGE.count('{{ replacement_editor() }}'), 2)
        markup = env.from_string(macro + '{{ replacement_editor() }}' * 2).render()
        code = PAGE[PAGE.index('const replacementDefaults'):PAGE.index('function parseIndexerIds')]
        init = PAGE[PAGE.index('const rules = downloadsSettings'):PAGE.index('$("#downloadsEnabledCheck").prop')]
        defaults = DEFAULT_SETTINGS['downloads']['search_char_replacements']
        script = """
            const assert = require('node:assert/strict');
            const {JSDOM} = require('jsdom');
            const dom = new JSDOM(MARKUP, {runScripts: 'outside-only'});
            dom.window.eval(require('fs').readFileSync('app/static/vendor/jquery-4.1.0/jquery.min.js', 'utf8'));
            const $ = dom.window.jQuery;
        """.replace('MARKUP', json.dumps(markup))
        script += env.from_string(code).render(replacement_defaults=defaults)
        script += 'const downloadsSettings = {search_char_replacements: replacementDefaults};' + init
        script += """
            const library = replacementEditors.first(), downloads = replacementEditors.last();
            let payload, fail = false;
            $.ajax = request => {
                assert.equal(request.url, '/api/settings/downloads');
                payload = JSON.parse(request.data);
                if (fail) request.error();
                else request.success({success: true});
                request.complete();
            };
            assert.equal(library.find('.rule-preview').text(), 'Example Title');
            library.find('.rule-add').trigger('click');
            assert.ok(downloads.find('.rule-save').prop('disabled'));
            library.find('.replacement-rows div:last input:first').val('Title').trigger('input');
            downloads.find('.replacement-rows input:last').val('Name').trigger('input');
            assert.equal(library.find('.replacement-rows input:last').val(), 'Name');
            assert.equal(downloads.find('.rule-preview').text(), 'Example Name');
            fail = true;
            library.find('.rule-save').trigger('click');
            assert.match(downloads.find('.rule-status').text(), /Could not save/);
            fail = false;
            downloads.find('.rule-save').trigger('click');
            assert.deepEqual(Object.keys(payload), ['search_char_replacements']);
            assert.equal(payload.search_char_replacements.at(-1).to, 'Name');
            assert.ok(library.find('.rule-save').prop('disabled'));
            saveDownloadPayload({enabled: true});
            assert.deepEqual(payload, {enabled: true});
            for (let i = replacementRules.length; i > 0; i--) downloads.find('.replacement-rows').children().last().find('button').trigger('click');
            assert.equal(library.find('.replacement-rows').children().length, 0);
            library.find('.rule-save').trigger('click');
            assert.deepEqual(payload.search_char_replacements, []);
            downloads.find('.rule-defaults').trigger('click');
            saveDownloadPayload({enabled: false});
            assert.deepEqual(payload.search_char_replacements, replacementDefaults);
            assert.equal(payload.enabled, false);
        """
        subprocess.run(['node', '-'], cwd=ROOT, input=script.encode('utf-8'), check=True, timeout=35)
