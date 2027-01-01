import contextlib
import json
from pathlib import Path
import shutil
import subprocess
from unittest import skipUnless
from unittest.mock import patch

from app import library
from app.db import Files, db
from test_library_safety import LibraryDbTestCase, ROOT, TITLE_ID, UPDATE_ID


FOLDERS = {
    "base": "Base",
    "update": "Update/{title}",
    "dlc": "DLC/{title}",
    "nup": "NUP/{title}",
    "other": "Other/{title}",
}


class ContentTypePresetTests(LibraryDbTestCase):
    @skipUnless(shutil.which("node"), "Node required to evaluate settings presets")
    def test_settings_preset_uses_default_filenames(self):
        page = Path(ROOT, "app/templates/settings.html").read_text(encoding="utf-8")
        self.assertIn("applyLibraryNamingPreset('byContentType')", page)
        script = page[page.index("const DEFAULT_LIBRARY_NAMING_TEMPLATE"):page.index("let libraryNamingTemplatesState")]
        script += "console.log(JSON.stringify(LIBRARY_NAMING_PRESETS));"
        presets = json.loads(subprocess.check_output(["node", "-e", script]))
        for key, folder in FOLDERS.items():
            self.assertEqual(presets["byContentType"][key], {**presets["default"][key], "folder": folder})

    @skipUnless(shutil.which("node"), "Node required to exercise the Manage page")
    def test_dry_run_summary_describes_planned_moves(self):
        page = Path(ROOT, "app/templates/manage.html").read_text(encoding="utf-8")
        script = page[page.index("function organizeLibrary()"):page.index("function scanLibrary()")]
        script += """
            const $ = id => ({prop() {}, is() { return id === '#organizeDryRun' }});
            $.ajax = request => request.success({success: true, moved: 5, skipped: 0});
            function showManageAlert(message) { console.log(message) }
            function showManageOutput() {}
            organizeLibrary();
        """
        summary = subprocess.check_output(["node", "-e", script], text=True)
        self.assertIn("No changes made", summary)
        self.assertIn("Planned moves: 5", summary)

    def test_preview_move_and_repeat(self):
        root = Path(self.library_root)
        records = {}
        for index, (app_id, kind, version, folder) in enumerate([
            (TITLE_ID, library.APP_TYPE_BASE, 0, "Base"),
            (UPDATE_ID, library.APP_TYPE_UPD, 65536, "Update/Example Title"),
            (UPDATE_ID, library.APP_TYPE_UPD, 131072, "Update/Example Title"),
            ("0100000000002001", library.APP_TYPE_DLC, 0, "DLC/Example Title"),
            ("0100000000002002", library.APP_TYPE_DLC, 0, "DLC/Example Title"),
        ]):
            app = self.add_app(app_id, kind, version)
            source = root / f"Example Release {index}.nsp"
            entry = self.add_file(str(source), [app])
            records[entry.id] = (source, root / folder)

        template = {key: {"folder": folder} for key, folder in FOLDERS.items()}
        settings = {"library": {"naming_templates": {"active": "example", "templates": {"example": template}}}}
        with patch("app.settings.load_settings", return_value=settings), \
                patch.object(library.titles_lib, "titledb_session", contextlib.nullcontext), \
                patch.object(library.titles_lib, "get_game_info", return_value={"name": "Example Title"}), \
                patch.object(library.titles_lib, "get_app_id_version_from_versions_txt", return_value=None):
            preview = library.organize_library(dry_run=True)
            self.assertFalse(preview["mutated"])
            self.assertEqual(preview["moved"], len(records))
            for file_id, (source, folder) in records.items():
                self.assertTrue(source.is_file())
                self.assertFalse(folder.exists())
                self.assertEqual(db.session.get(Files, file_id).filepath, str(source))

            result = library.organize_library()
            self.assertEqual(result["errors"], [])
            self.assertEqual(result["moved"], len(records))
            for file_id, (source, folder) in records.items():
                target = Path(db.session.get(Files, file_id).filepath)
                self.assertFalse(source.exists())
                self.assertEqual(target.parent, folder)
                self.assertTrue(target.is_file())
                self.assertIn(f"Plan move: {source} -> {target}.", preview["details"])
            self.assertEqual(len(list(root.rglob("*.nsp"))), len(records))
            self.assertEqual(library.organize_library()["skipped"], len(records))
