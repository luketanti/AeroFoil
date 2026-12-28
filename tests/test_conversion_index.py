import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from flask import Flask

from app import library
from app.db import Apps, Files, Libraries, Titles, db


class ConversionIndexTests(unittest.TestCase):
    def setUp(self):
        Path(".tmp").mkdir(exist_ok=True)
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=".tmp"))).resolve()
        self.source = root / "Example Title.nsp"
        self.output = self.source.with_suffix(".nsz")
        self.source.write_bytes(b"fixture source")
        app = Flask(__name__)
        app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite://"
        db.init_app(app)
        self.enterContext(app.app_context())
        self.addCleanup(db.engine.dispose)
        self.addCleanup(db.session.remove)
        db.create_all()
        lib = Libraries(path=str(root))
        title = Titles(title_id="0100000000001000")
        content = Apps(title=title, app_id=title.title_id, app_type="BASE", app_version="0", owned=True)
        source = Files(library=lib, filepath=str(self.source), filename=self.source.name,
                       extension="nsp", identified=True, identification_type="cnmt",
                       nb_content=1, download_count=3, apps=[content])
        db.session.add(source)
        db.session.commit()
        self.source_id = source.id
        self.library_id = lib.id
        self.enterContext(patch.object(library, "_ensure_nsz_keys", return_value=(True, None)))
        self.enterContext(patch.object(library, "_get_conversion_staging_dir", return_value=None))
        self.enterContext(patch.object(library, "_format_nsz_command", return_value="fixture"))
        self.enterContext(patch.object(library, "_run_command", side_effect=self.compress))

    def compress(self, *args, **kwargs):
        self.output.write_bytes(b"fixture")
        return SimpleNamespace(returncode=0)

    def index_output(self):
        row = Files(library_id=self.library_id, filepath=str(self.output), filename=self.output.name,
                    extension="nsz", size=0, download_count=2, identification_error="incomplete")
        db.session.add(row)
        db.session.commit()
        return row

    def assert_replaced(self, result):
        self.assertTrue(result["success"], result["errors"])
        self.assertEqual(result["converted"], 1)
        self.assertFalse(self.source.exists())
        self.assertTrue(self.output.exists())
        row = Files.query.one()
        self.assertEqual(row.filepath, str(self.output))
        self.assertTrue(row.compressed)
        self.assertEqual(row.size, self.output.stat().st_size)
        self.assertTrue(row.identified)
        self.assertEqual(row.identification_type, "cnmt")
        self.assertIsNone(row.identification_error)
        self.assertEqual(row.apps, [Apps.query.one()])
        self.assertTrue(row.apps[0].owned)
        return row

    def test_single_output_indexed_during_conversion(self):
        def scan(*args, **kwargs):
            result = self.compress()
            self.index_output()
            return result

        with patch.object(library, "_run_command", side_effect=scan):
            row = self.assert_replaced(library.convert_single_to_nsz(self.source_id, "fixture"))
        self.assertEqual(row.download_count, 5)

    def test_batch_stale_output_already_linked(self):
        row = self.index_output()
        row.apps.append(Apps.query.one())
        db.session.commit()
        self.assert_replaced(library.convert_to_nsz("fixture"))

    def test_unindexed_output_reuses_source(self):
        row = self.assert_replaced(library.convert_single_to_nsz(self.source_id, "fixture"))
        self.assertEqual(row.id, self.source_id)

    def test_database_failure_keeps_original(self):
        with patch.object(db.session, "commit", side_effect=RuntimeError("fixture failure")):
            result = library.convert_single_to_nsz(self.source_id, "fixture")
        self.assertFalse(result["success"])
        self.assertIn("fixture failure", result["errors"])
        self.assertTrue(self.source.exists())
        self.assertEqual(Files.query.one().filepath, str(self.source))
