import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from sdk import api_stubs
from sdk._host import AddonError
from sdk.mock_api import MockHost
from sdk.package import package, SCRATCH, validate


ROOT = Path(__file__).resolve().parents[1]
TITLE = "010000000000000A"


class ToolkitTests(unittest.TestCase):
    def setUp(self):
        SCRATCH.mkdir(exist_ok=True)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=SCRATCH)))
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "addon.json").write_text('{"api":1,"id":"fixture"}')
        (self.source / "__init__.py").write_text("raise RuntimeError()\ndef register(api): pass")

    def test_roundtrip_no_execution_no_runtime_data(self):
        for name in (".env", "old.zip", "debug.log", "compiled.pyc"):
            (self.source / name).write_text("example")
        dest = package(self.source, self.root / "fixture.zip")
        self.assertEqual(validate(dest), "fixture")
        with ZipFile(dest) as archive:
            self.assertEqual(set(archive.namelist()), {"addon.json", "__init__.py"})
        with self.assertRaises(FileExistsError):
            package(self.source, dest)
        before = dest.read_bytes()
        package(self.source, dest, force=True)
        self.assertEqual(dest.read_bytes(), before)
        (self.source / "settings.json").write_text("{}")
        with self.assertRaises(ValueError):
            package(self.source, dest, force=True)
        self.assertEqual(dest.read_bytes(), before)

    def test_release_version(self):
        manifest = {"api": 1, "id": "fixture", "version": "1.2.0-rc.2+local"}
        (self.source / "addon.json").write_text(json.dumps(manifest))
        (self.source / "__init__.py").write_text("def register(api): pass")
        with MockHost() as host:
            self.assertEqual(host.load(self.source).version, manifest["version"])

    def test_invalid_manifests(self):
        for change in ({"version": "1.02.0"}, {"version": 1}, {"api": True}, {"id": "bad-id"}, {"settings": {"x": {"type": "secret", "default": "fixture"}}},
                       {"settings": {"x": {"type": "integer", "min": 2, "max": 1}}}):
            manifest = {"api": 1, "id": "fixture", **change}
            (self.source / "addon.json").write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):
                validate(self.source)

    def test_invalid_python(self):
        for source in ("def register(:", "pass", "def register(a, b): pass", "async def register(api): pass"):
            (self.source / "__init__.py").write_text(source)
            with self.assertRaises((ValueError, SyntaxError)):
                validate(self.source)

    def test_wrapper_and_rejected_paths(self):
        dest = self.root / "fixture.zip"
        for extra in ("", "../outside", "fixture/ADDON.JSON", "other/file", "fixture/aux.txt"):
            with ZipFile(dest, "w") as archive:
                for path in self.source.iterdir():
                    archive.write(path, "fixture/" + path.name)
                if extra:
                    archive.writestr(extra, "")
            if extra:
                with self.assertRaises(AddonError):
                    validate(dest)
            else:
                self.assertEqual(validate(dest), "fixture")

    def test_every_example_packages(self):
        for section in ("examples", "templates"):
            for folder in (ROOT / section).iterdir():
                if folder.is_dir() and (folder / "addon.json").exists():
                    with self.subTest(folder=folder.name):
                        dest = package(folder, self.root / (folder.name + ".zip"))
                        self.assertEqual(validate(dest), folder.name)


class CallbackTests(unittest.TestCase):
    def setUp(self):
        self.host = self.enterContext(MockHost())
        self.host.login()

    def test_templates(self):
        load = self.host.load
        folder = ROOT / "templates"
        basic = load(folder / "minimal", message="Hello")
        self.assertEqual(basic.invoke("widget", "summary"), "Hello")
        with basic.locations.temporary_directory() as tmp:
            self.assertTrue(tmp.is_dir())
        self.assertFalse(tmp.exists())
        self.host.library.titles.append({"title_id": TITLE, "name": "Example Title"})
        dashboard = load(folder / "dashboard")
        self.assertIn("1 library", dashboard.invoke("api", "report", {})["message"])
        extension = load(folder / "library_extension")
        self.host.library.updates.append({"title_id": TITLE})
        self.assertEqual(extension.invoke("filter", "collection"), {TITLE})
        self.host.emit("library.rebuilt", {})
        self.assertEqual(extension.invoke("widget", "summary"), "1")
        provider = load(folder / "download_provider")
        search = provider.providers[provider.name]
        self.assertEqual(len(list(search("Example", limit=1, timeout_seconds=5))), 1)

    def test_upload_manager_records_import_without_moving_files(self):
        self.host.library.libraries = [{"id": 1, "path": str(self.host.root / "library")}]
        api = self.host.load(ROOT / "examples/upload_manager")
        self.assertEqual(api.invoke("api", "options", {})["files"], [])
        source = api.locations.get_staging_dir() / "ready" / "Example.nsp"
        source.write_bytes(b"fixture")
        self.assertEqual(api.invoke("api", "options", {})["files"], [source.name])
        invalid = api.invoke("api", "publish", {"libraryId": 1, "name": "../Example.nsp"})
        self.assertIn("error", invalid)
        result = api.invoke("api", "publish", {"libraryId": 1, "name": source.name})
        self.assertEqual(result["name"], source.name)
        self.assertTrue(source.exists())
        self.assertEqual(self.host.library.imports[0]["source"], source)

    def test_archive_fixture(self):
        api = self.host.load(ROOT / "templates/minimal")
        api.library.archives["fixture", 1] = ("archive.zip", b"fixture")
        with api.locations.temporary_directory() as job:
            archive = api.library.claim_archive("fixture", 1, job)
            self.assertEqual(archive.read_bytes(), b"fixture")
            with self.assertRaises(ValueError):
                api.library.claim_archive("fixture", 1, job)

    def test_examples_interoperate(self):
        shelf = self.host.load(ROOT / "examples/personal_shelf", track_activity=True)
        catalog = self.host.load(ROOT / "examples/local_catalog")
        shelf.invoke("title", "title", TITLE)
        self.assertIn("My shelf: 1", catalog.invoke("widget", "summary"))
        self.host.login("second")
        self.assertEqual(shelf.invoke("filter", "collection"), [])
        self.host.emit("library.uploaded", {"uploaded": 2})
        self.assertIn("2 uploaded", shelf.invoke("widget", "totals"))
        self.host.disable("personal_shelf")
        self.assertNotIn("My shelf", catalog.invoke("widget", "summary"))
        self.host.login()
        shelf = self.host.load(ROOT / "examples/personal_shelf")
        self.assertEqual(shelf.invoke("filter", "collection"), [TITLE])
