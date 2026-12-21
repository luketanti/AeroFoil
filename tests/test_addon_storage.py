from concurrent.futures import CancelledError
import errno
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from app import addon_storage
from app.addons import Registration
from app.addon_settings import Preferences


class AddonStorageTests(unittest.TestCase):
    def setUp(self):
        Path(".tmp").mkdir(exist_ok=True)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=".tmp"))).resolve()
        self.library = self.root / "library"
        self.library.mkdir()
        self.config = {"paths": [str(self.library)], "conversion_staging_dir": str(self.root / "stage")}
        self.enterContext(patch.object(addon_storage, "load_settings", return_value={"library": self.config}))
        self.api = Registration(name="example")
        self.filename = "Example Release.nsp"

    def test_isolated_staging_and_cleanup_on_failure(self):
        self.assertEqual(self.api.locations.get_staging_dir(), self.root / "stage/addons/example")
        with self.assertRaises(RuntimeError):
            with self.api.locations.temporary_directory() as folder:
                (folder / "payload").write_bytes(b"fixture")
                with self.api.locations.temporary_directory() as other:
                    self.assertNotEqual(folder, other)
                raise RuntimeError
        self.assertFalse(folder.exists())
        self.assertFalse(other.exists())
        self.config["conversion_staging_dir"] = ""
        with patch.object(addon_storage, "DATA_DIR", self.root):
            self.assertEqual(self.api.locations.get_staging_dir(), self.root / "tmp/addons/example")
        self.config["conversion_staging_dir"] = str(self.library)
        with self.assertRaises(ValueError):
            self.api.locations.get_staging_dir()

    def test_publish_is_exclusive_and_scoped(self):
        with self.api.locations.temporary_directory() as folder:
            source = folder / "package"
            source.write_bytes(b"complete")
            for name in ("../Example.nsp", "Example.rar", ".hidden.nsp", "sub\\file.nsp"):
                with self.assertRaises(ValueError):
                    self.api.library.publish_file(source, self.library, name)
            with self.assertRaises(ValueError):
                self.api.library.publish_file(source, self.root, self.filename)
            with self.assertRaises(ValueError):
                Registration(name="other").library.publish_file(source, self.library, self.filename)
            target = self.api.library.publish_file(source, self.library, self.filename)
            self.assertFalse(source.exists())
            source.write_bytes(b"other")
            with self.assertRaises(FileExistsError):
                self.api.library.publish_file(source, self.library, self.filename)
            self.assertEqual(target.read_bytes(), b"complete")

    def test_cross_device_publication_and_cleanup(self):
        real_commit = addon_storage._commit

        def commit(source, target):
            if source.parent != self.library:
                raise OSError(errno.EXDEV, "Separate volumes")
            self.assertEqual(source.suffix, ".part")
            self.assertFalse(target.exists())
            real_commit(source, target)

        self.enterContext(patch.object(addon_storage, "_commit", side_effect=commit))
        with self.api.locations.temporary_directory() as folder:
            source = folder / "package"
            source.write_bytes(b"complete")
            with self.assertRaises(CancelledError):
                self.api.library.publish_file(source, self.library, self.filename,
                                              cancelled=Mock(side_effect=[False, True]))
            self.assertFalse(list(self.library.iterdir()))
            self.assertTrue(source.exists())
            target = self.api.library.publish_file(source, self.library, self.filename)
            self.assertEqual(target.read_bytes(), b"complete")
            self.assertEqual(list(self.library.iterdir()), [target])

    def test_library_selection_tracks_removed_paths(self):
        fields = {"destination": {"type": "path", "role": "library_destination"}}
        (self.root / "addon.json").write_text(json.dumps({"settings": fields}))
        prefs = Preferences(self.root, self.root / "settings.json")
        self.assertEqual(prefs.public_fields()[0]["options"], ["", str(self.library)])
        with self.assertRaises(ValueError):
            prefs.updated({"destination": str(self.root)})
        values = prefs.updated({"destination": str(self.library)})
        api = Registration(values, name="example", folder=self.root)
        self.assertEqual(api.locations.get("destination"), self.library)
        self.assertEqual(api.locations.library_paths(), [self.library])
        with api.locations.temporary_directory() as folder:
            source = folder / "package"
            source.write_bytes(b"complete")
            self.config["paths"].clear()
            self.assertIsNone(api.locations.get("destination"))
            with self.assertRaises(ValueError):
                api.library.publish_file(source, self.library, self.filename)

    def test_seven_zip_prefers_plugin_capable_executable(self):
        with patch.object(addon_storage.shutil, "which", side_effect=lambda name: name):
            self.assertEqual(self.api.locations.seven_zip(), "7z")
