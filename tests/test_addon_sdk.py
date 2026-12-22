"""Check the distributed SDK independently and exercise the real ZIP installer."""
from io import BytesIO
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

from app.addon_admin import InstalledAddons
from app.addons import Addons
from tools.build_addon_sdk import build, ROOT


class AddonSDKTests(unittest.TestCase):
    def test_standalone_distribution_and_installer(self):
        scratch = ROOT / ".tmp"
        scratch.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as tmp:
            root = Path(tmp)
            with ZipFile(build(root / "kit.zip")) as archive:
                archive.extractall(root)
            kit = root / "aerofoil-addon-sdk"

            def run(*args):
                result = subprocess.run([sys.executable, "-E", "-s", *args], cwd=kit, capture_output=True,
                                        text=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

            run("-m", "unittest", "discover", "-s", "tests")
            store = InstalledAddons(root / "installed", Addons())
            for name in ("minimal", "dashboard", "library_extension", "download_provider",
                         "personal_shelf", "local_catalog", "upload_manager"):
                with self.subTest(name=name):
                    section = "templates" if (kit / "templates" / name).exists() else "examples"
                    run("tools/package_addon.py", f"{section}/{name}")
                    archive = kit / "dist" / (name + ".zip")
                    run("tools/validate_addon.py", str(archive))
                    self.assertEqual(store.install(BytesIO(archive.read_bytes())), name)
                    store.change(name, "enable")
                    try:
                        self.assertIn(name, store.registry.registrations)
                    finally:
                        store.change(name, "disable")
