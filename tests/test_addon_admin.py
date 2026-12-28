from io import BytesIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile, ZipInfo

from flask import Flask

from app import addon_admin
from app.addons import Addons
from app.downloads import client


SOURCE = """from dataclasses import replace
from app.downloads.client import _ADAPTERS

def register(api):
    api.register_search_provider("fixture", lambda *args, **kwargs: [])
    api.on_library_change(lambda: None)
    api.register_download_client(replace(_ADAPTERS["usenet", "sabnzbd"], client_type="fixture"))
"""


def archive(prefix="", source=SOURCE, extra=None, name="fixture", settings=None, **metadata):
    stream = BytesIO()
    with ZipFile(stream, "w") as package:
        package.writestr(prefix + "addon.json", json.dumps({"id": name, "api": 1, "settings": settings or {}, **metadata}))
        package.writestr(prefix + "__init__.py", source)
        if extra:
            package.writestr(extra, "example")
    stream.seek(0)
    return stream


class AddonAdminTests(unittest.TestCase):
    def setUp(self):
        Path(".tmp").mkdir(exist_ok=True)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=".tmp")))
        self.registry = Addons()
        self.store = addon_admin.InstalledAddons(self.root, self.registry)
        self.enterContext(patch.object(addon_admin, "installed", self.store))
        self.enterContext(patch.dict(client._ADAPTERS))
        self.enterContext(patch.object(client, "USENET_CLIENT_TYPES", client.USENET_CLIENT_TYPES.copy()))
        self.enterContext(patch("app.auth.admin_account_created", return_value=True))
        self.user = self.enterContext(patch("app.auth.current_user", new_callable=Mock))
        self.user.has_access.return_value = True
        app = Flask(__name__)
        app.secret_key = "fixture"
        app.testing = True
        app.register_blueprint(addon_admin.routes)
        self.http = app.test_client()
        self.headers = {"X-Addon-Token": self.http.get("/api/addons").json["token"]}
        self.addCleanup(self.registry.deactivate, "fixture")

    def upload(self, stream):
        return self.http.post("/api/addons/install", headers=self.headers,
                              data={"file": (stream, "example.zip")})

    def action(self, action):
        return self.http.post("/api/addons/fixture/" + action, headers=self.headers)

    def save(self, values):
        return self.http.post("/api/addons/fixture/settings", headers=self.headers, json=values)

    def update_zip(self, stream, headers=None):
        return self.http.post("/api/addons/fixture/update", headers=self.headers if headers is None else headers,
                              data={"file": (stream, "new.zip")})

    def test_release_preview_and_confirmation(self):
        def preview(version):
            return self.http.post("/api/addons/fixture/preview", headers=self.headers,
                                  data={"file": (archive(version=version), "next.zip")}).json

        def confirm(version, comparison):
            return self.http.post("/api/addons/fixture/update", headers=self.headers, data={
                "file": (archive(version=version), "next.zip"), "confirmation": json.dumps(comparison)})

        self.assertIsNone(self.upload(archive()).json["addons"][0]["version"])
        self.assertEqual(self.update_zip(archive(version="1.9")).status_code, 200)
        self.action("enable")
        original = self.registry.registrations["fixture"]
        self.assertEqual(original.version, "1.9")
        self.assertEqual(preview("1.9.0+build")["change"], "reinstall")
        upgrade = preview("1.10.0-rc.2")
        self.assertEqual(upgrade["change"], "upgrade")
        self.assertIs(original, self.registry.registrations["fixture"])
        self.assertEqual(confirm("1.10.0-rc.2", upgrade).status_code, 200)
        self.assertEqual(preview("1.10.0-rc.10")["change"], "upgrade")
        self.assertEqual(preview("1.10.0")["change"], "upgrade")
        downgrade = preview("1.8.0")
        self.assertEqual(downgrade["change"], "downgrade")
        self.assertEqual(self.update_zip(archive(version="1.8.0")).status_code, 400)
        self.assertEqual(self.update_zip(archive()).status_code, 400)
        self.assertEqual(confirm("1.7.0", downgrade).status_code, 400)
        self.assertEqual(confirm("1.8.0", downgrade).json["addons"][0]["version"], "1.8.0")
        self.assertEqual(self.update_zip(archive(version="2.0.0", source="raise RuntimeError()")).status_code, 400)
        self.assertEqual(self.registry.registrations["fixture"].version, "1.8.0")

    def test_invalid_versions(self):
        for version in (None, 1, "", "1.01.0", "1.2.3-01", "1.0.0+", "1.2.3-" + "x" * 128):
            response = self.upload(archive(version=version))
            self.assertEqual(response.status_code, 400)
        self.assertEqual(self.store.inventory(), [])

    def test_addon_data_survives_zip_update_and_disable_until_uninstall(self):
        self.upload(archive())
        self.action("enable")
        api = self.registry.registrations["fixture"]
        api.storage.set("state", {"value": 4})
        self.assertEqual(self.update_zip(archive()).status_code, 200)
        self.assertEqual(self.registry.registrations["fixture"].storage.get("state"), {"value": 4})
        self.action("disable")
        self.assertTrue(api.storage.path.exists())
        self.action("uninstall")
        self.assertFalse(api.storage.path.exists())

    def test_update_active_package_keeps_settings_and_permissions(self):
        fields = {"token": {"type": "secret"}, "label": {"type": "text"}}
        self.upload(archive(settings=fields, extra="retired.txt"))
        self.save({"token": "private-fixture", "label": "Example"})
        self.action("restrict")
        self.action("enable")
        fields["interval"] = {"type": "integer", "default": 3}
        source = SOURCE.replace("lambda *args, **kwargs: []", "lambda: [api.settings['interval']]")
        result = self.update_zip(archive("release/", source=source, settings=fields))
        self.assertEqual(result.status_code, 200)
        self.assertNotIn(b"private-fixture", result.data)
        self.assertEqual(result.json["addons"][0]["status"], "Active")
        self.assertEqual(self.registry.providers["fixture"](), [3])
        self.assertEqual(len(self.registry.listeners), 1)
        self.assertIn("fixture", client.USENET_CLIENT_TYPES)
        self.assertFalse((self.root / "fixture/package/retired.txt").exists())
        self.registry.deactivate("fixture")
        self.store.restore()
        api = self.registry.registrations["fixture"]
        self.assertTrue(api.ui.admin_only)
        self.assertEqual(api.settings["token"], "private-fixture")
        self.assertEqual(api.settings["label"], "Example")

    def test_update_disabled_package_never_imports_code(self):
        self.upload(archive())
        response = self.update_zip(archive(source="raise RuntimeError('disabled')"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["addons"][0]["status"], "Disabled")
        self.store.restore()
        self.assertFalse(self.registry.registrations)
        self.assertIn("disabled", (self.root / "fixture/package/__init__.py").read_text())

    def test_rejected_zip_does_not_interrupt_active_package(self):
        self.assertEqual(self.update_zip(archive()).status_code, 400)
        fields = {"token": {"type": "secret"}, "hours": {"type": "integer"}}
        self.upload(archive(settings=fields))
        self.save({"token": "private-fixture", "hours": 3})
        self.action("enable")
        original = self.registry.registrations["fixture"]
        for invalid in (archive(name="other"), archive(extra="../bad"), archive(source="def :"),
                        archive(settings={"hours": {"type": "integer", "min": 4}}),
                        archive(settings={"token": {"type": "text"}})):
            response = self.update_zip(invalid)
            self.assertEqual(response.status_code, 400)
            self.assertNotIn(b"private-fixture", response.data)
            self.assertIs(self.registry.registrations["fixture"], original)
        self.assertEqual(self.update_zip(archive(), headers={}).status_code, 403)
        self.user.has_access.return_value = False
        self.assertEqual(self.update_zip(archive()).status_code, 403)
        self.assertIs(self.registry.registrations["fixture"], original)

    def test_activation_failure_restores_old_files_and_callbacks(self):
        self.upload(archive(extra="original.txt"))
        self.action("enable")
        with self.assertLogs("app.addon_admin"):
            result = self.update_zip(archive(source="def register(api): raise ValueError()", extra="new.txt"))
        self.assertEqual(result.status_code, 400)
        self.assertIn("restored", result.json["error"])
        self.assertTrue((self.root / "fixture/package/original.txt").exists())
        self.assertFalse((self.root / "fixture/package/new.txt").exists())
        self.assertEqual(self.registry.providers["fixture"](), [])
        self.assertEqual(len(self.registry.listeners), 1)
        self.assertIn("fixture", client.USENET_CLIENT_TYPES)
        self.assertEqual(self.registry.status["fixture"], "Active")

    def test_interrupted_update_rolls_back_before_startup(self):
        self.upload(archive())
        self.action("enable")
        self.registry.deactivate("fixture")
        folder = self.root / "fixture"
        (folder / "package").rename(folder / ".previous")
        (folder / "package").mkdir()
        self.store.restore()
        self.assertEqual(self.registry.status["fixture"], "Active")
        self.assertFalse((folder / ".previous").exists())

    def test_preferences_are_validated_persisted_redacted_and_rescheduled(self):
        manifest = {
            "hours": {"type": "integer", "min": 1, "max": 24, "default": 6},
            "token": {"type": "secret"},
            "notify": {"type": "boolean"},
            "mode": {"type": "select", "options": ["all", "missing"]},
        }
        source = SOURCE + """
    if api.settings["hours"] == 13:
        raise ValueError("fixture error")
    api.scheduler.every(hours=api.settings["hours"], callback=lambda: api.settings["hours"])
"""
        response = self.upload(archive(source=source, settings=manifest))
        self.assertEqual(response.json["addons"][0]["fields"][0]["value"], 6)
        for invalid in ({"hours": True}, {"hours": 25}, {"mode": "bad"}, {"notify": 1}, {"unknown": 1}):
            self.assertEqual(self.save(invalid).status_code, 400)
        response = self.save({"token": "private-fixture", "hours": 2})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"private-fixture", response.data)
        self.assertFalse(self.registry.registrations)
        self.assertEqual(self.action("enable").status_code, 200)
        scheduler = Mock()
        self.registry.bind_scheduler(scheduler)
        self.assertEqual(scheduler.add_job.call_args.kwargs["interval"].total_seconds(), 7200)
        self.assertEqual(self.save({"hours": 3}).status_code, 200)
        scheduler.remove_job.assert_called_once_with("addon:fixture:0")
        self.assertEqual(scheduler.add_job.call_args.kwargs["interval"].total_seconds(), 10800)
        with self.assertLogs("app.addon_admin"):
            self.assertEqual(self.save({"hours": 13}).status_code, 400)
        self.assertEqual(self.registry.registrations["fixture"].settings["hours"], 3)
        self.registry.deactivate("fixture")
        self.store.restore()
        self.assertEqual(self.registry.registrations["fixture"].settings["token"], "private-fixture")
        self.assertNotIn(b"private-fixture", self.http.get("/api/addons").data)
        self.assertEqual(self.save({"token": ""}).status_code, 200)
        self.assertFalse(self.registry.registrations["fixture"].settings["token"])
        self.assertEqual(self.action("disable").status_code, 200)
        self.assertEqual(scheduler.add_job.call_count, scheduler.remove_job.call_count)

    def test_admin_only_ui_survives_reload_and_restart(self):
        self.upload(archive(settings={"label": {"type": "text"}}))
        self.assertTrue(self.action("restrict").json["addons"][0]["admin_only"])
        self.assertEqual(self.action("enable").status_code, 200)
        self.assertTrue(self.registry.registrations["fixture"].ui.admin_only)
        self.assertEqual(self.save({"label": "Example"}).status_code, 200)
        self.assertTrue(self.registry.registrations["fixture"].ui.admin_only)
        self.registry.deactivate("fixture")
        self.store.restore()
        self.assertTrue(self.registry.registrations["fixture"].ui.admin_only)
        self.assertEqual(self.action("unrestrict").status_code, 200)
        self.assertFalse(self.registry.registrations["fixture"].ui.admin_only)

    def test_rejects_bad_schema_at_install(self):
        for spec in ({"type": "secret", "default": "fixture"}, {"type": "select"}, {"type": "unknown"}):
            self.assertEqual(self.upload(archive(settings={"example": spec})).status_code, 400)

    def test_lifecycle_and_restore(self):
        self.assertEqual(self.upload(archive("release/")).json["addons"][0]["status"], "Disabled")
        self.assertFalse(self.registry.providers)
        self.assertEqual(self.action("enable").json["addons"][0]["status"], "Active")
        self.assertIn("fixture", self.registry.providers)
        self.assertIn("fixture", client.USENET_CLIENT_TYPES)
        self.assertEqual(self.action("uninstall").status_code, 400)
        self.registry.deactivate("fixture")
        self.store.restore()
        self.assertIn("fixture", self.registry.providers)
        self.assertEqual(self.action("disable").json["addons"][0]["status"], "Disabled")
        self.assertFalse(self.registry.providers)
        self.assertFalse(self.registry.listeners)
        self.assertNotIn("fixture", client.USENET_CLIENT_TYPES)
        self.store.restore()
        self.assertFalse(self.registry.providers)
        self.assertEqual(self.action("uninstall").json["addons"], [])
        self.assertFalse(list(self.root.iterdir()))

    def test_upload_does_not_run_code_or_overwrite_and_failed_enable_is_disabled(self):
        self.assertEqual(self.upload(archive(source="raise RuntimeError()")).status_code, 200)
        self.assertEqual(self.upload(archive()).status_code, 400)
        with self.assertLogs("app.addon_admin"):
            self.assertEqual(self.action("enable").status_code, 400)
        self.assertFalse((self.root / "fixture/enabled").exists())
        self.assertEqual(self.action("uninstall").status_code, 200)

    def test_invalid_uploads_leave_no_files(self):
        link = ZipInfo("link")
        link.external_attr = 0o120777 << 16
        for stream in (BytesIO(b"invalid"), archive(extra="../outside"), BytesIO(archive(extra="a/b").getvalue().replace(b"a/b", b"a\\b")),
                       archive(extra="/absolute"), archive(extra="C:/absolute"), archive(extra=link),
                       archive(extra="ADDON.JSON"), archive(name="../outside"), archive(extra="other/addon.json")):
            with self.subTest(stream=stream):
                self.assertEqual(self.upload(stream).status_code, 400)
                self.assertFalse(list(self.root.iterdir()))
        with patch.object(addon_admin, "MAX_EXPANDED", 1):
            self.assertEqual(self.upload(archive()).status_code, 400)

    def test_permissions_and_session_token(self):
        self.assertEqual(self.http.post("/api/addons/install").status_code, 403)
        self.user.has_access.return_value = False
        self.assertEqual(self.http.get("/api/addons").status_code, 403)
        self.assertEqual(self.upload(archive()).status_code, 403)
        self.assertEqual(self.action("enable").status_code, 403)

    def test_server_managed_packages_are_read_only(self):
        self.registry.status["fixture"] = "Active"
        self.store.restore()
        self.assertTrue(self.http.get("/api/addons").json["addons"][0]["external"])
        self.assertEqual(self.upload(archive()).status_code, 400)
        self.assertEqual(self.action("disable").status_code, 400)
        self.assertEqual(self.update_zip(archive()).status_code, 400)
