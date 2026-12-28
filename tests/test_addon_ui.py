import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from flask import Flask, render_template
from flask_login import LoginManager, UserMixin

from app import addon_ui
from app.addon_settings import Preferences
from app.addons import Addons
from app.downloads import manager


class Viewer(UserMixin):
    id = "1"
    user = "example"
    addon_key = "first"
    frozen = False
    is_admin = False

    def has_access(self, permission):
        return permission == "shop" or (permission == "admin" and self.is_admin)

    def has_backup_access(self):
        return False


class AddonUITests(unittest.TestCase):
    def setUp(self):
        self.viewer = Viewer()
        self.app = Flask("app")
        self.app.config.update(TESTING=True, SECRET_KEY="fixture")
        LoginManager(self.app).user_loader(lambda uid: self.viewer)
        self.app.register_blueprint(addon_ui.routes)
        self.app.extensions["addon_title_allowed"] = Mock(return_value=True)
        self.registry = Addons()
        self.enterContext(patch.object(addon_ui, "addons", self.registry))
        self.client = self.app.test_client()
        self.folder = Path(__file__).resolve().parents[1] / "examples/addons/local_catalog"
        Path(".tmp").mkdir(exist_ok=True)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=".tmp")))
        self.prefs = Preferences(self.folder, self.root / "settings.json")
        self.registry.activate("local_catalog", self.folder, self.prefs.values)
        self.addCleanup(self.registry.deactivate, "local_catalog")
        self.prefix = "/addons/local_catalog/"
        self.catalog = self.prefix + "pages/catalog"
        self.help = self.prefix + "pages/help"
        self.asset = self.catalog + "/assets/catalog.js"

    def login(self, admin=False):
        self.viewer.is_admin = admin
        with self.client.session_transaction() as session:
            session["_user_id"] = "1"
        response = self.client.get(self.help)
        self.assertEqual(response.status_code, 200)
        with self.client.session_transaction() as session:
            self.headers = {"X-Addon-UI-Token": session["addon_ui_token"]}
        return response.get_data(as_text=True)

    def post(self, path, **data):
        return self.client.post(self.prefix + path, headers=self.headers, json=data)

    def test_permissions_are_enforced_on_controls_and_direct_requests(self):
        self.assertEqual(self.client.get(self.help).status_code, 403)
        html = self.login()
        self.assertIn("Catalog guide", html)
        self.assertNotIn(self.catalog, html)
        self.assertNotIn("Check missing content", html)
        for url in (self.catalog, self.asset):
            self.assertEqual(self.client.get(url).status_code, 403)
        for url in ("api/queue", "widget/summary", "download/download", "tab/details", "library/library"):
            self.assertEqual(self.post(url).status_code, 403)
        ui = self.registry.registrations["local_catalog"].ui
        ui.admin_only = True
        self.assertEqual(self.client.get(self.help).status_code, 403)
        ui.admin_only = False
        self.viewer.frozen = True
        self.assertEqual(self.client.get(self.help).status_code, 403)

    def test_personal_shelf_library_controls_without_activity_tracking(self):
        self.registry.activate("personal_shelf", self.folder.parent / "personal_shelf",
                               {"track_activity": False}, storage_path=self.root / "shelf.db")
        self.addCleanup(self.registry.deactivate, "personal_shelf")
        self.app.add_url_rule("/", "library", lambda: render_template(
            "index.html", title="Library", admin_account_created=True,
            static_asset_version=1, download_ui_visibility={}))
        self.login()
        self.registry.deactivate("local_catalog")
        html = self.client.get("/").get_data(as_text=True)
        self.assertIn('<option value="personal_shelf.collection">My shelf</option>', html)
        self.assertIn("Toggle My shelf", html)
        self.assertIn("/addons/personal_shelf/tab/details", html)
        discovery = html.split("function renderDiscoverRow(", 1)[1].split("function syncLibrary", 1)[0]
        self.assertIn("bindTitle(btn, game.title_id)", discovery)

    def test_personal_shelf_permissions_storage_and_services(self):
        self.registry.activate("personal_shelf", self.folder.parent / "personal_shelf",
                               {"track_activity": True}, storage_path=self.root / "shelf.db")
        self.addCleanup(self.registry.deactivate, "personal_shelf")
        api = self.registry.registrations["personal_shelf"]
        self.app.add_url_rule("/filters", view_func=lambda: addon_ui.contributions()["addon_filters"])
        self.app.add_url_rule("/ids", endpoint="ids",
                              view_func=lambda: sorted(addon_ui.library_filter("personal_shelf.collection")))
        self.login()
        self.assertEqual(self.client.get("/filters").json, [{"label": "My shelf", "value": "personal_shelf.collection"}])
        self.prefix = "/addons/personal_shelf/"
        self.assertEqual(self.post("filter/collection").status_code, 404)
        self.assertEqual(self.post("widget/totals").status_code, 403)
        self.assertEqual(self.post("widget/summary").json["result"], "example has 0 saved titles.")
        title = "010000000000000A"
        self.assertTrue(self.post("title/title", title_id=title.lower()).json["result"]["refresh_library"])
        self.assertEqual(self.client.get("/ids").json, [title])
        self.viewer.addon_key = "replacement"
        self.assertEqual(self.client.get("/ids").json, [])
        self.viewer.addon_key = "first"
        api.ui.admin_only = True
        self.assertEqual(self.client.get("/filters").json, [])
        self.assertEqual(self.client.get("/ids").status_code, 403)
        self.registry.emit("library.uploaded", {"uploaded": 3})
        self.login(admin=True)
        self.assertIn("3 uploaded files", self.post("widget/totals").json["result"])
        self.assertIn("Saved on My shelf: 1", self.client.post("/addons/local_catalog/widget/summary",
                                                       headers=self.headers, json={}).json["result"])
        self.post("title/title", title_id=title)
        self.assertEqual(self.client.get("/ids").json, [])
        self.registry.deactivate("personal_shelf")
        self.assertEqual(self.client.get("/ids").status_code, 404)

    def test_placement_enforces_host_permission(self):
        ui = self.registry.registrations["local_catalog"].ui
        ui.add_action("users", "Test", lambda: "ok", id="test", permission="user")
        with self.assertRaises(ValueError):
            ui.add_widget("Test", lambda: "ok", id="bad", placement="invalid")
        self.login()
        self.assertEqual(self.post("action/test").status_code, 403)
        self.login(admin=True)
        self.assertEqual(self.post("action/test").json["result"], "ok")

    def test_page_assets_ajax_and_disable(self):
        self.login(admin=True)
        html = self.client.get(self.catalog).get_data(as_text=True)
        for text in ("Catalog search", self.asset, "Check missing content", "Check library completeness"):
            self.assertIn(text, html)
        with self.client.get(self.asset) as asset:
            self.assertEqual(asset.status_code, 200)
            self.assertIn("no-store", asset.headers["Cache-Control"])
        self.assertEqual(self.client.get(self.catalog + "/assets/addon.json").status_code, 404)
        self.assertEqual(self.client.post(self.prefix + "api/find", json={}).status_code, 403)
        self.assertEqual(self.post("api/find", query="Example").json["result"][0]["index"], 0)
        self.assertEqual(self.post("widget/summary").status_code, 200)
        self.registry.deactivate("local_catalog")
        self.assertEqual(self.client.get(self.catalog).status_code, 404)
        self.assertEqual(self.client.get(self.asset).status_code, 404)
        self.assertEqual(self.post("api/find").status_code, 404)

    def test_shared_library_client_is_present_for_admins_even_without_addons(self):
        self.app.add_url_rule("/upload", "upload_page", lambda: render_template(
            "upload.html", title="Upload", admin_account_created=True))
        self.assertNotIn("library-upload.js", self.login())
        self.login(admin=True)
        self.assertIn("library-upload.js", self.client.get(self.catalog).get_data(as_text=True))
        self.registry.deactivate("local_catalog")
        html = self.client.get("/upload").get_data(as_text=True)
        self.assertIn("library-upload.js", html)
        self.assertIn("AeroFoil.library.upload", html)
        picker = html.split('id="uploadFilesInput"', 1)[1].split('>', 1)[0]
        self.assertIn("multiple", picker)
        self.assertNotIn("accept=", picker)  # Numbered archive volumes must remain selectable.
        self.assertIn("AeroFoil.library.groupFiles", html)
        self.assertIn("extracting", html)
        self.assertIn(self.headers["X-Addon-UI-Token"], html)

    def test_binary_upload_is_bounded_and_admin_only(self):
        ui = self.registry.registrations["local_catalog"].ui
        receive = Mock(return_value={"ok": True})
        ui.add_upload_endpoint("block", receive)
        path = self.prefix + "upload/block"
        def send(**headers):
            return self.client.post(path, headers=headers, data=b"abc", content_type="application/octet-stream")

        self.login()
        headers = {**self.headers, "X-Upload-ID": "fixture", "X-Upload-Index": "2"}
        self.assertEqual(send(**headers).status_code, 403)
        self.login(admin=True)
        self.assertEqual(send().status_code, 403)
        self.assertEqual(send(**self.headers).status_code, 400)
        self.assertEqual(self.post("upload/block").status_code, 415)
        self.assertEqual(self.client.post(path, headers=headers, data=b"x" * (8 * 1024**2 + 1),
                                          content_type="application/octet-stream").status_code, 413)
        self.assertEqual(self.post("api/find", query="x" * 65536).status_code, 413)
        receive.assert_not_called()
        self.assertEqual(send(**headers).json["result"], {"ok": True})
        receive.assert_called_once_with("fixture", 2, b"abc")
        self.registry.deactivate("local_catalog")
        self.assertEqual(send(**headers).status_code, 404)

    def test_checked_title_and_queue_context(self):
        self.login(admin=True)
        self.assertEqual(self.post("title/title", title_id="invalid").status_code, 400)
        self.app.extensions["addon_title_allowed"].return_value = False
        self.assertEqual(self.post("tab/details", title_id="0100AAAA00000000").status_code, 403)
        self.app.extensions["addon_title_allowed"].return_value = True
        api = self.registry.registrations["local_catalog"]
        with patch.object(api.library, "get_title", return_value={"name": "Example"}):
            self.assertIn("Example", self.post("title/title", title_id="0100AAAA00000000").json["result"])
        item = {"key": "fixture", "label": "Example", "state": "queued"}
        with patch.object(manager, "get_downloads_state", return_value={"pending": [item]}):
            self.assertEqual(self.post("download/download", key="gone").status_code, 404)
            self.assertEqual(self.post("download/download", key="fixture", label="wrong").json["result"],
                             "Example - queued")

    def test_namespace_and_registration_validation(self):
        (self.root / "addon.json").write_text(json.dumps({"id": "other", "api": 1}))
        source = self.root / "__init__.py"
        source.write_text('def register(api): api.ui.add_page("catalog", "../addon.json")')
        with self.assertRaises(ValueError):
            self.registry.activate("other", self.root)
        source.write_text('def register(api): api.ui.add_page("catalog", permission="unknown")')
        with self.assertRaises(ValueError):
            self.registry.activate("other", self.root)
        source.write_text('def register(api): api.ui.add_page("catalog", label="Another catalog")')
        self.registry.activate("other", self.root)
        self.addCleanup(self.registry.deactivate, "other")
        self.login(admin=True)
        self.assertIn(b"Another catalog", self.client.get("/addons/other/pages/catalog").data)
        self.assertNotIn(b"Another catalog", self.client.get(self.catalog).data)

    def test_location_roles_watch_and_destination(self):
        with self.assertRaises(ValueError):
            self.prefs.updated({"catalog_folder": "../relative"})
        values = self.prefs.updated({"catalog_folder": str(self.root.resolve()), "destination": str(self.root.resolve())})
        self.registry.deactivate("local_catalog")
        self.registry.activate("local_catalog", self.folder, values)
        api = self.registry.registrations["local_catalog"]
        with self.assertRaises(ValueError):
            api.locations.get("destination", "watch")
        callback = Mock()
        api.locations.watch("catalog_folder", callback)
        poll = api.scheduler.jobs[-1][1]
        poll()
        poll()
        (self.root / "example.txt").write_text("Example")
        poll()
        self.assertEqual(callback.call_count, 2)
        with patch.object(manager, "load_settings", return_value={"downloads": {}}), \
                patch.object(manager, "_is_protocol_client_configured", return_value=True), \
                patch.object(manager, "get_download_client_capabilities", return_value={"supports_download_path": True}), \
                patch.object(manager, "queue_download", return_value=(False, "fixture", None)) as queue:
            api.downloads.queue("https://example.invalid/a.torrent", destination="destination")
            self.assertEqual(queue.call_args.args[1]["download_path"], str(self.root.resolve()))
