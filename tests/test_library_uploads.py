from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from flask import Flask, session
from werkzeug.serving import make_server
from flask_login import LoginManager, UserMixin

from app import library_uploads as transfers
from app.addon_api import Library


class Admin(UserMixin):
    id = "1"
    addon_key = "fixture"
    is_admin = True

    def has_access(self, permission):
        return permission == "admin" and self.is_admin


class UploadTests(unittest.TestCase):
    def setUp(self):
        Path(".tmp").mkdir(exist_ok=True)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=".tmp"))).absolute()
        self.folder = self.root / "library"
        self.folder.mkdir()
        self.app = Flask(__name__)
        self.app.config.update(TESTING=True, SECRET_KEY="fixture")
        self.app.register_blueprint(transfers.routes)
        self.user = Admin()
        LoginManager(self.app).user_loader(lambda uid: self.user)
        self.process = self.app.extensions["process_library_upload"] = Mock()
        self.enterContext(patch.object(transfers, "DATABASE", self.root / "sessions.db"))
        self.library = self.enterContext(patch.object(transfers, "get_library_path", return_value=str(self.folder)))
        self.enterContext(patch("app.auth.admin_account_created", return_value=True))
        self.base = "/api/upload/transfers"
        self.headers = {"X-Addon-UI-Token": "token"}
        self.client = self.login()
        self.staging = self.root / "staging"
        self.staging.mkdir()
        self.enterContext(patch.object(transfers.addon_storage, "staging_dir", return_value=self.staging))
        self.enterContext(patch.dict(transfers.addons.registrations, {"fixture": Mock()}))

    def login(self):
        client = self.app.test_client()
        with client.session_transaction() as state:
            state.update(_user_id="1", addon_ui_token="token")
        return client

    def start(self, size, name="Example.nsp"):
        response = self.client.post(self.base, headers=self.headers,
                                    json=dict(size=size, libraryId=1, name=name))
        self.assertEqual(response.status_code, 200, response.data)
        return self.base + "/" + response.json["id"]

    def put(self, path, start, data):
        return self.login().put(f"{path}/{start}", headers=self.headers, content_type="application/octet-stream",
                                data=data)

    def finish(self, path):
        return self.client.post(path + "/finish", headers=self.headers)

    def test_out_of_order_parallel_writes_retries_and_no_overwrite(self):
        unit = transfers.MIN_BLOCK
        data = [bytes([index]) * unit for index in range(5)] + [b"end"]
        original = self.folder / "Example.nsp"
        original.write_bytes(b"existing")
        path = self.start(sum(map(len, data)))
        self.assertEqual(self.finish(path).status_code, 409)
        with ThreadPoolExecutor(4) as pool:
            responses = list(pool.map(lambda i: self.put(path, i * unit, data[i]), reversed(range(len(data)))))
        self.assertEqual([r.status_code for r in responses], [200] * len(data))
        self.assertEqual(self.put(path, 0, data[0]).status_code, 200)
        self.assertEqual(self.put(path, 1, data[0]).status_code, 409)
        self.assertEqual(len(self.client.get(path, headers=self.headers).json["blocks"]), len(data))
        result = self.finish(path).json
        self.assertEqual(result["state"], "done")
        self.assertEqual(result, self.finish(path).json)
        self.assertEqual(self.put(path, 0, data[0]).status_code, 409)
        self.assertEqual(original.read_bytes(), b"existing")
        target = self.folder / result["name"]
        self.assertEqual(target.read_bytes(), b"".join(data))
        self.process.assert_called_once_with(str(self.folder), [target])
        self.assertFalse(list(self.folder.glob("*.part")))

    def test_permissions_owner_and_destination(self):
        path = self.start(4)
        self.assertEqual(self.client.get(path).status_code, 403)
        self.user.is_admin = False
        self.assertEqual(self.client.get(path, headers=self.headers).status_code, 403)
        self.user.is_admin = True
        self.user.addon_key = "another"
        self.assertEqual(self.put(path, 0, b"data").status_code, 404)
        self.assertEqual(self.client.delete(path, headers=self.headers).status_code, 404)
        self.user.addon_key = "fixture"
        self.assertEqual(self.put(path, 0, b"data").status_code, 200)
        self.library.return_value = None
        self.assertEqual(self.finish(path).status_code, 409)
        self.assertEqual(self.client.delete(path, headers=self.headers).status_code, 200)
        self.assertFalse(list(self.folder.iterdir()))

    def test_large_size_and_expiry_without_allocating_large_file(self):
        path = self.start(65 * 1024**3)
        self.assertEqual(self.put(path, 0, bytes(transfers.MIN_BLOCK)).status_code, 200)
        self.assertEqual(self.finish(path).status_code, 409)
        with transfers.transaction() as db:
            db.execute("UPDATE transfers SET updated=0")
        transfers.expire_transfers()
        self.assertEqual(self.client.get(path, headers=self.headers).status_code, 404)
        self.assertFalse(list(self.folder.iterdir()))

    def test_archive_ownership_coverage_and_one_time_claim(self):
        from werkzeug.exceptions import Conflict, NotFound
        options = dict(libraryId=1, name="Example.zip", size=5)
        self.assertEqual(self.client.post(self.base, headers=self.headers, json=options).status_code, 400)
        options["archiveAddon"] = "fixture"
        uid = self.client.post(self.base, headers=self.headers, json=options).json["id"]
        path = self.base + "/" + uid
        api = Library("fixture")
        job = self.staging / "job"
        job.mkdir()
        with self.app.test_request_context():
            session["_user_id"] = "1"
            with self.assertRaises(Conflict):
                api.claim_archive(uid, 1, job)
        self.assertEqual(self.put(path, 0, b"bytes").status_code, 200)
        self.assertEqual(self.finish(path).json["state"], "staged")
        self.assertEqual(self.finish(path).json["state"], "staged")
        self.assertFalse(list(self.folder.iterdir()))
        self.process.assert_not_called()
        with self.app.test_request_context():
            session["_user_id"] = "1"
            self.user.addon_key = "replacement"
            with self.assertRaises(NotFound):
                api.claim_archive(uid, 1, job)
            self.user.addon_key = "fixture"
            with self.assertRaises(Conflict):
                Library("other").claim_archive(uid, 1, job)
            with self.assertRaises(Conflict):
                api.claim_archive(uid, 2, job)
            with self.assertRaises(ValueError):
                api.claim_archive(uid, 1, self.folder)
            claimed = api.claim_archive(uid, 1, job)
            self.assertEqual(claimed.read_bytes(), b"bytes")
            with self.assertRaises(Conflict):
                api.claim_archive(uid, 1, job)
        self.assertEqual(self.finish(path).json["state"], "claimed")

    def test_large_archive_and_expiry(self):
        with patch.object(transfers.shutil, "disk_usage", return_value=Mock(free=100 * 1024**3)):
            for ext in ("rar", "zip"):
                data = dict(name="Example." + ext, size=65 * 1024**3, archiveAddon="fixture", libraryId=1)
                result = self.client.post(self.base, headers=self.headers, json=data)
                self.assertEqual(result.status_code, 200)
                data["size"] *= 2
                self.assertEqual(self.client.post(self.base, headers=self.headers, json=data).status_code, 507)
        with transfers.transaction() as db:
            db.execute("UPDATE transfers SET updated=0")
        transfers.expire_transfers()
        self.assertFalse(list(self.staging.iterdir()))

    def test_invalid_uploads(self):
        for size, name in [(0, "Example.nsp"), (True, "Example.xci"), (3, "invalid.txt")]:
            result = self.client.post(self.base, json=dict(libraryId=1, name=name, size=size), headers=self.headers)
            self.assertEqual(result.status_code, 400)
        path = self.start(10)
        self.assertEqual(self.put(path, 0, b"a").status_code, 409)
        self.assertEqual(self.put(path, 9, b"ab").status_code, 409)
        with patch.object(transfers, "MAX_BLOCK", 9):
            self.assertEqual(self.put(path, 0, bytes(10)).status_code, 413)
        self.assertEqual(self.finish(path).status_code, 409)

    def test_restart_recovery_and_processing_failure(self):
        path = self.start(4)
        with transfers.transaction() as db:
            db.execute("INSERT INTO blocks SELECT id,0,4,NULL FROM transfers")
        self.assertEqual(self.put(path, 0, b"data").status_code, 423)
        transfers.recover_transfers()
        self.assertEqual(self.put(path, 0, b"data").status_code, 200)
        self.process.side_effect = RuntimeError("fixture")
        with self.assertLogs(self.app.logger, level="ERROR"):
            self.assertEqual(self.finish(path).json["state"], "warning")
        self.assertEqual(self.finish(path).json["state"], "warning")
        self.process.assert_called_once()

    @unittest.skipUnless(shutil.which("node"), "Node required for the transfer client test")
    def test_browser_engine_against_server(self):
        node = shutil.which("node")
        if int(subprocess.check_output([node, "-p", "process.versions.node.split('.')[0]"])) < 22:
            self.skipTest("Use Node 22+ for browser APIs")

        @self.app.before_request
        def login_fixture():
            session.update(_user_id="1", addon_ui_token="token")

        with make_server("127.0.0.1", 0, self.app, threaded=True) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                script = Path(__file__).with_name("library_upload_client.cjs")
                result = subprocess.run([node, str(script), f"http://127.0.0.1:{server.server_port}{self.base}"],
                                        capture_output=True, timeout=40, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
            finally:
                server.shutdown()
                thread.join()
        size = 5 * 1024**2 + 35
        expected = (bytes(range(251)) * (size // 251 + 1))[:size]
        self.assertEqual((self.folder / "Example.nsp").read_bytes(), expected)
        self.assertFalse(list(self.folder.glob("*.part")))
        self.process.assert_called_once()

    def test_staged_import(self):
        staging = self.root / "stage"
        staging.mkdir()
        source = staging / "Example.xci"
        source.write_bytes(b"data")
        with patch.object(transfers.addon_storage, "staging_dir", return_value=staging), \
                patch.object(transfers.addon_storage, "library_paths", return_value=[self.folder]):
            result = Library("fixture", app=self.app).import_file(source, 1, organize=False)
            self.assertEqual(result.read_bytes(), b"data")
            self.assertFalse(source.exists())
            self.process.assert_called_once_with(str(self.folder), [result], organize=False, scan=True)
            with self.assertRaises(ValueError):
                Library("fixture", app=self.app).import_file(result, 1)
