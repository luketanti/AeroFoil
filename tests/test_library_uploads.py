from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from pathlib import Path
import errno
import struct
import time
from zipfile import ZipFile, ZIP_DEFLATED
import zlib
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


XCI = bytes(256) + b"HEAD" + bytes(252)
NSP = (struct.pack("<4sIII", b"PFS0", 1, 6, 0) +
       struct.pack("<QQII", 0, 7, 0, 0) + b"x.nca\0" + b"example")


def make_zip(entries):
    data = BytesIO()
    with ZipFile(data, "w", ZIP_DEFLATED) as archive:
        for name, payload in entries:
            archive.writestr(name, payload)
    return data.getvalue()


def rar_header(kind, flags, body=b""):
    raw = struct.pack("<BHH", kind, flags, len(body) + 7) + body
    return struct.pack("<H", zlib.crc32(raw) & 65535) + raw


def make_volumes(base):
    # Stored RAR4 spanning two volumes and a ZIP with disk-relative offsets.
    name = b"Volume.xci"
    for i, chunk in enumerate([XCI[:256], XCI[256:]]):
        info = struct.pack("<IIBIIBBHI", len(chunk), len(XCI), 2, zlib.crc32(XCI if i else chunk),
                           0, 20, 0x30, len(name), 32) + name
        data = (b"Rar!\x1a\x07\x00" + rar_header(0x73, 0x11 if i else 0x111, bytes(6)) +
                rar_header(0x74, 0x8001 if i else 0x8002, info) + chunk +
                rar_header(0x7b, 0x4000 if i else 0x4001))
        (base / f"archive.part0{i + 1}.rar").write_bytes(data)
    data = bytearray(b"PK\x07\x08" + make_zip([("Split.xci", XCI)]))
    cd = data.index(b"PK\x01\x02")
    end = data.index(b"PK\x05\x06")
    struct.pack_into("<I", data, cd + 42, 4)
    struct.pack_into("<HH", data, end + 4, 1, 1)
    struct.pack_into("<I", data, end + 16, cd - 50)
    (base / "archive.z01").write_bytes(data[:50])
    (base / "archive.zip").write_bytes(data[50:])


def make_rar():
    name = b"Example.xci"
    info = struct.pack("<IIBIIBBHI", len(XCI), len(XCI), 2, zlib.crc32(XCI),
                       0, 20, 0x30, len(name), 32) + name
    return (b"Rar!\x1a\x07\x00" + rar_header(0x73, 0, bytes(6)) +
            rar_header(0x74, 0x8000, info) + XCI + rar_header(0x7b, 0x4000))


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
        self.settings = self.enterContext(patch.object(transfers, "load_settings", return_value={}))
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

    def enable_staging(self):
        self.settings.return_value = {"library": {"conversion_staging_dir": str(self.staging)}}

    def simulate_separate_drives(self):
        commit = transfers.addon_storage._commit

        def move(source, target):
            if source.is_relative_to(self.staging):
                raise OSError(errno.EXDEV, "Separate volumes")
            self.assertEqual(source.parent, self.folder)
            self.assertEqual(source.suffix, ".part")
            commit(source, target)

        self.enterContext(patch.object(transfers.addon_storage, "_commit", side_effect=move))

    def test_staged_upload_retries_copy_without_reupload_or_overwrite(self):
        self.enable_staging()
        self.simulate_separate_drives()
        path = self.start(4)
        self.settings.return_value = {}
        self.assertEqual(self.put(path, 0, b"data").status_code, 200)
        staged, = self.staging.iterdir()
        self.assertEqual(staged.read_bytes(), b"data")
        self.assertFalse(list(self.folder.iterdir()))
        with patch.object(transfers.MoveProgress, "update", side_effect=OSError("disk full")), self.assertLogs(self.app.logger):
            self.assertEqual(self.finish(path).status_code, 507)
        self.assertFalse(list(self.folder.iterdir()))
        self.process.assert_not_called()
        original = self.folder / "Example.nsp"
        original.write_bytes(b"existing")
        self.assertEqual(self.finish(path).json["state"], "done")
        self.assertEqual(original.read_bytes(), b"existing")
        self.assertEqual((self.folder / "Example (1).nsp").read_bytes(), b"data")
        self.assertFalse(list(self.staging.iterdir()))

    def test_staged_restart_during_copy(self):
        self.enable_staging()
        path = self.start(4)
        self.assertEqual(self.put(path, 0, b"data").status_code, 200)
        with transfers.transaction() as db:
            db.execute("UPDATE transfers SET state='processing'")
        transfers._copy_path(self.folder, path.split("/")[-1]).write_bytes(b"da")
        transfers.recover_transfers()
        self.assertFalse(list(self.folder.iterdir()))
        self.assertEqual(self.finish(path).json["state"], "done")
        self.assertEqual((self.folder / "Example.nsp").read_bytes(), b"data")
        self.assertFalse(list(self.staging.iterdir()))

    def test_archive_extracted_in_staging_before_cross_drive_publication(self):
        self.enable_staging()
        self.simulate_separate_drives()
        extract = transfers.library_archives.extract
        with patch.object(transfers.library_archives, "extract", wraps=extract) as spy:
            self.wait_archive(self.native_archive(make_zip([("Example.nsp", NSP)])))
        archive, _, directory = spy.call_args.args[:3]
        self.assertEqual(archive.parent, self.staging)
        self.assertEqual(directory.parent, self.staging)
        self.assertEqual((self.folder / "Example.nsp").read_bytes(), NSP)
        self.assertFalse(list(self.staging.iterdir()))

    def test_archive_progress_counts_extracted_bytes_across_packages(self):
        self.enable_staging()
        self.simulate_separate_drives()
        first_done = threading.Event()
        resume = threading.Event()
        update = transfers.MoveProgress.update

        def pause_between_packages(move, count):
            move.last_update = None
            update(move, count)
            if count and move.loaded < move.total:
                first_done.set()
                resume.wait(5)

        with patch.object(transfers.MoveProgress, "update", pause_between_packages):
            path = self.native_archive(make_zip([("Example.nsp", NSP), ("Second.xci", XCI)]))
            try:
                self.assertTrue(first_done.wait(5))
                progress = self.client.get(path, headers=self.headers).json["move"]
                self.assertEqual(progress["loaded"], len(NSP))
                self.assertEqual(progress["total"], len(NSP) + len(XCI))
            finally:
                resume.set()
            self.wait_archive(path)
        self.assertIsNone(self.client.get(path, headers=self.headers).json["move"])

    def test_staged_multipart_upload(self):
        from werkzeug.datastructures import FileStorage
        self.enable_staging()
        self.simulate_separate_drives()
        target = self.folder / "Example.nsp"
        file = FileStorage(stream=BytesIO(NSP))
        self.assertEqual(transfers.save_multipart(file, str(target)), str(target))
        self.assertEqual(target.read_bytes(), NSP)
        self.assertFalse(list(self.staging.iterdir()))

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
        options = dict(libraryId=1, name="Example.zip", size=5, extractArchive=False)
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

    def native_archive(self, data, name="Example.zip", legacy=False):
        options = dict(name=name, libraryId=1, size=len(data))
        if not legacy:
            options["extractArchive"] = True
        result = self.client.post(self.base, headers=self.headers, json=options)
        self.assertEqual(result.status_code, 200, result.json)
        path = self.base + "/" + result.json["id"]
        self.assertEqual(self.put(path, 0, data).status_code, 200)
        self.assertEqual(self.finish(path).json["state"], "extracting")
        return path

    def wait_archive(self, path, expected="done"):
        for _ in range(500):
            result = self.client.get(path, headers=self.headers).json
            if result["state"] not in ("extracting", "cancelling", "processing"):
                break
            time.sleep(0.01)
        self.assertEqual(result["state"], expected, result)
        self.assertEqual(self.finish(path).json["state"], expected)
        self.assertFalse(list(self.folder.glob(".aerofoil-*")))
        return result

    def test_volume_boundaries_and_cancel(self):
        unit = transfers.MIN_BLOCK
        data = dict(name="Example.zip", size=2 * unit, libraryId=1, extractArchive=True,
                    layout="zip", sizes=[unit + 1, unit])
        with patch.object(transfers.addon_storage, "seven_zip", return_value="fixture"):
            self.assertEqual(self.client.post(self.base, headers=self.headers, json=data).status_code, 400)
            data["sizes"] = [unit + 1, unit - 1]
            uid = self.client.post(self.base, headers=self.headers, json=data).json["id"]
        path = self.base + "/" + uid
        self.assertEqual(self.put(path, unit, b"b" * unit).status_code, 200)
        self.assertEqual(self.put(path, 0, b"a" * unit).status_code, 200)
        staging = self.folder / (".aerofoil-" + uid + ".part")
        self.assertEqual((staging / "archive.z01").read_bytes(), b"a" * unit + b"b")
        self.assertEqual((staging / "archive.zip").read_bytes(), b"b" * (unit - 1))
        self.assertEqual(self.client.delete(path, headers=self.headers).status_code, 200)
        self.assertFalse(staging.exists())

    def test_invalid_nup_is_rejected_before_publication(self):
        path = self.start(len(NSP), "Example.NUP")
        self.assertEqual(self.put(path, 0, NSP).status_code, 200)
        self.assertEqual(self.finish(path).status_code, 400)
        self.assertFalse((self.folder / "Example.NUP").exists())
        self.process.assert_not_called()

    def test_native_zip_is_checked_then_published_in_one_batch(self):
        (self.folder / "Example.nsp").write_bytes(b"existing")
        data = make_zip([("dir/Example.NSP", NSP), ("Second.xcz", XCI), ("ignore.txt", b"fixture")])
        result = self.wait_archive(self.native_archive(data))
        self.assertIn("2 package", result["message"])
        self.assertEqual((self.folder / "Example.nsp").read_bytes(), b"existing")
        self.assertEqual((self.folder / "Example (1).nsp").read_bytes(), NSP)
        self.assertEqual((self.folder / "Second.xcz").read_bytes(), XCI)
        self.assertEqual(len(list(self.folder.iterdir())), 3)
        self.process.assert_called_once_with(str(self.folder), [self.folder / "Example (1).nsp",
                                                               self.folder / "Second.xcz"])

    def test_native_archive_rejects_bad_batches_before_publication(self):
        for other in [("../unsafe.nsp", NSP), ("dir/example.NSP", NSP), ("Bad.xci", NSP)]:
            data = make_zip([("Example.nsp", NSP), other])
            self.wait_archive(self.native_archive(data), "failed")
        self.wait_archive(self.native_archive(b"invalid"), "failed")
        self.wait_archive(self.native_archive(make_zip([("empty.txt", b"fixture")])), "failed")
        self.assertFalse(list(self.folder.iterdir()))
        self.process.assert_not_called()

    def test_native_cancel_during_extraction(self):
        entered = threading.Event()
        release = threading.Event()

        def extract(path, suffix, directory, progress, cancelled, *, volumes=1):
            entered.set()
            release.wait(5)
            return []

        with patch.object(transfers.library_archives, "extract", extract):
            path = self.native_archive(make_zip([("Example.nsp", NSP)]))
            try:
                self.assertTrue(entered.wait(5))
                self.assertTrue(self.client.delete(path, headers=self.headers).json["cancelled"])
            finally:
                release.set()
            self.wait_archive(path, "cancelled")
        self.assertFalse(list(self.folder.iterdir()))
        self.process.assert_not_called()

    def test_cached_upload_page_without_archive_flag(self):
        data = make_zip([("Example.nsp", NSP)])
        self.wait_archive(self.native_archive(data, "Example [v1].ZIP", legacy=True))
        self.assertEqual((self.folder / "Example.nsp").read_bytes(), NSP)
        with patch.object(transfers.addon_storage, "seven_zip", return_value=None):
            options = dict(name="Example [v1].rar", libraryId=1, size=1)
            result = self.client.post(self.base, headers=self.headers, json=options)
            self.assertEqual(result.status_code, 400)
            self.assertIn("7-Zip", result.json["error"])

    @unittest.skipUnless(transfers.addon_storage.seven_zip(), "7-Zip unavailable")
    def test_cached_rar_upload(self):
        self.wait_archive(self.native_archive(make_rar(), "Example [v1][fixture].rar", legacy=True))
        self.assertEqual((self.folder / "Example.xci").read_bytes(), XCI)

    def test_native_rar_missing_tool(self):
        with patch.object(transfers.addon_storage, "seven_zip", return_value=None):
            data = dict(name="Example.rar", libraryId=1, size=1, extractArchive=True)
            result = self.client.post(self.base, headers=self.headers, json=data)
            self.assertEqual(result.status_code, 400)
            self.assertIn("7-Zip", result.json["error"])

    @unittest.skipUnless(transfers.addon_storage.seven_zip(), "7-Zip unavailable")
    def test_native_rar(self):
        self.wait_archive(self.native_archive(make_rar(), "Example.RAR"))
        self.assertEqual((self.folder / "Example.xci").read_bytes(), XCI)
        self.process.assert_called_once()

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

        self.enable_staging()
        self.simulate_separate_drives()
        sample = threading.Event()
        update = transfers.MoveProgress.update

        def wait_for_sample(move, count):
            if count and move.loaded == 0 and move.total > 1024**2:
                move.last_update = None
                update(move, count)
                self.assertTrue(sample.wait(5))
            else:
                update(move, count)

        self.enterContext(patch.object(transfers.MoveProgress, "update", wait_for_sample))

        @self.app.after_request
        def observe_sample(response):
            if response.is_json and (response.get_json().get("move") or {}).get("loaded"):
                sample.set()
            return response

        @self.app.before_request
        def login_fixture():
            session.update(_user_id="1", addon_ui_token="token")

        with make_server("127.0.0.1", 0, self.app, threaded=True) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                script = Path(__file__).with_name("library_upload_client.cjs")
                fixture = self.root / "fixture.zip"
                fixture.write_bytes(make_zip([("Browser.nsp", NSP)]))
                if transfers.addon_storage.seven_zip():
                    make_volumes(self.root)
                result = subprocess.run([node, str(script), f"http://127.0.0.1:{server.server_port}{self.base}",
                                         str(fixture)],
                                        capture_output=True, timeout=40, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
            finally:
                server.shutdown()
                thread.join()
        size = 5 * 1024**2 + 35
        expected = (bytes(range(251)) * (size // 251 + 1))[:size]
        self.assertEqual((self.folder / "Example.nsp").read_bytes(), expected)
        self.assertFalse(list(self.folder.glob("*.part")))
        if transfers.addon_storage.seven_zip():
            for leaf in ("Volume.xci", "Split.xci"):
                self.assertEqual((self.folder / leaf).read_bytes(), XCI)
        self.assertEqual(self.process.call_count, 5 if transfers.addon_storage.seven_zip() else 3)
        self.assertEqual((self.folder / "Browser.nsp").read_bytes(), NSP)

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
