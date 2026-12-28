"""Resumable library uploads. Only the metadata transactions serialize writers."""
from concurrent.futures import CancelledError, ThreadPoolExecutor
from contextlib import contextmanager
import errno
import hashlib
import hmac
import json
import logging
from pathlib import Path
import secrets
import shutil
import sqlite3
import time

from flask import Blueprint, current_app, jsonify, request, session
from flask_login import current_user
from werkzeug.exceptions import HTTPException, abort
from werkzeug.utils import secure_filename

from app import addon_storage, library_archives
from app.auth import access_required
from app.addons import addons
from app.constants import ALLOWED_EXTENSIONS, DATA_DIR
from app.db import get_library_path, library_available
from app.settings import load_settings

routes = Blueprint("library_uploads", __name__, url_prefix="/api/upload/transfers")
DATABASE = Path(DATA_DIR) / "tmp" / "library-transfers.sqlite3"
MAX_BLOCK = 64 * 1024 * 1024
MIN_BLOCK = 256 * 1024
EXPIRE = 48 * 3600
ARCHIVES = (".zip", ".rar")
_archive_workers = ThreadPoolExecutor(max_workers=1, thread_name_prefix="library-extract")


@contextmanager
def transaction():
    DATABASE.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DATABASE, timeout=15)
    db.row_factory = sqlite3.Row
    try:
        with db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS transfers (
                id TEXT PRIMARY KEY, owner TEXT, library INTEGER, folder TEXT, name TEXT,
                size INTEGER, updated REAL, state TEXT, message TEXT)""")
            db.execute("""CREATE TABLE IF NOT EXISTS blocks (
                id TEXT REFERENCES transfers ON DELETE CASCADE, start INTEGER, stop INTEGER,
                digest TEXT, PRIMARY KEY(id, start))""")
            db.execute("""CREATE TABLE IF NOT EXISTS archive_staging (
                id TEXT PRIMARY KEY REFERENCES transfers ON DELETE CASCADE,
                addon TEXT NOT NULL, staging TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS archive_volumes (
                id TEXT PRIMARY KEY REFERENCES transfers ON DELETE CASCADE,
                layout TEXT NOT NULL, sizes TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS move_progress (
                id TEXT PRIMARY KEY REFERENCES transfers ON DELETE CASCADE,
                loaded INTEGER, total INTEGER, started REAL)""")
            yield db
    finally:
        db.close()


def destination(library_id):
    if type(library_id) is not int or library_id <= 0 or library_id > 2**63 - 1:
        raise ValueError("Invalid library ID.")
    path = get_library_path(library_id)
    if not path or not library_available(Path(path).expanduser()):
        raise ValueError("Library is unavailable.")
    return path


def import_file(name, source, library_id, *, filename=None, organize=True, scan=True, cancelled=None):
    folder = destination(library_id)
    if not Path(source).is_file() or not Path(source).stat().st_size:
        raise ValueError("Expected a nonempty staged package.")
    target = addon_storage.publish_file(name, source, Path(folder).expanduser().absolute(),
                                        filename or Path(source).name, cancelled)
    current_app.extensions["process_library_upload"](folder, [target], organize=organize, scan=scan)
    return target


# Keep archive metadata separate so pre-existing package sessions still resume.
TRANSFER_QUERY = """SELECT transfers.*, archive_staging.addon, archive_staging.staging,
                    archive_volumes.layout, archive_volumes.sizes
                    FROM transfers LEFT JOIN archive_staging USING(id) LEFT JOIN archive_volumes USING(id)"""


def upload_staging():
    configured = load_settings().get("library", {}).get("conversion_staging_dir")
    if configured:
        directory = Path(configured).expanduser().absolute()
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        return directory


def partial(row):
    return Path(row["staging"] or row["folder"]).expanduser().absolute() / (".aerofoil-" + row["id"] + ".part")


def volume_files(row):
    """Only server-generated paths. Order matches the browser's logical byte stream."""
    path = partial(row)
    if not row["layout"]:
        return [(path, row["size"])]
    sizes = json.loads(row["sizes"])
    result = []
    for i, size in enumerate(sizes):
        if row["layout"] == "zip":
            name = "archive.zip" if i == len(sizes) - 1 else f"archive.z{i + 1:02}"
        elif row["layout"] == "rar":
            name = "archive.rar" if not i else f"archive.{chr(114 + (i - 1) // 100)}{(i - 1) % 100:02}"
        else:
            name = f"archive.part{i + 1:03}.rar"
        result.append((path / name, size))
    return result


def remove_partial(row):
    path = partial(row)
    if row["layout"] and path.is_dir() and not path.is_symlink():
        for volume, _ in volume_files(row):
            volume.unlink(missing_ok=True)
        path.rmdir()
    else:
        path.unlink(missing_ok=True)


def recover_transfers():
    """Run before the standalone server accepts requests, with no active writers."""
    if DATABASE.exists():
        with transaction() as db:
            db.execute("DELETE FROM blocks WHERE digest IS NULL")
            db.execute("DELETE FROM move_progress")
            for row in db.execute(TRANSFER_QUERY + " WHERE state IN ('extracting','cancelling','processing')").fetchall():
                if row["state"] == "processing":
                    _copy_path(row["folder"], row["id"]).unlink(missing_ok=True)
                    if not row["name"].endswith(ARCHIVES) and partial(row).is_file():
                        # Final copy was interrupted. The staged blocks are still valid.
                        db.execute("UPDATE transfers SET state='open', message='' WHERE id=?", (row["id"],))
                        continue
                if not row["addon"] and row["name"].endswith(ARCHIVES):
                    _cleanup_archive(row)
                    if row["state"] != "processing":
                        db.execute("UPDATE transfers SET state='failed', message=? WHERE id=?",
                                   ("Extraction interrupted. Upload the archive again.", row["id"]))
            db.execute("UPDATE transfers SET state='warning', message=? WHERE state='processing'",
                       ("File saved. Processing was interrupted. Run a library scan.",))
        expire_transfers()


def expire_transfers():
    if not DATABASE.exists():
        return
    with transaction() as db:
        for row in db.execute(TRANSFER_QUERY + " WHERE updated < ?", (time.time() - EXPIRE,)).fetchall():
            try:
                if row["state"] in ("extracting", "cancelling", "processing"):
                    continue
                if row["state"] in ("open", "staged"):
                    remove_partial(row)
                db.execute("DELETE FROM transfers WHERE id=?", (row["id"],))
            except OSError:
                logging.getLogger(__name__).warning("Could not remove expired transfer %s", row["id"])


@routes.before_request
@access_required("admin")
def authorize():
    token = session.get("addon_ui_token")
    supplied = request.headers.get("X-Addon-UI-Token", "")
    if not current_user.addon_key or not token or not hmac.compare_digest(token.encode(), supplied.encode()):
        abort(403)


@routes.errorhandler(HTTPException)
def request_error(error):
    return jsonify(error=error.description), error.code


@routes.errorhandler(OSError)
def storage_error(error):
    current_app.logger.exception("Library upload filesystem error")
    return jsonify(error="Could not write upload. Check staging and library permissions and disk space."), 507


def transfer(db, uid, *, check_folder=True):
    row = db.execute(TRANSFER_QUERY + " WHERE id=? AND owner=?", (uid, current_user.addon_key)).fetchone()
    if not row:
        abort(404, "Upload expired or unavailable.")
    if check_folder and row["state"] in ("open", "staged"):
        try:
            if row["addon"] and (row["addon"] not in addons.registrations or
                                 addon_storage.staging_dir(row["addon"]) != Path(row["staging"])):
                abort(409, "Add-on or staging directory changed.")
            if destination(row["library"]) != row["folder"]:
                abort(409, "Destination library changed.")
        except ValueError as exc:
            abort(409, str(exc))
    return row


@routes.post("")
def start():
    request.max_content_length = 32768
    data = request.get_json()
    if not isinstance(data, dict) or not isinstance(data.get("name"), str):
        abort(400, "Provide a filename.")
    size = data.get("size")
    name = secure_filename(data["name"])
    addon = data.get("archiveAddon")
    suffix = Path(data["name"]).suffix.lower()
    layout = data.get("layout")
    if layout is not None:
        sizes = data.get("sizes")
        if (addon is not None or data.get("extractArchive") is not True
                or layout not in ("zip", "rar", "part")
                or suffix != (".zip" if layout == "zip" else ".rar")
                or not isinstance(sizes, list) or not 2 <= len(sizes) <= (901 if layout == "rar" else 1000)
                or any(type(n) is not int or n <= 0 for n in sizes) or sum(sizes) != size):
            abort(400, "Invalid archive volume set.")
    # Older Upload pages omit the extraction flag. Keep explicit opt-outs intact.
    if addon is not None or data.get("extractArchive", suffix in ARCHIVES) is True:
        if addon is not None and (not isinstance(addon, str) or addon not in addons.registrations):
            abort(404, "Add-on unavailable.")
        if suffix not in ARCHIVES:
            abort(400, "Expected ZIP or RAR.")
        if not addon and (layout or suffix == ".rar") and not addon_storage.seven_zip():
            abort(400, "Install 7-Zip on the server with support for this archive or extract locally.")
        name = "archive" + suffix
    elif Path(name).suffix.lower()[1:] not in ALLOWED_EXTENSIONS or len(name.encode()) > 240:
        abort(400, "Choose an NSP, NSZ, XCI, XCZ, NUP, ZIP or RAR file with a valid name.")
    if type(size) is not int or not 0 < size <= 2**53 - 1:
        abort(400, "Invalid file size.")
    try:
        folder = destination(data.get("libraryId"))
        staging = addon_storage.staging_dir(addon) if addon else upload_staging()
        if staging or name.endswith(ARCHIVES):
            if size > shutil.disk_usage(staging or Path(folder).expanduser()).free:
                return jsonify(error="Insufficient staging space for the upload."), 507
    except ValueError as exc:
        abort(400, str(exc))
    uid = secrets.token_hex(24)
    with transaction() as db:
        db.execute("INSERT INTO transfers VALUES (?, ?, ?, ?, ?, ?, ?, 'open', '')",
                   (uid, current_user.addon_key, data["libraryId"], str(folder), name, size, time.time()))
        if staging:
            # Pin the path for resume and cleanup. An empty add-on denotes a native transfer.
            db.execute("INSERT INTO archive_staging VALUES (?, ?, ?)", (uid, addon or "", str(staging)))
        if layout:
            db.execute("INSERT INTO archive_volumes VALUES (?, ?, ?)", (uid, layout, json.dumps(sizes)))
        row = transfer(db, uid)
        if layout:
            partial(row).mkdir(mode=0o700)
        try:
            for path, _ in volume_files(row):
                path.touch(mode=0o600, exist_ok=False)
        except OSError:
            if layout:
                remove_partial(row)
            raise
    return jsonify(id=uid, name=name, size=size, state="open", blocks=[])


@routes.get("/<uid>")
def status(uid):
    with transaction() as db:
        row = transfer(db, uid)
        blocks = []
        if row["state"] != "processing":
            blocks = db.execute("SELECT start, stop, digest FROM blocks WHERE id=? ORDER BY start", (uid,))
        move = db.execute("SELECT loaded, total, started FROM move_progress WHERE id=?", (uid,)).fetchone()
        progress = None
        if move:
            elapsed = max(time.time() - move["started"], 0.001)
            progress = dict(loaded=move["loaded"], total=move["total"], bytesPerSecond=move["loaded"] / elapsed)
        return jsonify(id=uid, name=row["name"], size=row["size"], libraryId=row["library"],
                       state=row["state"], message=row["message"], blocks=[list(b) for b in blocks], move=progress)


@routes.put("/<uid>/<int:offset>")
def write_block(uid, offset):
    request.max_content_length = MAX_BLOCK
    length = request.content_length
    if request.mimetype != "application/octet-stream" or not length:
        abort(400, "Expected a binary block with Content-Length.")
    if length > MAX_BLOCK:
        abort(413)
    end = offset + length
    with transaction() as db:
        row = transfer(db, uid)
        if row["state"] != "open" or end > row["size"] or (length < MIN_BLOCK and end != row["size"]):
            abort(409, "Invalid upload range or closed transfer.")
        # Accepted ranges never overlap. Only the last preceding interval can intersect.
        existing = db.execute("SELECT * FROM blocks WHERE id=? AND start<? ORDER BY start DESC LIMIT 1",
                              (uid, end)).fetchone()
        if existing and existing["stop"] > offset:
            if existing["start"] == offset and existing["stop"] == end:
                if existing["digest"]:
                    return jsonify(received=length)
                abort(423, "Block is still being written.")
            abort(409, "Overlapping upload range.")
        db.execute("INSERT INTO blocks VALUES (?, ?, ?, NULL)", (uid, offset, end))
        db.execute("UPDATE transfers SET updated=? WHERE id=?", (time.time(), uid))

    # Each worker owns a disjoint range and an independent file descriptor.
    try:
        if partial(row).is_symlink():
            abort(409, "Staging location is unavailable.")
        digest = hashlib.sha256()
        base = 0
        for path, size in volume_files(row):
            start = max(offset, base)
            stop = min(end, base + size)
            position = start - base
            base += size
            if stop <= start:
                continue
            if path.is_symlink() or not path.is_file():
                abort(409, "Staging file is unavailable.")
            with path.open("r+b") as output:
                output.seek(position)
                remaining = stop - start
                while remaining:
                    chunk = request.stream.read(min(remaining, 1024 * 1024))
                    if not chunk:
                        abort(400, "Truncated upload block.")
                    output.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
            if stop == end:
                break
        with transaction() as db:
            db.execute("UPDATE blocks SET digest=? WHERE id=? AND start=?", (digest.hexdigest(), uid, offset))
    except BaseException:
        with transaction() as db:
            db.execute("DELETE FROM blocks WHERE id=? AND start=? AND digest IS NULL", (uid, offset))
        raise
    return jsonify(received=length)


@routes.delete("/<uid>")
def cancel(uid):
    with transaction() as db:
        row = transfer(db, uid, check_folder=False)
        if row["state"] in ("extracting", "cancelling"):
            db.execute("UPDATE transfers SET state='cancelling' WHERE id=?", (uid,))
            return jsonify(cancelled=True)
        if row["state"] in ("failed", "cancelled"):
            db.execute("DELETE FROM transfers WHERE id=?", (uid,))
            return jsonify(cancelled=True)
        if row["state"] == "claimed":
            # The add-on owns extraction now. Only forget the transfer receipt.
            db.execute("DELETE FROM transfers WHERE id=?", (uid,))
            return jsonify(cancelled=False)
        if row["state"] not in ("open", "staged"):
            abort(409, "Upload has already been published.")
        if db.execute("SELECT 1 FROM blocks WHERE id=? AND digest IS NULL", (uid,)).fetchone():
            abort(423, "Wait for pending writes.")
        remove_partial(row)
        db.execute("DELETE FROM transfers WHERE id=?", (uid,))
    return jsonify(cancelled=True)


def claim_archive(addon, uid, library_id, directory):
    """Move a verified archive to a private per-job directory exactly once."""
    if not current_user.is_authenticated or not current_user.has_access("admin"):
        abort(403)
    if not isinstance(uid, str) or type(library_id) is not int:
        abort(400)
    with transaction() as db:
        row = transfer(db, uid)
        if row["addon"] != addon or row["library"] != library_id or row["state"] != "staged":
            abort(409, "Archive is not ready for this add-on and library.")
        folder = Path(directory).resolve(strict=True)
        if not folder.is_dir() or Path(row["staging"]) not in folder.parents:
            raise ValueError("Choose a private temporary directory under add-on staging.")
        path = partial(row)
        if path.is_symlink() or not path.is_file() or path.stat().st_size != row["size"]:
            abort(409, "Staged archive changed.")
        target = folder / row["name"]
        addon_storage._commit(path, target)
        # Retain the receipt if the client loses the add-on's acknowledgement.
        db.execute("UPDATE transfers SET state='claimed', updated=? WHERE id=?", (time.time(), uid))
        db.execute("DELETE FROM blocks WHERE id=?", (uid,))
        return target


def _copy_path(folder, uid):
    return Path(folder).expanduser().absolute() / f".aerofoil-{uid}.copy.part"


class MoveProgress:
    """Track bytes across a package or a whole extracted batch, only for cross-drive copies."""

    def __init__(self, uid, total):
        self.uid = uid
        self.total = total
        self.loaded = 0
        self.started = None
        self.last_update = None

    def update(self, count):
        self.loaded += count
        now = time.monotonic()
        if self.last_update is not None and now - self.last_update < 0.4 and self.loaded < self.total:
            return
        if self.started is None:
            self.started = time.time()
        with transaction() as db:
            db.execute("INSERT OR REPLACE INTO move_progress VALUES (?, ?, ?, ?)",
                       (self.uid, self.loaded, self.total, self.started))
        self.last_update = now

    def clear(self):
        if self.started is not None:
            with transaction() as db:
                db.execute("DELETE FROM move_progress WHERE id=?", (self.uid,))


def _publish(source, folder, name, uid, move=None):
    folder = Path(folder).expanduser().absolute()
    try:
        return _commit_unique(source, folder, name)
    except OSError as exc:
        if exc.errno != errno.EXDEV and getattr(exc, "winerror", None) != 17:
            raise

    # Across volumes, copy once and resolve naming collisions on the library drive.
    temporary = _copy_path(folder, uid)
    output = temporary.open("xb")
    try:
        with output, source.open("rb") as stream:
            if move:
                move.update(0)
            while chunk := stream.read(1024 * 1024):
                output.write(chunk)
                if move:
                    move.update(len(chunk))
        target = _commit_unique(temporary, folder, name)
    finally:
        temporary.unlink(missing_ok=True)
    try:
        source.unlink()
    except OSError:
        logging.getLogger(__name__).exception("Could not remove staged upload %s", source)
    return target


def save_multipart(file, destination_path):
    staging = upload_staging()
    if not staging:
        file.save(destination_path)
        return destination_path
    target = Path(destination_path)
    uid = secrets.token_hex(24)
    source = staging / f".aerofoil-{uid}.part"
    try:
        with source.open("xb") as output:
            file.save(output)
        return str(_publish(source, target.parent, target.name, uid))
    finally:
        source.unlink(missing_ok=True)


def _commit_unique(source, folder, name):
    base = Path(name)
    target = folder / name
    suffix = 0
    while True:
        try:
            addon_storage._commit(source, target)
            return target
        except FileExistsError:
            suffix += 1
            target = folder / f"{base.stem} ({suffix}){base.suffix}"


def _cleanup_archive(row):
    path = partial(row)
    directory = path.with_suffix(".unpack")
    try:
        remove_partial(row)
        if directory.is_dir() and not directory.is_symlink() and directory.resolve().parent == path.parent.resolve():
            for child in directory.iterdir():
                if child.name.isdecimal():
                    child.unlink(missing_ok=True)
            directory.rmdir()
    except OSError:
        logging.getLogger(__name__).exception("Failed to clean archive workspace %s", directory)


def _extract_archive(app, row):
    uid = row["id"]
    path = partial(row)
    directory = path.with_suffix(".unpack")
    published = []
    state, message = "failed", "Could not extract archive. Check the file and available disk space."
    last_check = last_progress = 0
    stopped = False

    def cancelled():
        nonlocal last_check, stopped
        if stopped:
            return True
        now = time.monotonic()
        if now - last_check < 0.25:
            return False
        last_check = now
        with transaction() as db:
            stopped = not db.execute("SELECT 1 FROM transfers WHERE id=? AND state='extracting'", (uid,)).fetchone()
        return stopped

    def progress(text):
        nonlocal last_progress
        now = time.monotonic()
        if now - last_progress >= 0.5:
            with transaction() as db:
                db.execute("UPDATE transfers SET message=?, updated=? WHERE id=?", (text, time.time(), uid))
            last_progress = now

    try:
        if cancelled():
            raise CancelledError()
        directory.mkdir(mode=0o700)
        progress("Inspecting archive...")
        volumes = volume_files(row)
        entry = volumes[-1 if row["layout"] == "zip" else 0][0]
        packages = library_archives.extract(entry, Path(row["name"]).suffix, directory, progress, cancelled,
                                            volumes=len(volumes))
        with app.app_context():
            if destination(row["library"]) != row["folder"]:
                raise library_archives.ArchiveError("Destination library changed.")
            with transaction() as db:
                transition = db.execute("UPDATE transfers SET state='processing', message=? "
                                        "WHERE id=? AND state='extracting'", ("Processing library...", uid))
                if not transition.rowcount:
                    raise CancelledError()
            move = MoveProgress(uid, sum(source.stat().st_size for source, _ in packages))
            try:
                for source, name in packages:
                    published.append(_publish(source, row["folder"], name, uid, move))
            finally:
                move.clear()
                if published:
                    app.extensions["process_library_upload"](row["folder"], published)
            state, message = "done", f"Imported {len(published)} package(s) from archive."
    except CancelledError:
        state, message = "cancelled", "Extraction cancelled."
    except library_archives.ArchiveError as exc:
        message = str(exc)
    except Exception:
        app.logger.exception("Library archive processing failed for %s", uid)
        if published:
            state = "warning"
            message = f"Saved {len(published)} package(s). Processing failed. Check the library and run a scan."
    finally:
        _cleanup_archive(row)
        with transaction() as db:
            db.execute("UPDATE transfers SET state=?, message=?, updated=? WHERE id=?",
                       (state, message, time.time(), uid))


@routes.post("/<uid>/finish")
def finish(uid):
    with transaction() as db:
        row = transfer(db, uid)
        if row["state"] != "open":
            return jsonify(state=row["state"], name=row["name"], message=row["message"])
        received = db.execute("SELECT sum(stop-start) FROM blocks WHERE id=? AND digest IS NOT NULL",
                              (uid,)).fetchone()[0]
        path = partial(row)
        if (received != row["size"] or path.is_symlink()
                or any(p.is_symlink() or not p.is_file() or p.stat().st_size != n for p, n in volume_files(row))):
            abort(409, "Upload is incomplete.")
        if row["addon"]:
            db.execute("UPDATE transfers SET state='staged', updated=? WHERE id=?", (time.time(), uid))
            return jsonify(state="staged", name=row["name"])
        archive = row["name"].endswith(ARCHIVES)
        if archive:
            db.execute("UPDATE transfers SET state='extracting', message=?, updated=? WHERE id=?",
                       ("Waiting for extraction...", time.time(), uid))
            db.execute("DELETE FROM blocks WHERE id=?", (uid,))
        else:
            if row["name"].lower().endswith(".nup"):
                from app.nup import read_packages
                try:
                    with path.open("rb") as stream:
                        read_packages(stream)
                except ValueError as exc:
                    abort(400, str(exc))
            db.execute("UPDATE transfers SET state='processing', updated=? WHERE id=?", (time.time(), uid))
    if archive:
        _archive_workers.submit(_extract_archive, current_app._get_current_object(), row)
        return jsonify(state="extracting", name=row["name"], message="Waiting for extraction...")
    # Do not hold the SQLite writer lock during a potentially large cross-drive copy.
    move = MoveProgress(uid, row["size"])
    try:
        target = _publish(path, row["folder"], row["name"], uid, move)
    except OSError:
        with transaction() as db:
            db.execute("DELETE FROM move_progress WHERE id=?", (uid,))
            db.execute("UPDATE transfers SET state='open' WHERE id=?", (uid,))
        raise
    with transaction() as db:
        db.execute("DELETE FROM move_progress WHERE id=?", (uid,))
        db.execute("UPDATE transfers SET name=? WHERE id=?", (target.name, uid))
        db.execute("DELETE FROM blocks WHERE id=?", (uid,))
    state, message = "done", ""
    try:
        current_app.extensions["process_library_upload"](row["folder"], [target])
    except Exception:
        current_app.logger.exception("Published upload %s needs library processing", uid)
        state, message = "warning", "File saved. Library processing failed. Run a library scan."
    with transaction() as db:
        db.execute("UPDATE transfers SET state=?, message=? WHERE id=?", (state, message, uid))
    return jsonify(state=state, name=target.name, message=message)
