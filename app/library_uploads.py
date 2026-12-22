"""Resumable library uploads. Only the metadata transactions serialize writers."""
from contextlib import contextmanager
import hashlib
import hmac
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

from app import addon_storage
from app.auth import access_required
from app.addons import addons
from app.constants import ALLOWED_EXTENSIONS, DATA_DIR
from app.db import get_library_path

routes = Blueprint("library_uploads", __name__, url_prefix="/api/upload/transfers")
DATABASE = Path(DATA_DIR) / "tmp" / "library-transfers.sqlite3"
MAX_BLOCK = 64 * 1024 * 1024
MIN_BLOCK = 256 * 1024
EXPIRE = 48 * 3600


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
            yield db
    finally:
        db.close()


def destination(library_id):
    if type(library_id) is not int or library_id <= 0 or library_id > 2**63 - 1:
        raise ValueError("Invalid library ID.")
    path = get_library_path(library_id)
    if not path or not Path(path).expanduser().is_dir():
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
TRANSFER_QUERY = """SELECT transfers.*, archive_staging.addon, archive_staging.staging
                    FROM transfers LEFT JOIN archive_staging USING(id)"""


def partial(row):
    return Path(row["staging"] or row["folder"]).expanduser().absolute() / (".aerofoil-" + row["id"] + ".part")


def recover_transfers():
    """Run before the standalone server accepts requests, with no active writers."""
    if DATABASE.exists():
        with transaction() as db:
            db.execute("DELETE FROM blocks WHERE digest IS NULL")
            db.execute("UPDATE transfers SET state='warning', message=? WHERE state='processing'",
                       ("File saved. Processing was interrupted. Run a library scan.",))
        expire_transfers()


def expire_transfers():
    if not DATABASE.exists():
        return
    with transaction() as db:
        for row in db.execute(TRANSFER_QUERY + " WHERE updated < ?", (time.time() - EXPIRE,)).fetchall():
            try:
                if row["state"] in ("open", "staged"):
                    partial(row).unlink(missing_ok=True)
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
    return jsonify(error="Could not write upload. Check library permissions and disk space."), 507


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
    request.max_content_length = 8192
    data = request.get_json()
    if not isinstance(data, dict) or not isinstance(data.get("name"), str):
        abort(400, "Provide a filename.")
    size = data.get("size")
    name = secure_filename(data["name"])
    addon = data.get("archiveAddon")
    if addon is not None:
        if not isinstance(addon, str) or addon not in addons.registrations:
            abort(404, "Add-on unavailable.")
        suffix = Path(data["name"]).suffix.lower()
        if suffix not in (".zip", ".rar"):
            abort(400, "Expected ZIP or RAR.")
        name = "archive" + suffix
    elif Path(name).suffix.lower()[1:] not in ALLOWED_EXTENSIONS or len(name.encode()) > 240:
        abort(400, "Choose an NSP, NSZ, XCI or XCZ file with a valid name.")
    if type(size) is not int or not 0 < size <= 2**53 - 1:
        abort(400, "Invalid file size.")
    try:
        folder = destination(data.get("libraryId"))
        if addon:
            staging = addon_storage.staging_dir(addon)
            if size > shutil.disk_usage(staging).free:
                return jsonify(error="Insufficient staging space for the archive."), 507
    except ValueError as exc:
        abort(400, str(exc))
    uid = secrets.token_hex(24)
    with transaction() as db:
        db.execute("INSERT INTO transfers VALUES (?, ?, ?, ?, ?, ?, ?, 'open', '')",
                   (uid, current_user.addon_key, data["libraryId"], str(folder), name, size, time.time()))
        if addon:
            db.execute("INSERT INTO archive_staging VALUES (?, ?, ?)", (uid, addon, str(staging)))
        partial(transfer(db, uid)).touch(mode=0o600, exist_ok=False)
    return jsonify(id=uid, name=name, size=size, state="open", blocks=[])


@routes.get("/<uid>")
def status(uid):
    with transaction() as db:
        row = transfer(db, uid)
        blocks = db.execute("SELECT start, stop, digest FROM blocks WHERE id=? ORDER BY start", (uid,))
        return jsonify(id=uid, name=row["name"], size=row["size"], libraryId=row["library"],
                       state=row["state"], message=row["message"], blocks=[list(b) for b in blocks])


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
        path = partial(row)
        if path.is_symlink() or not path.is_file():
            abort(409, "Staging file is unavailable.")
        digest = hashlib.sha256()
        with path.open("r+b") as output:
            output.seek(offset)
            remaining = length
            while remaining:
                chunk = request.stream.read(min(remaining, 1024 * 1024))
                if not chunk:
                    abort(400, "Truncated upload block.")
                output.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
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
        if row["state"] == "claimed":
            # The add-on owns extraction now. Only forget the transfer receipt.
            db.execute("DELETE FROM transfers WHERE id=?", (uid,))
            return jsonify(cancelled=False)
        if row["state"] not in ("open", "staged"):
            abort(409, "Upload has already been published.")
        if db.execute("SELECT 1 FROM blocks WHERE id=? AND digest IS NULL", (uid,)).fetchone():
            abort(423, "Wait for pending writes.")
        partial(row).unlink(missing_ok=True)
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


@routes.post("/<uid>/finish")
def finish(uid):
    with transaction() as db:
        row = transfer(db, uid)
        if row["state"] != "open":
            return jsonify(state=row["state"], name=row["name"], message=row["message"])
        received = db.execute("SELECT sum(stop-start) FROM blocks WHERE id=? AND digest IS NOT NULL",
                              (uid,)).fetchone()[0]
        path = partial(row)
        if received != row["size"] or path.is_symlink() or not path.is_file() or path.stat().st_size != received:
            abort(409, "Upload is incomplete.")
        if row["addon"]:
            db.execute("UPDATE transfers SET state='staged', updated=? WHERE id=?", (time.time(), uid))
            return jsonify(state="staged", name=row["name"])
        folder = path.parent
        target = folder / row["name"]
        suffix = 0
        while True:
            try:
                addon_storage._commit(path, target)
                break
            except FileExistsError:
                suffix += 1
                base = Path(row["name"])
                target = folder / f"{base.stem} ({suffix}){base.suffix}"
        db.execute("UPDATE transfers SET state='processing', name=?, updated=? WHERE id=?",
                   (target.name, time.time(), uid))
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
