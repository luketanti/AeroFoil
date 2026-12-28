"""Inspect archives and stream validated packages to private, server-named files."""
from contextlib import contextmanager, ExitStack
from concurrent.futures import CancelledError
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
from threading import Event, Thread
from time import monotonic
import zipfile

from app.addon_storage import seven_zip
from app.constants import ALLOWED_EXTENSIONS


class ArchiveError(Exception):
    """Safe upload feedback for the administrator."""


class NoPackagesError(ArchiveError):
    """The archive is readable but holds nothing to import."""


def _package_name(name):
    parts = name.replace("\\", "/").split("/")
    leaf = parts[-1]
    if (any(p in ("", ".", "..") for p in parts) or re.search(r'[\x00-\x1f<>:"|?*]', name)
            or name.startswith("@") or leaf.startswith((".", " ")) or len(leaf.encode()) > 240
            or re.fullmatch(r"(?i)con|prn|aux|nul|com\d|lpt\d", leaf.split(".")[0].strip())):
        raise ArchiveError("Unsafe package filename in archive.")
    return leaf[:-4] + leaf[-4:].lower()


def _validate(path, name):
    size = path.stat().st_size
    with path.open("rb") as stream:
        if name.lower().endswith(".nup"):
            from app.nup import read_packages
            try:
                read_packages(stream)
            except ValueError as exc:
                raise ArchiveError(str(exc)) from exc
            return
        header = stream.read(512)
        if name.endswith((".nsp", ".nsz")):
            if len(header) >= 16 and header.startswith(b"PFS0"):
                count, strings = struct.unpack_from("<II", header, 4)
                start = 16 + 24 * count + strings
                if 0 < count <= 65536 and 0 < strings <= 16 * 1024**2 and start < size:
                    stream.seek(16)
                    for _ in range(count):
                        offset, length, index, _ = struct.unpack("<QQII", stream.read(24))
                        if start + offset + length > size or index >= strings:
                            break
                    else:
                        return
        elif len(header) == 512 and header[256:260] == b"HEAD":
            return
    raise ArchiveError("Invalid package header or extension in archive.")


def _check_directory(path):
    # Bound central directory allocation before ZipFile constructs member objects.
    with path.open("rb") as stream:
        stream.seek(max(0, path.stat().st_size - 65557))
        tail = stream.read()
        pos = tail.rfind(b"PK\x05\x06")
        if pos < 0 or len(tail) - pos < 22:
            raise ArchiveError("Invalid ZIP directory.")
        count, length = struct.unpack_from("<HI", tail, pos + 10)
        if pos >= 20 and tail[pos-20:pos-16] == b"PK\x06\x07":
            stream.seek(struct.unpack_from("<Q", tail, pos - 12)[0])
            record = stream.read(56)
            if len(record) != 56 or not record.startswith(b"PK\x06\x06"):
                raise ArchiveError("Invalid ZIP64 directory.")
            count, length = struct.unpack_from("<QQ", record, 32)
        if count > 10000 or length > 4 * 1024**2:
            raise ArchiveError("ZIP directory is too large.")


def _zip_entries(archive):
    for entry in archive.infolist():
        if entry.is_dir() or Path(entry.filename).suffix.lower()[1:] not in ALLOWED_EXTENSIONS:
            continue
        if (stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG)
                or entry.flag_bits & 1 or entry.external_attr & 0x410 or entry.orig_filename != entry.filename):
            raise ArchiveError("Unsupported or encrypted ZIP entry.")
        yield _package_name(entry.filename), entry.file_size, entry


@contextmanager
def _seven(args, cancelled, timeout):
    # Never let 7-Zip create paths from member names. Pipe stdout to our own writer.
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as proc:
        done = Event()
        last_read = monotonic()

        def watch():
            while not done.wait(0.5):
                if cancelled() or monotonic() - last_read > timeout:
                    proc.kill()
                    return

        def read(size):
            nonlocal last_read
            data = proc.stdout.read(size)
            last_read = monotonic()
            return data

        monitor = Thread(target=watch, daemon=True)
        monitor.start()
        try:
            yield read
            if proc.wait(timeout=60):
                raise ArchiveError("Extraction failed. Check 7-Zip support and select all archive parts.")
        finally:
            done.set()
            monitor.join()
            if proc.poll() is None:
                proc.kill()
            if cancelled():
                raise CancelledError()


def _seven_entries(tool, path, cancelled, suffix, volumes):
    if suffix == ".rar":
        with path.open("rb") as stream:
            if not stream.read(8).startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):
                raise ArchiveError("Invalid RAR signature.")
    with _seven([tool, "l", "-slt", "-sccUTF-8", "-p-", "--", str(path)], cancelled, 60) as read:
        listing = read(2_000_001)
        if len(listing) > 2_000_000:
            raise ArchiveError("Archive directory is too large.")
    header, _, members = listing.decode("utf8").replace("\r\n", "\n").partition("\n----------\n")
    details = dict(line.split(" = ", 1) for line in header.splitlines() if " = " in line)
    formats = {".zip": ("zip",), ".7z": ("7z",)}.get(suffix, ("rar", "rar5"))
    if details.get("Type", "").lower() not in formats or details.get("Volumes", "1") != str(volumes):
        raise ArchiveError("Archive format or volume count mismatch. Select the complete set.")
    for block in members.split("\n\n"):
        entry = dict(line.split(" = ", 1) for line in block.splitlines() if " = " in line)
        name = entry.get("Path", "")
        if Path(name).suffix.lower()[1:] not in ALLOWED_EXTENSIONS:
            continue
        if (any(entry.get(k) for k in ("Symbolic Link", "Hard Link", "Copy Link"))
                or any(entry.get(k) == "+" for k in ("Folder", "Alternate Stream",
                                                     "Split Before", "Split After", "Encrypted"))
                or re.search(r"(^| )[ldbcps][rwx-]{9}", entry.get("Attributes", ""))):
            raise ArchiveError("Unsupported, incomplete or encrypted archive entry.")
        yield _package_name(name), int(entry["Size"]), name


def extract(path, suffix, directory, progress, cancelled, *, volumes=1):
    """Return all checked packages together. The caller owns the temporary directory."""
    with ExitStack() as stack:
        archive = None
        if suffix == ".zip" and volumes == 1:
            _check_directory(path)
            archive = stack.enter_context(zipfile.ZipFile(path))
            entries = list(_zip_entries(archive))
        else:
            tool = seven_zip()
            if not tool:
                raise ArchiveError("Install 7-Zip with support for this archive on the server.")
            entries = list(_seven_entries(tool, path, cancelled, suffix, volumes))
        if not 1 <= len(entries) <= 128:
            raise (ArchiveError if entries else NoPackagesError)("Choose an archive containing 1 to 128 supported packages.")
        if len({name.casefold() for name, _, _ in entries}) != len(entries):
            raise ArchiveError("Duplicate package names in archive.")
        total = sum(size for _, size, _ in entries)
        if any(size <= 0 for _, size, _ in entries) or total > shutil.disk_usage(directory).free:
            raise ArchiveError("Invalid package size or insufficient space for extraction.")
        packages = []
        completed = 0
        for index, (name, size, member) in enumerate(entries):
            if cancelled():
                raise CancelledError()
            target = directory / str(index)
            with ExitStack() as files:
                if archive:
                    read = files.enter_context(archive.open(member)).read
                else:
                    args = [tool, "x", "-so", "-spd", "-p-", "--", str(path), member]
                    read = files.enter_context(_seven(args, cancelled, 3600))
                output = files.enter_context(target.open("xb"))
                remaining = size
                while chunk := read(1024**2):
                    if cancelled():
                        raise CancelledError()
                    if len(chunk) > remaining:
                        raise ArchiveError("Archive exceeds the declared package size.")
                    output.write(chunk)
                    remaining -= len(chunk)
                    completed += len(chunk)
                    progress(f"Extracting {index + 1}/{len(entries)} ({completed * 100 // total}%)")
                if remaining:
                    raise ArchiveError("Incomplete archive entry.")
            _validate(target, name)
            packages.append((target, name))
        return packages
