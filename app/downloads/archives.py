"""Extract archive-only releases (RAR, 7z, zip) so their Switch payloads can be imported.

Scene releases usually ship the .nsp/.xci inside a RAR set next to .nfo/.sfv files.
Extraction always writes into a private staging directory: the original download is
left untouched so torrents can keep seeding.
"""
import logging
import os
import re
import shutil
import subprocess
import zipfile

logger = logging.getLogger("downloads.archives")

EXTRACT_TIMEOUT_SECONDS = 2 * 60 * 60

_RAR_PART_RE = re.compile(r"\.part(\d+)\.rar$", re.IGNORECASE)
_SPLIT_7Z_RE = re.compile(r"\.7z\.(\d+)$", re.IGNORECASE)


def _is_first_volume(filename):
    lowered = filename.lower()
    part = _RAR_PART_RE.search(lowered)
    if part:
        return int(part.group(1)) == 1
    split_7z = _SPLIT_7Z_RE.search(lowered)
    if split_7z:
        return int(split_7z.group(1)) == 1
    return lowered.endswith((".rar", ".7z", ".zip"))


def find_archive_entrypoints(src_path):
    """Return the first volume of every archive set in a completed download."""
    if not src_path:
        return []
    if os.path.isfile(src_path):
        return [src_path] if _is_first_volume(os.path.basename(src_path)) else []
    if not os.path.isdir(src_path):
        return []
    entrypoints = []
    for root, dirs, files in os.walk(src_path):
        dirs.sort()
        for filename in sorted(files):
            if filename.startswith("."):
                continue
            if _is_first_volume(filename):
                entrypoints.append(os.path.join(root, filename))
    return entrypoints


def _which(*names):
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def _build_extract_command(archive_path, dest_dir):
    lowered = archive_path.lower()
    is_rar = lowered.endswith(".rar")
    unrar = _which("unrar")
    unar = _which("unar")
    seven_zip = _which("7zz", "7z", "7za")
    bsdtar = _which("bsdtar")
    # 7-Zip builds without the non-free RAR codec cannot open RAR sets, so prefer
    # dedicated RAR extractors for them.
    if is_rar and unrar:
        return [unrar, "x", "-o+", "-p-", "-idq", "-y", archive_path, dest_dir + os.sep]
    if is_rar and unar:
        return [unar, "-quiet", "-force-overwrite", "-no-directory", "-password", "-", "-output-directory", dest_dir, archive_path]
    if seven_zip:
        # A bare -p would prompt; a dummy password makes encrypted archives fail fast.
        return [seven_zip, "x", "-y", "-bd", "-p-", f"-o{dest_dir}", archive_path]
    if bsdtar:
        return [bsdtar, "-xf", archive_path, "-C", dest_dir]
    return None


def _extract_zip_with_stdlib(archive_path, dest_dir):
    dest_root = os.path.realpath(dest_dir)
    with zipfile.ZipFile(archive_path) as archive:
        for member in archive.infolist():
            target = os.path.realpath(os.path.join(dest_root, member.filename))
            if os.path.commonpath([dest_root, target]) != dest_root:
                raise ValueError(f"unsafe path in archive: {member.filename}")
        archive.extractall(dest_root)


def _verify_extracted_tree(dest_dir):
    """Drop links and reject anything that escaped the staging directory."""
    dest_root = os.path.realpath(dest_dir)
    for root, dirs, files in os.walk(dest_dir):
        for name in dirs + files:
            path = os.path.join(root, name)
            if os.path.islink(path):
                os.unlink(path)
                if name in dirs:
                    dirs.remove(name)
                continue
            if os.path.commonpath([dest_root, os.path.realpath(path)]) != dest_root:
                raise ValueError(f"unsafe path in archive: {path}")


def extract_archives(archive_paths, dest_dir):
    """Extract every archive into dest_dir. Returns (ok, reason)."""
    os.makedirs(dest_dir, exist_ok=True)
    for archive_path in archive_paths:
        name = os.path.basename(archive_path)
        command = _build_extract_command(archive_path, dest_dir)
        try:
            if command:
                result = subprocess.run(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    timeout=EXTRACT_TIMEOUT_SECONDS,
                    check=False,
                )
                if result.returncode != 0:
                    detail = (result.stderr or b"").decode("utf-8", "replace").strip().splitlines()
                    detail = detail[-1] if detail else f"exit code {result.returncode}"
                    return False, f"could not extract {name}: {detail}"
            elif name.lower().endswith(".zip"):
                _extract_zip_with_stdlib(archive_path, dest_dir)
            else:
                return False, f"archive release ({name}) needs unrar, unar or 7-Zip installed to extract"
            _verify_extracted_tree(dest_dir)
        except subprocess.TimeoutExpired:
            return False, f"timed out extracting {name}"
        except Exception as exc:
            return False, f"could not extract {name}: {exc}"
        logger.info("Extracted archive %s", archive_path)
    return True, None
