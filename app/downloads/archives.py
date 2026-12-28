"""Extract archive-only releases (RAR, 7z, zip) so their Switch payloads can be imported.

Scene releases usually ship the .nsp/.xci inside a RAR set next to .nfo/.sfv files.
Extraction goes through app.library_archives, which streams each package into a file
that AeroFoil names itself, so an archive can never choose where data is written.
The original download is left untouched so torrents can keep seeding.
"""
import logging
import os
from pathlib import Path
import re

from app import library_archives

logger = logging.getLogger("downloads.archives")

_RAR_PART_RE = re.compile(r"(.+)\.part(\d+)\.rar", re.IGNORECASE)
_SPLIT_7Z_RE = re.compile(r"(.+)\.7z\.(\d+)", re.IGNORECASE)
_SINGLE_RE = re.compile(r"(.+)(\.rar|\.7z|\.zip)", re.IGNORECASE)


def _archive_set(filename):
    """Return (suffix, later-volume pattern) for the first volume of a set, or None."""
    for pattern, suffix, volume in (
        (_RAR_PART_RE, ".rar", r"\.part\d+\.rar"),
        (_SPLIT_7Z_RE, ".7z", r"\.7z\.\d+"),
    ):
        match = pattern.fullmatch(filename)
        if match:
            return (suffix, re.escape(match.group(1)) + volume) if int(match.group(2)) == 1 else None
    match = _SINGLE_RE.fullmatch(filename)
    if not match:
        return None
    suffix = match.group(2).lower()
    # Old-style sets continue as .r00-.r99, .s00... and split zips as .z01, .z02...
    volume = {".rar": r"\.(?:rar|[r-z]\d\d)", ".zip": r"\.(?:zip|z\d\d)", ".7z": r"\.7z"}[suffix]
    return suffix, re.escape(match.group(1)) + volume


def find_archive_entrypoints(src_path):
    """Return the first volume of every archive set in a completed download."""
    if not src_path:
        return []
    if os.path.isfile(src_path):
        return [src_path] if _archive_set(os.path.basename(src_path)) else []
    if not os.path.isdir(src_path):
        return []
    entrypoints = []
    for root, dirs, files in os.walk(src_path):
        dirs.sort()
        for filename in sorted(files):
            if filename.startswith("."):
                continue
            if _archive_set(filename):
                entrypoints.append(os.path.join(root, filename))
    return entrypoints


def _count_volumes(archive_path, volume_pattern):
    names = os.listdir(os.path.dirname(archive_path) or ".")
    return sum(1 for name in names if re.fullmatch(volume_pattern, name, re.IGNORECASE))


def extract_archives(archive_paths, dest_dir):
    """Extract the packages in every archive into dest_dir. Returns (ok, reason)."""
    for index, archive_path in enumerate(archive_paths):
        name = os.path.basename(archive_path)
        # One folder per archive: two sets may contain packages with the same name.
        directory = Path(dest_dir) / str(index)
        try:
            directory.mkdir(parents=True)
            suffix, volume_pattern = _archive_set(name)
            packages = library_archives.extract(
                Path(archive_path), suffix, directory, lambda _message: None, lambda: False,
                volumes=_count_volumes(archive_path, volume_pattern),
            )
            for staged, package_name in packages:
                staged.rename(directory / package_name)
        except library_archives.NoPackagesError:
            # Artwork, cheats or samples beside the payload must not block the import.
            logger.info("No supported packages in archive %s", archive_path)
            continue
        except Exception as exc:
            return False, f"could not extract {name}: {exc}"
        logger.info("Extracted archive %s", archive_path)
    return True, None
