"""Filesystem services for add-on workers, including threads without Flask context."""
from concurrent.futures import CancelledError
from contextlib import contextmanager
import errno
import os
from pathlib import Path
import shutil
import tempfile

from app.constants import DATA_DIR
from app.settings import load_settings
from app.utils import get_supported_content_extension, is_supported_content_path


def library_paths():
    paths = load_settings().get("library", {}).get("paths") or []
    return [Path(path).expanduser().absolute() for path in paths if path]


def seven_zip():
    # Debian's standalone 7zz cannot load its unRAR plugin.
    executable = shutil.which("7z")
    if not executable and os.name == "nt":
        executable = shutil.which(r"C:\Program Files\7-Zip\7z.exe")
    return executable or shutil.which("7zz")


def staging_dir(name):
    config = load_settings().get("library", {})
    configured = config.get("conversion_staging_dir")
    root = Path(configured).expanduser() if configured else Path(DATA_DIR) / "tmp"
    directory = (root / "addons" / name).resolve()
    for library in library_paths():
        if directory.is_relative_to(library.resolve()):
            raise ValueError("Add-on staging cannot be inside a library")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    return directory


@contextmanager
def temporary_directory(name):
    with tempfile.TemporaryDirectory(dir=staging_dir(name), prefix="job-") as directory:
        yield Path(directory)


def _commit(source, target):
    # Both operations fail if another transfer has already published this name.
    if os.name == "nt":
        source.rename(target)
    else:
        os.link(source, target)
        source.unlink()


def publish_file(name, source, library_path, filename, cancelled=None):
    """Move a checked package into an existing library without exposing partial data."""
    folder = Path(library_path)
    if folder not in library_paths() or not folder.is_dir():
        raise ValueError("Choose an existing configured library")
    if (not filename or any(c in filename for c in "/\\:\x00")
            or not is_supported_content_path(filename)):
        raise ValueError("Expected a supported package filename without directories")
    source = Path(source)
    if source.is_symlink() or not source.is_file() or not source.resolve().is_relative_to(staging_dir(name)):
        raise ValueError("Source must be a staged file from this add-on")
    target = folder / filename
    if cancelled and cancelled():
        raise CancelledError()
    if get_supported_content_extension(filename) == "nup":
        from app.nup import read_packages
        with source.open("rb") as stream:
            read_packages(stream)
    try:
        _commit(source, target)
        return target
    except OSError as exc:
        if exc.errno != errno.EXDEV and getattr(exc, "winerror", None) != 17:
            raise

    # Cross-volume transfers must finish copying before the watcher sees the extension.
    output = tempfile.NamedTemporaryFile(dir=folder, prefix=".addon-", suffix=".part", delete=False)
    partial = Path(output.name)
    try:
        with output, source.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                if cancelled and cancelled():
                    raise CancelledError()
                output.write(chunk)
        if cancelled and cancelled():
            raise CancelledError()
        if folder not in library_paths():
            raise ValueError("Destination library was removed")
        _commit(partial, target)
        source.unlink()
        return target
    finally:
        partial.unlink(missing_ok=True)
