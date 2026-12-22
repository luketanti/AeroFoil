"""Offline, non-executing checks for add-on source and ZIPs."""
import ast
from io import BytesIO
import os
from pathlib import Path
import stat
import tempfile
from zipfile import ZipFile, ZIP_DEFLATED, ZipInfo

from ._host import extract_package, MAX_EXPANDED, MAX_ZIP

SCRATCH = Path(__file__).resolve().parents[1] / ".tmp"
SKIP = {"__pycache__", "node_modules", "venv", "dist", "build", "__macosx"}
PRIVATE = {"settings.json", "keys.txt", "credentials.json", "secrets.json"}


def source_archive(folder):
    folder = Path(folder)
    if not (folder / "addon.json").is_file() or not (folder / "__init__.py").is_file():
        raise ValueError("Choose the add-on folder containing addon.json and __init__.py")
    buffer = BytesIO()
    size = 0

    def fail(error):
        raise error

    with ZipFile(buffer, "w") as archive:
        for directory, dirs, names in os.walk(folder, onerror=fail):
            dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d.lower() not in SKIP)
            for name in dirs + sorted(names):
                path = Path(directory) / name
                if name.startswith(".") or path.suffix.lower() in {".pyc", ".pyo", ".zip", ".log"}:
                    continue
                meta = path.lstat()
                if path.is_symlink() or getattr(meta, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    raise ValueError(f"Links cannot be packaged: {path}")
                if name in dirs:
                    continue
                if not stat.S_ISREG(meta.st_mode):
                    raise ValueError(f"Expected a regular file: {path}")
                if name.lower() in PRIVATE or path.suffix.lower() in {".db", ".sqlite", ".sqlite3", ".key", ".pem"}:
                    raise ValueError(f"Remove private or runtime data before packaging: {path}")
                size += meta.st_size
                if size > MAX_EXPANDED or len(archive.filelist) >= 512:
                    raise ValueError("Package exceeds 512 files or 32 MiB")
                info = ZipInfo(path.relative_to(folder).as_posix())
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                archive.writestr(info, path.read_bytes(), compress_type=ZIP_DEFLATED)
    return buffer.getvalue()


def validate_bytes(data):
    SCRATCH.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=SCRATCH) as tmp:
        folder = Path(tmp)
        name = extract_package(BytesIO(data), folder)
        for path in folder.rglob("*.py"):
            source = path.read_bytes()
            label = str(path.relative_to(folder))
            compile(source, label, "exec", dont_inherit=True)
            if path == folder / "__init__.py":
                tree = ast.parse(source, filename=label)
                functions = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "register"]
                if not functions:
                    raise ValueError("Define a top-level synchronous register(api) in __init__.py")
                args = functions[-1].args
                count = len(args.posonlyargs) + len(args.args)
                if (count < 1 and not args.vararg) or count - len(args.defaults) > 1 or None in args.kw_defaults:
                    raise ValueError("register must accept one positional argument without required extras")
        return name


def validate(path):
    path = Path(path)
    if path.is_dir():
        return validate_bytes(source_archive(path))
    if path.stat().st_size > MAX_ZIP:
        raise ValueError("ZIP exceeds 10 MiB")
    return validate_bytes(path.read_bytes())


def package(folder, output=None, *, force=False):
    data = source_archive(folder)
    name = validate_bytes(data)
    output = Path(output) if output else Path("dist") / (name + ".zip")
    if output.suffix.lower() != ".zip" or output.resolve().is_relative_to(Path(folder).resolve()):
        raise ValueError("Choose a .zip output outside the add-on folder")
    output.parent.mkdir(exist_ok=True, parents=True)
    if force:
        with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
            archive = Path(tmp) / output.name
            archive.write_bytes(data)
            archive.replace(output)
    else:
        with output.open("xb") as stream:
            stream.write(data)
    return output
