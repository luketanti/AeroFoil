"""Build the standalone API 1 kit from the current host and reviewed examples."""
import ast
from pathlib import Path
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "addon_sdk"
OUTPUT = ROOT / ".tmp" / "aerofoil-addon-sdk.zip"
HEADER = """# Generated from AeroFoil by tools/build_addon_sdk.py
from contextlib import closing
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass
from datetime import timedelta
import json
import logging
import ntpath
from pathlib import Path
import re
import shutil
import sqlite3
import stat
from typing import Callable
import zipfile

logger = logging.getLogger(__name__)
"""


def definitions(module):
    source = (ROOT / "app" / (module + ".py")).read_text(encoding="utf-8")
    result = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            result[node.targets[0].id] = node
        elif isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            result[node.name] = node
    return result


def host_code():
    # Keep only standard-library declarations. Never import or start the server.
    exports = {
        "addons": "API_VERSION IDENTIFIER InvalidVersion version_key read_manifest Registration",
        "addon_settings": "_validate schema",
        "addon_admin": "MAX_ZIP MAX_EXPANDED AddonError _reserved extract_package",
        "addon_ui": "SLOTS _file UI",
        "addon_services": "_EVENT _dispatching Events dispatch Services Hooks filter_text Storage",
        "addon_api": "Locations RecurringJobs",
        "downloads/client": "DownloadClientAdapter",
    }
    omit = {"Registration": {"__init__"}, "Storage": {"_scope"},
            "Locations": {"get_staging_dir", "temporary_directory", "library_paths", "seven_zip"}}
    chunks = [HEADER]
    for module, names in exports.items():
        nodes = definitions(module)
        for name in names.split():
            node = nodes[name]
            if name in omit:
                node.body = [part for part in node.body if getattr(part, "name", "") not in omit[name]]
            if name == "read_manifest":
                node.body = [part for part in node.body if not isinstance(part, ast.ImportFrom)]
            chunks.append(ast.unparse(node))
    return "\n\n".join(chunks) + "\n"


def reference():
    classes = {
        "ui": ("addon_ui", "UI"), "library": ("addon_api", "Library"),
        "downloads": ("addon_api", "Downloads"), "locations": ("addon_api", "Locations"),
        "scheduler": ("addon_api", "RecurringJobs"), "storage": ("addon_services", "Storage"),
        "services": ("addon_services", "Services"), "events": ("addon_services", "Events"),
        "hooks": ("addon_services", "Hooks"), "": ("addons", "Registration"),
    }
    stub = ["from typing import Any, Mapping, Protocol", "from ._host import DownloadClientAdapter as DownloadClientAdapter"]
    doc = ["# API 1 signature reference", "See [ADDONS.md](ADDONS.md) for callback contracts, permissions and examples.",
           "Use the API object passed to register. Type hints can import sdk.api_stubs under TYPE_CHECKING."]
    for attr, (module, klass) in classes.items():
        node = definitions(module)[klass]
        prefix = "api." + attr if attr else "api"
        doc.extend(["## " + prefix, "```python"])
        stub.append("\n\nclass " + klass + "(Protocol):")
        if not attr:
            for field, (_, name) in classes.items():
                if field:
                    stub.append(f"    {field}: {name}")
            stub.extend(["    name: str", "    version: str | None", "    settings: Mapping[str, Any]",
                         "    def current_user(self) -> dict | None: ..."])
            doc.append("api.name\napi.version\napi.settings\napi.current_user()")
        for method in node.body:
            if not isinstance(method, ast.FunctionDef) or method.name.startswith("_"):
                continue
            if (klass, method.name) in {("Registration", "close"), ("UI", "validate"),
                                        ("RecurringJobs", "start"), ("RecurringJobs", "stop")}:
                continue
            stub.append(f"    def {method.name}({ast.unparse(method.args)}) -> Any: ...")
            method.args.args.pop(0)
            doc.append(f"{prefix}.{method.name}({ast.unparse(method.args)})")
        doc.append("```")
    doc += ["## Browser library transfers",
            "Admin pages can call `await AeroFoil.library.upload(file, {libraryId, concurrency, chunkSize, signal, onProgress})`",
            "and `await AeroFoil.library.cancel(file, libraryId)`. See [shared transfers](ADDONS.md#shared-library-transfers).",
            "Use `AeroFoil.library.uploadArchive(file, {...options, onStaged})` for [add-on ZIP and RAR staging](ADDONS.md#archive-transfers).",
            "## Download client adapter", "Import from `app.downloads.client` in AeroFoil. The SDK provides the declaration for local tests.",
            "```python", ast.unparse(definitions("downloads/client")["DownloadClientAdapter"]), "```"]
    return "\n".join(stub) + "\n", "\n".join(doc) + "\n"


def contents():
    files = {"LICENSE": (ROOT / "LICENSE").read_bytes()}
    # Explicit distribution list so work-in-progress packages and local data stay private.
    paths = ["README.md", "AGENTS.md", "DEVELOPMENT_GUIDE.md", "COMPATIBILITY.md",
             "sdk/__init__.py", "sdk/library-upload.d.ts", "sdk/package.py", "sdk/mock_api.py", "tests/test_sdk.py",
             "tools/package_addon.py", "tools/validate_addon.py"]
    for template in ("minimal", "dashboard", "library_extension", "download_provider"):
        paths.extend(f"templates/{template}/{file}" for file in ("addon.json", "__init__.py"))
    for path in paths:
        files[path] = (SOURCE / path).read_bytes()
    for example in ("personal_shelf", "local_catalog", "upload_manager"):
        paths = ["addon.json", "__init__.py"]
        if example == "upload_manager":
            paths.extend(["static/manager.js", "templates/manager.html"])
        if example == "local_catalog":
            paths.extend(["catalog.json", "static/catalog.css", "static/catalog.js", "templates/catalog.html"])
        for path in paths:
            files[f"examples/{example}/{path}"] = (ROOT / "examples/addons" / example / path).read_bytes()
    guide = (ROOT / "ADDONS.md").read_text(encoding="utf-8").replace("examples/addons/", "examples/")
    guide = guide.replace("See the [torrent](app/downloads/torrent_client.py) and [Usenet](app/downloads/usenet_client.py) implementations for job fields.",
                          "Check the live host's torrent and Usenet implementations for protocol-specific job fields.")
    guide = guide.replace("app/downloads/client.py", "API_REFERENCE.md#download-client-adapter")
    files["ADDONS.md"] = guide.encode()
    stubs, docs = reference()
    files["sdk/api_stubs.py"] = stubs.encode()
    files["API_REFERENCE.md"] = docs.encode()
    files["sdk/_host.py"] = host_code().encode()
    return files


def build(output=OUTPUT):
    output.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        target = Path(temp) / output.name
        with ZipFile(target, "w") as archive:
            for name, data in sorted(contents().items()):
                info = ZipInfo("aerofoil-addon-sdk/" + name)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                archive.writestr(info, data, compress_type=ZIP_DEFLATED)
        target.replace(output)
    return output


if __name__ == "__main__":
    print(build())
