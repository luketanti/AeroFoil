"""Load trusted add-ons in an offline test fixture. This executes real Python."""
from concurrent.futures import CancelledError
from contextlib import ExitStack, contextmanager
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import MappingProxyType
from uuid import uuid4

from . import _host
from .package import SCRATCH, validate


class Library:
    def __init__(self):
        self.titles = []
        self.updates = []
        self.dlc = []
        self.libraries = []
        self.files = {}
        self.versions = {}
        self.maintenance_runs = 0
        self.imports = []
        self.archives = {}

    def get_libraries(self):
        return deepcopy(self.libraries)

    def get_titles(self):
        return deepcopy(self.titles)

    def get_title(self, title_id):
        return next((row for row in self.get_titles() if row["title_id"] == title_id.upper()), None)

    def get_installed_versions(self, title_id):
        return deepcopy(self.versions.get(title_id.upper(), []))

    def get_files(self, title_id):
        return deepcopy(self.files.get(title_id.upper(), []))

    def get_missing_updates(self):
        return deepcopy(self.updates)

    def get_missing_dlc(self):
        return deepcopy(self.dlc)

    def run_maintenance(self):
        self.maintenance_runs += 1

    def claim_archive(self, transfer_id, library_id, directory):
        """Use a synthetic (name, bytes) fixture, never a production path."""
        key = (transfer_id, library_id)
        if key not in self.archives:
            raise ValueError("Missing or previously claimed fixture")
        name, data = self.archives[key]
        if name not in ("archive.zip", "archive.rar"):
            raise ValueError("Invalid archive fixture")
        target = Path(directory) / name
        with target.open("xb") as stream:
            stream.write(data)
        del self.archives[key]
        return target

    def import_file(self, source, library_id, *, filename=None, organize=True, scan=True, cancelled=None):
        folder = next((Path(row["path"]) for row in self.libraries if row["id"] == library_id), None)
        source = Path(source)
        name = filename or source.name
        if not folder or not source.is_file() or source.is_symlink() or Path(name).name != name:
            raise ValueError("Invalid fixture library, source or filename")
        if cancelled and cancelled():
            raise CancelledError()
        target = folder / name
        self.imports.append(dict(source=source, target=target, organize=organize, scan=scan))
        return target

    def publish_file(self, source, library_path, filename, *, cancelled=None):
        raise NotImplementedError("Test real file publishing in an isolated AeroFoil instance")


class Locations(_host.Locations):
    def get_staging_dir(self):
        self.staging.mkdir(parents=True, exist_ok=True)
        return self.staging

    @contextmanager
    def temporary_directory(self):
        with tempfile.TemporaryDirectory(dir=self.get_staging_dir()) as folder:
            yield Path(folder)

    def library_paths(self):
        return [Path(row["path"]) for row in self.library.get_libraries()]

    def seven_zip(self):
        return None


class Downloads:
    def __init__(self, locations):
        self.locations = locations
        self.pending = []

    def queue(self, download_url, *, protocol=None, expected_name=None, title_id=None,
              expected_version=None, update_only=False, dlc_only=False, destination=None):
        if destination and not self.locations.get(destination, "download"):
            return False, "No download destination configured."
        self.pending.append(dict(download_url=download_url, protocol=protocol, expected_name=expected_name,
                                 title_id=title_id, expected_version=expected_version, update_only=update_only,
                                 dlc_only=dlc_only, destination=destination))
        return True, "Recorded in mock queue"

    def get_queue(self):
        return {"pending": deepcopy(self.pending), "completed": []}


class Storage(_host.Storage):
    def _scope(self, user):
        if not user:
            return "shared"
        if not self.host.viewer:
            raise PermissionError("User storage requires a signed-in request")
        return "user:" + self.host.viewer["id"]


class MockAPI(_host.Registration):
    def __init__(self, host, folder, settings):
        self.host = host
        self.name = name = _host.read_manifest(folder)
        manifest = json.loads((folder / "addon.json").read_text(encoding="utf-8"))
        self.version = manifest.get("version")
        fields = _host.schema(manifest)
        values = {key: field["default"] for key, field in fields.items()}
        for key, value in settings.items():
            values[key] = _host._validate(fields[key], value)
        self.settings = MappingProxyType(values)
        self.ui = _host.UI(name, folder)
        self.events = _host.Events(host, name)
        self.hooks = _host.Hooks(host, name)
        self.services = _host.Services(host, name)
        self.storage = Storage(host.root / (name + ".sqlite3"))
        self.storage.host = host
        self.library = host.library
        self.scheduler = _host.RecurringJobs()
        self.locations = Locations(fields, self.settings, self.scheduler, name)
        self.locations.staging = host.root / name
        self.locations.library = host.library
        self.downloads = Downloads(self.locations)
        self.providers = {}
        self.clients = []
        self.cleanup = []
        self.listeners = []
        self.metadata = []

    def current_user(self):
        return deepcopy(self.host.viewer)

    def invoke(self, kind, key, *args):
        """Test the callback directly, without HTTP or authorization checks."""
        return self.ui.entries[kind, key]["callback"](*args)


class MockHost:
    def __init__(self):
        self.registrations = {}
        self.library = Library()
        self.viewer = None
        self.stack = ExitStack()

    def __enter__(self):
        SCRATCH.mkdir(exist_ok=True)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory(dir=SCRATCH)))
        return self

    def __exit__(self, *exc):
        self.stack.close()

    def login(self, username="example", *, permissions=("shop",), uid=None):
        self.viewer = dict(id=str(uid if uid is not None else username), username=username,
                           is_admin="admin" in permissions, permissions=list(permissions))

    def emit(self, event, payload):
        _host.dispatch(self, event, payload)
        if event == "library.rebuilt":
            for api in list(self.registrations.values()):
                for callback in api.listeners:
                    callback()

    def filter_text(self, hook, text):
        return _host.filter_text(self, hook, text)

    @staticmethod
    def _release(api):
        api.close()
        for key in list(sys.modules):
            if key == api.module_id or key.startswith(api.module_id + "."):
                sys.modules.pop(key, None)

    def disable(self, name):
        api = self.registrations.pop(name, None)
        if api:
            self._release(api)

    def load(self, folder, **settings):
        folder = Path(folder).resolve()
        name = validate(folder)
        if name in self.registrations:
            raise ValueError("Duplicate add-on ID")
        api = MockAPI(self, folder, settings)
        api.module_id = "_sdk_" + uuid4().hex
        spec = importlib.util.spec_from_file_location(api.module_id, folder / "__init__.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[api.module_id] = module
        try:
            spec.loader.exec_module(module)
            module.register(api)
            api.ui.validate(api.settings)
        except BaseException:
            self._release(api)
            raise
        self.registrations[name] = api
        self.stack.callback(self.disable, name)
        return api
