"""Registry for trusted Python extensions."""
from contextvars import ContextVar
from copy import deepcopy
import importlib.util
import json
import logging
import os
from pathlib import Path
import re
import sys
from types import MappingProxyType

from app.constants import CONFIG_DIR
from app import addon_services

logger = logging.getLogger(__name__)
API_VERSION = 1
_enriching = ContextVar('addon_enriching', default=False)
IDENTIFIER = re.compile(r"[a-z][a-z0-9_]{0,62}")


class InvalidVersion(ValueError):
    pass


def version_key(value):
    """SemVer precedence, accepting a short major.minor release as major.minor.0."""
    match = isinstance(value, str) and len(value) <= 128 and re.fullmatch(
        r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?"
        r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
        r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?", value)
    if not match:
        raise InvalidVersion("Invalid add-on version. Use a string such as 1.2.0 or 1.2.0-beta.1.")
    major, minor, patch, prerelease = match.groups()
    parts = []
    for part in prerelease.split(".") if prerelease else ():
        if part.isdigit() and len(part) > 1 and part.startswith("0"):
            raise InvalidVersion("Numeric prerelease identifiers cannot have leading zeros.")
        parts.append((0, int(part)) if part.isdigit() else (1, part))
    return int(major), int(minor), int(patch or 0), not prerelease, tuple(parts)


def read_manifest(folder, *, details=False):
    manifest = json.loads((folder / "addon.json").read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or type(manifest.get("api")) is not int or manifest["api"] != API_VERSION:
        raise ValueError("Incompatible add-on manifest")
    name = manifest.get("id")
    if not isinstance(name, str) or not IDENTIFIER.fullmatch(name):
        raise ValueError("Invalid add-on ID")
    from app.addon_settings import schema
    schema(manifest)
    if "version" in manifest:
        version_key(manifest["version"])
    return manifest if details else name


def _forget_package(key):
    for entry in list(sys.modules):
        if entry == key or entry.startswith(key + "."):
            sys.modules.pop(entry, None)


class Registration:
    def __init__(self, settings=None, *, name=None, folder=None, registry=None, storage_path=None):
        from app.addon_api import Downloads, Library, Locations, RecurringJobs
        from app.addon_settings import schema

        from app.addon_ui import UI

        self.name = name
        self.version = None
        self.events = addon_services.Events(registry, name)
        self.services = addon_services.Services(registry, name)
        self.hooks = addon_services.Hooks(registry, name)
        self.current_user = addon_services.current_viewer
        self.storage = addon_services.Storage(storage_path or Path(CONFIG_DIR) / "addon_data" / f"{name}.sqlite3")
        self.cleanup = []
        self.ui = UI(name, folder)
        self.settings = MappingProxyType(dict(settings or {}))
        self.library = Library(name, app=getattr(registry, "app", None))
        self.scheduler = RecurringJobs()
        fields = schema(json.loads((folder / "addon.json").read_text(encoding="utf-8"))) if folder else {}
        self.locations = Locations(fields, self.settings, self.scheduler, name)
        self.downloads = Downloads(self.locations)
        self.providers = {}
        self.clients = []
        self.metadata = []
        self.listeners = []

    def on_disable(self, callback):
        if not callable(callback):
            raise ValueError("Expected a callable")
        self.cleanup.append(callback)

    def close(self):
        self.scheduler.stop()
        while self.cleanup:
            try:
                self.cleanup.pop()()
            except (Exception, SystemExit):
                logger.exception("Could not release resources for %s", self.name)

    def register_search_provider(self, name, search):
        if not IDENTIFIER.fullmatch(name) or name == "prowlarr" or not callable(search):
            raise ValueError("Invalid search provider")
        if name in self.providers:
            raise ValueError("Duplicate search provider")
        self.providers[name] = search

    def register_metadata_provider(self, callback):
        if not callable(callback):
            raise ValueError("Expected a callable")
        self.metadata.append(callback)

    def register_download_client(self, adapter):
        self.clients.append(adapter)

    def on_library_change(self, callback):
        if not callable(callback):
            raise ValueError("Expected a callable")
        self.listeners.append(callback)


class Addons:
    def __init__(self):
        self.providers = {}
        self.listeners = []
        self.status = {}
        self.metadata = []
        self.registrations = {}
        self.app = None
        self.scheduler = None
        self.external_packages = {}

    def bind_scheduler(self, scheduler):
        self.scheduler = scheduler
        for name, registration in self.registrations.items():
            registration.scheduler.start(scheduler, name)

    def load(self, root, enabled):
        for name in dict.fromkeys(part.strip() for part in enabled.split(",")):
            if not name or name in self.status:
                continue
            self.status[name] = "Failed to load"
            try:
                if not IDENTIFIER.fullmatch(name):
                    raise ValueError("Invalid add-on ID")
                folder = Path(root) / name
                from app.addon_settings import Preferences
                path = Path(CONFIG_DIR) / "addon_settings" / (name + ".json")
                self.external_packages[name] = (folder, path)
                self.activate(name, folder, Preferences(folder, path).values)
            except (Exception, SystemExit):
                logger.exception("Could not load add-on %r", name)

    def activate(self, name, folder, settings=None, *, admin_only=False, storage_path=None):
        from app.downloads.client import register_addon_clients

        manifest = read_manifest(folder, details=True)
        if name in self.registrations or manifest["id"] != name:
            raise ValueError("Duplicate or mismatched add-on ID")

        key = "_aerofoil_addon_" + name
        spec = importlib.util.spec_from_file_location(key, folder / "__init__.py")
        module = importlib.util.module_from_spec(spec)
        registration = Registration(settings, name=name, folder=folder, registry=self, storage_path=storage_path)
        registration.version = manifest.get("version")
        sys.modules[key] = module
        try:
            spec.loader.exec_module(module)
            module.register(registration)
            registration.ui.validate(registration.settings)
            registration.ui.admin_only = admin_only
            if self.providers.keys() & registration.providers.keys():
                raise ValueError("Duplicate search provider")
            if self.scheduler:
                registration.scheduler.start(self.scheduler, name)
            register_addon_clients(registration.clients)
            self.providers = {**self.providers, **registration.providers}
            self.listeners = self.listeners + registration.listeners
            self.metadata = self.metadata + registration.metadata
            self.registrations[name] = registration
            self.status[name] = "Active"
            logger.info("Loaded add-on %s", name)
        except BaseException:
            registration.close()
            _forget_package(key)
            raise

    def deactivate(self, name):
        from app.downloads.client import unregister_addon_clients

        registration = self.registrations.pop(name, None)
        if registration:
            registration.close()
            unregister_addon_clients(registration.clients)
            self.providers = {k: v for k, v in self.providers.items() if k not in registration.providers}
            self.listeners = [fn for package in self.registrations.values() for fn in package.listeners]
            self.metadata = [fn for package in self.registrations.values() for fn in package.metadata]
            _forget_package("_aerofoil_addon_" + name)
        self.status.pop(name, None)

    def enrich_metadata(self, title_id, output):
        if not self.metadata or _enriching.get():
            return
        token = _enriching.set(True)
        try:
            for callback in self.metadata:
                try:
                    extra = callback(title_id, deepcopy(output)) or {}
                    for key in ("name", "description", "category", "iconUrl", "bannerUrl"):
                        value = extra.get(key)
                        if isinstance(value, str) and value.strip():
                            output[key] = value.strip()
                except (Exception, SystemExit):
                    logger.exception("Add-on metadata lookup failed")
        finally:
            _enriching.reset(token)

    def emit(self, event, payload):
        addon_services.dispatch(self, event, payload)

    def filter_text(self, hook, text):
        return addon_services.filter_text(self, hook, text)

    def library_changed(self):
        self.emit("library.rebuilt", {})
        for callback in self.listeners:
            try:
                callback()
            except (Exception, SystemExit):
                logger.exception("Add-on library change callback failed")


addons = Addons()


def load_addons():
    root = os.environ.get("AEROFOIL_ADDONS_DIR") or Path(CONFIG_DIR) / "addons"
    addons.load(root, os.environ.get("AEROFOIL_ADDONS", ""))
