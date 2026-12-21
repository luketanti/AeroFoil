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

logger = logging.getLogger(__name__)
API_VERSION = 1
_enriching = ContextVar('addon_enriching', default=False)
IDENTIFIER = re.compile(r"[a-z][a-z0-9_]{0,62}")


def read_manifest(folder):
    manifest = json.loads((folder / "addon.json").read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or type(manifest.get("api")) is not int or manifest["api"] != API_VERSION:
        raise ValueError("Incompatible add-on manifest")
    name = manifest.get("id")
    if not isinstance(name, str) or not IDENTIFIER.fullmatch(name):
        raise ValueError("Invalid add-on ID")
    from app.addon_settings import schema
    schema(manifest)
    return name


def _forget_package(key):
    for entry in list(sys.modules):
        if entry == key or entry.startswith(key + "."):
            sys.modules.pop(entry, None)


class Registration:
    def __init__(self, settings=None, *, name=None, folder=None):
        from app.addon_api import Downloads, Library, Locations, RecurringJobs
        from app.addon_settings import schema

        from app.addon_ui import UI

        self.ui = UI(name, folder)
        self.settings = MappingProxyType(dict(settings or {}))
        self.library = Library(name)
        self.scheduler = RecurringJobs()
        fields = schema(json.loads((folder / "addon.json").read_text(encoding="utf-8"))) if folder else {}
        self.locations = Locations(fields, self.settings, self.scheduler, name)
        self.downloads = Downloads(self.locations)
        self.providers = {}
        self.clients = []
        self.metadata = []
        self.listeners = []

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

    def activate(self, name, folder, settings=None, *, admin_only=False):
        from app.downloads.client import register_addon_clients

        if name in self.registrations or read_manifest(folder) != name:
            raise ValueError("Duplicate or mismatched add-on ID")

        key = "_aerofoil_addon_" + name
        spec = importlib.util.spec_from_file_location(key, folder / "__init__.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[key] = module
        registration = Registration(settings, name=name, folder=folder)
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
            registration.scheduler.stop()
            _forget_package(key)
            raise

    def deactivate(self, name):
        from app.downloads.client import unregister_addon_clients

        registration = self.registrations.pop(name, None)
        if registration:
            registration.scheduler.stop()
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

    def library_changed(self):
        for callback in self.listeners:
            try:
                callback()
            except (Exception, SystemExit):
                logger.exception("Add-on library change callback failed")


addons = Addons()


def load_addons():
    root = os.environ.get("AEROFOIL_ADDONS_DIR") or Path(CONFIG_DIR) / "addons"
    addons.load(root, os.environ.get("AEROFOIL_ADDONS", ""))
