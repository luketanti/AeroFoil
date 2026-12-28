"""Event delivery and persistent data for AeroFoil extensions."""
from contextlib import closing
from contextvars import ContextVar
from copy import deepcopy
import json
import logging
import re
import sqlite3

from flask import has_request_context
from flask_login import current_user


logger = logging.getLogger(__name__)
_dispatching = ContextVar("addon_events", default=())
_EVENT = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+")


def current_viewer():
    if not has_request_context() or not current_user.is_authenticated:
        return None
    return {
        "id": str(current_user.get_id()),
        "username": current_user.user,
        "is_admin": bool(current_user.is_admin),
        "permissions": [role for role in ("admin", "shop", "backup", "cheats")
                        if current_user.has_access(role)],
    }


class Storage:
    """JSON data scoped to one package and optionally the current user."""

    def __init__(self, path):
        self.path = path

    def _connect(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(self.path, timeout=5)
        try:
            db.execute("CREATE TABLE IF NOT EXISTS items (scope TEXT, key TEXT, value TEXT NOT NULL, "
                       "PRIMARY KEY (scope, key))")
            return db
        except Exception:
            db.close()
            raise

    @staticmethod
    def _scope(user):
        if not user:
            return "shared"
        if not has_request_context() or not current_user.is_authenticated or not current_user.addon_key:
            raise PermissionError("User storage requires a signed-in request")
        return "user:" + current_user.addon_key

    def _identity(self, key, user):
        if not isinstance(key, str) or not key:
            raise ValueError("Expected a nonempty string key")
        return self._scope(user), key

    def get(self, key, default=None, *, user=False):
        scope, key = self._identity(key, user)
        with closing(self._connect()) as db:
            row = db.execute("SELECT value FROM items WHERE scope=? AND key=?", (scope, key)).fetchone()
        return json.loads(row[0]) if row else default

    def set(self, key, value, *, user=False):
        self.update(key, lambda _: value, user=user)

    def update(self, key, transform, default=None, *, user=False):
        scope, key = self._identity(key, user)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT value FROM items WHERE scope=? AND key=?", (scope, key)).fetchone()
            value = transform(json.loads(row[0]) if row else deepcopy(default))
            encoded = json.dumps(value, allow_nan=False)
            db.execute("INSERT OR REPLACE INTO items VALUES (?, ?, ?)", (scope, key, encoded))
            return value

    def delete(self, key, *, user=False):
        scope, key = self._identity(key, user)
        with closing(self._connect()) as db, db:
            return bool(db.execute("DELETE FROM items WHERE scope=? AND key=?", (scope, key)).rowcount)


class Events:
    def __init__(self, registry, name):
        self.registry = registry
        self.name = name
        self.handlers = {}

    def on(self, event, callback):
        if not _EVENT.fullmatch(event) or not callable(callback):
            raise ValueError("Expected a dotted event name and a callback")
        self.handlers.setdefault(event, []).append(callback)

    def emit(self, topic, payload):
        event = f"addon.{self.name}.{topic}"
        if not _EVENT.fullmatch(event) or not isinstance(payload, dict):
            raise ValueError("Expected an event topic and a dictionary")
        registration = self.registry.registrations.get(self.name)
        if registration is None or registration.events is not self:
            raise RuntimeError("Only active add-ons can publish events")
        self.registry.emit(event, payload)


def dispatch(registry, event, payload):
    stack = _dispatching.get()
    if event in stack or len(stack) >= 16:
        logger.warning("Skipped recursive add-on event %s", event)
        return
    token = _dispatching.set(stack + (event,))
    try:
        for name, registration in list(registry.registrations.items()):
            for callback in tuple(registration.events.handlers.get(event, ())):
                if registry.registrations.get(name) is not registration:
                    break
                try:
                    callback(deepcopy(payload))
                except (Exception, SystemExit):
                    logger.exception("Add-on %s failed handling %s", name, event)
    finally:
        _dispatching.reset(token)


class Services:
    """Explicit, package-qualified functions for other active add-ons."""

    def __init__(self, registry, name):
        self.registry = registry
        self.name = name
        self.exports = {}

    def provide(self, key, callback):
        if not re.fullmatch(r"[a-z][a-z0-9_]*", key) or key in self.exports or not callable(callback):
            raise ValueError("Invalid or duplicate service")
        self.exports[key] = callback

    def available(self, package, key):
        provider = self.registry.registrations.get(package)
        return provider is not None and key in provider.services.exports

    def call(self, package, key, *args, **kwargs):
        caller = self.registry.registrations.get(self.name)
        if caller is None or caller.services is not self:
            raise RuntimeError("Only active add-ons can call services")
        provider = self.registry.registrations.get(package)
        if not provider or key not in provider.services.exports:
            raise LookupError(f"Unavailable service {package}.{key}")
        return provider.services.exports[key](*args, **kwargs)


class Hooks:
    """Ordered text transformations for searches and add-on-defined hooks."""

    def __init__(self, registry, name):
        self.registry = registry
        self.name = name
        self.filters = {}

    def add_filter(self, hook, callback):
        if not _EVENT.fullmatch(hook) or not callable(callback):
            raise ValueError("Expected a dotted hook name and a callback")
        self.filters.setdefault(hook, []).append(callback)

    def apply(self, topic, text):
        hook = f"addon.{self.name}.{topic}"
        if not _EVENT.fullmatch(hook) or not isinstance(text, str):
            raise ValueError("Expected a hook topic and text")
        registration = self.registry.registrations.get(self.name)
        if registration is None or registration.hooks is not self:
            raise RuntimeError("Only active add-ons can apply hooks")
        return filter_text(self.registry, hook, text)


def filter_text(registry, hook, text):
    stack = _dispatching.get()
    if hook in stack or len(stack) >= 16:
        return text
    token = _dispatching.set(stack + (hook,))
    try:
        for name, registration in list(registry.registrations.items()):
            for callback in tuple(registration.hooks.filters.get(hook, ())):
                if registry.registrations.get(name) is not registration:
                    break
                try:
                    value = callback(text)
                    if isinstance(value, str) and value.strip():
                        text = value.strip()
                except (Exception, SystemExit):
                    logger.exception("Add-on %s failed filtering %s", name, hook)
        return text
    finally:
        _dispatching.reset(token)
