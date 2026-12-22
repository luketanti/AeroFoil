from importlib import import_module
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from alembic.migration import MigrationContext
from alembic.operations import Operations
from flask import Flask
import sqlalchemy as sa

from app.addons import Addons, Registration
from app import title_requests
from app.db import db, User


class AddonServiceTests(unittest.TestCase):
    def setUp(self):
        self.registry = Addons()
        Path(".tmp").mkdir(exist_ok=True)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=".tmp")))
        for name in ("producer", "consumer"):
            registration = Registration(name=name, registry=self.registry, storage_path=self.root / name)
            self.registry.registrations[name] = registration
            self.addCleanup(self.registry.deactivate, name)
        self.api = self.registry.registrations["producer"]
        self.other = self.registry.registrations["consumer"]

    def test_events_are_isolated_and_recursion_stops(self):
        topic = "addon.producer.change"
        received = Mock()
        self.api.events.on(topic, lambda data: data["items"].clear())
        self.api.events.on(topic, Mock(side_effect=RuntimeError()))
        self.other.events.on(topic, lambda data: self.api.events.emit("change", data))
        self.other.events.on(topic, received)
        with self.assertLogs("app.addon_services", level="WARNING"):
            self.api.events.emit("change", {"items": [1]})
        received.assert_called_once_with({"items": [1]})
        self.registry.deactivate("producer")
        with self.assertRaises(RuntimeError):
            self.api.events.emit("change", {})

    def test_filters_services_and_cleanup_follow_registration(self):
        self.api.hooks.add_filter("library.search", str.upper)
        self.other.hooks.add_filter("library.search", lambda text: None)
        self.other.hooks.add_filter("library.search", lambda text: text + "!")
        self.assertEqual(self.registry.filter_text("library.search", "test"), "TEST!")
        self.other.hooks.add_filter("addon.producer.label", str.lower)
        self.assertEqual(self.api.hooks.apply("label", "TEST"), "test")
        self.api.services.provide("double", lambda value: value * 2)
        self.assertTrue(self.other.services.available("producer", "double"))
        self.assertEqual(self.other.services.call("producer", "double", 2), 4)
        cleanup = Mock()
        self.api.on_disable(cleanup)
        self.registry.deactivate("producer")
        cleanup.assert_called_once_with()
        self.assertEqual(self.registry.filter_text("library.search", "test"), "test!")
        with self.assertRaises(LookupError):
            self.other.services.call("producer", "double", 2)

    def test_shared_storage_scope_and_rollback(self):
        self.assertIsNone(self.api.current_user())
        with self.assertRaises(PermissionError):
            self.api.storage.get("value", user=True)
        self.assertEqual(self.api.storage.update("value", lambda n: n + 1, 0), 1)
        with self.assertRaises(ValueError):
            self.api.storage.set("value", float("nan"))
        self.assertEqual(self.api.storage.get("value"), 1)
        self.assertIsNone(self.other.storage.get("value"))
        self.assertTrue(self.api.storage.delete("value"))
        self.assertFalse(self.api.storage.delete("value"))

    def test_account_migration_backfills_distinct_keys(self):
        migration = import_module("app.migrations.versions.7da62ab9c854_addon_account_key")
        with sa.create_engine("sqlite://").begin() as conn:
            conn.exec_driver_sql("CREATE TABLE user (id INTEGER PRIMARY KEY)")
            conn.exec_driver_sql("INSERT INTO user VALUES (1), (2)")
            with Operations.context(MigrationContext.configure(conn)):
                migration.upgrade()
                keys = conn.exec_driver_sql("SELECT addon_key FROM user").scalars().all()
                self.assertEqual(len(set(keys)), 2)
                self.assertTrue(all(len(key) == 32 for key in keys))
                migration.downgrade()

    def test_request_events_only_for_new_changes(self):
        app = Flask(__name__)
        app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite://"
        db.init_app(app)
        with app.app_context(), patch.object(title_requests, "addons", self.registry), \
                patch.object(title_requests, "_has_title_request_users_table", return_value=True):
            db.create_all()
            db.session.add_all([User(user="first"), User(user="second")])
            db.session.commit()
            created, joined = Mock(), Mock()
            self.api.events.on("requests.created", created)
            self.api.events.on("requests.joined", joined)
            for uid in (1, 1, 2, 2):
                title_requests.create_title_request(uid, "010000000000000a")
            for handler in (created, joined):
                handler.assert_called_once_with({"request_id": 1, "title_id": "010000000000000A"})
