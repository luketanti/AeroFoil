import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from app.addons import Addons
from app.downloads import client, manager, search


class AddonTests(unittest.TestCase):
    def setUp(self):
        Path(".tmp").mkdir(exist_ok=True)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=".tmp")))
        self.registry = Addons()
        self.enterContext(patch.object(search, "addons", self.registry))
        self.enterContext(patch.dict(client._ADAPTERS))
        for attr in ("TORRENT_CLIENT_TYPES", "USENET_CLIENT_TYPES"):
            self.enterContext(patch.object(client, attr, getattr(client, attr).copy()))

    def package(self, name, source, api=1):
        folder = self.root / name
        folder.mkdir()
        (folder / "addon.json").write_text(json.dumps({"api": api, "id": name}))
        (folder / "__init__.py").write_text(source)
        self.addCleanup(sys.modules.pop, "_aerofoil_addon_" + name, None)

    def test_explicit_enablement_and_manifest_validation_before_import(self):
        sentinel = "raise AssertionError('must never import')"
        self.package("disabled", sentinel)
        self.package("old", sentinel, api=2)
        self.package("working", "def register(api): api.on_library_change(lambda: None)")
        with self.assertLogs("app.addons", level="ERROR") as logged:
            self.registry.load(self.root, "old, ../disabled, working,working")
        self.assertNotIn("AssertionError", str(logged.output))
        self.assertNotIn("disabled", self.registry.status)
        self.assertEqual(self.registry.status["working"], "Active")
        self.assertEqual(len(self.registry.listeners), 1)

    def test_registration_failure_does_not_publish_partial_hooks(self):
        self.package("broken", """def register(api):
    api.register_search_provider("example", lambda: [])
    api.on_library_change(lambda: None)
    api.register_download_client(None)
""")
        with self.assertLogs("app.addons"):
            self.registry.load(self.root, "broken")
        self.assertFalse(self.registry.listeners)
        self.assertFalse(self.registry.providers)
        self.assertNotIn("_aerofoil_addon_broken", sys.modules)

    def test_example_provider_without_prowlarr(self):
        self.addCleanup(sys.modules.pop, "_aerofoil_addon_local_catalog", None)
        self.registry.load(Path(__file__).resolve().parents[1] / "examples/addons", "local_catalog")
        with patch.object(manager, "load_settings", return_value={"downloads": {}}), \
                patch.object(manager.titles_lib, "load_titledb"), \
                patch.object(manager.titles_lib, "release_titledb"), \
                patch.object(manager.titles_lib, "get_game_info", return_value={"name": "Example Release"}):
            ok, message, rows = manager.search_update_options("0100AAAA00000000", 65536)
        self.assertTrue(ok, message)
        self.assertEqual(rows[0]["indexer"], "local_catalog")

    def test_failing_provider_and_invalid_rows_do_not_hide_other_results(self):
        builtin = Mock()
        builtin.return_value.search.return_value = [{"title": "Example Title"}]
        row = {"title": "Example Release", "protocol": "usenet", "download_url": "https://example.invalid/a.nzb"}
        provider = Mock(return_value=[{}, row, row])
        self.registry.providers.update(broken=Mock(side_effect=RuntimeError), example=provider)
        combined = search.search_client({"url": "https://example.invalid", "api_key": "fixture"}, 10, builtin)
        with self.assertLogs(search.logger):
            results = combined.search("Example", limit=2)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[1]["indexer"], "example")
        provider.assert_called_once_with("Example", limit=2, timeout_seconds=10)

    def test_duplicate_provider_rejected_and_all_failures_reported(self):
        self.package("duplicate", """def register(api):
    api.register_search_provider("example", lambda: [])
    api.on_library_change(lambda: None)
""")
        self.registry.providers["example"] = Mock(side_effect=RuntimeError)
        with self.assertLogs("app.addons"):
            self.registry.load(self.root, "duplicate")
        self.assertFalse(self.registry.listeners)
        with self.assertLogs(search.logger), self.assertRaisesRegex(RuntimeError, "All download"):
            search.search_client({}, 15, Mock()).search("Example")

    def test_download_api_tracks_multiple_items_per_second_and_copies_queue(self):
        from app.addon_api import Downloads
        api = Downloads()
        self.enterContext(patch.object(manager, "load_settings", return_value={"downloads": {}}))
        self.enterContext(patch.object(manager, "_is_protocol_client_configured", return_value=True))
        self.enterContext(patch.object(manager, "_ensure_downloads_state_loaded"))
        self.enterContext(patch.object(manager, "_persist_downloads_state_locked"))
        self.enterContext(patch.object(manager, "_state", {"pending": {}}))
        self.enterContext(patch.object(manager.time, "time", return_value=42))
        queue = self.enterContext(patch.object(manager, "queue_download",
                                              side_effect=[(True, "ok", "a"), (True, "ok", "b")]))
        for label in ("first", "second"):
            self.assertTrue(api.queue("https://example.invalid/" + label + ".nzb", dlc_only=True)[0])
        self.assertTrue(queue.call_args.kwargs["dlc_only"])
        self.assertEqual(len(manager._state["pending"]), 2)
        snapshot = {"pending": [{"id": "a"}]}
        with patch.object(manager, "get_downloads_state", return_value=snapshot):
            api.get_queue()["pending"].clear()
        self.assertEqual(len(snapshot["pending"]), 1)

    def test_metadata_hooks_preserve_manual_edits_and_unload(self):
        from app import titles
        self.package("enrich", """def register(api):
    api.register_metadata_provider(lambda title_id, data: {"name": "Example", "category": "Fixture"})
""")
        self.registry.load(self.root, "enrich")
        with patch.object(titles, "addons", self.registry), patch.object(
            titles, "_get_manual_title_override", return_value={"name": "Custom"}
        ):
            info = titles._apply_manual_title_override("0100AAAA00000000", {})
        self.assertEqual(info, {"name": "Custom", "category": "Fixture"})
        self.registry.deactivate("enrich")
        self.assertEqual(self.registry.metadata, [])

    def test_maintenance_delegates_to_current_application(self):
        from flask import Flask
        from app.addon_api import Library
        app = Flask(__name__)
        app.extensions["addon_maintenance"] = Mock()
        with app.app_context():
            Library().run_maintenance()
        app.extensions["addon_maintenance"].assert_called_once_with()

    def test_example_reports_only_counts(self):
        from app.addon_settings import Preferences
        folder = Path(__file__).resolve().parents[1] / "examples/addons/local_catalog"
        values = Preferences(folder, self.root / "settings.json").values
        values.update(on_rebuild=True, hours=6, include_queue=True, channel="Telegram",
                      bot_token="fixture-token", chat_id="fixture-chat")
        self.registry.activate("local_catalog", folder, values)
        self.addCleanup(self.registry.deactivate, "local_catalog")
        api = self.registry.registrations["local_catalog"]
        api.library = Mock()
        api.library.get_missing_updates.return_value = [{"title_name": "Example Release"}]
        api.library.get_missing_dlc.return_value = [{}, {}]
        api.downloads = Mock()
        api.downloads.get_queue.return_value = {"pending": [{}]}
        with patch("app.notifications.send_telegram_message", return_value=(True, None)) as send:
            self.registry.library_changed()
        send.assert_called_once_with("fixture-token", "fixture-chat",
                                     "AeroFoil found 1 missing updates and 2 missing DLC items. Pending downloads: 1.")
        self.assertEqual(api.scheduler.jobs[0][0].total_seconds(), 21600)

    def test_no_late_callbacks_after_disable(self):
        from app.addon_api import RecurringJobs
        jobs = RecurringJobs()
        callback, scheduler = Mock(), Mock()
        with self.assertRaises(ValueError):
            jobs.every(callback=callback)
        jobs.every(callback=callback, minutes=5)
        jobs.start(scheduler, "example")
        run = scheduler.add_job.call_args.kwargs["func"]
        run()
        jobs.stop()
        run()
        callback.assert_called_once_with()

    def test_listener_failure_is_isolated(self):
        observer = Mock()
        self.registry.listeners.extend([Mock(side_effect=ValueError), observer])
        with self.assertLogs("app.addons"):
            self.registry.library_changed()
        observer.assert_called_once_with()

    def test_client_dispatch_and_conflicts(self):
        from dataclasses import replace
        builtin = client._ADAPTERS["usenet", "sabnzbd"]
        queue = Mock(return_value=(True, "Queued", "fixture"))
        adapter = replace(builtin, client_type="example", queue_fn=queue)
        with self.assertRaises(ValueError):
            client.register_addon_clients([adapter, builtin])
        self.assertNotIn(("usenet", "example"), client._ADAPTERS)
        client.register_addon_clients([adapter])
        cfg = {"type": "example", "url": "https://example.invalid", "api_key": "fixture"}
        self.assertEqual(client.get_download_client_diagnostics("", cfg)["missing"], [])
        self.assertIn("example", [c["type"] for c in client.get_supported_download_clients()])
        self.assertTrue(client.queue_download("usenet", cfg, "https://example.invalid/a.nzb")[0])
        queue.assert_called_once()
