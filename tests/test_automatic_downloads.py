import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, patch

from flask import Flask

from app import library
from app.downloads import manager


class AutomaticDownloadTests(unittest.TestCase):
    BASE = "0100000000001000"
    UPDATE = "0100000000001800"
    DLC = "0100000000002001"

    def setUp(self):
        self.enterContext(patch.object(manager, "load_settings", return_value={}))
        app = Flask(__name__)
        app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite://"
        library.db.init_app(app)
        self.enterContext(app.app_context())
        library.db.create_all()
        self.title = library.Titles(title_id=self.BASE, have_base=True)
        library.db.session.add(self.title)
        self.add_app(self.UPDATE, "UPDATE", 65536, owned=True)
        self.newest = self.add_app(self.UPDATE, "UPDATE", 196608, ignored=True)
        self.dlc = self.add_app(self.DLC, "DLC", 0, ignored=True)
        for name in ("load_titledb", "release_titledb", "get_game_info"):
            self.enterContext(patch.object(manager.titles_lib, name, return_value={}))
        self.enterContext(patch.object(manager.titles_lib, "get_all_existing_versions", return_value=[
            {"version": version} for version in (0, 65536, 131072, 196608)
        ]))
        self.enterContext(patch.object(manager, "_get_local_known_update_version", return_value=0))
        self.enterContext(patch.object(manager, "_ensure_downloads_state_loaded"))
        self.enterContext(patch.object(manager, "_persist_downloads_state_locked"))
        self.enterContext(patch.object(manager, "_state", {"pending": {}, "completed": set()}))

    def add_app(self, app_id, kind, version, owned=False, ignored=False):
        row = library.Apps(title=self.title, app_id=app_id, app_version=str(version),
                           app_type=kind, owned=owned, ignored=ignored)
        library.db.session.add(row)
        library.db.session.commit()
        return row

    def test_select_latest_eligible_update_and_restore(self):
        update, = manager._get_missing_updates()
        self.assertEqual(update["version"], 131072)
        self.assertTrue(update["automatic"])
        self.add_app(self.UPDATE, "UPDATE", 131072, ignored=True)
        self.assertEqual(manager._get_missing_updates(), [])
        self.newest.ignored = False
        library.db.session.commit()
        self.assertEqual(manager._get_missing_updates()[0]["version"], 196608)

    def test_automatic_search_skips_ignored_dlc_but_manual_search_can_queue_it(self):
        update, = manager._get_missing_updates()
        client = Mock()
        client.search.return_value = [{
            "title": f"Example Title [{self.DLC}] [v131072]",
            "protocol": "usenet", "download_url": "https://example.invalid/release",
        }]
        self.enterContext(patch.object(manager, "_already_tracked", return_value=False))
        self.enterContext(patch.object(manager, "_excluded_releases_for_search", return_value=set()))
        self.enterContext(patch.object(manager, "_get_protocol_client_cfg", return_value={}))
        queue = self.enterContext(patch.object(manager, "queue_download", return_value=(True, "ok", "example")))
        self.enterContext(patch.object(manager, "pick_best_result", side_effect=lambda rows, **kw: next(iter(rows), None)))

        def search():
            return manager._search_and_queue(
                client=client, update=update, downloads={}, indexer_ids=[], categories=[],
                required_terms=[], blacklist_terms=[], min_seeders=0, min_age_minutes=0,
                search_limit=5, allowed_protocols=["usenet"],
            )[0]

        self.assertFalse(search())
        queue.assert_not_called()
        update.pop("automatic")
        self.assertTrue(search())
        self.assertFalse(next(iter(manager._state["pending"].values()))["automatic"])
        self.dlc.ignored = False
        library.db.session.commit()
        update["automatic"] = True
        self.assertTrue(search())
        self.assertTrue(next(iter(manager._state["pending"].values()))["automatic"])

    def make_bundle(self, *names):
        Path(".tmp").mkdir(exist_ok=True)
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=".tmp")))
        source = root / "incoming"
        source.mkdir()
        target = root / "library"
        target.mkdir()
        for name in names:
            (source / name).write_bytes(b"fixture")
        self.enterContext(patch.object(manager, "get_libraries_path", return_value=[str(target)]))
        self.enterContext(patch.object(manager.titles_lib, "titledb_session", return_value=nullcontext()))
        self.enterContext(patch.object(manager.titles_lib, "identify_file", return_value=(None, False, [], "")))
        self.enterContext(patch.object(manager, "_record_local_content_index"))
        return {"path": str(source)}, target

    def test_bulk_import_excludes_ignored_dlc_and_unrequested_ignored_update(self):
        item, target = self.make_bundle(
            f"Example [{self.DLC}][v0].nsp", "Example [v196608].nsp", "Example Extra.nsp",
        )
        update, = manager._get_missing_updates()
        moved, reason = manager._move_completed_with_reason(item, update, copy_files=True)
        self.assertIsNone(reason)
        self.assertEqual(Path(moved).name, "Example Extra.nsp")
        self.assertEqual(len(list(target.rglob("*.nsp"))), 1)

    def test_ignore_after_queue_keeps_payload_and_prevents_re_adoption(self):
        item, target = self.make_bundle("Example [v131072].nsp")
        item.update(protocol="usenet", client_type="sabnzbd", id="example")
        update, = manager._get_missing_updates()
        key = f"{self.BASE}:131072"
        manager._track_pending(key, update, "example", protocol="usenet", client_type="sabnzbd")
        self.add_app(self.UPDATE, "UPDATE", 131072, ignored=True)
        bucket = {"items": [item], "matched_ids": set(), "client_cfg": {}}
        info = manager._state["pending"][key]
        self.assertEqual(manager._process_tracked_completed_item_locked(key, info, bucket), [])
        self.assertNotIn(key, manager._state["pending"])
        self.assertNotIn(key, manager._state["completed"])
        bucket["matched_ids"].clear()
        with patch.object(manager, "_adopt_untracked_completed_item") as adopt:
            manager._process_untracked_completed_bucket_locked("usenet", bucket)
            adopt.assert_not_called()
        self.assertTrue(Path(item["path"]).exists())
        self.assertFalse(list(target.iterdir()))

    def test_only_ignored_payload_excludes_release_but_keeps_update_eligible(self):
        item, target = self.make_bundle("Example Extra.nsp")
        item.update(protocol="torrent", client_type="qbittorrent", hash="example")
        manager.titles_lib.identify_file.return_value = (None, True, [
            {"app_id": self.DLC, "type": "DLC", "version": 0}
        ], "")
        update, = manager._get_missing_updates()
        key = f"{self.BASE}:131072"
        manager._track_pending(key, update, "example", protocol="torrent",
                               client_type="qbittorrent", release_id="example-release")
        bucket = {"items": [item], "matched_ids": set(), "client_cfg": {}}
        info = manager._state["pending"][key]
        self.assertEqual(manager._process_tracked_completed_item_locked(key, info, bucket), [])
        self.assertEqual(manager._excluded_releases_for_search(key), {"example-release"})
        self.assertNotIn(key, manager._state["completed"])
        self.assertFalse(list(target.iterdir()))
