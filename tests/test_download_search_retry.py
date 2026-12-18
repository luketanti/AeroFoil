import time
import unittest
from unittest.mock import patch

import app.downloads.manager as manager


UPDATE = {"title_id": "0100000000001000", "title_name": "Example Title", "version": 196608}
KEY = "0100000000001000:196608"


class AlreadyTrackedTests(unittest.TestCase):
    def use_state(self, pending=None, completed=(), completed_at=None):
        state = {
            "running": False,
            "last_run": 0.0,
            "pending": dict(pending or {}),
            "completed": set(completed),
            "completed_at": dict(completed_at or {}),
            "completed_identities": set(),
            "duplicates": [],
        }
        for patcher in (
            patch("app.downloads.manager._state", state),
            patch("app.downloads.manager._state_loaded", True),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        return state

    @patch("app.downloads.manager.time.time", return_value=1000.0)
    def test_recently_completed_key_blocks_during_cooldown(self, _time):
        self.use_state(completed=[KEY], completed_at={KEY: 900.0})
        with patch("app.downloads.manager._get_known_update_version", return_value=0):
            self.assertTrue(manager._already_tracked(KEY, UPDATE))

    @patch("app.downloads.manager.time.time", return_value=10 ** 9)
    def test_completed_key_without_the_requested_version_is_searched_again(self, _time):
        self.use_state(completed=[KEY], completed_at={KEY: 0.0})
        with patch("app.downloads.manager._get_known_update_version", return_value=131072):
            self.assertFalse(manager._already_tracked(KEY, UPDATE))

    def test_legacy_completed_key_blocks_once_the_version_is_known(self):
        self.use_state(completed=[KEY])
        with patch("app.downloads.manager._get_known_update_version", return_value=196608):
            self.assertTrue(manager._already_tracked(KEY, UPDATE))

    def test_failed_job_does_not_block_a_retry(self):
        failed = dict(UPDATE, state="failed", protocol="usenet")
        self.use_state(pending={KEY: failed, "restored:usenet:sabnzbd:x": dict(failed)})
        self.assertFalse(manager._already_tracked(KEY, UPDATE))

    def test_active_job_for_the_same_update_blocks(self):
        self.use_state(pending={"manual:1:abc": dict(UPDATE, state="downloading")})
        self.assertTrue(manager._already_tracked(KEY, UPDATE))

    def test_unversioned_bundle_name_does_not_block_shorter_titles(self):
        self.use_state(pending={"restored:x": {"expected_name": "Example Title Bundle NSW-GRP"}})
        self.assertFalse(manager._already_tracked("0100000000003000:65536", {
            "title_id": "0100000000003000", "title_name": "Example", "version": 65536,
        }))

    def test_unversioned_update_release_still_blocks_its_title(self):
        self.use_state(pending={"restored:x": {"expected_name": "Example Title Update NSW-GRP"}})
        self.assertTrue(manager._already_tracked(KEY, UPDATE))

    def test_versioned_release_blocks_only_its_version(self):
        self.use_state(pending={"restored:x": {"expected_name": "Example Title [v131072] NSW-GRP"}})
        self.assertFalse(manager._already_tracked(KEY, UPDATE))
        self.assertTrue(manager._already_tracked("0100000000001000:131072", dict(UPDATE, version=131072)))

    def test_completion_time_is_persisted(self):
        state = self.use_state(completed=[KEY], completed_at={KEY: 5.0})
        serialized = manager._serialize_downloads_state_locked()
        self.assertEqual(serialized["completed_at"], {KEY: 5.0})
        self.assertIs(state["completed_at"], manager._state["completed_at"])



RELEASE_A = {"title": "Example Title Update NSW-GRP", "download_url": "magnet:?xt=urn:btih:aaa", "raw": {"guid": "guid-a"}, "protocol": "torrent"}
RELEASE_B = {"title": "Example Title Update NSW-OTHER", "download_url": "magnet:?xt=urn:btih:bbb", "raw": {"guid": "guid-b"}, "protocol": "torrent"}


class FakeIndexer:
    def __init__(self, results):
        self.results = results

    def search(self, *_args, **_kwargs):
        return [dict(item) for item in self.results]


class RejectedReleaseTests(unittest.TestCase):
    """Issue #196: a release that cannot deliver the update must not be grabbed on every run."""

    def setUp(self):
        self.state = {
            "running": False,
            "last_run": 0.0,
            "pending": {},
            "completed": set(),
            "completed_at": {},
            "rejected_releases": {},
            "completed_identities": set(),
            "duplicates": [],
        }
        for patcher in (
            patch("app.downloads.manager._state", self.state),
            patch("app.downloads.manager._state_loaded", True),
            patch("app.downloads.manager._persist_downloads_state_locked"),
            patch("app.downloads.manager.load_settings", return_value={"downloads": {}}),
            patch("app.downloads.manager._get_known_update_version", return_value=0),
            patch("app.downloads.manager._is_protocol_client_configured", return_value=True),
            patch("app.downloads.manager.pick_best_result", side_effect=lambda results, **_kw: results[0] if results else None),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_search(self, queue_result):
        with patch("app.downloads.manager.queue_download", return_value=queue_result) as queue_mock:
            ok, message = manager._search_and_queue(
                FakeIndexer([RELEASE_A, RELEASE_B]),
                dict(UPDATE),
                {},
                indexer_ids=None,
                categories=None,
                required_terms=None,
                blacklist_terms=None,
                min_seeders=0,
                min_age_minutes=0,
                search_limit=20,
                allowed_protocols=["torrent"],
            )
        url = queue_mock.call_args.args[2] if queue_mock.called else None
        return ok, message, url

    def test_selection_rejection_is_remembered_and_skipped_next_run(self):
        ok, message, url = self.run_search((False, manager.TORRENT_UPDATE_SELECTION_ERROR, None))
        self.assertFalse(ok)
        self.assertEqual(url, RELEASE_A["download_url"])

        ok, _message, url = self.run_search((True, "accepted", "bbb"))
        self.assertTrue(ok)
        self.assertEqual(url, RELEASE_B["download_url"])
        self.assertEqual(self.state["pending"][KEY]["release_id"], "guid-b")

    def test_usenet_selection_rejection_is_remembered(self):
        self.run_search((False, manager.NZB_UPDATE_SELECTION_ERROR, None))
        self.assertEqual(set(self.state["rejected_releases"][KEY]), {"guid-a"})

    def test_other_failures_do_not_blacklist_the_release(self):
        self.run_search((False, "qBittorrent login failed.", None))
        self.assertEqual(self.state["rejected_releases"], {})
        _ok, _message, url = self.run_search((True, "accepted", "aaa"))
        self.assertEqual(url, RELEASE_A["download_url"])

    def test_release_of_a_failed_job_is_skipped_on_retry(self):
        self.state["pending"][KEY] = dict(UPDATE, state="failed", protocol="torrent", release_id="guid-a")
        _ok, _message, url = self.run_search((True, "accepted", "bbb"))
        self.assertEqual(url, RELEASE_B["download_url"])
        self.assertIn("guid-a", self.state["rejected_releases"][KEY])

    def test_no_result_left_when_every_release_was_rejected(self):
        self.state["rejected_releases"][KEY] = {"guid-a": time.time(), "guid-b": time.time()}
        ok, message, url = self.run_search((True, "accepted", "x"))
        self.assertFalse(ok)
        self.assertIsNone(url)
        self.assertEqual(message, "No matching results found.")

    def test_rejections_expire(self):
        self.state["rejected_releases"][KEY] = {"guid-a": 0.0}
        with patch("app.downloads.manager.time.time", return_value=manager._REJECTED_RELEASE_TTL_SECONDS + 1.0):
            with manager._state_lock:
                self.assertEqual(manager._rejected_release_ids_locked(KEY), set())
        self.assertNotIn(KEY, self.state["rejected_releases"])

    def test_completed_release_is_remembered(self):
        info = dict(UPDATE, protocol="torrent", hash="aaa", id="aaa", release_id="guid-a")
        self.state["pending"][KEY] = info
        bucket = {
            "items": [{"hash": "aaa", "name": RELEASE_A["title"], "path": "X:\\fixture-root\\a"}],
            "client_cfg": {"remove_completed_torrents_on_finish": False},
            "matched_ids": set(),
        }
        with patch("app.downloads.manager._move_completed_with_reason", return_value=("X:\\fixture-root\\lib\\a.nsp", None)), \
                patch("app.downloads.manager._resolve_completed_update_info", side_effect=lambda value, _item: value):
            # The completion step is named differently once imports run outside the state lock.
            process = getattr(manager, "_process_tracked_completed_item", None) or manager._process_tracked_completed_item_locked
            process(KEY, dict(info), bucket)
        self.assertIn(KEY, self.state["completed"])
        self.assertIn("guid-a", self.state["rejected_releases"][KEY])

    def test_rejections_survive_a_restart(self):
        self.state["rejected_releases"] = {KEY: {"guid-a": 5.0}, "bad": "not-a-dict"}
        serialized = manager._serialize_downloads_state_locked()
        self.assertEqual(serialized["rejected_releases"], {KEY: {"guid-a": 5.0}})

    def test_release_identity_prefers_the_indexer_guid(self):
        self.assertEqual(manager._release_identity(RELEASE_A), "guid-a")
        self.assertEqual(manager._release_identity({"download_url": "http://indexer.invalid/1"}), "http://indexer.invalid/1")
        self.assertEqual(manager._release_identity({"indexer_id": 3, "title": "Example"}), "3:Example")
        self.assertIsNone(manager._release_identity({}))


if __name__ == "__main__":
    unittest.main()
