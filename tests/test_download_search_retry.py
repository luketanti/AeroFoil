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


if __name__ == "__main__":
    unittest.main()
