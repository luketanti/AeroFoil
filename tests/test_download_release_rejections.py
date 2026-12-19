import contextlib
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch

import app.downloads.manager as downloads_manager
from app.constants import APP_TYPE_BASE, APP_TYPE_UPD
from app.downloads.client import queue_download
from app.downloads.manager import (
    _find_rejected_release,
    _move_completed_with_reason,
    _process_tracked_completed_item_locked,
    _record_rejected_release_locked,
    _search_and_queue,
)
from app.downloads.prowlarr import release_title_names_update
from app.downloads.update_selection import NZB_UPDATE_SELECTION_ERROR
from app.downloads.usenet_client import _restrict_job_to_matching_update_files, add_nzb
from app.downloads.versioning import file_names_identify_content


TITLE_ID = "0100000000010000"
OTHER_TITLE_ID = "0100000000020000"
EXPECTED_VERSION = 131072
OBFUSCATED_FILES = [
    {"filename": "a8f3k2j1h4g5q9.part01.rar", "nzf_id": "1"},
    {"filename": "a8f3k2j1h4g5q9.part02.rar", "nzf_id": "2"},
    {"filename": "x0c9b8n7m6.vol00+01.par2", "nzf_id": "3"},
    {"filename": "x0c9b8n7m6.par2", "nzf_id": "4"},
]
SAB_CLIENT_CFG = {"type": "sabnzbd", "url": "http://sab.local", "api_key": "secret"}


def _fresh_state(**overrides):
    state = {
        "running": False,
        "last_run": 0.0,
        "pending": {},
        "completed": set(),
        "completed_identities": set(),
        "duplicates": [],
        "rejected_releases": [],
    }
    state.update(overrides)
    return state


def _result(title, guid, size=100, protocol="usenet", published_at=""):
    return {
        "published_at": published_at,
        "title": title,
        "guid": guid,
        "indexer": "Example Indexer",
        "size": size,
        "seeders": 0,
        "age_minutes": 600,
        "protocol": protocol,
        "download_url": f"https://indexer.example/download/{guid.rsplit('/', 1)[-1]}.nzb",
    }


class _Client:
    def __init__(self, results):
        self.results = results
        self.queries = []

    def search(self, query, indexer_ids=None, categories=None, limit=None):
        self.queries.append(query)
        return list(self.results)


class ManagerStateTestCase(unittest.TestCase):
    def setUp(self):
        self.state = _fresh_state()
        for target, value in (("_state", self.state), ("_state_loaded", True)):
            patcher = patch(f"app.downloads.manager.{target}", value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch("app.downloads.manager._persist_downloads_state_locked")
        patcher.start()
        self.addCleanup(patcher.stop)


class FileNameIdentificationTests(unittest.TestCase):
    def test_obfuscated_names_identify_nothing(self):
        self.assertFalse(file_names_identify_content([item["filename"] for item in OBFUSCATED_FILES]))

    def test_dlc_named_files_are_not_update_candidates(self):
        from app.downloads.versioning import select_update_file_indices
        names = ["grp-example_title_v131072_dlc.part01.rar", "grp-example_title_v131072_dlc.par2"]
        self.assertEqual(select_update_file_indices(names, expected_version=EXPECTED_VERSION), [])

    def test_version_or_app_id_identifies_content(self):
        self.assertTrue(file_names_identify_content(["grp-example_title_v131072.part01.rar"]))
        self.assertTrue(file_names_identify_content(["Example Title Update 1.2.0.part01.rar"]))
        self.assertTrue(file_names_identify_content(["Example Title [0100000000010000].nsp"]))


class ReleaseTitleNamesUpdateTests(unittest.TestCase):
    def test_update_release_of_the_same_game(self):
        self.assertTrue(release_title_names_update("Example Title Update v1.2.0 NSW-GRP", "Example Title", EXPECTED_VERSION))
        self.assertTrue(release_title_names_update("Example.Title.v1.2.0.Update.NSW-GRP", "Example Title", EXPECTED_VERSION))
        self.assertTrue(release_title_names_update("Example Title Update v1.0.30000b NSW-GRP", "Example Title\u2122", EXPECTED_VERSION))

    def test_ampersand_matches_and(self):
        self.assertTrue(release_title_names_update("Example Shapes and Beats Update v1.6.2 NSW-GRP", "Example Shapes & Beats", EXPECTED_VERSION))

    def test_sequel_with_longer_name_is_not_an_update_of_the_original(self):
        self.assertFalse(release_title_names_update("Example Title Sequel Update v1.0.3 NSW-GRP", "Example Title", EXPECTED_VERSION))

    def test_base_release_without_update_marker_is_rejected(self):
        self.assertFalse(release_title_names_update("Example.Title.RF.PROPER.NSW-GRP", "Example Title", EXPECTED_VERSION))
        self.assertFalse(release_title_names_update("Example.Title.FRENCH.SCAN.COVER.NSW-GRP", "Example Title", EXPECTED_VERSION))

    def test_game_name_must_appear_as_consecutive_words(self):
        from app.downloads.prowlarr import release_title_contains_name
        self.assertTrue(release_title_contains_name("Example Title 2 Update v1.0.2 NSW-GRP", "Example Title 2"))
        self.assertFalse(release_title_contains_name("Example Title X Edition Update v1.0.2 NSW-GRP", "Example Title 2"))

    def test_internal_version_token_decides(self):
        self.assertTrue(release_title_names_update("Example Title [v131072] NSW-GRP", "Example Title", EXPECTED_VERSION))
        self.assertFalse(release_title_names_update("Example Title Update [v65536] NSW-GRP", "Example Title", EXPECTED_VERSION))


class SabObfuscatedSelectionTests(unittest.TestCase):
    @patch("app.downloads.usenet_client._delete_job_files", return_value=True)
    @patch("app.downloads.usenet_client._get_job_files", return_value=OBFUSCATED_FILES)
    def test_obfuscated_job_is_kept_whole_when_release_title_is_vetted(self, _get_files_mock, delete_files_mock):
        ok, message = _restrict_job_to_matching_update_files(
            "http://sab.local", "secret", "nzo1", expected_version=EXPECTED_VERSION, accept_obfuscated=True,
        )

        self.assertTrue(ok)
        self.assertIsNone(message)
        delete_files_mock.assert_not_called()

    @patch("app.downloads.usenet_client._delete_job_files", return_value=True)
    @patch("app.downloads.usenet_client._get_job_files", return_value=[
        {"filename": "grp-example_title_v131072.r00", "nzf_id": "1"},
        {"filename": "grp-example_title_v65536.r00", "nzf_id": "2"},
        {"filename": "a8f3k2j1h4g5q9.par2", "nzf_id": "3"},
        {"filename": "a8f3k2j1h4g5q9.vol00+01.par2", "nzf_id": "4"},
    ])
    def test_par2_files_are_kept_when_narrowing_to_the_matching_version(self, _get_files_mock, delete_files_mock):
        ok, _message = _restrict_job_to_matching_update_files("http://sab.local", "secret", "nzo1", expected_version=EXPECTED_VERSION)

        self.assertTrue(ok)
        self.assertEqual(delete_files_mock.call_args.args[3], ["2"])

    @patch("app.downloads.usenet_client._get_job_files", return_value=OBFUSCATED_FILES)
    def test_obfuscated_job_is_rejected_without_vetted_release_title(self, _get_files_mock):
        ok, message = _restrict_job_to_matching_update_files(
            "http://sab.local", "secret", "nzo1", expected_version=EXPECTED_VERSION,
        )

        self.assertFalse(ok)
        self.assertEqual(message, NZB_UPDATE_SELECTION_ERROR)

    @patch("app.downloads.usenet_client._get_job_files", return_value=[
        {"filename": "grp-example_title_v65536.part01.rar", "nzf_id": "1"},
        {"filename": "grp-example_title_v65536.par2", "nzf_id": "2"},
    ])
    def test_readable_names_with_another_version_are_still_rejected(self, _get_files_mock):
        ok, message = _restrict_job_to_matching_update_files(
            "http://sab.local", "secret", "nzo1", expected_version=EXPECTED_VERSION, accept_obfuscated=True,
        )

        self.assertFalse(ok)
        self.assertEqual(message, NZB_UPDATE_SELECTION_ERROR)

    @patch("app.downloads.usenet_client._delete_job")
    @patch("app.downloads.usenet_client._restrict_job_to_matching_update_files", return_value=(False, NZB_UPDATE_SELECTION_ERROR))
    @patch("app.downloads.usenet_client._sab_request", return_value={"status": True, "nzo_ids": ["nzo1"]})
    def test_rejected_job_is_deleted_with_its_incomplete_folder(self, _sab_request_mock, restrict_mock, delete_job_mock):
        ok, message, item_id = add_nzb(
            "http://sab.local", "secret", "https://indexer.example/file.nzb",
            update_only=True, expected_version=EXPECTED_VERSION, accept_obfuscated=True,
        )

        self.assertFalse(ok)
        self.assertEqual(message, NZB_UPDATE_SELECTION_ERROR)
        self.assertIsNone(item_id)
        self.assertTrue(restrict_mock.call_args.kwargs["accept_obfuscated"])
        delete_job_mock.assert_called_once_with("http://sab.local", "secret", "nzo1", timeout_seconds=15, delete_files=True)

    @patch("app.downloads.usenet_client._sab_request", return_value={"history": {"slots": []}})
    def test_sab_history_requests_category_and_limit(self, sab_request_mock):
        from app.downloads.usenet_client import SAB_HISTORY_LIMIT, list_history
        list_history("http://sab.local", "secret", category="switch")

        self.assertEqual(sab_request_mock.call_args.kwargs["category"], "switch")
        self.assertEqual(sab_request_mock.call_args.kwargs["limit"], SAB_HISTORY_LIMIT)

    @patch("app.downloads.client.add_nzb", return_value=(True, "ok", "nzo1"))
    def test_sab_adapter_forwards_accept_obfuscated(self, add_nzb_mock):
        queue_download("usenet", SAB_CLIENT_CFG, "https://indexer.example/file.nzb", update_only=True, accept_obfuscated=True)

        self.assertTrue(add_nzb_mock.call_args.kwargs["accept_obfuscated"])

    @patch("app.downloads.client.resolve_download_url", return_value=("url", "https://tracker.example/file.torrent"))
    @patch("app.downloads.client.add_torrent", return_value=(True, "ok", "abc"))
    def test_torrent_adapter_ignores_accept_obfuscated(self, add_torrent_mock, _resolve_mock):
        queue_download(
            "torrent",
            {"type": "qbittorrent", "url": "http://torrent.local", "username": "user", "password": "pass"},
            "https://tracker.example/file.torrent",
            update_only=True,
            accept_obfuscated=True,
        )

        self.assertNotIn("accept_obfuscated", add_torrent_mock.call_args.kwargs)


@patch("app.downloads.manager._get_known_update_version", return_value=0)
@patch("app.downloads.manager.load_settings", return_value={"downloads": {}})
class SearchAndQueueRejectionTests(ManagerStateTestCase):
    def _search(self, client, version=EXPECTED_VERSION, title_name="Example Title", release_date="", library_titles=None):
        return _search_and_queue(
            client=client,
            update={"title_id": TITLE_ID, "title_name": title_name, "version": version, "release_date": release_date,
                    "library_titles": library_titles},
            downloads={"usenet_client": dict(SAB_CLIENT_CFG)},
            indexer_ids=[],
            categories=[],
            required_terms=[],
            blacklist_terms=[],
            min_seeders=0,
            min_age_minutes=0,
            search_limit=10,
            allowed_protocols=["usenet"],
        )

    @patch("app.downloads.manager.queue_download")
    def test_rejected_release_is_remembered_and_next_candidate_is_tried(self, queue_download_mock, *_mocks):
        first = _result("Example Title Update v1.2.0 NSW-GRP", "https://indexer.example/details/aaa", size=100)
        second = _result("Example Title Update v1.2.0 NSW-OTHER", "https://indexer.example/details/bbb", size=200)
        queue_download_mock.side_effect = [(False, NZB_UPDATE_SELECTION_ERROR, None), (True, "ok", "nzo2")]

        ok, message = self._search(_Client([first, second]))

        self.assertTrue(ok)
        self.assertEqual(message, "Queued download.")
        self.assertEqual(
            [call.args[2] for call in queue_download_mock.call_args_list],
            [first["download_url"], second["download_url"]],
        )
        rejected = self.state["rejected_releases"]
        self.assertEqual(len(rejected), 1)
        self.assertEqual(rejected[0]["guid"], first["guid"])
        self.assertEqual(rejected[0]["version"], EXPECTED_VERSION)
        pending = self.state["pending"][f"{TITLE_ID}:{EXPECTED_VERSION}"]
        self.assertEqual(pending["release"]["guid"], second["guid"])

    @patch("app.downloads.manager.queue_download", return_value=(True, "ok", "nzo2"))
    def test_previously_rejected_release_is_skipped(self, queue_download_mock, *_mocks):
        first = _result("Example Title Update v1.2.0 NSW-GRP", "https://indexer.example/details/aaa", size=100)
        second = _result("Example Title Update v1.2.0 NSW-OTHER", "https://indexer.example/details/bbb", size=200)
        _record_rejected_release_locked(TITLE_ID, EXPECTED_VERSION, first, NZB_UPDATE_SELECTION_ERROR)

        ok, _message = self._search(_Client([first, second]))

        self.assertTrue(ok)
        queue_download_mock.assert_called_once()
        self.assertEqual(queue_download_mock.call_args.args[2], second["download_url"])

    @patch("app.downloads.manager.queue_download", return_value=(True, "ok", "nzo1"))
    def test_rejection_only_applies_to_the_version_it_was_recorded_for(self, queue_download_mock, *_mocks):
        first = _result("Example Title Update v1.2.0 NSW-GRP", "https://indexer.example/details/aaa")
        _record_rejected_release_locked(TITLE_ID, 65536, first, NZB_UPDATE_SELECTION_ERROR)

        ok, _message = self._search(_Client([first]))

        self.assertTrue(ok)
        self.assertEqual(queue_download_mock.call_args.args[2], first["download_url"])

    @patch("app.downloads.manager.queue_download", return_value=(False, NZB_UPDATE_SELECTION_ERROR, None))
    def test_attempts_per_search_are_capped(self, queue_download_mock, *_mocks):
        results = [
            _result(f"Example Title Update v1.2.{index} NSW-GRP", f"https://indexer.example/details/{index}", size=100 + index)
            for index in range(5)
        ]

        ok, message = self._search(_Client(results))

        self.assertFalse(ok)
        self.assertEqual(message, NZB_UPDATE_SELECTION_ERROR)
        self.assertEqual(queue_download_mock.call_count, downloads_manager._MAX_RELEASE_ATTEMPTS_PER_SEARCH)
        self.assertEqual(len(self.state["rejected_releases"]), downloads_manager._MAX_RELEASE_ATTEMPTS_PER_SEARCH)

    @patch("app.downloads.manager.queue_download", return_value=(False, NZB_UPDATE_SELECTION_ERROR, None))
    def test_fallback_candidates_must_contain_the_game_name(self, queue_download_mock, *_mocks):
        first = _result("Example Title Update v1.2.0 NSW-GRP", "https://indexer.example/details/aaa", size=100)
        unrelated = _result("Other Show Title S01E01 720p WEB-DL NSW", "https://indexer.example/details/bbb", size=50)

        ok, _message = self._search(_Client([first, unrelated]))

        self.assertFalse(ok)
        queue_download_mock.assert_called_once()
        self.assertEqual(queue_download_mock.call_args.args[2], first["download_url"])

    @patch("app.downloads.manager.queue_download", return_value=(True, "ok", "nzo1"))
    def test_releases_posted_before_the_update_are_skipped(self, queue_download_mock, *_mocks):
        old = _result("Example Title Update v1.2.0 NSW-GRP", "https://indexer.example/details/old", size=50, published_at="2026-01-23T00:00:00Z")
        new = _result("Example Title Update v1.3.0 NSW-GRP", "https://indexer.example/details/new", size=200, published_at="2026-10-22T00:00:00Z")

        ok, _message = self._search(_Client([old, new]), release_date="2026-10-23")

        self.assertTrue(ok)
        queue_download_mock.assert_called_once()
        self.assertEqual(queue_download_mock.call_args.args[2], new["download_url"])

    @patch("app.downloads.manager.queue_download", return_value=(True, "ok", "nzo1"))
    def test_release_of_a_longer_named_library_title_is_skipped(self, queue_download_mock, *_mocks):
        from app.downloads.prowlarr import title_tokens
        sequel = _result("Example Title Sequel Update v1.0.3 NSW-GRP", "https://indexer.example/details/sequel", size=50)
        own = _result("Example Title Update v1.2.0 NSW-GRP", "https://indexer.example/details/own", size=200)
        library = [(TITLE_ID, title_tokens("Example Title")), (OTHER_TITLE_ID, title_tokens("Example Title: Sequel"))]

        ok, _message = self._search(_Client([sequel, own]), library_titles=library)

        self.assertTrue(ok)
        queue_download_mock.assert_called_once()
        self.assertEqual(queue_download_mock.call_args.args[2], own["download_url"])

    @patch("app.downloads.manager.queue_download")
    def test_release_of_a_sibling_library_title_is_skipped(self, queue_download_mock, *_mocks):
        from app.downloads.prowlarr import title_tokens
        sibling = _result("Example Title 3 Update v1.2.0 NSW-GRP", "https://indexer.example/details/sibling", size=50)
        library = [(TITLE_ID, title_tokens("Example Title 2")), (OTHER_TITLE_ID, title_tokens("Example Title 3"))]

        ok, _message = self._search(_Client([sibling]), title_name="Example Title 2", library_titles=library)

        self.assertFalse(ok)
        queue_download_mock.assert_not_called()

    @patch("app.downloads.manager.queue_download")
    def test_only_older_releases_reports_skips_without_grabbing(self, queue_download_mock, *_mocks):
        old = _result("Example Title Update v1.2.0 NSW-GRP", "https://indexer.example/details/old", published_at="2026-01-23T00:00:00Z")

        ok, message = self._search(_Client([old]), release_date="2026-10-23")

        self.assertFalse(ok)
        self.assertIn("1 posted before", message)
        queue_download_mock.assert_not_called()

    @patch("app.downloads.manager.queue_download")
    def test_title_without_searchable_characters_is_not_searched(self, queue_download_mock, *_mocks):
        client = _Client([_result("Other Game Update v1.0.1 NSW-GRP", "https://indexer.example/details/x")])

        ok, message = self._search(client, title_name="\uc61b\ub0a0 \uc61b\uc801\uc5d0")

        self.assertFalse(ok)
        self.assertEqual(message, "Title name has no searchable characters.")
        self.assertEqual(client.queries, [])
        queue_download_mock.assert_not_called()

    @patch("app.downloads.manager.queue_download", return_value=(False, "Connection refused", None))
    def test_client_errors_are_not_remembered(self, queue_download_mock, *_mocks):
        first = _result("Example Title Update v1.2.0 NSW-GRP", "https://indexer.example/details/aaa")
        second = _result("Example Title Update v1.2.0 NSW-OTHER", "https://indexer.example/details/bbb", size=200)

        ok, message = self._search(_Client([first, second]))

        self.assertFalse(ok)
        self.assertEqual(message, "Connection refused")
        queue_download_mock.assert_called_once()
        self.assertEqual(self.state["rejected_releases"], [])

    @patch("app.downloads.manager.queue_download", return_value=(True, "ok", "nzo1"))
    def test_obfuscated_files_are_accepted_only_for_matching_release_titles(self, queue_download_mock, *_mocks):
        self._search(_Client([_result("Example Title Update v1.2.0 NSW-GRP", "https://indexer.example/details/aaa")]))
        self.assertTrue(queue_download_mock.call_args.kwargs["accept_obfuscated"])

        self.state["pending"].clear()
        self._search(_Client([_result("Example Title Sequel Update v1.0.3 NSW-GRP", "https://indexer.example/details/bbb")]))
        self.assertFalse(queue_download_mock.call_args.kwargs["accept_obfuscated"])

    @patch("app.downloads.manager.queue_download")
    def test_all_results_rejected_before_reports_skips(self, queue_download_mock, *_mocks):
        first = _result("Example Title Update v1.2.0 NSW-GRP", "https://indexer.example/details/aaa")
        _record_rejected_release_locked(TITLE_ID, EXPECTED_VERSION, first, NZB_UPDATE_SELECTION_ERROR)

        ok, message = self._search(_Client([first]))

        self.assertFalse(ok)
        self.assertIn("1 previously rejected", message)
        queue_download_mock.assert_not_called()


class RejectedReleaseMatchingTests(ManagerStateTestCase):
    def test_content_rejection_matches_the_same_release_name_on_another_indexer(self):
        _record_rejected_release_locked(
            TITLE_ID, EXPECTED_VERSION,
            {"guid": "https://indexer-a.example/details/1", "title": "Example Title Update v1.2.0 NSW-GRP"},
            NZB_UPDATE_SELECTION_ERROR,
        )

        match = _find_rejected_release(
            {"title_id": TITLE_ID, "version": EXPECTED_VERSION},
            {"guid": "https://indexer-b.example/details/9", "title": "Example.Title.Update.v1.2.0.NSW-GRP"},
        )

        self.assertIsNotNone(match)

    def test_download_failure_matches_only_the_same_post_but_any_version(self):
        _record_rejected_release_locked(
            TITLE_ID, None,
            {"guid": "https://indexer-a.example/details/1", "title": "Example Title Update v1.2.0 NSW-GRP"},
            "download failed: Aborted",
            kind="failed",
        )

        same_post = _find_rejected_release(
            {"title_id": TITLE_ID, "version": 196608},
            {"guid": "https://indexer-a.example/details/1", "title": "Example Title Update v1.2.0 NSW-GRP"},
        )
        repost = _find_rejected_release(
            {"title_id": TITLE_ID, "version": EXPECTED_VERSION},
            {"guid": "https://indexer-a.example/details/2", "title": "Example Title Update v1.2.0 NSW-GRP"},
        )

        self.assertIsNotNone(same_post)
        self.assertIsNone(repost)

    def test_download_failure_matches_the_same_post_on_another_indexer(self):
        title = "Example Title Update v1.2.0 NSW-GRP"
        _record_rejected_release_locked(
            TITLE_ID, None,
            {"guid": "https://indexer-a.example/details/1", "title": title, "size": 1_000_000,
             "published_at": "2026-12-01T10:00:00Z"},
            "download failed: Aborted",
            kind="failed",
        )
        update = {"title_id": TITLE_ID, "version": EXPECTED_VERSION}

        def find(size, published_at):
            return _find_rejected_release(update, {"guid": "https://indexer-b.example/details/7", "title": title.replace(" ", "."),
                                                   "size": size, "published_at": published_at})

        self.assertIsNotNone(find(1_005_000, "2026-12-01T12:30:00+00:00"))
        self.assertIsNotNone(find(1_000_000, ""))
        self.assertIsNone(find(1_000_000, "2026-12-04T10:00:00Z"))
        self.assertIsNone(find(1_100_000, "2026-12-01T10:00:00Z"))

    def test_expired_entries_are_ignored(self):
        _record_rejected_release_locked(
            TITLE_ID, EXPECTED_VERSION,
            {"guid": "https://indexer.example/details/1", "title": "Example Title Update v1.2.0 NSW-GRP"},
            NZB_UPDATE_SELECTION_ERROR,
        )
        self.state["rejected_releases"][0]["timestamp"] = int(time.time()) - downloads_manager._REJECTED_RELEASE_TTL_SECONDS - 1

        match = _find_rejected_release(
            {"title_id": TITLE_ID, "version": EXPECTED_VERSION},
            {"guid": "https://indexer.example/details/1", "title": "Example Title Update v1.2.0 NSW-GRP"},
        )

        self.assertIsNone(match)
        self.assertEqual(self.state["rejected_releases"], [])


class FailedDownloadTests(ManagerStateTestCase):
    KEY = f"{TITLE_ID}:{EXPECTED_VERSION}"
    RELEASE = {
        "guid": "https://indexer.example/details/aaa",
        "title": "Example Title Update v1.2.0 NSW-GRP",
        "indexer": "Example Indexer",
        "size": 100,
        "protocol": "usenet",
    }

    def _track(self):
        self.state["pending"][self.KEY] = {
            "title_id": TITLE_ID,
            "version": EXPECTED_VERSION,
            "id": "nzo1",
            "hash": "nzo1",
            "expected_name": self.RELEASE["title"],
            "protocol": "usenet",
            "client_type": "sabnzbd",
            "state": "queued",
            "release": dict(self.RELEASE),
        }

    @patch("app.downloads.manager.remove_completed_download", return_value=(True, "ok"))
    @patch("app.downloads.manager._get_completed_poll_targets", return_value=[("usenet", dict(SAB_CLIENT_CFG))])
    def test_failed_client_download_is_remembered_removed_and_cleared(self, _targets_mock, remove_mock):
        self._track()
        snapshot = {"completed_by_protocol": {"usenet": {"items": [{
            "id": "nzo1", "hash": "nzo1", "name": self.RELEASE["title"], "status": "Failed",
            "state": "failed", "state_reason": "Aborted, cannot be completed", "path": "",
        }]}}}

        cleared = downloads_manager._clear_failed_pending_downloads({"usenet_client": dict(SAB_CLIENT_CFG)}, snapshot)
        again = downloads_manager._clear_failed_pending_downloads({"usenet_client": dict(SAB_CLIENT_CFG)}, snapshot)

        self.assertEqual((cleared, again), (1, 0))
        self.assertNotIn(self.KEY, self.state["pending"])
        rejected = self.state["rejected_releases"]
        self.assertEqual([(e["kind"], e["version"], e["guid"]) for e in rejected], [("failed", None, self.RELEASE["guid"])])
        self.assertIn("Aborted, cannot be completed", rejected[0]["reason"])
        remove_mock.assert_called_once_with("usenet", dict(SAB_CLIENT_CFG), "nzo1", delete_files=True)

    @patch("app.downloads.manager.remove_active_download", return_value=(True, "ok"))
    @patch("app.downloads.manager._get_completed_poll_targets", return_value=[("usenet", dict(SAB_CLIENT_CFG))])
    def test_encrypted_paused_job_is_rejected_and_removed(self, _targets_mock, remove_mock):
        self._track()
        job = {"id": "nzo1", "hash": "nzo1", "name": self.RELEASE["title"], "client_type": "sabnzbd", "path": ""}
        paused = {"active_by_protocol": {"usenet": {"items": [dict(job, status="Paused", labels=[])]}}}
        encrypted = {"active_by_protocol": {"usenet": {"items": [dict(job, status="Paused", labels=["ENCRYPTED"])]}}}

        self.assertEqual(downloads_manager._clear_failed_pending_downloads({}, paused), 0)
        self.assertEqual(downloads_manager._clear_failed_pending_downloads({}, encrypted), 1)

        self.assertNotIn(self.KEY, self.state["pending"])
        rejected = self.state["rejected_releases"]
        self.assertEqual([(e["kind"], e["guid"]) for e in rejected], [("rejected", self.RELEASE["guid"])])
        self.assertIn("encrypted", rejected[0]["reason"])
        remove_mock.assert_called_once_with("usenet", dict(SAB_CLIENT_CFG), "nzo1", delete_files=True)

    @patch("app.downloads.manager.remove_completed_download")
    @patch("app.downloads.manager._get_completed_poll_targets", return_value=[("usenet", dict(SAB_CLIENT_CFG))])
    def test_completed_download_is_left_alone(self, _targets_mock, remove_mock):
        self._track()
        snapshot = {"completed_by_protocol": {"usenet": {"items": [{
            "id": "nzo1", "hash": "nzo1", "name": self.RELEASE["title"], "status": "Completed", "state": "completed", "path": "X:\\c",
        }]}}}

        self.assertEqual(downloads_manager._clear_failed_pending_downloads({}, snapshot), 0)
        self.assertIn(self.KEY, self.state["pending"])
        remove_mock.assert_not_called()


class FetchPlaceholderRestoreTests(ManagerStateTestCase):
    @patch("app.downloads.manager._get_completed_poll_targets", return_value=[("usenet", dict(SAB_CLIENT_CFG))])
    def test_sab_job_still_fetching_its_nzb_is_not_restored(self, _targets_mock):
        snapshot = {
            "active_by_protocol": {"usenet": {"items": [{
                "id": "nzo1",
                "hash": "nzo1",
                "protocol": "usenet",
                "client_type": "sabnzbd",
                "name": "Trying to fetch NZB from http://indexer.example/1/download?apikey=secret&file=Example.Release",
                "status": "Grabbing",
                "path": "",
            }]}},
            "completed_by_protocol": {"usenet": {"items": []}},
            "errors_by_protocol": {},
        }

        restored = downloads_manager._restore_pending_from_active({"usenet_client": dict(SAB_CLIENT_CFG)}, snapshot=snapshot)

        self.assertEqual(restored, 0)
        self.assertEqual(self.state["pending"], {})

    @patch("app.downloads.manager._get_completed_poll_targets", return_value=[("usenet", dict(SAB_CLIENT_CFG))])
    def test_paused_sab_job_is_not_restored(self, _targets_mock):
        snapshot = {
            "active_by_protocol": {"usenet": {"items": [{
                "id": "nzo1", "hash": "nzo1", "protocol": "usenet", "client_type": "sabnzbd",
                "name": "Example Title Update v1.2.0 NSW-GRP", "status": "Paused", "path": "",
            }]}},
            "completed_by_protocol": {"usenet": {"items": []}},
            "errors_by_protocol": {},
        }

        self.assertEqual(downloads_manager._restore_pending_from_active({}, snapshot=snapshot), 0)

    def test_tracking_a_job_drops_its_restored_duplicate(self):
        self.state["pending"]["restored:usenet:sabnzbd:nzo1"] = {
            "id": "nzo1", "hash": "nzo1", "protocol": "usenet", "client_type": "sabnzbd", "expected_name": "Example Release",
        }

        downloads_manager._track_pending(
            f"{TITLE_ID}:{EXPECTED_VERSION}",
            {"title_id": TITLE_ID, "title_name": "Example Title", "version": EXPECTED_VERSION},
            "nzo1",
            protocol="usenet",
            client_type="sabnzbd",
        )

        self.assertEqual(list(self.state["pending"]), [f"{TITLE_ID}:{EXPECTED_VERSION}"])


class ImportMismatchTests(ManagerStateTestCase):
    SRC = "X:\\fixture-root\\completed\\Example Title Update v1.2.0 NSW-GRP"
    CANDIDATE = "X:\\fixture-root\\completed\\Example Title Update v1.2.0 NSW-GRP\\grp-example_v131072.nsp"

    def setUp(self):
        super().setUp()
        session = patch("app.downloads.manager.titles_lib.titledb_session", return_value=contextlib.nullcontext(True))
        session.start()
        self.addCleanup(session.stop)
        unique = patch("app.downloads.manager._ensure_unique_path", side_effect=lambda path: path)
        unique.start()
        self.addCleanup(unique.stop)

    @patch("app.downloads.manager._record_imported_file_content")
    @patch("app.downloads.manager._move_generic_importable_files", return_value=("X:\\fixture-root\\library\\grp-example_v131072.nsp", None))
    @patch("app.downloads.manager._detect_duplicate_reason_for_path", return_value=None)
    @patch("app.downloads.manager.shutil.move")
    @patch("app.downloads.manager.titles_lib.identify_file", return_value=("cnmt", True, [{
        "title_id": OTHER_TITLE_ID, "app_id": "0100000000020800", "type": APP_TYPE_UPD, "version": EXPECTED_VERSION,
    }], ""))
    @patch("app.downloads.manager._select_completed_update_candidate", return_value=(CANDIDATE, EXPECTED_VERSION))
    @patch("app.downloads.manager.os.path.exists", return_value=True)
    @patch("app.downloads.manager.get_libraries_path", return_value=["X:\\fixture-root\\library"])
    @patch("app.downloads.manager.get_all_title_apps", return_value=[{"app_type": APP_TYPE_BASE, "owned": True}])
    def test_update_of_another_title_is_imported_by_identity_not_renamed(
        self, _apps_mock, _libraries_mock, _exists_mock, _candidate_mock, _identify_mock, move_mock, _duplicate_mock, generic_mock, _record_mock,
    ):
        report = {}
        moved, reason = _move_completed_with_reason(
            {"path": self.SRC},
            {"title_id": TITLE_ID, "title_name": "Example Title", "version": EXPECTED_VERSION},
            report=report,
        )

        self.assertIsNone(reason)
        self.assertEqual(moved, "X:\\fixture-root\\library\\grp-example_v131072.nsp")
        move_mock.assert_not_called()
        generic_mock.assert_called_once()
        self.assertIn("0100000000020800", report["mismatch"])

    @patch("app.downloads.manager._move_generic_importable_files")
    @patch("app.downloads.manager.shutil.move")
    @patch("app.downloads.manager.get_all_title_apps", return_value=[])
    @patch("app.downloads.manager.titles_lib.identify_file", return_value=("cnmt", True, [{
        "title_id": OTHER_TITLE_ID, "app_id": "0100000000020800", "type": APP_TYPE_UPD, "version": EXPECTED_VERSION,
    }], ""))
    @patch("app.downloads.manager._select_completed_update_candidate", return_value=(CANDIDATE, EXPECTED_VERSION))
    @patch("app.downloads.manager.os.path.exists", return_value=True)
    @patch("app.downloads.manager.get_libraries_path", return_value=["X:\\fixture-root\\library"])
    def test_update_of_another_title_without_its_base_is_not_imported(self, *mocks):
        move_mock, generic_mock = mocks[-1], mocks[-2]
        report = {}
        moved, reason = _move_completed_with_reason(
            {"path": self.SRC},
            {"title_id": TITLE_ID, "title_name": "Example Title", "version": EXPECTED_VERSION},
            report=report,
        )

        self.assertIsNone(moved)
        self.assertTrue(reason.startswith("duplicate update"))
        self.assertIn(OTHER_TITLE_ID, reason)
        move_mock.assert_not_called()
        generic_mock.assert_not_called()

    @patch("app.downloads.manager._record_imported_file_content")
    @patch("app.downloads.manager._move_generic_importable_files", return_value=("X:\\fixture-root\\library\\other.nsp", None))
    @patch("app.downloads.manager._detect_duplicate_reason_for_path", return_value=None)
    @patch("app.downloads.manager.get_all_title_apps", return_value=[])
    @patch("app.downloads.manager._identify_contents", side_effect=lambda path: (
        [{"title_id": OTHER_TITLE_ID, "app_id": OTHER_TITLE_ID, "type": APP_TYPE_BASE, "version": 0}] if path.endswith("base.nsp")
        else [{"title_id": OTHER_TITLE_ID, "app_id": "0100000000020800", "type": APP_TYPE_UPD, "version": EXPECTED_VERSION}]
    ))
    @patch("app.downloads.manager._iter_importable_download_files", return_value=["X:\\fixture-root\\completed\\base.nsp", "X:\\fixture-root\\completed\\upd.nsp"])
    @patch("app.downloads.manager._select_completed_update_candidate", return_value=("X:\\fixture-root\\completed\\upd.nsp", EXPECTED_VERSION))
    @patch("app.downloads.manager.os.path.exists", return_value=True)
    @patch("app.downloads.manager.get_libraries_path", return_value=["X:\\fixture-root\\library"])
    def test_update_of_another_title_is_imported_when_its_base_is_in_the_download(self, *mocks):
        generic_mock = mocks[-2]
        report = {}
        moved, reason = _move_completed_with_reason(
            {"path": self.SRC},
            {"title_id": TITLE_ID, "title_name": "Example Title", "version": EXPECTED_VERSION},
            report=report,
        )

        self.assertIsNone(reason)
        self.assertEqual(moved, "X:\\fixture-root\\library\\other.nsp")
        generic_mock.assert_called_once()
        self.assertIn("0100000000020800", report["mismatch"])

    @patch("app.downloads.manager._cleanup_download_path")
    @patch("app.downloads.manager._record_local_content_index")
    @patch("app.downloads.manager.os.makedirs")
    @patch("app.downloads.manager.shutil.move")
    @patch("app.downloads.manager._get_local_known_update_version", return_value=0)
    @patch("app.downloads.manager._get_highest_owned_update_version", return_value=0)
    @patch("app.downloads.manager.titles_lib.identify_file", return_value=("cnmt", True, [{
        "title_id": TITLE_ID, "app_id": "0100000000010800", "type": APP_TYPE_UPD, "version": EXPECTED_VERSION,
    }], ""))
    @patch("app.downloads.manager._iter_importable_download_files", return_value=["X:\\fixture-root\\completed\\hr-abcdefv131072.nsp"])
    @patch("app.downloads.manager._select_completed_update_candidate", return_value=(None, None))
    @patch("app.downloads.manager.os.path.exists", return_value=True)
    @patch("app.downloads.manager.get_libraries_path", return_value=["X:\\fixture-root\\library"])
    def test_version_is_read_from_metadata_when_file_name_has_none(self, *_mocks):
        report = {}
        moved, reason = _move_completed_with_reason(
            {"path": self.SRC},
            {"title_id": TITLE_ID, "title_name": "Example Title", "version": EXPECTED_VERSION},
            report=report,
        )

        self.assertIsNone(reason)
        self.assertIn(f"[UPDATE][v{EXPECTED_VERSION}]", moved)
        self.assertNotIn("mismatch", report)

    @patch("app.downloads.manager._cleanup_download_path")
    @patch("app.downloads.manager._record_local_content_index")
    @patch("app.downloads.manager.os.makedirs")
    @patch("app.downloads.manager.shutil.move")
    @patch("app.downloads.manager._get_local_known_update_version", return_value=0)
    @patch("app.downloads.manager._get_highest_owned_update_version", return_value=0)
    @patch("app.downloads.manager.titles_lib.identify_file", return_value=("cnmt", True, [{
        "title_id": TITLE_ID, "app_id": "0100000000010800", "type": APP_TYPE_UPD, "version": 65536,
    }], ""))
    @patch("app.downloads.manager._select_completed_update_candidate", return_value=(CANDIDATE, 65536))
    @patch("app.downloads.manager.os.path.exists", return_value=True)
    @patch("app.downloads.manager.get_libraries_path", return_value=["X:\\fixture-root\\library"])
    def test_older_update_is_imported_but_reported(self, *_mocks):
        report = {}
        moved, reason = _move_completed_with_reason(
            {"path": self.SRC},
            {"title_id": TITLE_ID, "title_name": "Example Title", "version": EXPECTED_VERSION},
            report=report,
        )

        self.assertIsNone(reason)
        self.assertIn("[UPDATE][v65536]", moved)
        self.assertEqual(report["mismatch"], f"contains v65536, not the requested v{EXPECTED_VERSION}")

    @patch("app.downloads.manager.shutil.move")
    @patch("app.downloads.manager._detect_duplicate_reason_for_path", return_value=f"duplicate basegame: {TITLE_ID} already exists in library")
    @patch("app.downloads.manager.titles_lib.identify_file", return_value=("cnmt", True, [{
        "title_id": TITLE_ID, "app_id": TITLE_ID, "type": APP_TYPE_BASE, "version": 0,
    }], ""))
    @patch("app.downloads.manager._select_completed_update_candidate", return_value=(CANDIDATE, 0))
    @patch("app.downloads.manager.os.path.exists", return_value=True)
    @patch("app.downloads.manager.get_libraries_path", return_value=["X:\\fixture-root\\library"])
    def test_base_game_in_update_download_goes_through_duplicate_detection(self, *_mocks):
        report = {}
        moved, reason = _move_completed_with_reason(
            {"path": self.SRC},
            {"title_id": TITLE_ID, "title_name": "Example Title", "version": EXPECTED_VERSION},
            report=report,
        )

        self.assertIsNone(moved)
        self.assertTrue(reason.startswith("duplicate basegame"))
        self.assertIn(APP_TYPE_BASE, report["mismatch"])

    @patch("app.downloads.manager.remove_completed_download", return_value=(True, "ok"))
    def test_mismatched_import_is_remembered_and_request_stays_open(self, _remove_mock):
        key = f"{TITLE_ID}:{EXPECTED_VERSION}"
        info = {
            "title_id": TITLE_ID,
            "title_name": "Example Title",
            "version": EXPECTED_VERSION,
            "id": "nzo1",
            "hash": "nzo1",
            "expected_name": "Example Title Update v1.2.0 NSW-GRP",
            "protocol": "usenet",
            "client_type": "sabnzbd",
            "state": "queued",
            "release": {"guid": "https://indexer.example/details/aaa", "title": "Example Title Update v1.2.0 NSW-GRP"},
        }
        self.state["pending"][key] = info
        bucket = {
            "client_cfg": dict(SAB_CLIENT_CFG),
            "items": [{"id": "nzo1", "hash": "nzo1", "name": info["expected_name"], "path": self.SRC}],
            "matched_ids": set(),
        }

        def fake_move(item, update_info=None, copy_files=False, hardlink_files=False, report=None):
            report["mismatch"] = f"contains v65536, not the requested v{EXPECTED_VERSION}"
            return "X:\\fixture-root\\library\\update.nsp", None

        with patch("app.downloads.manager._move_completed_with_reason", side_effect=fake_move):
            moved = _process_tracked_completed_item_locked(key, info, bucket)

        self.assertEqual(moved, ["X:\\fixture-root\\library\\update.nsp"])
        self.assertNotIn(key, self.state["pending"])
        self.assertNotIn(key, self.state["completed"])
        rejected = self.state["rejected_releases"]
        self.assertEqual(len(rejected), 1)
        self.assertEqual(rejected[0]["guid"], "https://indexer.example/details/aaa")
        self.assertEqual(rejected[0]["version"], EXPECTED_VERSION)


class NonSwitchDownloadTests(unittest.TestCase):
    def test_download_without_switch_content_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            src = os.path.join(root, "Example Title NSW-GRP")
            os.makedirs(src)
            with open(os.path.join(src, "Example_Title_NSW-GRP.exe"), "wb") as handle:
                handle.write(b"MZ" + b"\0" * 0x200)
            report = {}
            with patch("app.downloads.manager.titles_lib.titledb_session", return_value=contextlib.nullcontext(True)), \
                    patch("app.downloads.manager.get_libraries_path", return_value=[os.path.join(root, "library")]):
                moved, reason = _move_completed_with_reason(
                    {"path": src}, {"title_id": TITLE_ID, "version": 0, "app_type": APP_TYPE_BASE, "request_base": True}, report=report,
                )

        self.assertIsNone(moved)
        self.assertTrue(reason.startswith("duplicate download: contains no Switch content"))
        self.assertIn("Example_Title_NSW-GRP.exe", report["mismatch"])


class UpdateCandidateIdentityTests(unittest.TestCase):
    @patch("app.downloads.manager.titles_lib.identify_file", return_value=("cnmt", True, [{
        "title_id": None, "app_id": "0100000000010800", "type": None, "version": EXPECTED_VERSION,
    }], ""))
    def test_unclassified_content_with_matching_app_id_is_accepted(self, _identify_mock):
        self.assertEqual(downloads_manager._identify_update_candidate_mismatch("X:\\fixture-root\\u.nsp", TITLE_ID), (None, None))

    @patch("app.downloads.manager.titles_lib.identify_file", return_value=("cnmt", True, [{
        "title_id": None, "app_id": None, "type": None, "version": None,
    }], ""))
    def test_unclassified_content_falls_back_to_file_name(self, _identify_mock):
        self.assertEqual(downloads_manager._identify_update_candidate_mismatch("X:\\fixture-root\\u.nsp", TITLE_ID), (None, None))
        reason, other = downloads_manager._identify_update_candidate_mismatch("X:\\fixture-root\\Other [0100000000020800][v1].nsp", TITLE_ID)
        self.assertIn("0100000000020800", reason)
        self.assertEqual(other, OTHER_TITLE_ID)

    @patch("app.downloads.manager.titles_lib.identify_file", return_value=("filename", False, [], "no match"))
    def test_unidentifiable_file_without_app_id_is_accepted(self, _identify_mock):
        self.assertEqual(
            downloads_manager._identify_update_candidate_mismatch("X:\\fixture-root\\grp-example_v131072.nsp", TITLE_ID),
            (None, None),
        )


class RejectedDownloadCleanupTests(ManagerStateTestCase):
    @patch("app.downloads.manager._delete_download_payload", return_value=(True, None))
    @patch("app.downloads.manager._is_deletable_download_path", return_value=True)
    @patch("app.downloads.manager.remove_completed_download", return_value=(True, "ok"))
    def test_stale_tracked_update_download_is_deleted(self, remove_mock, _deletable_mock, delete_mock):
        key = f"{TITLE_ID}:{EXPECTED_VERSION}"
        info = {"title_id": TITLE_ID, "version": EXPECTED_VERSION, "id": "nzo1", "hash": "nzo1",
                "expected_name": "Example Release", "protocol": "usenet", "client_type": "sabnzbd", "state": "queued"}
        self.state["pending"][key] = info
        bucket = {"client_cfg": dict(SAB_CLIENT_CFG), "matched_ids": set(),
                  "items": [{"id": "nzo1", "hash": "nzo1", "name": "Example Release", "path": "X:\\fixture-root\\completed\\Example Release"}]}

        with patch("app.downloads.manager._move_completed_with_reason", return_value=(None, "duplicate update: downloaded v65536 is not newer than known v65536")):
            _process_tracked_completed_item_locked(key, info, bucket)

        delete_mock.assert_called_once_with("X:\\fixture-root\\completed\\Example Release")
        self.assertEqual(self.state["duplicates"], [])
        self.assertNotIn(key, self.state["pending"])
        remove_mock.assert_called_once_with("usenet", dict(SAB_CLIENT_CFG), "nzo1", delete_files=True)


class WrappedFileIdentificationTests(unittest.TestCase):
    def test_wrapped_download_is_identified_through_a_temporary_hardlink(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        os.makedirs(os.path.join(repo_root, ".tmp"), exist_ok=True)
        tmp_dir = tempfile.mkdtemp(prefix="identify-", dir=os.path.join(repo_root, ".tmp"))
        self.addCleanup(shutil.rmtree, tmp_dir, ignore_errors=True)
        wrapped = os.path.join(tmp_dir, "grp-example_v131072.nsp.hdf")
        open(wrapped, "wb").close()
        seen = []

        def fake_identify(path):
            seen.append((path, os.path.exists(path)))
            return "cnmt", True, [], ""

        with patch("app.downloads.manager.titles_lib.identify_file", side_effect=fake_identify):
            downloads_manager._identify_download_file(wrapped)

        self.assertEqual(len(seen), 1)
        self.assertTrue(seen[0][0].endswith("grp-example_v131072.nsp"))
        self.assertTrue(seen[0][1])
        self.assertEqual(os.listdir(tmp_dir), ["grp-example_v131072.nsp.hdf"])


class BareHdfTests(unittest.TestCase):
    def setUp(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        os.makedirs(os.path.join(repo_root, ".tmp"), exist_ok=True)
        self.tmp_dir = tempfile.mkdtemp(prefix="bare-hdf-", dir=os.path.join(repo_root, ".tmp"))
        self.addCleanup(shutil.rmtree, self.tmp_dir, ignore_errors=True)

    def _write(self, name, header):
        path = os.path.join(self.tmp_dir, name)
        with open(path, "wb") as handle:
            handle.write(header)
        return path

    def test_bare_hdf_type_is_sniffed_from_its_header(self):
        from app.utils import get_supported_content_extension, is_wrapped_content_path
        nsp = self._write("Example Release NSW-GRP.hdf", b"PFS0" + b"\0" * 0x200)
        xci = self._write("Other Release NSW-GRP.hdf", b"\0" * 0x100 + b"HEAD" + b"\0" * 0x100)
        junk = self._write("Readme NSW-GRP.hdf", b"\0" * 0x200)

        self.assertEqual(get_supported_content_extension(nsp), "nsp")
        self.assertEqual(get_supported_content_extension(xci), "xci")
        self.assertIsNone(get_supported_content_extension(junk))
        self.assertTrue(is_wrapped_content_path(nsp))

    def test_bare_hdf_is_identified_through_a_hardlink_with_the_sniffed_extension(self):
        nsp = self._write("Example Release NSW-GRP.hdf", b"PFS0" + b"\0" * 0x200)
        seen = []

        def fake_identify(path):
            seen.append(path)
            return "cnmt", True, [], ""

        with patch("app.downloads.manager.titles_lib.identify_file", side_effect=fake_identify):
            downloads_manager._identify_download_file(nsp)

        self.assertTrue(seen[0].endswith("Example Release NSW-GRP.nsp"))
        self.assertEqual(os.listdir(self.tmp_dir), ["Example Release NSW-GRP.hdf"])


class RejectedReleasePersistenceTests(unittest.TestCase):
    def setUp(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        tmp_root = os.path.join(repo_root, ".tmp")
        os.makedirs(tmp_root, exist_ok=True)
        self.tmp_dir = tempfile.mkdtemp(prefix="rejected-releases-", dir=tmp_root)
        self.addCleanup(shutil.rmtree, self.tmp_dir, ignore_errors=True)
        self.state_file = os.path.join(self.tmp_dir, "downloads_state.json")

    def test_state_round_trip_keeps_fresh_entries_and_drops_expired_ones(self):
        now = int(time.time())
        fresh = {"title_id": TITLE_ID, "version": EXPECTED_VERSION, "kind": "rejected", "guid": "g1", "title": "Fresh", "timestamp": now}
        expired = {"title_id": TITLE_ID, "version": None, "kind": "failed", "guid": "g2", "title": "Old",
                   "timestamp": now - downloads_manager._FAILED_RELEASE_TTL_SECONDS - 1}
        with open(self.state_file, "w", encoding="utf-8") as handle:
            json.dump({"pending": {}, "completed": [], "rejected_releases": [fresh, expired]}, handle)

        state = _fresh_state()
        with patch("app.downloads.manager._state", state), \
                patch("app.downloads.manager._state_loaded", False), \
                patch("app.downloads.manager._DOWNLOADS_STATE_FILE", self.state_file):
            downloads_manager._ensure_downloads_state_loaded()
            self.assertEqual([entry["guid"] for entry in state["rejected_releases"]], ["g1"])
            downloads_manager._persist_downloads_state()

        with open(self.state_file, "r", encoding="utf-8") as handle:
            saved = json.load(handle)
        self.assertEqual([entry["guid"] for entry in saved["rejected_releases"]], ["g1"])


if __name__ == "__main__":
    unittest.main()
