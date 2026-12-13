import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import app.downloads.manager as downloads_manager
from app.constants import APP_TYPE_BASE, APP_TYPE_UPD
from app.downloads.prowlarr import is_regional_release, release_tags, release_title_names_base
from app.settings import _normalize_download_settings
from app.title_requests import is_request_approved


TITLE_ID = "0100000000010000"
OTHER_TITLE_ID = "0100000000020000"
SAB_CLIENT_CFG = {"type": "sabnzbd", "url": "http://sab.local", "api_key": "secret"}
FILTER_KWARGS = {"min_seeders": 0, "min_age_minutes": 0, "required_terms": [], "required_terms_match": "all",
                 "blacklist_terms": [], "allowed_protocols": ["usenet"]}
SEARCH = {"indexer_ids": [], "categories": [], "search_limit": 50, "filter_kwargs": FILTER_KWARGS}


def _result(title, guid, size=4_000_000_000):
    return {"title": title, "guid": guid, "indexer": "Example Indexer", "size": size, "seeders": 0,
            "age_minutes": 600, "protocol": "usenet", "published_at": "",
            "download_url": f"https://indexer.example/download/{guid.rsplit('/', 1)[-1]}.nzb"}


class _Client:
    def __init__(self, results):
        self.results = results

    def search(self, query, indexer_ids=None, categories=None, limit=None):
        return list(self.results)


class BaseReleaseTitleTests(unittest.TestCase):
    def test_base_release_titles(self):
        self.assertTrue(release_title_names_base("Example Title NSW-GRP", "Example Title"))
        self.assertTrue(release_title_names_base("Example.Title.MULTI.NSW-GRP", "Example Title"))
        self.assertFalse(release_title_names_base("Example Title Update v1.0.2 NSW-GRP", "Example Title"))
        self.assertFalse(release_title_names_base("Example Title DLC Unlocker NSW-GRP", "Example Title"))
        self.assertFalse(release_title_names_base("Example Title DEMO NSW-GRP", "Example Title"))
        self.assertFalse(release_title_names_base("Other Game NSW-GRP", "Example Title"))
        self.assertTrue(release_title_names_base("Example.Title.Ancestral.Edition.US.NSW-GRP", "Example Title"))
        self.assertTrue(release_title_names_base("Example.Title.RF.NSW.bbb-h-1234-GRP", "Example Title"))
        self.assertTrue(release_title_names_base("Example Title v1.0.2 NSW-GRP", "Example Title"))

    def test_sequels_are_not_base_releases(self):
        for title in ("Example Title II NSW-GRP", "Example Title 2 NSW-GRP", "Example Title High Tension NSW-GRP",
                      "Example Title Sequel Edition 2 NSW-GRP"):
            self.assertFalse(release_title_names_base(title, "Example Title"), title)

    def test_regional_releases(self):
        self.assertTrue(is_regional_release("Example Title MULTI NSW-HR"))
        self.assertTrue(is_regional_release("Example Title JPN NSW-HR"))
        self.assertTrue(is_regional_release("Example Title NSW-HR"))
        self.assertFalse(is_regional_release("Example Title NSW-GRP"))

    def test_release_tags(self):
        self.assertEqual(release_tags("Example Title JPN NSW-HR"), {"jpn", "hr"})
        self.assertEqual(release_tags("Example.Title.CHT.NSW-GRP"), {"cht"})
        self.assertEqual(release_tags("Example Title MULTI NSW-HR"), {"multi", "hr"})
        self.assertEqual(release_tags("Example Title KR ASIA NSW-GRP"), {"kor", "asia"})
        self.assertEqual(release_tags("Example Title NSW-GRP"), set())


class RequestApprovalTests(unittest.TestCase):
    def test_request_is_approved_when_an_admin_is_a_requester(self):
        admin = SimpleNamespace(admin_access=True)
        member = SimpleNamespace(admin_access=False)
        self.assertTrue(is_request_approved(SimpleNamespace(user=member, request_users=[SimpleNamespace(user=admin)])))
        self.assertTrue(is_request_approved(SimpleNamespace(user=admin, request_users=[])))
        self.assertFalse(is_request_approved(SimpleNamespace(user=member, request_users=[SimpleNamespace(user=member)])))


class RequestDownloadSettingsTests(unittest.TestCase):
    def test_defaults_and_clamping(self):
        self.assertEqual(_normalize_download_settings({})["request_downloads"],
                         {"enabled": False, "per_run": 5, "max_size_gb": 0.0, "allowed_tags": ["multi", "hr"],
                          "decline_live_service": True})
        normalized = _normalize_download_settings({"request_downloads": {"enabled": True, "per_run": 999, "max_size_gb": "-3",
                                                                         "allowed_tags": ["KOR", "jpn", "bogus"]}})
        self.assertEqual(normalized["request_downloads"],
                         {"enabled": True, "per_run": 50, "max_size_gb": 0.0, "allowed_tags": ["jpn", "kor"],
                          "decline_live_service": True})
        self.assertEqual(_normalize_download_settings({"request_downloads": {"allowed_tags": []}})["request_downloads"]["allowed_tags"], [])

    def test_live_service_requests_are_declined(self):
        live = next(iter(downloads_manager.LIVE_SERVICE_TITLES))
        requests = [(live, "Live"), (TITLE_ID, "Example Title")]
        cfg = {"request_downloads": {"enabled": True, "per_run": 5}}
        with (
            patch("app.title_requests.decline_open_requests", return_value=[live]) as decline_mock,
            patch("app.title_requests.get_approved_base_requests", return_value=requests),
            patch("app.downloads.manager._already_tracked", return_value=False),
        ):
            self.assertEqual(downloads_manager._get_requested_bases(cfg), [(TITLE_ID, "Example Title")])
            self.assertIn(live, decline_mock.call_args.args[0])
            cfg["request_downloads"]["decline_live_service"] = False
            self.assertEqual(downloads_manager._get_requested_bases(cfg), requests)
            self.assertEqual(decline_mock.call_args.args[0], set())

    def test_disabled_setting_requests_nothing(self):
        self.assertEqual(downloads_manager._get_requested_bases({"request_downloads": {"enabled": False, "per_run": 5}}), [])


class SearchAndQueueBaseTests(unittest.TestCase):
    def setUp(self):
        self.state = {"running": False, "last_run": 0.0, "pending": {}, "completed": set(),
                      "completed_identities": set(), "duplicates": [], "rejected_releases": []}
        for target, value in (("_state", self.state), ("_state_loaded", True)):
            patcher = patch(f"app.downloads.manager.{target}", value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for target in ("_persist_downloads_state_locked",):
            patcher = patch(f"app.downloads.manager.{target}")
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch("app.downloads.manager.load_settings", return_value={"downloads": {}})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.base = {"title_id": TITLE_ID, "title_name": "Example Title", "version": 0, "app_type": APP_TYPE_BASE,
                     "library_titles": []}

    @patch("app.downloads.manager.queue_download", return_value=(True, "ok", "nzo1"))
    def test_non_regional_base_release_is_preferred_and_tracked(self, queue_download_mock):
        regional = _result("Example Title MULTI NSW-HR", "https://indexer.example/details/multi", size=3_000_000_000)
        update = _result("Example Title Update v1.0.2 NSW-GRP", "https://indexer.example/details/upd", size=1_000_000)
        base = _result("Example Title NSW-GRP", "https://indexer.example/details/base")

        ok, _message = downloads_manager._search_and_queue_base(_Client([regional, update, base]), self.base, {"usenet_client": SAB_CLIENT_CFG}, SEARCH)

        self.assertTrue(ok)
        self.assertEqual(queue_download_mock.call_args.args[2], base["download_url"])
        self.assertNotIn("update_only", queue_download_mock.call_args.kwargs)
        info = self.state["pending"][f"BASE:{TITLE_ID}"]
        self.assertTrue(info["request_base"])
        self.assertEqual((info["app_type"], info["version"]), (APP_TYPE_BASE, 0))

    @patch("app.downloads.manager.queue_download", return_value=(True, "ok", "nzo1"))
    def test_regional_release_is_used_only_without_alternatives(self, queue_download_mock):
        regional = _result("Example Title MULTI NSW-HR", "https://indexer.example/details/multi")

        ok, _message = downloads_manager._search_and_queue_base(_Client([regional]), self.base, {"usenet_client": SAB_CLIENT_CFG}, SEARCH)

        self.assertTrue(ok)
        self.assertEqual(queue_download_mock.call_args.args[2], regional["download_url"])

    @patch("app.downloads.manager.queue_download")
    def test_disallowed_release_tags_are_never_queued(self, queue_download_mock):
        jpn = _result("Example Title JPN NSW-HR", "https://indexer.example/details/jpn")
        multi = _result("Example Title MULTI NSW-GRP", "https://indexer.example/details/multi")
        downloads = {"usenet_client": SAB_CLIENT_CFG, "request_downloads": {"allowed_tags": ["hr"]}}

        ok, message = downloads_manager._search_and_queue_base(_Client([jpn, multi]), self.base, downloads, SEARCH)

        self.assertFalse(ok)
        self.assertIn("2 result(s): 2 disallowed release tag", message)
        queue_download_mock.assert_not_called()

    @patch("app.downloads.manager.queue_download", return_value=(True, "ok", "nzo1"))
    def test_allowed_release_tag_is_used_as_fallback(self, queue_download_mock):
        jpn = _result("Example Title JPN NSW-GRP", "https://indexer.example/details/jpn")
        downloads = {"usenet_client": SAB_CLIENT_CFG, "request_downloads": {"allowed_tags": ["jpn"]}}

        ok, _message = downloads_manager._search_and_queue_base(_Client([jpn]), self.base, downloads, SEARCH)

        self.assertTrue(ok)
        self.assertEqual(queue_download_mock.call_args.args[2], jpn["download_url"])

    @patch("app.downloads.manager.queue_download")
    def test_size_limit_and_rejected_releases_are_skipped(self, queue_download_mock):
        big = _result("Example Title NSW-GRP", "https://indexer.example/details/big", size=20_000_000_000)
        rejected = _result("Example Title NSW-OTHER", "https://indexer.example/details/rej")
        with downloads_manager._state_lock:
            downloads_manager._record_rejected_release_locked(TITLE_ID, 0, downloads_manager._release_fingerprint(rejected), "wrong edition")

        ok, message = downloads_manager._search_and_queue_base(
            _Client([big, rejected]), self.base, {"usenet_client": SAB_CLIENT_CFG}, SEARCH, max_size=10e9,
        )

        self.assertFalse(ok)
        self.assertIn("2 result(s): 1 over size limit, 1 previously rejected", message)

    @patch("app.downloads.manager.queue_download")
    def test_no_match_message_counts_search_filter_exclusions(self, queue_download_mock):
        search = dict(SEARCH, filter_kwargs=dict(FILTER_KWARGS, required_terms=["nsw"]))
        pc = _result("Example Title-GRP", "https://indexer.example/details/pc")

        ok, message = downloads_manager._search_and_queue_base(_Client([pc]), self.base, {"usenet_client": SAB_CLIENT_CFG}, search)

        self.assertFalse(ok)
        self.assertIn("1 result(s): 1 excluded by search filters", message)
        queue_download_mock.assert_not_called()

    def test_requested_base_info_is_not_reinterpreted_as_an_update(self):
        info = {"title_id": TITLE_ID, "version": 0, "app_type": APP_TYPE_BASE, "request_base": True}
        with patch("app.downloads.manager._infer_update_info_from_completed_item") as infer_mock:
            self.assertIs(downloads_manager._resolve_completed_update_info(info, {"path": "X:\\fixture-root\\c"}), info)
        infer_mock.assert_not_called()


class DisguisedExtensionTests(unittest.TestCase):
    def test_container_with_unknown_extension_is_importable(self):
        with tempfile.TemporaryDirectory() as root:
            xci = os.path.join(root, "e44566fbd2fb412f9121829ab0261d5b.xci.json")
            with open(xci, "wb") as handle:
                handle.write(b"\0" * 0x100 + b"HEAD" + b"\0" * 16)
            nsp = os.path.join(root, "payload.bin")
            with open(nsp, "wb") as handle:
                handle.write(b"PFS0" + b"\0" * 0x200)
            with open(os.path.join(root, "release.nfo"), "w", encoding="utf-8") as handle:
                handle.write("notes")

            self.assertEqual(sorted(downloads_manager._iter_importable_download_files(root)), sorted([xci, nsp]))
            self.assertEqual(downloads_manager._unwrapped_content_name(xci), "e44566fbd2fb412f9121829ab0261d5b.xci")
            self.assertEqual(downloads_manager._unwrapped_content_name(nsp), "payload.nsp")
            self.assertEqual(os.path.basename(downloads_manager._build_generic_import_destination(root, xci)),
                             "e44566fbd2fb412f9121829ab0261d5b.xci")


class BaseImportIdentityTests(unittest.TestCase):
    SRC = "X:\\fixture-root\\completed\\Example Title NSW-GRP"

    def _move(self, contents):
        with (
            patch("app.downloads.manager.titles_lib.titledb_session", return_value=__import__("contextlib").nullcontext(True)),
            patch("app.downloads.manager.get_libraries_path", return_value=["X:\\fixture-root\\library"]),
            patch("app.downloads.manager.os.path.exists", return_value=True),
            patch("app.downloads.manager._iter_importable_download_files", return_value=[self.SRC + "\\game.xci"]),
            patch("app.downloads.manager._identify_contents", return_value=contents),
            patch("app.downloads.manager._detect_duplicate_reason_for_path", return_value=None),
            patch("app.downloads.manager._move_generic_importable_files", return_value=("X:\\fixture-root\\library\\game.xci", None)) as generic_mock,
            patch("app.downloads.manager._record_imported_file_content"),
        ):
            report = {}
            moved, reason = downloads_manager._move_completed_with_reason(
                {"path": self.SRC},
                {"title_id": TITLE_ID, "version": 0, "app_type": APP_TYPE_BASE, "request_base": True},
                report=report,
            )
        return moved, reason, report, generic_mock

    def test_other_edition_is_rejected(self):
        moved, reason, report, generic_mock = self._move([{"type": APP_TYPE_BASE, "title_id": OTHER_TITLE_ID, "app_id": OTHER_TITLE_ID}])

        self.assertIsNone(moved)
        self.assertTrue(reason.startswith("duplicate basegame"))
        self.assertIn(OTHER_TITLE_ID, report["mismatch"])
        generic_mock.assert_not_called()

    def test_requested_base_is_imported(self):
        moved, reason, report, generic_mock = self._move([
            {"type": APP_TYPE_BASE, "title_id": TITLE_ID, "app_id": TITLE_ID},
            {"type": APP_TYPE_UPD, "title_id": TITLE_ID, "app_id": "0100000000010800"},
        ])

        self.assertIsNone(reason)
        self.assertEqual(moved, "X:\\fixture-root\\library\\game.xci")
        self.assertNotIn("mismatch", report)
        generic_mock.assert_called_once()


if __name__ == "__main__":
    unittest.main()
