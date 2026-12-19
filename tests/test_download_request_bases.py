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
                         {"enabled": False, "per_run": 5, "searches_per_run": 100, "max_size_gb": 0.0,
                          "allowed_tags": ["multi", "hr"], "decline_live_service": True})
        normalized = _normalize_download_settings({"request_downloads": {"enabled": True, "per_run": 999, "max_size_gb": "-3",
                                                                         "allowed_tags": ["KOR", "jpn", "bogus"]}})
        self.assertEqual(normalized["request_downloads"],
                         {"enabled": True, "per_run": 50, "searches_per_run": 100, "max_size_gb": 0.0,
                          "allowed_tags": ["jpn", "kor"], "decline_live_service": True})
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

    def _move(self, contents, catalog=None):
        with (
            patch("app.catalog.lookup_titles", return_value=catalog or {}),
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

    def test_same_name_english_edition_is_imported(self):
        catalog = {TITLE_ID: {"name": "Example Title", "region": "US"}, OTHER_TITLE_ID: {"name": "Example Title", "region": "GB"}}
        moved, reason, report, generic_mock = self._move([{"type": APP_TYPE_BASE, "title_id": OTHER_TITLE_ID, "app_id": OTHER_TITLE_ID}], catalog)

        self.assertIsNone(reason)
        self.assertEqual(report["edition"], OTHER_TITLE_ID)
        self.assertNotIn("mismatch", report)
        generic_mock.assert_called_once()

    def test_asian_or_differently_named_edition_is_rejected(self):
        for other in ({"name": "Example Title", "region": "KR"}, {"name": "Example Title 2", "region": "US"}):
            catalog = {TITLE_ID: {"name": "Example Title", "region": "US"}, OTHER_TITLE_ID: other}
            moved, reason, report, _ = self._move([{"type": APP_TYPE_BASE, "title_id": OTHER_TITLE_ID, "app_id": OTHER_TITLE_ID}], catalog)
            self.assertIsNone(moved)
            self.assertIn(OTHER_TITLE_ID, report["mismatch"])
            self.assertNotIn("edition", report)


class _StateTestCase(unittest.TestCase):
    def setUp(self):
        self.state = {"running": False, "last_run": 0.0, "pending": {}, "completed": set(),
                      "completed_identities": set(), "duplicates": [], "rejected_releases": [], "request_searches": {}}
        for target, value in (("_state", self.state), ("_state_loaded", True)):
            patcher = patch(f"app.downloads.manager.{target}", value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch("app.downloads.manager._persist_downloads_state_locked")
        patcher.start()
        self.addCleanup(patcher.stop)


HOUR = 3600
INTERVAL = 12 * HOUR
NOW = 1_800_000_000.0 - (1_800_000_000.0 % INTERVAL) + 2 * HOUR


def _ids(count):
    return [f"0100{index:07X}{'0' * 5}" for index in range(count)]


class RequestRotationTests(_StateTestCase):
    def _due(self, title_id, entry, now=NOW):
        return downloads_manager._request_search_due(title_id, entry, now, INTERVAL)

    def test_tier_periods(self):
        period = downloads_manager._request_search_period
        self.assertEqual([period(misses, INTERVAL) for misses in (0, 1, 2, 3, 4, 9)], [1, 1, 2, 6, 14, 14])
        self.assertEqual(period(4, 60 * 60), 168)

    def test_never_searched_and_single_miss_are_due_every_run(self):
        self.assertTrue(self._due(TITLE_ID, None))
        self.assertTrue(self._due(TITLE_ID, {"at": NOW - INTERVAL, "misses": 1}))

    def test_not_searched_twice_in_one_slot(self):
        self.assertFalse(self._due(TITLE_ID, {"at": NOW - HOUR, "misses": 1}))

    def test_weekly_tier_spreads_evenly_and_each_request_comes_due_once(self):
        ids = _ids(1400)
        entries = {title_id: {"at": NOW - INTERVAL, "misses": 4} for title_id in ids}
        per_slot, seen = [], {title_id: 0 for title_id in ids}
        for slot in range(14):
            now = NOW + slot * INTERVAL
            due = [title_id for title_id in ids if self._due(title_id, entries[title_id], now)]
            per_slot.append(len(due))
            for title_id in due:
                seen[title_id] += 1
        self.assertEqual(set(seen.values()), {1})
        self.assertEqual(sum(per_slot), 1400)
        self.assertLessEqual(max(per_slot), 125)
        self.assertGreaterEqual(min(per_slot), 75)

    def test_phase_is_stable_across_processes(self):
        title_id = "01000CB01C248000"
        slot = int(NOW // INTERVAL)
        phase = __import__("zlib").crc32(title_id.encode("ascii")) % 14
        offset = (phase - slot) % 14 or 14
        entry = {"at": NOW - INTERVAL, "misses": 4}
        due_slots = [k for k in range(1, 15) if self._due(title_id, entry, NOW + k * INTERVAL)]
        self.assertEqual(due_slots, [offset])

    def test_overdue_request_is_due_after_a_missed_slot(self):
        entry = {"at": NOW - 8 * 24 * HOUR - 1, "misses": 4}
        self.assertTrue(all(self._due(title_id, entry) for title_id in _ids(20)))

    def test_selection_order_and_budget(self):
        old, recent, fresh_a, fresh_b, waiting = _ids(5)
        self.state["request_searches"].update({
            old: {"at": NOW - 3 * INTERVAL, "misses": 1},
            recent: {"at": NOW - INTERVAL, "misses": 1},
            waiting: {"at": NOW - HOUR, "misses": 1},
        })
        requests = [(title_id, title_id) for title_id in (recent, old, fresh_a, waiting, fresh_b)]
        selected, counts = downloads_manager._select_due_requests(requests, NOW, INTERVAL, 3)
        self.assertEqual([title_id for title_id, _ in selected], [fresh_a, fresh_b, old])
        self.assertEqual(counts, {"due": 4, "waiting": 1, "weekly": 0})
        selected, _ = downloads_manager._select_due_requests(requests, NOW, INTERVAL, 0)
        self.assertEqual(len(selected), 4)

    def test_recording_counts_only_no_result_searches_as_misses(self):
        record = downloads_manager._record_request_search_locked
        record(TITLE_ID, False, "No matching base release found (0 result(s)).", NOW)
        record(TITLE_ID, False, "No matching base release found (2 result(s): 2 not this base game).", NOW + 1)
        self.assertEqual(self.state["request_searches"][TITLE_ID]["misses"], 2)
        record(TITLE_ID, False, "SABnzbd is unreachable.", NOW + 2)
        self.assertEqual(self.state["request_searches"][TITLE_ID]["misses"], 2)
        self.assertEqual(self.state["request_searches"][TITLE_ID]["message"], "SABnzbd is unreachable.")
        record(TITLE_ID, True, "Queued download.", NOW + 3)
        self.assertNotIn(TITLE_ID, self.state["request_searches"])

    def test_queue_requested_bases_searches_within_budget_and_records(self):
        ids = _ids(3)
        downloads = {"interval_minutes": 720, "request_downloads": {"per_run": 5, "searches_per_run": 2}}
        with (
            patch("app.downloads.manager._get_library_title_tokens", return_value=[]),
            patch("app.downloads.manager._search_request_base",
                  side_effect=lambda client, title_id, *args: (False, "No matching base release found (0 result(s)).", title_id)) as search_mock,
        ):
            downloads_manager._queue_requested_bases(None, [(title_id, title_id) for title_id in ids], downloads, SEARCH, now=NOW)
        self.assertEqual([call.args[1] for call in search_mock.call_args_list], ids[:2])
        self.assertEqual(set(self.state["request_searches"]), set(ids[:2]))

    def test_searches_per_run_setting(self):
        self.assertEqual(downloads_manager._request_searches_per_run({}), 100)
        self.assertEqual(downloads_manager._request_searches_per_run({"searches_per_run": 0}), 0)
        self.assertEqual(downloads_manager._request_searches_per_run({"searches_per_run": "x"}), 100)


class RequestActionTests(_StateTestCase):
    def setUp(self):
        super().setUp()
        patcher = patch("app.downloads.manager.load_settings", return_value={"downloads": {
            "prowlarr": {"url": "http://prowlarr.local", "api_key": "secret"}, "usenet_client": SAB_CLIENT_CFG}})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_search_now_is_refused_while_running_or_downloading(self):
        self.state["running"] = True
        self.assertEqual(downloads_manager.search_request_now(TITLE_ID)[0], False)
        self.state["running"] = False
        self.state["pending"][f"BASE:{TITLE_ID}"] = {}
        ok, message = downloads_manager.search_request_now(TITLE_ID)
        self.assertFalse(ok)
        self.assertEqual(message, "Already downloading.")

    def test_search_now_starts_a_background_search(self):
        self.state["completed"].add(f"BASE:{TITLE_ID}")
        with patch("app.downloads.manager.threading.Thread") as thread_mock:
            ok, _ = downloads_manager.search_request_now(TITLE_ID.lower())
        self.assertTrue(ok)
        self.assertTrue(self.state["running"])
        self.assertNotIn(f"BASE:{TITLE_ID}", self.state["completed"])
        self.assertEqual(thread_mock.call_args.kwargs["args"][0], TITLE_ID)
        thread_mock.return_value.start.assert_called_once()

    def test_search_now_worker_records_and_releases_the_run_guard(self):
        self.state["running"] = True
        with (
            patch("app.downloads.manager._get_library_title_tokens", return_value=[]),
            patch("app.downloads.manager._search_request_base", return_value=(False, "No matching base release found (0 result(s)).", "Example")),
        ):
            downloads_manager._search_request_now_worker(TITLE_ID, {}, {"url": "http://p", "api_key": "k"}, ["usenet"])
        self.assertFalse(self.state["running"])
        self.assertEqual(self.state["request_searches"][TITLE_ID]["misses"], 1)

    def test_retry_forgets_base_releases_and_backoff(self):
        self.state["rejected_releases"].extend([
            {"kind": "rejected", "title_id": TITLE_ID, "version": 0, "title": "A"},
            {"kind": "failed", "title_id": TITLE_ID, "version": None, "title": "B"},
            {"kind": "rejected", "title_id": TITLE_ID, "version": 65536, "title": "C"},
            {"kind": "rejected", "title_id": OTHER_TITLE_ID, "version": 0, "title": "D"},
        ])
        self.state["request_searches"][TITLE_ID] = {"at": NOW, "misses": 4}
        self.state["completed"].add(f"BASE:{TITLE_ID}")
        self.assertEqual(downloads_manager.retry_request(TITLE_ID), 2)
        self.assertEqual([entry["title"] for entry in self.state["rejected_releases"]], ["C", "D"])
        self.assertNotIn(TITLE_ID, self.state["request_searches"])
        self.assertNotIn(f"BASE:{TITLE_ID}", self.state["completed"])

    def test_statuses(self):
        self.state["pending"][f"BASE:{TITLE_ID}"] = {"expected_name": "Example Title NSW-GRP", "state": "queued", "queued_at": NOW}
        self.state["request_searches"][OTHER_TITLE_ID] = {"at": NOW, "misses": 3, "message": "No matching base release found (0 result(s))."}
        self.state["rejected_releases"].extend([
            {"kind": "rejected", "title_id": OTHER_TITLE_ID, "version": 0},
            {"kind": "failed", "title_id": OTHER_TITLE_ID, "version": None},
        ])
        statuses = downloads_manager.get_request_statuses([TITLE_ID, OTHER_TITLE_ID.lower()])
        self.assertEqual(statuses[TITLE_ID]["downloading"]["release"], "Example Title NSW-GRP")
        self.assertIsNone(statuses[TITLE_ID]["last_search"])
        self.assertEqual(statuses[OTHER_TITLE_ID]["last_search"]["misses"], 3)
        self.assertEqual((statuses[OTHER_TITLE_ID]["rejected"], statuses[OTHER_TITLE_ID]["failed"]), (1, 1))
        self.assertEqual(downloads_manager.get_pending_base_title_ids(), {TITLE_ID})

    def test_edition_import_closes_the_original_request(self):
        key = f"BASE:{TITLE_ID}"
        info = {"title_id": TITLE_ID, "version": 0, "app_type": APP_TYPE_BASE, "request_base": True, "id": "nzo1",
                "hash": "nzo1", "expected_name": "Example Title NSW-GRP", "protocol": "usenet", "client_type": "sabnzbd"}
        self.state["pending"][key] = info
        bucket = {"client_cfg": dict(SAB_CLIENT_CFG), "matched_ids": set(),
                  "items": [{"id": "nzo1", "hash": "nzo1", "name": "Example Title NSW-GRP", "path": "X:\\completed\\Example"}]}

        def fake_move(item, update_info=None, copy_files=False, hardlink_files=False, report=None):
            report["edition"] = OTHER_TITLE_ID
            return "X:\\library\\game.xci", None

        with (
            patch("app.downloads.manager._move_completed_with_reason", side_effect=fake_move),
            patch("app.downloads.manager.remove_completed_download", return_value=(True, "ok")),
            patch("app.title_requests.close_requests", return_value=[TITLE_ID]) as close_mock,
        ):
            downloads_manager._process_tracked_completed_item_locked(key, info, bucket)
        close_mock.assert_called_once_with([TITLE_ID])
        self.assertNotIn(key, self.state["pending"])


if __name__ == "__main__":
    unittest.main()
