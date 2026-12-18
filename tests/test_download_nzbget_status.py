import unittest
from unittest.mock import patch

from app.downloads import usenet_client
from app.downloads.constants import DownloadClientError
try:  # keeps tests out of app/data; resolves under `discover -s tests` and dotted names
    import download_state_isolation  # noqa: F401
except ImportError:
    from tests import download_state_isolation  # noqa: F401


def group(nzb_id, status, category="aerofoil"):
    return {
        "NZBID": nzb_id,
        "NZBName": f"Example Release {nzb_id}",
        "Status": status,
        "Category": category,
        "FileSizeMB": 100,
        "RemainingSizeMB": 0,
        "DestDir": f"X:\\fixture-root\\nzbget\\intermediate\\Example Release {nzb_id}",
    }


def history_item(nzb_id, status, kind="NZB", category="aerofoil"):
    return {
        "NZBID": nzb_id,
        "Name": f"Example Release {nzb_id}",
        "Status": status,
        "Kind": kind,
        "Category": category,
        "DestDir": f"X:\\fixture-root\\nzbget\\completed\\aerofoil\\Example Release {nzb_id}",
    }


class NZBGetActiveTests(unittest.TestCase):
    def test_post_processing_jobs_stay_active(self):
        statuses = ["QUEUED", "PAUSED", "DOWNLOADING", "FETCHING", "PP_QUEUED", "REPAIRING", "UNPACKING", "MOVING", "PP_FINISHED"]
        groups = [group(index, status) for index, status in enumerate(statuses, start=1)]
        groups.append(group(99, "UNPACKING", category="other"))
        with patch("app.downloads.usenet_client._nzbget_request", return_value=groups):
            items = usenet_client.list_active_nzbget("http://nzbget.invalid", "user", "pass", category="aerofoil")
        self.assertEqual([item["status"] for item in items], [status.lower() for status in statuses])

    def test_queue_failure_raises(self):
        with patch("app.downloads.usenet_client._nzbget_request", side_effect=RuntimeError("401 Unauthorized")):
            with self.assertRaises(DownloadClientError):
                usenet_client.list_active_nzbget("http://nzbget.invalid", "user", "pass")


class NZBGetHistoryTests(unittest.TestCase):
    def history(self, items):
        with patch("app.downloads.usenet_client._nzbget_request", return_value=items):
            return usenet_client.list_history_nzbget("http://nzbget.invalid", "user", "pass", category="aerofoil")

    def test_compound_statuses_are_classified(self):
        items = self.history([
            history_item(1, "SUCCESS/UNPACK"),
            history_item(2, "SUCCESS/ALL"),
            history_item(3, "WARNING/SCRIPT"),
            history_item(4, "WARNING/PASSWORD"),
            history_item(5, "FAILURE/PAR"),
            history_item(6, "DELETED/COPY"),
        ])
        self.assertEqual(
            {item["id"]: item["state"] for item in items},
            {"1": "completed", "2": "completed", "3": "completed", "4": "failed", "5": "failed", "6": "failed"},
        )
        self.assertEqual(items[0]["state_reason"], "SUCCESS/UNPACK")

    def test_completed_list_includes_unpacked_jobs(self):
        with patch("app.downloads.usenet_client._nzbget_request", return_value=[
            history_item(57, "SUCCESS/UNPACK"),
            history_item(58, "DELETED/COPY"),
        ]):
            items = usenet_client.list_completed_nzbget("http://nzbget.invalid", "user", "pass", category="aerofoil")
        self.assertEqual([item["id"] for item in items], ["57"])

    def test_hidden_duplicate_records_are_skipped(self):
        self.assertEqual(self.history([history_item(7, "SUCCESS/HIDDEN", kind="DUP")]), [])

    def test_history_failure_raises(self):
        with patch("app.downloads.usenet_client._nzbget_request", side_effect=TimeoutError("timed out")):
            with self.assertRaises(DownloadClientError):
                usenet_client.list_history_nzbget("http://nzbget.invalid", "user", "pass")


if __name__ == "__main__":
    unittest.main()
