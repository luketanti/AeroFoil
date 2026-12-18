import unittest
from unittest.mock import MagicMock, patch

import app.downloads.manager as manager
from app.downloads import torrent_client, usenet_client
from app.downloads.constants import DownloadClientError

try:  # keeps tests out of app/data; resolves under `discover -s tests` and dotted names
    import download_state_isolation  # noqa: F401
except ImportError:
    from tests import download_state_isolation  # noqa: F401


class TorrentClientListingErrorTests(unittest.TestCase):
    def test_transmission_http_error_raises(self):
        response = MagicMock(status_code=409)
        with patch("app.downloads.torrent_client._transmission_request", return_value=response):
            with self.assertRaisesRegex(DownloadClientError, "Transmission returned 409"):
                torrent_client.list_active("transmission", "http://transmission.invalid")
            with self.assertRaisesRegex(DownloadClientError, "Transmission returned 409"):
                torrent_client.list_completed("transmission", "http://transmission.invalid")

    def test_deluge_login_failure_raises(self):
        with patch("app.downloads.torrent_client._deluge_login", return_value=(True, False)):
            with self.assertRaisesRegex(DownloadClientError, "Deluge login failed"):
                torrent_client.list_active("deluge", "http://deluge.invalid", password="secret")
            with self.assertRaisesRegex(DownloadClientError, "Deluge login failed"):
                torrent_client.list_completed("deluge", "http://deluge.invalid", password="secret")

    def test_flood_auth_failure_raises_with_reason(self):
        with patch("app.downloads.torrent_client._flood_auth", return_value=(False, "401 Unauthorized")):
            with self.assertRaisesRegex(DownloadClientError, "Flood downloads: 401 Unauthorized"):
                torrent_client.list_active("flood", "http://flood.invalid", username="u", password="p")


class QBittorrentAndSabnzbdListingErrorTests(unittest.TestCase):
    def test_sabnzbd_queue_failure_raises_instead_of_returning_empty(self):
        with patch("app.downloads.usenet_client._sab_request", side_effect=RuntimeError("API Key Incorrect")):
            with self.assertRaisesRegex(DownloadClientError, "API Key Incorrect"):
                usenet_client.list_active("http://sab.invalid", "key")

    def test_sabnzbd_history_failure_raises_instead_of_returning_empty(self):
        with patch("app.downloads.usenet_client._sab_request", side_effect=TimeoutError("timed out")):
            with self.assertRaises(DownloadClientError):
                usenet_client.list_history("http://sab.invalid", "key")

    def test_qbittorrent_login_failure_raises(self):
        with patch("app.downloads.torrent_client._login_qbittorrent", return_value=False):
            with self.assertRaisesRegex(DownloadClientError, "login failed"):
                torrent_client._list_active_qbittorrent("http://qbit.invalid", "u", "p", "aerofoil", "", 1)
            with self.assertRaisesRegex(DownloadClientError, "login failed"):
                torrent_client._list_completed_qbittorrent("http://qbit.invalid", "u", "p", "aerofoil", "", 1)

    def test_failed_protocol_is_skipped_when_loading_completed_buckets(self):
        def list_completed(protocol, _cfg):
            if protocol == "usenet":
                raise DownloadClientError("SABnzbd history request failed")
            return [{"hash": "abc"}]

        with patch("app.downloads.manager.list_completed_downloads", side_effect=list_completed):
            buckets = manager._load_completed_download_buckets([("torrent", {}), ("usenet", {})])

        self.assertEqual(list(buckets), ["torrent"])


class UsenetClientListingErrorTests(unittest.TestCase):
    def test_nzbvortex_login_failure_raises(self):
        with patch("app.downloads.usenet_client._nzbvortex_login", return_value=(False, "bad api key", None)):
            with self.assertRaisesRegex(DownloadClientError, "bad api key"):
                usenet_client.list_nzbvortex("http://nzbvortex.invalid", "key")


class ScheduledReconcileTests(unittest.TestCase):
    def test_completion_pass_reconciles_with_a_fresh_snapshot(self):
        snapshot = {"active_by_protocol": {}, "completed_by_protocol": {}, "errors_by_protocol": {}}
        with patch("app.downloads.manager._get_download_activity_snapshot", return_value=snapshot) as snapshot_mock, \
                patch("app.downloads.manager._restore_pending_from_active") as restore_mock, \
                patch("app.downloads.manager._reconcile_missing_pending_downloads") as reconcile_mock, \
                patch("app.downloads.manager._get_completed_poll_targets", return_value=[]), \
                patch("app.downloads.manager._state_loaded", True):
            manager._check_completed({"enabled": True})

        snapshot_mock.assert_called_once()
        restore_mock.assert_called_once_with({"enabled": True}, snapshot=snapshot)
        reconcile_mock.assert_called_once_with({"enabled": True}, snapshot)


if __name__ == "__main__":
    unittest.main()
