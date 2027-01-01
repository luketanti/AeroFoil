import unittest
from unittest.mock import Mock, patch

import requests

from app.downloads import torrent_client as client


URL = "https://deluge.invalid/web/"
HASH = "a" * 40
AUTH_ERROR = {"code": 1, "message": "Not authenticated"}


class DelugeTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.labels = []
        self.sessions = []
        self.results = {
            "daemon.get_version": "2.2.0",
            "label.get_labels": self.labels,
            "label.add": None,
            "label.set_torrent": None,
            "core.add_torrent_url": HASH,
            "core.add_torrent_file": HASH,
            "core.add_torrent_magnet": HASH,
            "core.remove_torrent": True,
        }
        self.errors = {}

        def post(session, url, json, timeout):
            self.assertEqual(url, URL + "json")
            method, params = json["method"], json["params"]
            self.calls.append((method, params))
            response = Mock(status_code=200)
            if method == "auth.login":
                self.sessions.append(session)
                session.cookies.set("session_id", "fixture")
                response.json.return_value = {"result": params == ["example"]}
            else:
                self.assertEqual(session.cookies.get("session_id"), "fixture")
                if self.errors.get(method):
                    response.json.return_value = {"error": self.errors[method].pop(0)}
                else:
                    response.json.return_value = {"result": self.results[method]}
            return response

        self.enterContext(patch.object(requests.Session, "post", post))

    def test_version_and_login_isolation(self):
        self.assertEqual(client.test_torrent_client("deluge", URL, password="example"),
                         (True, "Deluge OK (v2.2.0)."))
        self.assertFalse(client.test_torrent_client("deluge", URL, password="wrong")[0])
        self.assertIsNot(self.sessions[0], self.sessions[1])
        self.assertEqual([m for m, _ in self.calls], ["auth.login", "daemon.get_version", "auth.login"])

    def test_expired_cookie_reauthenticates_once(self):
        self.errors["core.remove_torrent"] = [AUTH_ERROR]
        self.assertTrue(client.remove_torrent("deluge", URL, HASH, password="example", delete_files=True)[0])
        self.assertEqual(self.calls, [("auth.login", ["example"]), ("core.remove_torrent", [HASH, True])] * 2)

    def test_repeated_auth_failure_stops(self):
        self.errors["daemon.get_version"] = [AUTH_ERROR] * 2
        self.assertFalse(client.test_torrent_client("deluge", URL, password="example")[0])
        self.assertEqual(len(self.calls), 4)

    def test_default_and_custom_labels(self):
        for category, expected in [(None, "aerofoil"), ("aerofoil", "aerofoil"),
                                   ("OwnFoil", "aerofoil"), (" Example: Games / HD-2 ", "aerofoil_example_games_hd-2")]:
            with self.subTest(category=category):
                ok, _, item = client.add_torrent("deluge", URL, password="example", category=category,
                                                 download_url="https://example.invalid/item.torrent")
                self.assertTrue(ok)
                self.assertEqual(item, HASH)
                self.assertEqual(self.calls[-3:], [
                    ("label.add", [expected]),
                    ("core.add_torrent_url", ["https://example.invalid/item.torrent", {}]),
                    ("label.set_torrent", [HASH, expected]),
                ])

    def test_existing_label_and_file_add(self):
        self.labels.append("aerofoil")
        self.assertTrue(client.add_torrent("deluge", URL, password="example", torrent_content=b"fixture")[0])
        self.assertEqual([m for m, _ in self.calls],
                         ["auth.login", "label.get_labels", "core.add_torrent_file", "label.set_torrent"])

    def test_missing_plugin_stops_before_add(self):
        self.errors["label.get_labels"] = [{"code": 2, "message": "Unknown method"}]
        ok, message, _ = client.add_torrent("deluge", URL, password="example", torrent_content=b"fixture")
        self.assertFalse(ok)
        self.assertIn("Label plugin", message)
        self.assertEqual(len(self.calls), 2)

    def test_active_and_completed_filter_new_and_legacy_labels(self):
        self.results["core.get_torrents_status"] = {
            key: {"name": "Example Title", "label": label}
            for key, label in [("new", "aerofoil_example_games"), ("old", "ownfoil:Example Games"),
                               ("other", "aerofoil_other"), ("foreign", "example_games"), ("blank", None)]
        }
        for listing in (client.list_active, client.list_completed):
            rows = listing("deluge", URL, password="example", category="Example Games")
            self.assertEqual([row["hash"] for row in rows], ["new", "old"])

    def test_deluge_label_format_is_specific_to_deluge(self):
        self.assertTrue(client._is_deluge_managed_label("aerofoil_example"))
        self.assertFalse(client._is_colon_managed_label("aerofoil_example"))
        self.assertTrue(client._is_colon_managed_label("aerofoil:example"))

    def test_selection_sets_priorities_then_resumes(self):
        self.results.update({
            "core.get_torrent_status": {"files": [{"path": "Example Title.nsp"}, {"path": "Example Update.nsp"}]},
            "core.set_torrent_file_priorities": None,
            "core.resume_torrent": None,
        })
        with patch.object(client, "get_matching_update_indices", return_value=[1]):
            ok, _, _ = client.add_torrent("deluge", URL, password="example", update_only=True,
                                          download_url="magnet:?xt=urn:btih:" + HASH)
        self.assertTrue(ok)
        self.assertEqual(len(self.sessions), 1)
        self.assertEqual(self.calls[-3:], [
            ("core.get_torrent_status", [HASH, ["files"]]),
            ("core.set_torrent_file_priorities", [HASH, [0, 1]]),
            ("core.resume_torrent", [[HASH]]),
        ])

    def test_selection_cleanup_reuses_login_and_keeps_files(self):
        self.results["core.get_torrent_status"] = {"files": [{"path": "Example Title.nsp"}]}
        with patch.object(client, "get_matching_update_indices", return_value=[]):
            ok, _, _ = client.add_torrent("deluge", URL, password="example", update_only=True,
                                          download_url="magnet:?xt=urn:btih:" + HASH)
        self.assertFalse(ok)
        self.assertEqual(len(self.sessions), 1)
        self.assertEqual(self.calls[-1], ("core.remove_torrent", [HASH, False]))
