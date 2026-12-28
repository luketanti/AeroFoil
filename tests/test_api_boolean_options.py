import unittest
from unittest.mock import patch

from flask import Flask

from app import app as routes


class ApiBooleanOptionsTests(unittest.TestCase):
    def setUp(self):
        app = Flask(__name__)
        app.testing = True
        for handler in (
            routes.manage_convert_nsz, routes.manage_convert_job, routes.manage_convert_single_job,
            routes.manage_delete_updates, routes.downloads_queue, routes.set_content_filter_settings_api,
            routes.set_ignored_library_content_api, routes.admin_access_history_clear_api,
        ):
            app.add_url_rule("/" + handler.__name__, view_func=handler.__wrapped__, methods=["POST"])
        self.client = app.test_client()

    @patch.object(routes, "convert_to_nsz", return_value={"success": True})
    def test_string_false_preserves_original_and_omitted_flags_keep_defaults(self, convert):
        response = self.client.post("/manage_convert_nsz", json={"delete_original": " false "})
        self.assertEqual(response.status_code, 200)
        self.assertIs(convert.call_args.kwargs["delete_original"], False)
        self.assertIs(convert.call_args.kwargs["verify"], True)
        self.assertIs(convert.call_args.kwargs["dry_run"], False)
        self.client.post("/manage_convert_nsz", json={"verify": False})
        self.assertIs(convert.call_args.kwargs["delete_original"], True)
        self.assertIs(convert.call_args.kwargs["verify"], False)

    @patch.object(routes, "delete_older_updates", return_value={"success": True})
    def test_invalid_dry_run_or_non_object_never_runs_cleanup(self, delete):
        for body in ("null", "[]", "false", "{", '{"dry_run":null}', '{"dry_run":"typo"}'):
            with self.subTest(body=body):
                response = self.client.post("/manage_delete_updates", data=body, content_type="application/json")
                self.assertEqual(response.status_code, 400)
                self.assertFalse(response.get_json()["success"])
        delete.assert_not_called()

    @patch.object(routes, "_create_job")
    def test_invalid_options_rejected_before_creating_jobs(self, create):
        for path in ("/manage_convert_job", "/manage_convert_single_job"):
            for value in (2, -1, 0.1, [], {}, "", None):
                with self.subTest(path=path, value=value):
                    response = self.client.post(path, json={"file_id": 1, "delete_original": value})
                    self.assertEqual(response.status_code, 400)
                    self.assertIn("delete_original", response.get_json()["error"])
        create.assert_not_called()

    @patch.object(routes, "queue_download_url", return_value=(True, "ok"))
    def test_queue_options_are_independent(self, queue):
        for yes, no in ((True, False), (1, 0), ("1", "0"), ("YES", "no"), (" on ", "OFF"), ("true", "False")):
            with self.subTest(yes=yes, no=no):
                response = self.client.post("/downloads_queue", json={
                    "download_url": "https://example.invalid/release", "dlc_only": yes, "update_only": no,
                })
                self.assertEqual(response.status_code, 200)
                self.assertIs(queue.call_args.kwargs["dlc_only"], True)
                self.assertIs(queue.call_args.kwargs["update_only"], False)

    @patch.object(routes, "set_content_filter_settings")
    def test_malformed_filter_does_not_change_settings(self, save):
        response = self.client.post("/set_content_filter_settings_api", json={"block_unrated": "maybe"})
        self.assertEqual(response.status_code, 400)
        save.assert_not_called()

    def test_missing_or_invalid_ignore_flag_does_not_restore_content(self):
        for options in ({}, {"ignored": "unknown"}, {"ignored": None}):
            payload = {"app_id": "0100000000002001", "app_type": "DLC", **options}
            response = self.client.post("/set_ignored_library_content_api", json=payload)
            self.assertEqual(response.status_code, 400)

    @patch.object(routes, "delete_access_events")
    @patch.object(routes, "delete_access_events_excluding", return_value=True)
    def test_explicit_false_retains_client_history(self, exclude, delete_all):
        response = self.client.post("/admin_access_history_clear_api", json={"include_clients": "false"})
        self.assertEqual(response.status_code, 200)
        exclude.assert_called_once_with(kinds=["client_seen"])
        delete_all.assert_not_called()
