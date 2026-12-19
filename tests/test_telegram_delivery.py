import threading
import unittest
from unittest.mock import Mock, patch

import requests

from app import notifications


CONFIG = {
    "bot_token": "fixture-token",
    "chat_id": "42",
    "message_template": "{filename}",
    "library_message_template": "{items}",
    "availability_message_template": "{items}",
}


def response(status=200, **extra):
    result = Mock(status_code=status, headers={})
    result.json.return_value = {"ok": status == 200, **extra}
    return result


class TelegramDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.queue = notifications._DeliveryQueue(capacity=2)
        self.enterContext(patch.object(notifications, "_delivery_queue", self.queue))
        self.post = self.enterContext(patch.object(notifications.requests, "post", return_value=response()))
        self.addCleanup(self.queue.shutdown)

    def fake_delays(self):
        clock = self.enterContext(patch.object(notifications, "time", wraps=notifications.time))
        clock.monotonic.return_value = 100
        delays = []

        def advance(seconds):
            if seconds:
                delays.append(seconds)
                clock.monotonic.return_value += seconds
            return False

        self.enterContext(patch.object(self.queue._stop, "wait", side_effect=advance))
        return delays

    def wait(self, handle):
        self.assertIsNotNone(handle)
        handle.join(timeout=3)
        self.assertTrue(handle.done.is_set())

    def send(self, name="Example"):
        return notifications.dispatch_library_summary(CONFIG, "library", [name])

    def test_shared_queue_bounds_work_and_preserves_order(self):
        started = threading.Event()
        release = threading.Event()
        self.addCleanup(release.set)

        def build():
            started.set()
            release.wait(timeout=5)
            return {"filename": "Example download"}

        first = notifications.dispatch_download_notification(CONFIG, build)
        self.assertTrue(started.wait(timeout=2))
        lines = ["Example library"]
        self.assertIsNotNone(notifications.dispatch_library_summary(CONFIG, "library", lines))
        lines.clear()
        last = notifications.dispatch_library_summary(CONFIG, "availability", ["Example availability"])
        with self.assertLogs("main", level="WARNING") as logs:
            self.assertIsNone(self.send("Dropped"))
        self.assertIn("queue full", str(logs.output))
        self.post.assert_not_called()
        release.set()
        self.wait(last)
        self.wait(first)
        self.assertEqual([call.kwargs["json"]["text"] for call in self.post.call_args_list],
                         ["Example download", "Example library", "Example availability"])

    def test_transient_failures_retry_with_backoff_without_rebuilding(self):
        delays = self.fake_delays()
        self.post.side_effect = [requests.Timeout("fixture"), response(503), response()]
        build = Mock(return_value={"filename": "Example", "image": {"url": "https://example.invalid/art"}})
        with patch.object(notifications, "load_image", return_value=(b"image", "example.jpg")) as load:
            self.wait(notifications.dispatch_download_notification(CONFIG, build))
        self.assertEqual(delays, [1, 2])
        self.assertEqual(self.post.call_count, 3)
        self.assertTrue(all(call.args[0].endswith("/sendPhoto") for call in self.post.call_args_list))
        build.assert_called_once()
        load.assert_called_once()

    def test_rate_limit_applies_to_retries_and_next_message(self):
        delays = self.fake_delays()
        limited = response(429, parameters={"retry_after": 7})
        header_only = response(429)
        header_only.headers["Retry-After"] = "9"
        self.post.side_effect = [limited, header_only, limited, response()]
        self.wait(self.send())
        self.wait(self.send("Next"))
        self.assertEqual(delays, [7, 9, 7])
        self.assertEqual(self.post.call_count, 4)

    def test_retry_limit_redacts_token_and_does_not_resend_photo_as_text(self):
        delays = self.fake_delays()
        self.post.side_effect = requests.ConnectionError("Failed for " + CONFIG["bot_token"])
        with patch.object(notifications, "load_image", return_value=(b"image", "example.jpg")), \
                self.assertLogs("main", level="WARNING") as logs:
            self.wait(notifications.dispatch_library_summary(CONFIG, "library", ["Example"], image_url="fixture"))
        self.assertEqual(delays, [1, 2])
        self.assertEqual(self.post.call_count, 3)
        self.assertNotIn(CONFIG["bot_token"], str(logs.output))
        self.assertIn("<redacted>", str(logs.output))

    def test_permanent_error_and_bad_builder_do_not_stop_worker(self):
        self.post.side_effect = [response(403), response()]
        with self.assertLogs("main", level="WARNING") as logs:
            self.wait(self.send())
            build = Mock(side_effect=RuntimeError(CONFIG["bot_token"]))
            self.wait(notifications.dispatch_download_notification(CONFIG, build))
        self.assertNotIn(CONFIG["bot_token"], str(logs.output))
        self.wait(self.send("Next"))
        self.assertEqual(self.post.call_count, 2)

    def test_rejected_artwork_still_falls_back_to_text(self):
        self.post.side_effect = [response(400), response()]
        with patch.object(notifications, "load_image", return_value=(b"image", "example.jpg")):
            self.wait(notifications.dispatch_library_summary(CONFIG, "library", ["Example"], image_url="fixture"))
        self.assertEqual([call.args[0].split("/")[-1] for call in self.post.call_args_list],
                         ["sendPhoto", "sendMessage"])

    def test_admin_send_reports_error_immediately(self):
        self.post.return_value = response(503)
        ok, error = notifications.send_telegram_message(CONFIG["bot_token"], "42", "Example")
        self.assertFalse(ok)
        self.assertIn("503", error)
        self.post.assert_called_once()

    def test_shutdown_drains_and_rejects_new_work(self):
        handle = self.send()
        notifications.shutdown_telegram_delivery()
        self.assertTrue(handle.done.is_set())
        self.assertFalse(self.queue._worker.is_alive())
        self.assertIsNone(self.send())
        self.post.assert_called_once()

    def test_shutdown_interrupts_long_backoff(self):
        waiting = threading.Event()
        original_wait = self.queue._stop.wait

        def wait(seconds):
            if seconds:
                waiting.set()
            return original_wait(seconds)

        self.post.return_value = response(429, parameters={"retry_after": 600})
        with patch.object(self.queue._stop, "wait", side_effect=wait):
            first = self.send()
            self.assertTrue(waiting.wait(timeout=2))
            second = self.send()
            self.queue.shutdown(timeout=0)
            self.wait(first)
            self.wait(second)
            self.queue._worker.join(timeout=2)
        self.assertFalse(self.queue._worker.is_alive())
        self.post.assert_called_once()
