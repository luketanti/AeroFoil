import unittest
from concurrent.futures import Future
from datetime import datetime, timedelta
from threading import Event
from unittest.mock import Mock, patch

from flask import Flask, current_app

from app.scheduler import JobScheduler


class JobSchedulerTests(unittest.TestCase):
    def setUp(self):
        # Drive ticks explicitly while keeping the real worker pool.
        with patch.object(JobScheduler, "_run_loop", return_value=None):
            self.scheduler = JobScheduler(Flask(__name__), max_workers=2)
            self.scheduler.thread.join()
        self.addCleanup(self.scheduler.executor.shutdown)

    def due(self, job_id):
        job = self.scheduler.scheduled_jobs[job_id]
        job["next_run"] = datetime.min
        self.scheduler._check_jobs()
        return job

    def test_running_interval_skips_ticks_without_blocking_other_jobs(self):
        started = Event()
        release = Event()
        other = Event()
        self.addCleanup(release.set)

        def slow_job():
            started.set()
            release.wait(timeout=5)

        self.scheduler.add_job("slow", slow_job, interval=timedelta(minutes=1), run_first=True)
        self.scheduler._check_jobs()
        self.assertTrue(started.wait(timeout=2))
        with patch.object(self.scheduler.executor, "submit", wraps=self.scheduler.executor.submit) as submit:
            for _ in range(3):
                job = self.due("slow")
                self.assertGreater(job["next_run"], datetime.now())
            submit.assert_not_called()
            self.scheduler.add_job("other", other.set, run_once=True)
            self.scheduler._check_jobs()
            self.assertTrue(other.wait(timeout=2))
            self.assertNotIn("other", self.scheduler.scheduled_jobs)
            submit.assert_called_once()

    def test_queued_cron_job_skips_ticks_until_cancelled(self):
        queued = Future()
        self.scheduler.add_job("cron", Mock(), cron="*/5 * * * *")
        with patch.object(self.scheduler.executor, "submit", side_effect=[queued, Future()]) as submit:
            self.due("cron")
            job = self.due("cron")
            self.assertGreater(job["next_run"], datetime.now())
            submit.assert_called_once()
            queued.cancel()
            self.due("cron")
            self.assertEqual(submit.call_count, 2)

    def test_replacing_schedule_cannot_overlap_earlier_run(self):
        first = Future()
        self.scheduler.add_job("maintenance", Mock(), interval=timedelta(minutes=5))
        with patch.object(self.scheduler.executor, "submit", side_effect=[first, Future()]) as submit:
            self.due("maintenance")
            self.scheduler.remove_job("maintenance")
            self.scheduler.add_job("maintenance", Mock(), interval=timedelta(minutes=10), run_first=True)
            self.scheduler._check_jobs()
            submit.assert_called_once()
            first.set_result(None)
            self.due("maintenance")
            self.assertEqual(submit.call_count, 2)

    def test_failure_and_success_both_allow_the_next_run(self):
        calls = []

        def task():
            calls.append(current_app.name)
            if len(calls) == 1:
                raise RuntimeError("fixture failure")

        def run_now(callback):
            callback()
            done = Future()
            done.set_result(None)
            return done

        self.scheduler.add_job("retry", task, interval=timedelta(minutes=1))
        with patch.object(self.scheduler.executor, "submit", side_effect=run_now):
            with self.assertLogs("main", level="ERROR"):
                job = self.due("retry")
            self.assertEqual(job["last_error"], "fixture failure")
            self.due("retry")
            self.assertIsNone(job["last_error"])
            self.assertIsNotNone(job["last_run"])
            self.due("retry")
        self.assertEqual(calls, [__name__] * 3)

    def test_submission_failure_does_not_leave_job_locked(self):
        self.scheduler.add_job("retry", Mock(), interval=timedelta(minutes=1), run_first=True)
        with patch.object(self.scheduler.executor, "submit", side_effect=[RuntimeError("busy"), Future()]) as submit:
            with self.assertRaisesRegex(RuntimeError, "busy"):
                self.scheduler._check_jobs()
            self.scheduler._check_jobs()
            self.assertEqual(submit.call_count, 2)
