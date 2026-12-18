import os
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from unittest.mock import patch

from nexus_sentinel.jobs import JobError, JobLimits, JobManager
from nexus_sentinel.service import AnalysisService
from nexus_sentinel.web import DashboardApp
from tests.test_web import _run_app

URLS = [
    "https://example.com",
    "http://192.168.1.5/login",
    "https://pay-update-secure-login.top/a/b/c/d/%2Freset?next=home",
    "https://paypa1-login.com/signin",
]


def _wait_for(manager: JobManager, job_id: str) -> dict:
    assert manager.wait(job_id, timeout=30), "job did not finish in time"
    return manager.get(job_id)


class JobManagerTests(unittest.TestCase):
    def test_quick_job_processes_all_urls_with_summary_and_paging(self) -> None:
        manager = JobManager(AnalysisService(), JobLimits(chunk_size=2, workers=2))
        job = manager.submit(URLS + ["https://example.com"], mode="quick")
        self.assertEqual(job["duplicates_removed"], 1)
        self.assertEqual(job["total"], 4)

        finished = _wait_for(manager, job["id"])
        self.assertEqual(finished["status"], "completed")
        self.assertEqual(finished["completed"], 4)
        self.assertEqual(finished["progress_pct"], 100.0)
        self.assertEqual(sum(finished["summary"][key] for key in ("safe", "suspicious", "phishing")), 4)

        page = manager.results(job["id"], limit=2, sort="score_desc")
        self.assertEqual(page["total_matching"], 4)
        self.assertEqual(len(page["results"]), 2)
        self.assertGreaterEqual(page["results"][0]["risk_score"], page["results"][1]["risk_score"])
        self.assertNotIn("candidate_models", page["results"][0]["ml_analysis"])

    def test_one_failing_url_does_not_stop_the_job(self) -> None:
        service = AnalysisService()
        original = service.build_record

        def flaky(url, save, live=True):
            if "192.168" in url:
                raise RuntimeError("boom")
            return original(url, save=save, live=live)

        with patch.object(service, "build_record", side_effect=flaky):
            manager = JobManager(service, JobLimits(chunk_size=2, workers=2))
            finished = _wait_for(manager, manager.submit(URLS, mode="quick")["id"])

        self.assertEqual(finished["status"], "completed")
        self.assertEqual(finished["completed"], 3)
        self.assertEqual(finished["failed"], 1)
        failed = manager.results(finished["id"], classification="failed")["results"]
        self.assertEqual(len(failed), 1)
        self.assertIn("boom", failed[0]["error"])

    def test_job_can_be_cancelled_between_chunks(self) -> None:
        service = AnalysisService()
        original = service.build_record
        gate = threading.Event()

        def slow(url, save, live=True):
            gate.wait(5)
            return original(url, save=save, live=live)

        with patch.object(service, "build_record", side_effect=slow):
            manager = JobManager(service, JobLimits(chunk_size=1, workers=1))
            job = manager.submit([f"https://site{i}.example.com" for i in range(20)], mode="quick")
            time.sleep(0.1)
            manager.cancel(job["id"])
            gate.set()
            finished = _wait_for(manager, job["id"])

        self.assertEqual(finished["status"], "cancelled")
        self.assertLess(finished["processed"], 20)

    def test_interrupted_job_resumes_after_restart(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "nexus.db"
            service = AnalysisService(storage_path=db_path)
            # Simulate a crash: a job left "running" with pending items.
            with service.store.transaction() as conn:
                conn.execute(
                    "INSERT INTO jobs(id, status, mode, save_to_history, total, completed, created_at, updated_at)"
                    " VALUES ('job_crashed', 'running', 'quick', 0, 3, 1, '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')"
                )
                conn.execute("INSERT INTO job_items(job_id, idx, url, status, risk_score, classification) VALUES ('job_crashed', 0, 'https://a.example.com', 'done', 0, 'safe')")
                conn.execute("INSERT INTO job_items(job_id, idx, url) VALUES ('job_crashed', 1, 'https://b.example.com')")
                conn.execute("INSERT INTO job_items(job_id, idx, url) VALUES ('job_crashed', 2, 'https://c.example.com')")

            restarted = JobManager(AnalysisService(storage_path=db_path))
            finished = _wait_for(restarted, "job_crashed")

        self.assertEqual(finished["status"], "completed")
        self.assertEqual(finished["completed"], 3)

    def test_limits_are_enforced_per_mode(self) -> None:
        manager = JobManager(AnalysisService(live_fetcher=lambda url: ({}, {})), JobLimits(quick_max_urls=5, live_max_urls=2))
        with self.assertRaises(JobError) as context:
            manager.submit(URLS, mode="live")
        self.assertIn("quick mode", str(context.exception))
        with self.assertRaises(JobError):
            manager.submit([f"https://s{i}.example.com" for i in range(6)], mode="quick")

    def test_live_mode_falls_back_to_quick_without_a_fetcher(self) -> None:
        manager = JobManager(AnalysisService())
        job = manager.submit(URLS[:1], mode="live")
        self.assertEqual(job["mode"], "quick")
        _wait_for(manager, job["id"])

    def test_saved_jobs_are_added_to_history(self) -> None:
        service = AnalysisService()
        manager = JobManager(service)
        _wait_for(manager, manager.submit(URLS, mode="quick", save=True)["id"])
        self.assertEqual(service.overview()["total_scans"], 4)
        self.assertEqual(service.store.count_scans(), 4)

    def test_csv_download_streams_rows_and_neutralises_formulas(self) -> None:
        manager = JobManager(AnalysisService())
        job_id = manager.submit(["https://example.com/=cmd|calc"], mode="quick")["id"]
        _wait_for(manager, job_id)
        csv_text = b"".join(manager.stream_csv(job_id)).decode("utf-8")
        lines = csv_text.strip().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith('"url"'))
        from nexus_sentinel.jobs import _csv_line

        self.assertEqual(_csv_line(["=SUM(A1)"]), "\"'=SUM(A1)\"\r\n")


class JobEndpointTests(unittest.TestCase):
    def test_job_endpoints_end_to_end(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            app = DashboardApp(storage_path=f"{tmp_dir}/history.json")
            csv_text = "url\n" + "\n".join(URLS) + "\n"
            status, _headers, body = _run_app(
                app, path="/api/jobs", method="POST",
                body=json.dumps({"csv_text": csv_text, "mode": "quick", "private": True}),
            )
            self.assertEqual(status, "202 Accepted")
            job_id = json.loads(body)["job"]["id"]
            self.assertTrue(app.jobs.wait(job_id, 30))

            status, _headers, body = _run_app(app, path=f"/api/jobs/{job_id}")
            self.assertEqual(json.loads(body)["job"]["status"], "completed")

            status, _headers, body = _run_app(
                app, path=f"/api/jobs/{job_id}/results", query_string="limit=2&sort=score_desc"
            )
            page = json.loads(body)
            self.assertEqual(page["total_matching"], 4)
            self.assertEqual(len(page["results"]), 2)

            status, headers, body = _run_app(app, path=f"/api/jobs/{job_id}/download", query_string="format=csv")
            self.assertEqual(status, "200 OK")
            self.assertIn("attachment;", headers["Content-Disposition"])
            self.assertEqual(len(body.strip().splitlines()), 5)

            status, _headers, body = _run_app(app, path="/api/jobs")
            listing = json.loads(body)
            self.assertEqual(listing["jobs"][0]["id"], job_id)
            self.assertEqual(listing["limits"]["sync_max_urls"], 100)

            status, _headers, _body = _run_app(app, path="/api/jobs/job_missing")
            self.assertEqual(status, "404 Not Found")

    def test_sync_batch_endpoint_is_limited_to_100_urls(self) -> None:
        app = DashboardApp()
        csv_text = "url\n" + "\n".join(f"https://s{i}.example.com" for i in range(101))
        status, _headers, body = _run_app(
            app, path="/api/analyze-batch", method="POST",
            body=json.dumps({"csv_text": csv_text, "private": True}),
        )
        self.assertEqual(status, "400 Bad Request")
        self.assertIn("background job", json.loads(body)["error"])


if __name__ == "__main__":
    unittest.main()


class JobLimitDefaultsTests(unittest.TestCase):
    def test_defaults_suit_investigations_and_are_configurable(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            for key in ("NEXUS_SENTINEL_JOB_QUICK_MAX", "NEXUS_SENTINEL_JOB_LIVE_MAX", "NEXUS_SENTINEL_JOB_RECOMMENDED"):
                os.environ.pop(key, None)
            limits = JobLimits.from_env()
        self.assertEqual((limits.quick_max_urls, limits.live_max_urls, limits.recommended_urls), (5_000, 1_000, 1_000))
        with patch.dict(os.environ, {"NEXUS_SENTINEL_JOB_QUICK_MAX": "20000"}):
            self.assertEqual(JobLimits.from_env().quick_max_urls, 20_000)
