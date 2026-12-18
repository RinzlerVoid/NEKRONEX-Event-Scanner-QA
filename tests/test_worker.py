from __future__ import annotations

import hashlib
import io
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner.worker import WorkerError, download_quarantine_asset, update_signatures, run_eicar_self_test, validate_worker_configuration


class FakeResponse(io.BytesIO):
    status = 200

    def __init__(self, payload: bytes, headers: dict[str, str]):
        super().__init__(payload)
        self.headers = headers

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()


class WorkerTests(unittest.TestCase):
    def test_worker_configuration_accepts_only_exact_supabase_function_url(self):
        validate_worker_configuration(
            "https://wfqqfhzwbkkmarselvhf.supabase.co/functions/v1/nekronex-event-asset",
            "a" * 48,
        )

    def test_worker_configuration_rejects_external_host_and_query_string(self):
        for endpoint in (
            "https://attacker.example/functions/v1/nekronex-event-asset",
            "https://wfqqfhzwbkkmarselvhf.supabase.co/functions/v1/nekronex-event-asset?redirect=1",
            "http://wfqqfhzwbkkmarselvhf.supabase.co/functions/v1/nekronex-event-asset",
            "https://wfqqfhzwbkkmarselvhf.supabase.co.evil.example/functions/v1/nekronex-event-asset",
            "https://other-project.supabase.co/functions/v1/nekronex-event-asset",
            "https://wxkuqkdntlgfqftxpgou.supabase.co/functions/v1/nekronex-event-asset",
        ):
            with self.subTest(endpoint=endpoint), self.assertRaises(WorkerError):
                validate_worker_configuration(endpoint, "a" * 48)

    def test_download_hashes_entire_jar_and_each_storage_part(self):
        payload = b"A" * (1024 * 1024 + 7) + b"B" * 19
        part_sizes = [1024 * 1024, 26]
        response = FakeResponse(payload, {
            "content-length": str(len(payload)),
            "content-type": "application/java-archive",
            "x-nekronex-sha256": hashlib.sha256(payload).hexdigest(),
            "x-nekronex-loader": "fabric",
            "x-nekronex-part-sizes": ",".join(map(str, part_sizes)),
        })
        with tempfile.TemporaryDirectory() as temp_dir:
            destination = Path(temp_dir) / "asset.jar"
            with patch("scanner.worker.urllib.request.urlopen", return_value=response):
                sha256, size, loader, parts = download_quarantine_asset(
                    "https://wfqqfhzwbkkmarselvhf.supabase.co/functions/v1/nekronex-event-asset",
                    "a" * 48,
                    "b1234567-1234-1234-1234-123456789012",
                    destination,
                )
            self.assertEqual(sha256, hashlib.sha256(payload).hexdigest())
            self.assertEqual(size, len(payload))
            self.assertEqual(loader, "fabric")
            self.assertEqual(destination.read_bytes(), payload)
            self.assertEqual(parts, [
                {"part_index": 0, "sha256": hashlib.sha256(payload[:part_sizes[0]]).hexdigest()},
                {"part_index": 1, "sha256": hashlib.sha256(payload[part_sizes[0]:]).hexdigest()},
            ])

    def test_download_rejects_part_sizes_that_do_not_add_up(self):
        payload = b"NEKRONEX-JAR"
        response = FakeResponse(payload, {
            "content-length": str(len(payload)),
            "content-type": "application/java-archive",
            "x-nekronex-sha256": hashlib.sha256(payload).hexdigest(),
            "x-nekronex-loader": "forge",
            "x-nekronex-part-sizes": "1,2",
        })
        with tempfile.TemporaryDirectory() as temp_dir:
            destination = Path(temp_dir) / "asset.jar"
            with patch("scanner.worker.urllib.request.urlopen", return_value=response):
                with self.assertRaises(WorkerError):
                    download_quarantine_asset(
                        "https://wfqqfhzwbkkmarselvhf.supabase.co/functions/v1/nekronex-event-asset",
                        "a" * 48,
                        "b1234567-1234-1234-1234-123456789012",
                        destination,
                    )

    def test_cvdupdate_configures_persistent_database_and_requires_core_signatures(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            database_dir = Path(temp_dir) / "nekronex-clamav-db"
            calls = []

            def fake_run(command, **kwargs):
                calls.append(command)
                if command[1] == "update":
                    database_dir.mkdir(parents=True, exist_ok=True)
                    (database_dir / "main.cvd").write_bytes(b"main-signature-fixture")
                    (database_dir / "daily.cvd").write_bytes((f"ClamAV-VDB:fixture:28198:100:90:md5:sig:builder:{int(time.time())}".ljust(512).encode("ascii")))
                return type("Result", (), {"returncode": 0, "stdout": "up to date", "stderr": ""})()

            with patch("scanner.worker.shutil.which", return_value="/venv/bin/cvd"), patch("scanner.worker._run_checked", side_effect=fake_run):
                update_signatures(database_dir)

            self.assertEqual(calls[0], ["/venv/bin/cvd", "config", "set", "--dbdir", str(database_dir)])
            self.assertEqual(calls[1], ["/venv/bin/cvd", "update"])

    @patch("scanner.worker._verified_system_signatures", return_value=None)
    def test_cvdupdate_fails_closed_when_main_or_daily_database_is_missing(self, _fallback):
        with tempfile.TemporaryDirectory() as temp_dir:
            database_dir = Path(temp_dir) / "nekronex-clamav-db"

            def fake_run(command, **kwargs):
                if command[1] == "update":
                    database_dir.mkdir(parents=True, exist_ok=True)
                    (database_dir / "main.cvd").write_bytes(b"main-signature-fixture")
                return type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()

            with patch("scanner.worker.shutil.which", return_value="/venv/bin/cvd"), patch("scanner.worker._run_checked", side_effect=fake_run):
                with self.assertRaises(WorkerError):
                    update_signatures(database_dir)

    def test_cvdupdate_rate_limit_uses_recent_cached_signatures(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            database_dir = Path(temp_dir) / "nekronex-clamav-db"
            database_dir.mkdir(parents=True)
            (database_dir / "main.cvd").write_bytes(b"main-signature-fixture")
            (database_dir / "daily.cvd").write_bytes((f"ClamAV-VDB:fixture:28198:100:90:md5:sig:builder:{int(time.time())}".ljust(512).encode("ascii")))

            def fake_run(command, **kwargs):
                if command[1] == "update":
                    return type("Result", (), {"returncode": 1, "stdout": "", "stderr": "HTTP 429 Too Many Requests"})()
                return type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()

            with patch("scanner.worker.shutil.which", return_value="/venv/bin/cvd"), patch("scanner.worker._run_checked", side_effect=fake_run):
                update_signatures(database_dir)

    @patch("scanner.worker._verified_system_signatures", return_value=None)
    def test_cvdupdate_rate_limit_without_cache_fails_closed(self, _fallback):
        with tempfile.TemporaryDirectory() as temp_dir:
            database_dir = Path(temp_dir) / "nekronex-clamav-db"

            def fake_run(command, **kwargs):
                if command[1] == "update":
                    return type("Result", (), {"returncode": 1, "stdout": "", "stderr": "HTTP 429 Too Many Requests"})()
                return type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()

            with patch("scanner.worker.shutil.which", return_value="/venv/bin/cvd"), patch("scanner.worker._run_checked", side_effect=fake_run):
                with self.assertRaises(WorkerError) as context:
                    update_signatures(database_dir)
            self.assertEqual(context.exception.code, "CVDUPDATE_RATE_LIMITED")

    def test_old_daily_header_is_rejected_despite_recent_mtime(self):
        from scanner.worker import _has_recent_core_signatures
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "main.cvd").write_bytes(b"main")
            (root / "daily.cvd").write_bytes(f"ClamAV-VDB:fixture:28198:100:90:md5:sig:builder:{int(time.time()) - 72*3600}".ljust(512).encode("ascii"))
            self.assertFalse(_has_recent_core_signatures(root))

    def test_fallback_uses_only_verified_system_cvd(self):
        from scanner.worker import _verified_system_signatures
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            system = root / "system"
            system.mkdir()
            header = f"ClamAV-VDB:fixture:28198:100:90:md5:sig:builder:{int(time.time())}".ljust(512).encode("ascii")
            for part in ("main", "daily", "bytecode"):
                (system / f"{part}.cvd").write_bytes(header)
                (system / f"{part}-28198.cvd.sign").write_bytes(b"stub-signature")
            (system / "unapproved.ign2").write_bytes(b"do not stage")

            with patch("scanner.worker.shutil.which", return_value="/usr/bin/sigtool"), patch(
                "scanner.worker._run_checked", return_value=type("Result", (), {"returncode": 0, "stdout": "Verification OK.", "stderr": ""})()
            ):
                result = _verified_system_signatures(root / "cache", system)
                self.assertIsNotNone(result)
                self.assertTrue((result / "daily.cvd").is_file())
                self.assertTrue((result / "daily-28198.cvd.sign").is_file())
                self.assertFalse((result / "unapproved.ign2").exists())
            with patch("scanner.worker.shutil.which", return_value="/usr/bin/sigtool"), patch(
                "scanner.worker._run_checked", return_value=type("Result", (), {"returncode": 1, "stdout": "Verification failed.", "stderr": ""})()
            ):
                self.assertIsNone(_verified_system_signatures(root / "cache", system))

    @patch("scanner.worker._verified_system_signatures")
    @patch("scanner.worker._update_cvd_signatures", side_effect=WorkerError("download failed", "CVDUPDATE_RATE_LIMITED"))
    def test_cold_cache_recovery_selects_verified_directory(self, _update, fallback):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fallback.return_value = root / "verified"
            self.assertEqual(update_signatures(root / "cache"), root / "verified")

    def test_reported_daily_version_comes_from_selected_database(self):
        from scanner.worker import read_clamav_versions
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "daily.cvd").write_bytes(f"ClamAV-VDB:fixture:28198:100:90:md5:sig:builder:{int(time.time())}".ljust(512).encode("ascii"))
            with patch("scanner.worker.shutil.which", return_value="/usr/bin/clamscan"), patch(
                "scanner.worker._run_checked", return_value=type("Result", (), {"returncode": 0, "stdout": "ClamAV 1.5.4/12345", "stderr": ""})()
            ) as run:
                self.assertEqual(read_clamav_versions(root), ("1.5.4", "28198"))
                self.assertEqual(run.call_args.args[0], ["/usr/bin/clamscan", "--database", str(root), "--version"])

    def test_cvdupdate_failure_classifier_returns_only_fixed_codes(self):
        from scanner.worker import _signature_update_failure_code
        for output, expected in (
            ("HTTP 429 Too Many Requests", "CVDUPDATE_RATE_LIMITED"),
            ("403 Forbidden", "CVDUPDATE_BLOCKED"),
            ("temporary failure in name resolution", "CVDUPDATE_DNS"),
            ("connection timeout", "CVDUPDATE_TIMEOUT"),
            ("arbitrary private mirror response", "CVDUPDATE_EXIT_NONZERO"),
        ):
            result = type("Result", (), {"returncode": 7, "stdout": "", "stderr": output})()
            self.assertEqual(_signature_update_failure_code(result), expected)

    def test_worker_reports_only_allowlisted_scanner_diagnostics(self):
        from scanner.worker import run_worker
        captured = {}
        def capture_result(endpoint, token, worker_ref, payload):
            captured.update(payload)
            return {"accepted": True, "status": "error"}

        with tempfile.TemporaryDirectory() as temp_dir, patch.dict("os.environ", {
            "NEKRONEX_EVENT_FUNCTION_URL": "https://wfqqfhzwbkkmarselvhf.supabase.co/functions/v1/nekronex-event-asset",
            "NEKRONEX_EVENT_WORKER_TOKEN": "a" * 48,
            "RUNNER_TEMP": temp_dir,
        }, clear=True), patch("scanner.worker.download_quarantine_asset", return_value=("b" * 64, 12, "fabric", [])), patch(
            "scanner.worker.validate_event_jar"
        ), patch("scanner.worker.update_signatures", side_effect=WorkerError("private details must not escape", "CVDUPDATE_RATE_LIMITED")), patch(
            "scanner.worker.post_result", side_effect=capture_result
        ):
            self.assertEqual(run_worker("b1234567-1234-1234-1234-123456789012"), 2)

        self.assertEqual(captured.get("verdict"), "error")
        self.assertEqual(captured.get("errorStage"), "signature_update")
        self.assertEqual(captured.get("errorCode"), "CVDUPDATE_RATE_LIMITED")
        self.assertNotIn("private details", repr(captured))

    def test_worker_error_rejects_unknown_diagnostic_codes(self):
        error = WorkerError("do not expose", "UNSAFE_RAW_ERROR")
        self.assertEqual(error.code, "WORKER_ERROR")

    def test_eicar_self_test_requires_exact_eicar_signature(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch("scanner.worker.shutil.which", return_value="/usr/bin/clamscan"), patch(
                "scanner.worker._run_checked",
                return_value=type("Result", (), {"returncode": 1, "stdout": "file: Eicar-Test-Signature FOUND", "stderr": ""})(),
            ):
                run_eicar_self_test(Path(temp_dir))
            with patch("scanner.worker.shutil.which", return_value="/usr/bin/clamscan"), patch(
                "scanner.worker._run_checked",
                return_value=type("Result", (), {"returncode": 1, "stdout": "file: Generic-Test-Signature FOUND", "stderr": ""})(),
            ):
                with self.assertRaises(WorkerError):
                    run_eicar_self_test(Path(temp_dir))

    def test_healthcheck_runs_signature_version_and_eicar_stages(self):
        from scanner.worker import run_healthcheck
        with patch("scanner.worker.update_signatures") as update, patch(
            "scanner.worker.read_clamav_versions", return_value=("1.5.4", "28197")
        ), patch("scanner.worker.confirmed_daily_time",return_value=1700000000), patch("scanner.worker.run_eicar_self_test") as eicar, patch("scanner.worker.verified_scan_database") as verified:
            self.assertEqual(run_healthcheck(), 0)
        update.assert_called_once()
        verified.assert_called_once_with(update.return_value)
        eicar.assert_called_once_with(verified.return_value.__enter__.return_value)

    def test_clamav_subprocesses_never_receive_worker_secrets(self):
        fake_result = type("Result", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()
        with patch.dict("os.environ", {
            "NEKRONEX_EVENT_WORKER_TOKEN": "secret-worker-token-fixture",
            "NEKRONEX_EVENT_FUNCTION_URL": "https://wfqqfhzwbkkmarselvhf.supabase.co/functions/v1/nekronex-event-asset",
            "PATH": "/usr/bin",
        }, clear=True), patch("scanner.worker.subprocess.run", return_value=fake_result) as run:
            from scanner.worker import _run_checked
            _run_checked(["clamscan", "--version"], timeout=5, generic_error="test")
            child_env = run.call_args.kwargs["env"]
            self.assertNotIn("NEKRONEX_EVENT_WORKER_TOKEN", child_env)
            self.assertNotIn("NEKRONEX_EVENT_FUNCTION_URL", child_env)
            self.assertIn("PATH", child_env)

    def test_invalid_detached_signature_fails_worker_once_before_scan(self):
        from scanner import worker
        ref = "b1234567-1234-1234-1234-123456789012"
        with tempfile.TemporaryDirectory() as temp_dir, patch.dict("os.environ", {
            "NEKRONEX_EVENT_FUNCTION_URL": "https://wfqqfhzwbkkmarselvhf.supabase.co/functions/v1/nekronex-event-asset",
            "NEKRONEX_EVENT_WORKER_TOKEN": "a" * 48,
            "RUNNER_TEMP": temp_dir,
        }, clear=True), patch.object(worker, "download_quarantine_asset", return_value=("b"*64, 12, "fabric", [])), patch.object(
            worker, "validate_event_jar"
        ), patch.object(worker, "update_signatures", return_value=Path(temp_dir) / "selected"), patch.object(
            worker, "verified_scan_database", side_effect=WorkerError("hidden", "CLAMAV_DATABASE_MISSING")
        ) as verify, patch.object(worker, "post_result", return_value={"accepted": True, "status": "retryable"}) as report, patch.object(
            worker, "run_eicar_self_test"
        ) as eicar, patch.object(worker, "scan_file") as scan:
            self.assertEqual(worker.run_worker(ref), 2)
            verify.assert_called_once_with(Path(temp_dir) / "selected")
            eicar.assert_not_called()
            scan.assert_not_called()
            report.assert_called_once()
            self.assertEqual(report.call_args.args[2:], (ref, {
                "verdict": "error", "errorStage": "signature_update", "errorCode": "CLAMAV_DATABASE_MISSING"
            }))

    def test_missing_sidecar_does_not_run_sigtool(self):
        from scanner.worker import verified_scan_database
        with tempfile.TemporaryDirectory() as temp_dir:
            database = Path(temp_dir) / "source"
            database.mkdir()
            header = f"ClamAV-VDB:fixture:28198:100:90:md5:sig:builder:{int(time.time())}".ljust(512).encode("ascii")
            for part in ("main", "daily", "bytecode"):
                (database / f"{part}.cvd").write_bytes(header)
            with patch("scanner.worker.shutil.which", return_value="/usr/bin/sigtool"), patch("scanner.worker._run_checked") as command:
                with self.assertRaises(WorkerError) as error, verified_scan_database(database):
                    self.fail("invalid signature must never reach the scanning body")
                self.assertEqual(error.exception.code, "CLAMAV_DATABASE_MISSING")
                command.assert_not_called()

    def test_result_transport_failure_does_not_submit_second_verdict(self):
        from scanner import worker
        ref = "b1234567-1234-1234-1234-123456789012"
        with tempfile.TemporaryDirectory() as temp_dir, patch.dict("os.environ", {
            "NEKRONEX_EVENT_FUNCTION_URL": "https://wfqqfhzwbkkmarselvhf.supabase.co/functions/v1/nekronex-event-asset",
            "NEKRONEX_EVENT_WORKER_TOKEN": "a" * 48,
            "RUNNER_TEMP": temp_dir,
        }, clear=True), patch.object(worker, "download_quarantine_asset", return_value=("b"*64, 12, "fabric", [])), patch.object(
            worker, "validate_event_jar", side_effect=worker.ScanRejected("test fixture")
        ), patch.object(worker, "post_result", side_effect=WorkerError("transport failure", "RESULT_REJECTED")) as report:
            self.assertEqual(worker.run_worker(ref), 2)
            report.assert_called_once()
            self.assertEqual(report.call_args.args[3]["verdict"], "rejected")

    @unittest.skipUnless(__import__("sys").platform.startswith("linux"), "Linux runner watchdog")
    def test_real_slow_http_download_hits_absolute_deadline(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from threading import Thread
        from scanner import worker

        body = b"synthetic QA content" * 64
        class SlowHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-NEKRONEX-SHA256", hashlib.sha256(body).hexdigest())
                self.send_header("X-Content-Bytes", str(len(body)))
                self.send_header("X-NEKRONEX-Part-Sizes", str(len(body)))
                self.send_header("X-NEKRONEX-Loader", "fabric")
                self.send_header("Content-Type", "application/java-archive")
                self.end_headers()
                try:
                    for byte in body:
                        self.wfile.write(bytes([byte]))
                        self.wfile.flush()
                        time.sleep(0.03)
                except (BrokenPipeError, ConnectionResetError):
                    pass
            def log_message(self, *args):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), SlowHandler) as server, tempfile.TemporaryDirectory() as tmp:
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            thread.start()
            try:
                with patch.dict("os.environ", {}, clear=True):
                    budget = worker.WorkerBudget()
                    started = time.monotonic()
                    with self.assertRaises(worker.PhaseTimeout) as caught, budget.phase(0.25, "DOWNLOAD_FAILED"):
                        worker.download_quarantine_asset(
                            f"http://127.0.0.1:{server.server_address[1]}", "a"*48,
                            "b1234567-1234-1234-1234-123456789012", Path(tmp) / "synthetic.jar",
                        )
                    self.assertEqual(caught.exception.code, "DOWNLOAD_FAILED")
                    self.assertLess(time.monotonic() - started, 2.0)
            finally:
                server.shutdown()
                thread.join(timeout=2.0)

    def test_late_runner_does_not_start_download_or_report(self):
        from scanner import worker
        with patch.dict("os.environ", {
            "NEKRONEX_EVENT_FUNCTION_URL": "https://wfqqfhzwbkkmarselvhf.supabase.co/functions/v1/nekronex-event-asset",
            "NEKRONEX_EVENT_WORKER_TOKEN": "a"*48,
            "NEKRONEX_JOB_STARTED_MONOTONIC_NS": "1000000000",
        }, clear=True), patch.object(worker.time, "monotonic_ns", return_value=302_000_000_000), patch.object(
            worker, "download_quarantine_asset"
        ) as download, patch.object(worker, "post_result") as report:
            with self.assertRaises(WorkerError):
                worker.run_worker("b1234567-1234-1234-1234-123456789012", require_job_clock=True)
            download.assert_not_called()
            report.assert_not_called()

    def test_work_deadline_reserves_report_and_ignores_wall_clock(self):
        from scanner import worker
        with patch.dict("os.environ", {"NEKRONEX_JOB_STARTED_MONOTONIC_NS": "1000000000"}, clear=True), patch.object(
            worker.time, "monotonic_ns", return_value=201_000_000_000
        ) as clock, patch.object(worker.time, "time", return_value=-10_000):
            budget = worker.WorkerBudget(require_job_clock=True)
            self.assertEqual(budget.work_deadline, 1_401_000_000_000)
            self.assertEqual(budget.report_deadline, 1_491_000_000_000)
            clock.return_value = budget.work_deadline
            with self.assertRaises(worker.PhaseTimeout), budget.phase(5, "CLAMAV_SCAN_TIMEOUT"):
                self.fail("expired work must not run")
            with budget.phase(5, "RESULT_REJECTED", report=True):
                pass

    def test_scan_timeout_reports_recoverable_error_once(self):
        from scanner import worker
        ref = "b1234567-1234-1234-1234-123456789012"
        with tempfile.TemporaryDirectory() as temp_dir, patch.dict("os.environ", {
            "NEKRONEX_EVENT_FUNCTION_URL": "https://wfqqfhzwbkkmarselvhf.supabase.co/functions/v1/nekronex-event-asset",
            "NEKRONEX_EVENT_WORKER_TOKEN": "a"*48,
            "RUNNER_TEMP": temp_dir,
        }, clear=True), patch.object(worker, "download_quarantine_asset", return_value=("b"*64, 12, "fabric", [])), patch.object(
            worker, "validate_event_jar"
        ), patch.object(worker, "update_signatures", return_value=Path(temp_dir)), patch.object(
            worker, "verified_scan_database"
        ), patch.object(worker, "confirmed_daily_time",return_value=1700000000), patch.object(worker, "read_clamav_versions", return_value=("1.5.5", "28202")), patch.object(
            worker, "run_eicar_self_test"
        ), patch.object(worker, "scan_file", side_effect=worker.PhaseTimeout("private details", "CLAMAV_SCAN_TIMEOUT")), patch.object(
            worker, "post_result", return_value={"accepted": True, "status": "retryable"}
        ) as report:
            self.assertEqual(worker.run_worker(ref), 2)
            report.assert_called_once()
            self.assertEqual(report.call_args.args[3], {
                "verdict": "error", "errorStage": "virus_scan", "errorCode": "CLAMAV_SCAN_TIMEOUT"
            })

    def test_expired_signature_budget_does_not_enter_fallback(self):
        from scanner import worker
        with tempfile.TemporaryDirectory() as temp, patch.object(
            worker, "_update_cvd_signatures", side_effect=worker.PhaseTimeout("expired", "CVDUPDATE_TIMEOUT")
        ), patch.object(worker, "_verified_system_signatures") as fallback:
            with self.assertRaises(worker.PhaseTimeout):
                worker.update_signatures(Path(temp) / "cache")
            fallback.assert_not_called()

    def test_scan_limits_are_errors_even_if_clamav_uses_detection_or_success_exit_code(self):
        from scanner import worker
        cases = (
            (1, "fixture.jar: Heuristics.Limits.Exceeded.MaxFiles FOUND", "CLAMAV_SCAN_FAILED"),
            (2, "fixture.jar: Heuristics.Limits.Exceeded.MaxFileSize FOUND", "CLAMAV_SCAN_FAILED"),
            (0, "fixture.jar: Heuristics.Limits.Exceeded.MaxScanSize FOUND", "CLAMAV_SCAN_FAILED"),
            (1, "fixture.jar: Heuristics.Limits.Exceeded.MaxRecursion FOUND", "CLAMAV_SCAN_FAILED"),
            (1, "fixture.jar: Heuristics.Limits.Exceeded.MaxScanTime FOUND", "CLAMAV_SCAN_TIMEOUT"),
            (0, "engine did not finish", "CLAMAV_SCAN_FAILED"),
        )
        for status, diagnostic, code in cases:
            with self.subTest(status=status, code=code):
                completed = type("Result", (), {"returncode": status, "stdout": diagnostic, "stderr": ""})()
                with patch.object(worker.shutil, "which", return_value="/usr/bin/clamscan"), patch.object(
                    worker, "_run_checked", return_value=completed
                ) as run, self.assertRaises(WorkerError) as error:
                    worker.scan_file(Path("fixture.jar"), Path("signatures"))
                self.assertEqual(error.exception.code, code)
                self.assertIn("--alert-exceeds-max=yes", run.call_args.args[0])
                self.assertIn("--max-scantime=420000", run.call_args.args[0])
                self.assertEqual(run.call_args.kwargs["timeout"], 450)

    def test_scan_preserves_clean_and_confident_detection(self):
        from scanner import worker
        for status, diagnostic, expected in (
            (0, "", "clean"),
            (1, "fixture.jar: Test-Signature FOUND", "infected"),
        ):
            completed = type("Result", (), {"returncode": status, "stdout": diagnostic, "stderr": ""})()
            with patch.object(worker.shutil, "which", return_value="/usr/bin/clamscan"), patch.object(
                worker, "_run_checked", return_value=completed
            ):
                self.assertEqual(worker.scan_file(Path("fixture.jar"), Path("signatures")), expected)


if __name__ == "__main__":
    unittest.main()
