from contextlib import nullcontext
import http.server
import os
import pathlib
import signal
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from scanner import worker


class RuntimeBoundaryTests(unittest.TestCase):
    def test_watchdog_kills_and_reaps_child(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True):
            pidfile = pathlib.Path(tmp) / "child.pid"
            childcode = "import os, pathlib, sys, time; pathlib.Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(15)"
            budget = worker.WorkerBudget()
            with self.assertRaises(worker.PhaseTimeout), budget.phase(0.4, "CLAMAV_SCAN_TIMEOUT"):
                worker._run_checked([sys.executable, "-c", childcode, str(pidfile)], 10, "timeout")
            old_pid = int(pidfile.read_text())
            self.assertFalse(pathlib.Path(f"/proc/{old_pid}").exists())
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))

    def test_callback_lost_response_emits_only_one_request(self):
        received = []
        class DropResponse(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                received.append(self.rfile.read(int(self.headers["Content-Length"])))
                self.close_connection = True
            def log_message(self, *args):
                pass

        real_callback = worker.post_result
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), DropResponse) as server, tempfile.TemporaryDirectory() as tmp:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            thread.start()
            try:
                def local_only(_endpoint, token, ref, payload):
                    return real_callback(f"http://127.0.0.1:{server.server_port}", token, ref, payload)
                with patch.dict(os.environ, {
                    "NEKRONEX_EVENT_FUNCTION_URL": "https://wfqqfhzwbkkmarselvhf.supabase.co/functions/v1/nekronex-event-asset",
                    "NEKRONEX_EVENT_WORKER_TOKEN": "a"*48, "RUNNER_TEMP": tmp,
                }, clear=True), patch.object(worker, "download_quarantine_asset", return_value=("b"*64, 12, "fabric", [])), patch.object(
                    worker, "validate_event_jar"
                ), patch.object(worker, "update_signatures", return_value=pathlib.Path(tmp)), patch.object(
                    worker, "verified_scan_database", return_value=nullcontext(pathlib.Path(tmp))
                ), patch.object(worker, "confirmed_daily_time",return_value=1700000000), patch.object(worker, "read_clamav_versions", return_value=("1.5.5", "28202")), patch.object(
                    worker, "run_eicar_self_test"
                ), patch.object(worker, "scan_file", return_value="clean"), patch.object(worker, "post_result", side_effect=local_only):
                    self.assertEqual(worker.run_worker("b1234567-1234-1234-1234-123456789012"), 2)
                self.assertEqual(len(received), 1)
                self.assertIn(b'"verdict":"clean"', received[0].replace(b" ", b""))
            finally:
                server.shutdown()
                thread.join(timeout=2)
