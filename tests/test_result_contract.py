from __future__ import annotations

import unittest
from unittest.mock import patch

from scanner.worker import WorkerError, post_result


class ResultContractTests(unittest.TestCase):
    def assert_result(self, verdict, status, response, should_succeed):
        with patch("scanner.worker._request_json", return_value=(status, response)):
            if should_succeed:
                self.assertEqual(post_result("https://invalid.example", "dummy", "opaque", {"verdict": verdict}), response)
            else:
                with self.assertRaises(WorkerError) as cm:
                    post_result("https://invalid.example", "dummy", "opaque", {"verdict": verdict})
                self.assertEqual(cm.exception.code, "RESULT_REJECTED")

    def test_matching_terminal_results(self):
        for verdict, state in (("clean", "published"), ("infected", "rejected"), ("rejected", "rejected"), ("error", "retryable")):
            with self.subTest(verdict=verdict):
                self.assert_result(verdict, 200, {"accepted": True, "status": state}, True)

    def test_clean_rejected_by_storage_is_not_a_success(self):
        self.assert_result("clean", 200, {"accepted": True, "status": "rejected"}, False)

    def test_missing_wrong_or_pending_state_is_not_a_success(self):
        for verdict, response in (
            ("clean", {"accepted": True}),
            ("clean", {"accepted": True, "status": "retryable"}),
            ("rejected", {"accepted": True, "status": "published"}),
            ("error", {"accepted": True, "status": "rejected"}),
            ("unknown", {"accepted": True, "status": None}),
        ):
            with self.subTest(verdict=verdict, response=response):
                self.assert_result(verdict, 202, response, False)

    def test_http_and_acceptance_failures_never_succeed(self):
        for status, accepted in ((200, False), (200, 1), (409, True), (422, True), (503, True)):
            with self.subTest(status=status, accepted=accepted):
                self.assert_result("clean", status, {"accepted": accepted, "status": "published"}, False)
