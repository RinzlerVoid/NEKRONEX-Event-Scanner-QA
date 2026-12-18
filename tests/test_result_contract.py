from __future__ import annotations

import unittest
from unittest.mock import patch

from scanner.worker import WorkerError, post_result


class ResultContractTests(unittest.TestCase):
    sha = "a" * 64
    size = 528
    def assert_result(self, verdict, status, response, should_succeed):
        payload = {"verdict": verdict, "sha256": self.sha, "bytes": self.size,
                   "signatureVersion": "28215", "signatureIssuedAt": 1797575298}
        with patch("scanner.worker._request_json", return_value=(status, response)):
            if should_succeed:
                self.assertEqual(post_result("https://invalid.example", "dummy", "opaque", payload), response)
            else:
                with self.assertRaises(WorkerError) as cm:
                    post_result("https://invalid.example", "dummy", "opaque", payload)
                self.assertEqual(cm.exception.code, "RESULT_REJECTED")

    def test_matching_terminal_results(self):
        for verdict, state in (("clean", "published"), ("infected", "rejected"), ("rejected", "rejected"), ("error", "retryable")):
            with self.subTest(verdict=verdict):
                self.assert_result(verdict, 200, {"accepted": True, "status": state, "sha256": self.sha, "sizeBytes": self.size,
                                   "signatureVersion": "28215", "signatureIssuedAt": 1797575298}, True)

    def test_daily_receipt_is_bound_to_result(self):
        valid = {"accepted": True, "status": "published", "sha256": self.sha, "sizeBytes": self.size,
                 "signatureVersion": "28215", "signatureIssuedAt": 1797575298}
        for field, value in (("signatureIssuedAt", None), ("signatureIssuedAt", 1797575297),
                             ("signatureIssuedAt", 1797575298.0), ("signatureVersion", "28214"),
                             ("signatureVersion", None), ("signatureVersion", 28215)):
            with self.subTest(field=field, value=value):
                self.assert_result("clean", 200, {**valid, field: value}, False)

    def test_unconfirmed_daily_is_not_success(self):
        with patch("scanner.worker._request_json", return_value=(503, {"accepted": False, "code": "daily_unconfirmed"})):
            with self.assertRaises(WorkerError) as cm:
                post_result("https://invalid.example", "dummy", "opaque", {"verdict": "clean"})
            self.assertEqual(cm.exception.code, "DAILY_UNCONFIRMED")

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
                self.assert_result(verdict, 200, response, False)

    def test_http_and_acceptance_failures_never_succeed(self):
        for status, accepted in ((200, False), (200, 1), (409, True), (422, True), (503, True)):
            with self.subTest(status=status, accepted=accepted):
                self.assert_result("clean", status, {"accepted": accepted, "status": "published"}, False)

    def test_clean_requires_final_http_200(self):
        self.assert_result("clean", 202, {"accepted": True, "status": "published", "sha256": self.sha, "sizeBytes": self.size}, False)

    def test_clean_requires_matching_file_integrity(self):
        for fields in ({}, {"sha256": "b" * 64, "sizeBytes": self.size},
                       {"sha256": self.sha, "sizeBytes": self.size + 1},
                       {"sha256": self.sha, "sizeBytes": float(self.size)},
                       {"sha256": self.sha, "sizeBytes": True}):
            with self.subTest(fields=fields):
                self.assert_result("clean", 200, {"accepted": True, "status": "published", **fields,
                                   "signatureVersion": "28215", "signatureIssuedAt": 1797575298}, False)
