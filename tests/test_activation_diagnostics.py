"""Synthetic log observations only: no actual activation records or device I/O."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import activation_diagnostics as diag


class ActivationDiagnosticTests(unittest.TestCase):
    def test_recognizes_codes_and_counts_without_echoing_raw_messages(self):
        report = diag.summarize([
            "mobileactivationd: Error Domain=NSURLErrorDomain Code=-1009 private-account@example.test",
            "mobileactivationd: Error Domain=NSURLErrorDomain Code=-1009 SECRET_TOKEN",
            "lockdownd: Error Domain=NSPOSIXErrorDomain Code=13 ECID=1234567890123456",
            "Setup: HTTP response status: 503 private body=DO_NOT_COPY",
        ])
        self.assertEqual(report["activation_process_mention_lines"], 4)
        self.assertEqual(report["recognized_error_occurrences"], [
            {"domain": "NSPOSIXErrorDomain", "code": 13, "count": 1},
            {"domain": "NSURLErrorDomain", "code": -1009, "count": 2},
        ])
        self.assertEqual(report["explicit_status_mentions"], [{"code": 503, "count": 1}])
        serialized = json.dumps(report)
        for secret in ("private-account@example.test", "SECRET_TOKEN", "1234567890123456", "DO_NOT_COPY"):
            self.assertNotIn(secret, serialized)
        self.assertEqual(report["activation_result"], "unknown")
        self.assertFalse(report["device_contacted"])

    def test_unknown_error_domain_is_counted_but_never_echoed(self):
        result = diag.summarize(["mobileactivationd: Error Domain=Private.SecretIdentifier Code=123"])
        self.assertEqual(result["unrecognized_error_domain_occurrences"], 1)
        self.assertEqual(result["recognized_error_occurrences"], [])
        self.assertNotIn("Private.SecretIdentifier", json.dumps(result))

    def test_filters_unrelated_lines_and_invalid_codes(self):
        report = diag.summarize([
            "unrelated: Error Domain=NSURLErrorDomain Code=-1009 HTTP status: 500",
            "fake-mobileactivationd: Error Domain=NSURLErrorDomain Code=-1009",
            "mobileactivationd: Error Domain=NSURLErrorDomain Code=9999999999",
            "mobileactivationd: Error Domain=NSURLErrorDomain Code=12.3",
            "mobileactivationd: HTTP status=5034 statusCode=99",
        ])
        self.assertEqual(report["activation_process_mention_lines"], 3)
        self.assertEqual(report["out_of_range_error_codes_ignored"], 1)
        self.assertFalse(report["recognized_error_occurrences"])
        self.assertFalse(report["explicit_status_mentions"])

    def test_missing_errors_does_not_imply_success(self):
        report = diag.summarize(["mobileactivationd: starting", "Setup: HTTP status=200"])
        self.assertEqual(report["activation_result"], "unknown")
        self.assertEqual(report["recognized_error_occurrences"], [])
        self.assertEqual(report["explicit_status_mentions"], [{"code": 200, "count": 1}])

    def test_overlong_lines_are_ignored(self):
        report = diag.summarize(["mobileactivationd " + "x" * diag.MAX_LINE_CHARS])
        self.assertEqual(report["skipped_overlong_lines"], 1)
        self.assertEqual(report["activation_process_mention_lines"], 0)

    def test_file_inputs_are_bounded_and_binary_or_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root / "log.txt"
            log.write_text("Setup: HTTP status=503\n", encoding="utf-8")
            self.assertEqual(diag.summarize_file(log)["input_lines"], 1)
            link = root / "link.txt"
            link.symlink_to(log)
            with self.assertRaises(ValueError):
                diag.summarize_file(link)
            with patch.object(diag, "MAX_INPUT_BYTES", 4):
                with self.assertRaises(ValueError):
                    diag.summarize_file(log)
            log.write_bytes(b"\x00\x01")
            with self.assertRaises(ValueError):
                diag.summarize_file(log)

    def test_empty_log_is_inconclusive(self):
        result = diag.summarize([])
        self.assertEqual(result["input_lines"], 0)
        self.assertEqual(result["activation_result"], "unknown")
