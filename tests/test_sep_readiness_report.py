import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from xr26_inspector import sep_readiness_report as report


def line(process, message):
    return f"2026-12-22 19:26:43.847 Df {process}[12:ab] {message}"


class ReadinessTests(unittest.TestCase):
    def test_sik_failure_not_network(self):
        result = report.summarize([line("Setup", "Failed to collect SIK. Failed to perform SIK collection: 0xe00002d8 PRIVATE")])
        self.assertTrue(result["sik_not_ready_observed"])
        self.assertFalse(result["network_error_observed"])
        self.assertEqual(result["observation_lines"]["sik_collection_failure"], 1)
        self.assertNotIn("PRIVATE", json.dumps(result))

    def test_network_and_sik_can_coexist(self):
        result = report.summarize([
            line("Setup", "Failed to perform SIK collection: 0xe00002d8"),
            line("Setup", "Error Domain=NSURLErrorDomain Code=-1009"),
        ])
        self.assertTrue(result["network_error_observed"])
        self.assertTrue(result["sik_not_ready_observed"])
        self.assertFalse(result["root_cause_established"])

    def test_registration_is_not_readiness(self):
        result = report.summarize([line("kernel", "(AppleSEPManager) start: registered")])
        self.assertEqual(result["observation_lines"]["sep_registration"], 1)
        self.assertFalse(result["runtime_sep_compatibility_verified"])
        self.assertFalse(result["activation_verified"])

    def test_endpoint_timeout(self):
        result = report.summarize([line("kernel", "(AppleSEPManager) Timed out waiting 15000000000 ns for endpoint PRIVATE")])
        self.assertEqual(result["observation_lines"]["sep_endpoint_timeout"], 1)
        self.assertNotIn("PRIVATE", json.dumps(result))

    def test_wrong_process_does_not_count(self):
        result = report.summarize([line("trustd", "Setup Failed to perform SIK collection: 0xe00002d8")])
        self.assertFalse(result["sik_not_ready_observed"])

    def test_metadata_and_key_store(self):
        result = report.summarize([
            line("securityd", "Unable to find a suitable metadata key"),
            line("kernel", "(AppleSEPKeyStore) Assertion timer fired"),
        ])
        self.assertEqual(result["observation_lines"]["keychain_metadata_failure"], 1)
        self.assertEqual(result["observation_lines"]["keystore_assertion_timer"], 1)

    def test_empty_log_inconclusive(self):
        result = report.summarize([])
        self.assertFalse(result["root_cause_established"])
        self.assertFalse(result["activation_verified"])

    def test_reject_binary_and_oversize(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "log.txt"
            path.write_bytes(b"\x00")
            with self.assertRaises(ValueError):
                report.read_lines(path)
            path.write_bytes(b"text")
            with patch.object(report, "MAX_INPUT_BYTES", 2):
                with self.assertRaises(ValueError):
                    report.read_lines(path)
