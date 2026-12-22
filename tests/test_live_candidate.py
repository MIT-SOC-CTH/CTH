import csv
import json
import tempfile
import unittest
from pathlib import Path

from scripts.agentic_ai.enrichment.live_candidate import CONFIG, SOURCE, run

DIGEST = "a" * 64


class LiveCandidateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "result"
        self.calls = []
        (self.root / SOURCE).parent.mkdir(parents=True)
        with (self.root / SOURCE).open("w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerows([
                ["indicator", "indicator_type", "status"],
                [DIGEST, "sha256", "pending_review"],
                ["b" * 64, "sha256", "approved"],
            ])
        (self.root / CONFIG).parent.mkdir()
        (self.root / CONFIG).write_text(json.dumps({
            "network_enabled": False, "auto_promote": False,
            "providers": {"circl_hashlookup": {
                "enabled": False, "license_status": "eligible", "data_license": "CC-BY",
                "attribution": "CIRCL Hashlookup", "reviewed_at": "2026-12-20",
            }},
        }))

    def lookup(self, result_status, result_body=b""):
        def transport(kind, value):
            self.calls.append((kind, value))
            return result_status, result_body
        return transport

    def test_one_known_file_request_never_becomes_a_verdict(self):
        resp = json.dumps({"SHA-256": DIGEST.upper(), "FileName": "private"}).encode()
        report = run(self.root, self.out, DIGEST.upper(), True, self.lookup(200, resp))
        self.assertEqual(self.calls, [("sha256", DIGEST)])
        self.assertTrue(report["passed"])
        self.assertTrue(report["protected_files_unchanged"])
        self.assertTrue(report["exact_match"])
        self.assertFalse(report["auto_block"])
        self.assertEqual(report["promoted"], 0)
        self.assertEqual(report["independent_verified_groups"], 0)
        self.assertEqual(report["maliciousness"], "not_assessed")
        self.assertEqual(report["framework_attribution"], "not_assessed")
        artifact = (self.out / "report.json").read_text()
        self.assertNotIn(DIGEST, artifact)
        self.assertNotIn("FileName", artifact)

    def test_not_found_is_a_successful_look_up_not_a_verdict(self):
        report = run(self.root, self.out, DIGEST, True, self.lookup(404))
        self.assertTrue(report["passed"])
        self.assertEqual(report["result"], "not_found")
        self.assertEqual(report["maliciousness"], "not_assessed")
        self.assertFalse(report["exact_match"])

    def test_unconfirmed_or_ineligible_hash_never_leaves_repository(self):
        for value, confirmed, error in [
            (DIGEST, False, PermissionError),
            (DIGEST, "true", PermissionError),
            ("b" * 64, True, ValueError),
            ("https://example.invalid", True, ValueError),
        ]:
            with self.subTest(confirmed=confirmed, error=error):
                with self.assertRaises(error):
                    run(self.root, self.out, value, confirmed, self.lookup(404))
        self.assertEqual(self.calls, [])
        self.assertFalse(self.out.exists())

    def test_throttled_request_is_not_retried(self):
        report = run(self.root, self.out, DIGEST, True, self.lookup(429))
        self.assertFalse(report["passed"])
        self.assertEqual(report["result"], "rate_limited")
        self.assertEqual(len(self.calls), 1)

    def test_returned_digest_must_match_exactly(self):
        report = run(self.root, self.out, DIGEST, True,
                     self.lookup(200, json.dumps({"SHA-256": "b" * 64}).encode()))
        self.assertEqual(report["result"], "invalid_response")
        self.assertFalse(report["passed"])
