import json
import tempfile
import unittest
from pathlib import Path
from scripts.agentic_ai.enrichment.public_feed_review import _blob_id, run, parse_ips

class PublicFeedsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "report"
        self.data = b"indicator,indicator_type,status\n8.8.8.8,ipv4,pending_review\n1.1.1.1,ipv4,pending_review\n8.8.8.8,ipv4,pending_review\nexample.invalid,domain,pending_review\n"
        (self.root / "agentic_ai_iocs.csv").write_bytes(self.data)
        self.status = {"catalog_git_blob_sha1": _blob_id(self.data), "catalog_record_count": 4,
                       "auto_promote": False, "status": "unverified_pending_review"}
        (self.root / "catalog_status.json").write_text(json.dumps(self.status))
        self.calls = []

    def transport(self, name):
        self.calls.append(name)
        return (b"8.8.8.8\n9.9.9.9\n" if name == "sans_dshield" else
                b"8.8.8.8\n1.1.1.1\n", None)

    def test_cross_reference_exact_public_ips_without_promoting(self):
        result = run(self.root, self.out, self.transport)
        self.assertEqual(self.calls, ["sans_dshield", "blocklist_de"])
        self.assertTrue(result["passed"])
        self.assertEqual(result["distinct_public_ips_reviewed"], 2)
        self.assertEqual(result["matched_distinct_ips"], 2)
        self.assertEqual(result["matches"][1]["provider_listings"], ["sans_dshield", "blocklist_de"])
        self.assertEqual(result["matches"][1]["verified_independent_groups"], 0)
        self.assertEqual(result["promoted"], 0)
        self.assertEqual((self.root / "agentic_ai_iocs.csv").read_bytes(), self.data)

    def test_failed_feed_does_not_imply_no_hits(self):
        def one_fails(name):
            return (b"<html>failure</html>", None) if name == "sans_dshield" else self.transport(name)
        result = run(self.root, self.out, one_fails)
        self.assertFalse(result["passed"])
        self.assertNotIn("match_count", result["sources"]["sans_dshield"])
        self.assertEqual(result["sources"]["blocklist_de"]["match_count"], 2)

    def test_catalog_integrity_rejects_tampering_before_network(self):
        (self.root / "agentic_ai_iocs.csv").write_bytes(self.data + b"\n")
        with self.assertRaises(ValueError):
            run(self.root, self.out, self.transport)
        self.assertFalse(self.calls)

    def test_feed_parser_rejects_cidr_and_empty_data(self):
        for body in (b"", b"8.8.8.0/24", b"<html>", b"127.0.0.1"):
            with self.subTest(body=body), self.assertRaises(ValueError):
                parse_ips(body)
