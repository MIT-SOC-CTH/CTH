import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from scripts.agentic_ai.enrichment.public_feed_review import _blob_id, run, parse_ips, feed_freshness

NOW = datetime(2026, 12, 22, 5, 32, tzinfo=timezone.utc)
CURRENT = 'Tue, 22 Dec 2026 05:12:02 GMT'
STALE = 'Sun, 13 Dec 2026 23:04:45 GMT'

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
                b"8.8.8.8\n1.1.1.1\n", CURRENT)

    def test_cross_reference_exact_public_ips_without_promoting(self):
        result = run(self.root, self.out, self.transport, clock=lambda: NOW)
        self.assertEqual(self.calls, ["sans_dshield", "blocklist_de"])
        self.assertTrue(result["passed"])
        self.assertEqual(result["distinct_public_ips_reviewed"], 2)
        self.assertEqual(result["matched_distinct_ips"], 2)
        self.assertEqual(result["matches"][1]["provider_listings"], ["sans_dshield", "blocklist_de"])
        self.assertEqual(result["matches"][1]["verified_independent_groups"], 0)
        self.assertEqual(result["current_ti_matched_ips"], 2)
        self.assertTrue(result["all_feeds_current"])
        self.assertFalse(result["matches"][1]["analyst_review_required_for_cross_reference"])
        self.assertEqual(result["matches"][1]["disposition"], "ti_matched")
        self.assertFalse(result["matches"][1]["approved_for_blocking"])
        self.assertEqual(result["promoted"], 0)
        self.assertEqual((self.root / "agentic_ai_iocs.csv").read_bytes(), self.data)

    def test_user_agent_even_ip_shaped_is_not_cross_referenced(self):
        data = self.data + b"9.9.9.9,user_agent,pending_review\n"
        (self.root / "agentic_ai_iocs.csv").write_bytes(data)
        self.status.update(catalog_git_blob_sha1=_blob_id(data), catalog_record_count=5)
        (self.root / "catalog_status.json").write_text(json.dumps(self.status))
        report = run(self.root, self.out, self.transport, clock=lambda: NOW)
        self.assertEqual(report["catalog_rows"], 5)
        self.assertEqual(report["distinct_public_ips_reviewed"], 2)
        self.assertNotIn("9.9.9.9", {item["indicator"] for item in report["matches"]})

    def test_failed_feed_does_not_imply_no_hits(self):
        def one_fails(name):
            return (b"<html>failure</html>", None) if name == "sans_dshield" else self.transport(name)
        result = run(self.root, self.out, one_fails, clock=lambda: NOW)
        self.assertFalse(result["passed"])
        self.assertNotIn("match_count", result["sources"]["sans_dshield"])
        self.assertEqual(result["sources"]["blocklist_de"]["match_count"], 2)

    def test_catalog_integrity_rejects_tampering_before_network(self):
        (self.root / "agentic_ai_iocs.csv").write_bytes(self.data + b"\n")
        with self.assertRaises(ValueError):
            run(self.root, self.out, self.transport)
        self.assertFalse(self.calls)

    def test_stale_or_undated_matches_not_corroborated(self):
        def transport(name):
            return (b"8.8.8.8\n9.9.9.9\n", STALE if name == "sans_dshield" else None)
        result = run(self.root, self.out, transport, clock=lambda: NOW)
        self.assertTrue(result["passed"])
        self.assertFalse(result["all_feeds_current"])
        self.assertEqual(result["current_ti_matched_ips"], 0)
        self.assertEqual(result["historical_or_undated_matched_ips"], 1)
        self.assertEqual(result["matches"][0]["disposition"], "historical_or_undated_listing")
        self.assertIsNone(result["matches"][0]["analyst_review_required_for_cross_reference"])

    def test_stale_source_cannot_inflate_a_fresh_listing(self):
        def transport(name):
            return (b"8.8.8.8\n", STALE if name == "sans_dshield" else CURRENT)
        result = run(self.root, self.out, transport, clock=lambda: NOW)
        match = result["matches"][0]
        self.assertEqual(match["current_provider_listings"], ["blocklist_de"])
        self.assertEqual(match["provider_file_fresh_until"], {"blocklist_de": "2026-12-22T07:12:02+00:00"})
        self.assertTrue(result["sources"]["sans_dshield"]["file_fresh_until"].startswith("2026-12-14"))
        self.assertFalse(match["analyst_review_required_for_cross_reference"])
        self.assertEqual(match["maliciousness"], "provider_reported_activity")
        self.assertEqual(match["verified_independent_groups"], 0)

    def test_unusable_timestamp_is_unknown(self):
        for value in (None, "invalid", "Wed, 23 Dec 2026 05:12:02 GMT"):
            self.assertEqual(feed_freshness(value, NOW, 2), "unknown")

    def test_feed_parser_rejects_cidr_and_empty_data(self):
        for body in (b"", b"8.8.8.0/24", b"<html>", b"127.0.0.1"):
            with self.subTest(body=body), self.assertRaises(ValueError):
                parse_ips(body)
