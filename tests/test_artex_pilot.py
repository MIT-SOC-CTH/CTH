"""Offline end-to-end test using the actual, pinned ARTEX review snapshot."""
import csv
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from scripts.agentic_ai.sync_iocs import ROOT
from scripts.agentic_ai.enrichment.artex_pilot import run

AS_OF = datetime(2026, 12, 20, tzinfo=timezone.utc)
SOURCE = ROOT / "data/agentic-ai/pending_review.csv"
CLAIMS = ROOT / "data/agentic-ai/artex_report_claims.json"


class ArtexPilotTests(unittest.TestCase):
    def test_pinned_artifact_end_to_end(self):
        before = SOURCE.read_bytes()
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            report = run(SOURCE, base / "pilot", AS_OF)
            self.assertEqual(report["candidates"], 384)
            self.assertEqual(report["curated_report_references"], 14)
            self.assertEqual(report["referenced_candidates"], 5)
            self.assertEqual(report["historical_report_references"], 14)
            self.assertEqual(report["rdap_context_records"], 0)
            self.assertEqual(report["live_requests"], 0)
            self.assertEqual(report["independently_validated"], 0)
            self.assertEqual(report["promoted"], 0)
            self.assertFalse(report["master_modified"])
            manifest = [json.loads(x) for x in (base / "pilot/manifest.jsonl").read_text().splitlines()]
            evidence = [json.loads(x) for x in (base / "pilot/vendor_evidence.jsonl").read_text().splitlines()]
            self.assertEqual(len(manifest), 384)
            self.assertEqual(len(evidence), 14)
            self.assertTrue(all(r["status"] == "pending_review" for r in manifest))
            self.assertTrue(all(r["independent_verified_groups"] == 0 for r in manifest))
            self.assertEqual(report["historical_candidates_with_two_claimed_original_groups"], 2)
            ms99 = next(r for r in manifest if r["indicator"] == "144.172.64.99")
            self.assertEqual(len(ms99["claimed_original_source_groups"]), 4)
            self.assertEqual(report["original_report_ingestion"]["curated_reference_count"], 14)
            self.assertEqual(report["original_report_ingestion"]["secondary_citation_count"], 3)
            self.assertEqual(report["original_report_ingestion"]["candidates_with_two_or_more_original_historical_sources"], 2)
            original = [json.loads(x) for x in (base / "pilot/original_source_audit.jsonl").read_text().splitlines()]
            self.assertEqual(len(original), 14)
            self.assertTrue(all(x["freshness"] == "historical" for x in original))
            self.assertTrue(all(not r["active_evidence_ids"] for r in manifest))
            self.assertTrue(all(r["freshness"] == "historical" for r in evidence))
            self.assertEqual(sum(r["source_role"] == "secondary_citation_of_microsoft" for r in evidence), 3)
            self.assertEqual(sum(r["source_role"] == "original_telemetry_correlated" for r in evidence), 6)
            # Original IP overlap can never become a direct ARTEX association claim.
            self.assertEqual(sum(r["result"] == "related_indicator" for r in evidence), 6)
            self.assertEqual(sum(r["result"] == "association" for r in evidence), 8)
            pack = [json.loads(x) for x in
                (base / "pilot/analyst_review_queue.jsonl").read_text().splitlines()]
            self.assertEqual(len(pack), 384)
            self.assertTrue(all(not x["approved"] and not x["promotion_eligible"]
                                and not x["deployment_eligible"] for x in pack))
            focus = sorted(x["indicator"] for x in pack if x["triage_priority"] == "retrospective_hunt")
            self.assertEqual(focus, ["144.172.64.128", "144.172.64.99"])
            self.assertEqual(report["analyst_hunt_review"]["historical_correlated_hunt_ips"], 2)
            metadata = json.loads((base / "pilot/historical_hunt_metadata.json").read_text())
            self.assertFalse(metadata["automated_deployment"])
            for filename in ("sentinel_correlated_historical_ips.kql",
                             "defender_correlated_historical_ips.kql"):
                kql = (base / "pilot" / filename).read_text()
                self.assertIn("HUNT ONLY", kql)
                self.assertIn("144.172.64.128", kql)
                self.assertIn("144.172.64.99", kql)
                self.assertNotIn("104.194.150.21", kql)
            with (base / "pilot/sentinel_review.csv").open(newline="") as f:
                review = list(csv.DictReader(f))
            self.assertTrue(review)
            self.assertTrue(all(r["status"] == "pending_review" for r in review))
            for fname in ("sentinel_historical_ip.kql", "defender_historical_ip.kql"):
                content = (base / "pilot" / fname).read_text()
                self.assertIn("HUNT ONLY", content)
                self.assertIn("144.172.64.99", content)
            self.assertEqual(SOURCE.read_bytes(), before)
            with self.assertRaises(FileExistsError):
                run(SOURCE, base / "pilot", AS_OF)

    def test_rdap_fixture_is_context_only(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            fixture = base / "rdap.jsonl"
            fixture.write_text(json.dumps({
                "indicator_type": "ipv4", "indicator": "144.172.64.99",
                "framework": "artex", "response": {
                    "objectClassName": "ip network",
                    "startAddress": "144.172.64.0",
                    "endAddress": "144.172.64.255", "handle": "TEST-NET"
                }}) + "\n")
            report = run(SOURCE, base / "pilot", AS_OF, rdap_path=fixture)
            self.assertEqual(report["rdap_context_records"], 1)
            self.assertEqual(report["independently_validated"], 0)
            rdap = json.loads((base / "pilot/rdap_context.jsonl").read_text().strip())
            self.assertEqual(rdap["maliciousness"], "unknown")
            self.assertEqual(rdap["match_scope"], "containing_range")

    def test_unmatched_report_claim_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            refs = json.loads(CLAIMS.read_text())
            refs["claims"][0]["indicator"] = "203.0.113.99"
            temp_claims = base / "claims.json"
            temp_claims.write_text(json.dumps(refs))
            with self.assertRaisesRegex(ValueError, "not an ARTEX review candidate"):
                run(SOURCE, base / "out", AS_OF, claims_path=temp_claims)
            self.assertFalse((base / "out").exists())

    def test_future_source_claim_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            refs = json.loads(CLAIMS.read_text())
            refs["claims"][0]["report_published"] = "2099-01-01"
            temp_claims = base / "claims.json"
            temp_claims.write_text(json.dumps(refs))
            with self.assertRaisesRegex(ValueError, "publication date mismatch"):
                run(SOURCE, base / "out", AS_OF, claims_path=temp_claims)

    def test_licensed_provider_fixture_remains_historical_and_unapproved(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            # Synthetic claims only; these are not real provider assessments.
            policy = {
                "schema_version": 1, "network_enabled": False,
                "auto_promote": False, "max_records": 10,
                "providers": {"synthetic": {
                    "offline_ingest_enabled": True, "license_status": "eligible",
                    "data_license": "TEST-FIXTURE", "attribution": "synthetic",
                    "allowed_types": ["ipv4"], "allowed_results": ["malicious"],
                    "source_hosts": ["fixtures.example.org"]}}}
            (base / "policy.json").write_text(json.dumps(policy))
            entry = {
                "schema_version": 1, "provider": "synthetic",
                "indicator_type": "ipv4", "indicator": "144.172.64.99",
                "framework": "artex", "result": "malicious",
                "record_id": "synthetic-example", "origin_group": "test-origin",
                "source_url": "https://fixtures.example.org/report",
                "observed_at": "2026-10-14T00:00:00+00:00",
                "retrieved_at": "2026-12-19T00:00:00+00:00",
                "expires_at": "2026-10-20T00:00:00+00:00"}
            (base / "fixture.jsonl").write_text(json.dumps(entry) + "\n")
            report = run(SOURCE, base / "pilot", AS_OF,
                provider_snapshot=base / "fixture.jsonl",
                snapshot_policy=base / "policy.json")
            self.assertEqual(report["offline_provider"]["offline_snapshot_records"], 1)
            self.assertEqual(report["offline_provider"]["live_requests"], 0)
            results = [json.loads(x) for x in
                (base / "pilot/offline_provider_assessments.jsonl").read_text().splitlines()]
            self.assertEqual(len(results), 384)
            target = next(r for r in results if r["indicator_id"] ==
                next(row["indicator_id"] for row in
                    [json.loads(x) for x in (base / "pilot/manifest.jsonl").read_text().splitlines()]
                    if row["indicator"] == "144.172.64.99"))
            self.assertEqual(target["historical_records"], 1)
            self.assertEqual(target["provisional_maliciousness_points"], 0)
            self.assertEqual(target["independent_verified_groups"], 0)
            self.assertFalse(target["promoted"])
