import json
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path

from scripts.agentic_ai.intelligence_models import Candidate
from scripts.agentic_ai.enrichment.offline_provider_snapshots import run_candidates

NOW = datetime(2026, 12, 20, tzinfo=timezone.utc)
C = Candidate("domain", "example.invalid", "artex")


def source():
    return dict(
        offline_ingest_enabled=True, license_status="eligible",
        data_license="TEST-SYNTHETIC", attribution="test evidence only",
        allowed_types=["domain"], allowed_results=[
            "malicious", "association", "known_file", "contradicted", "benign"],
        source_hosts=["intel.example.org"])


def claim(provider, result, record_id, origin, *, path="/report"):
    return dict(schema_version=1, provider=provider,
        indicator_type=C.indicator_type, indicator=C.indicator,
        framework=C.framework, result=result,
        record_id=record_id, origin_group=origin,
        source_url="https://intel.example.org" + path,
        observed_at="2026-12-19T00:00:00+00:00",
        retrieved_at="2026-12-19T12:00:00+00:00",
        expires_at="2026-12-21T00:00:00+00:00")


class OfflineSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.policy = dict(schema_version=1, network_enabled=False,
            auto_promote=False, max_records=50,
            providers={"alpha": source(), "beta": source()})
        self.records = []
        self.snapshot = self.root / "snap.jsonl"
        self.policy_file = self.root / "policy.json"

    def run_case(self):
        self.snapshot.write_text("".join(json.dumps(x) + "\n" for x in self.records))
        self.policy_file.write_text(json.dumps(self.policy))
        return run_candidates([C], self.snapshot, self.policy_file, NOW)

    def test_two_sources_are_provisional_not_verified(self):
        self.records = [
            claim("alpha", "malicious", "m1", "original-team-a"),
            claim("alpha", "association", "f1", "original-team-a"),
            claim("beta", "malicious", "m2", "original-team-b", path="/second-report"),
            claim("beta", "association", "f2", "original-team-b", path="/second-report"),
        ]
        rows, report = self.run_case()
        self.assertEqual(rows[0]["provisional_maliciousness_points"], 100)
        self.assertEqual(rows[0]["provisional_framework_points"], 100)
        self.assertEqual(rows[0]["claimed_maliciousness_origin_groups"], 2)
        self.assertEqual(rows[0]["independent_verified_groups"], 0)
        self.assertFalse(rows[0]["promoted"])
        self.assertFalse(rows[0]["auto_block"])
        self.assertEqual(rows[0]["approval_status"], "pending")
        self.assertEqual(report["live_requests"], 0)
        self.assertEqual(report["verified_independent_groups"], 0)

    def test_shared_original_source_not_double_counted(self):
        self.records = [
            claim("alpha", "malicious", "m1", "same-report"),
            claim("beta", "malicious", "m2", "same-report")]
        rows, _ = self.run_case()
        self.assertEqual(rows[0]["provisional_maliciousness_points"], 60)
        self.assertEqual(rows[0]["claimed_maliciousness_origin_groups"], 1)

    def test_same_reference_cannot_claim_two_scoring_origins(self):
        for second_result in ("malicious", "association"):
            with self.subTest(second_result=second_result):
                self.records = [
                    claim("alpha", "malicious", "m1", "origin-a", path="/report?a=1"),
                    claim("beta", second_result, "m2", "origin-b", path="/report/#evidence"),
                ]
                with self.assertRaisesRegex(ValueError, "conflicting origin groups"):
                    self.run_case()

    def test_known_file_is_not_malicious(self):
        self.records = [claim("alpha", "known_file", "k", "origin-one")]
        rows, _ = self.run_case()
        self.assertEqual(rows[0]["context_only_records"], 1)
        self.assertEqual(rows[0]["provisional_maliciousness_points"], 0)

    def test_expired_does_not_score(self):
        item = claim("alpha", "malicious", "m1", "origin-one")
        item["expires_at"] = "2026-12-20T00:00:00+00:00"
        self.records = [item]
        rows, _ = self.run_case()
        self.assertEqual(rows[0]["historical_records"], 1)
        self.assertEqual(rows[0]["provisional_maliciousness_points"], 0)

    def test_conflict_blocks_review_promotion(self):
        self.records = [
            claim("alpha", "malicious", "m1", "origin-one"),
            claim("beta", "benign", "b1", "origin-two")]
        rows, _ = self.run_case()
        self.assertEqual(rows[0]["disposition"], "conflicting_claims_hunt_only")
        self.assertFalse(rows[0]["promoted"])

    def test_disabled_license_or_provider_fails_closed(self):
        self.records = [claim("alpha", "malicious", "m1", "origin-one")]
        for field, value in (("license_status", "pending"),
                             ("offline_ingest_enabled", False)):
            self.policy["providers"]["alpha"][field] = value
            with self.assertRaises(ValueError):
                self.run_case()
            self.policy["providers"]["alpha"] = source()

    def test_wrong_record_domain_and_identity_rejected(self):
        entry = claim("alpha", "malicious", "m1", "origin-one")
        for key, value in (("indicator", "wrong.invalid"),
                           ("source_url", "https://attacker.invalid/report"),
                           ("origin_group", "alpha")):
            wrong = deepcopy(entry)
            wrong[key] = value
            self.records = [wrong]
            with self.assertRaises(ValueError):
                self.run_case()

    def test_chronology_and_excess_ttl_rejected(self):
        entry = claim("alpha", "malicious", "m1", "origin-one")
        for expiry in ("2027-01-30T00:00:00+00:00",
                       "2026-12-19T00:00:00+00:00"):
            wrong = deepcopy(entry)
            wrong["expires_at"] = expiry
            self.records = [wrong]
            with self.assertRaises(ValueError):
                self.run_case()

    def test_context_provider_cannot_claim_maliciousness(self):
        self.policy["providers"]["alpha"]["license_status"] = "eligible_context_only"
        self.records = [claim("alpha", "malicious", "m1", "origin-one")]
        with self.assertRaises(ValueError):
            self.run_case()

    def test_duplicate_provider_record_fails_closed(self):
        a = claim("alpha", "malicious", "m1", "origin-one")
        self.records = [a, a]
        with self.assertRaises(ValueError):
            self.run_case()

    def test_online_mode_and_oversized_budget_rejected(self):
        self.records = []
        self.policy["network_enabled"] = True
        with self.assertRaises(ValueError):
            self.run_case()
        self.policy["network_enabled"] = False
        self.policy["max_records"] = 0
        with self.assertRaises(ValueError):
            self.run_case()

    def test_empty_evidence_is_unknown_not_benign(self):
        self.records = []
        rows, report = self.run_case()
        self.assertEqual(rows[0]["provisional_framework_points"], 0)
        self.assertEqual(rows[0]["provisional_maliciousness_points"], 0)
        self.assertEqual(rows[0]["disposition"], "pending_analyst_review")
        self.assertEqual(report["offline_snapshot_records"], 0)
