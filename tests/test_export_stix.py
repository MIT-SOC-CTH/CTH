"""Synthetic STIX export tests; fixtures do not represent actual maliciousness."""
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
import csv
import json
from pathlib import Path
import tempfile
import unittest

from scripts.agentic_ai.catalog_integrity import generate as manifest
from scripts.agentic_ai.publish_candidate_catalog import generate as catalog
from scripts.agentic_ai.sync_iocs import FIELDS
from scripts.agentic_ai.export_stix import generate, iso, observable, pattern


NOW = datetime(2026, 12, 22, 12, tzinfo=timezone.utc)
VALUES = [("ipv4", "8.8.8.8"), ("ipv6", "2606:4700:4700::1111"),
          ("domain", "example.com"), ("url", "https://example.com/o'hara"),
          ("md5", "a" * 32), ("sha1", "b" * 40), ("sha256", "c" * 64),
          ("url", "https://example.com/?token=synthetic"),
          ("domain", "secret.internal"), ("ipv4", "10.1.2.3")]


class ExportSTIXTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "catalog"
        self.root.mkdir()
        source = self.root / "pending_review.csv"
        with source.open("w", newline="", encoding="utf-8") as out:
            w = csv.DictWriter(out, fieldnames=FIELDS)
            w.writeheader()
            for kind, value in VALUES:
                row = dict.fromkeys(FIELDS, "")
                row.update(indicator_type=kind, indicator=value, framework="test",
                           classification="ioc_candidate", match_type="exact",
                           reported="2026-12-20", status="pending_review",
                           recommended_action="review_only", source_url="https://example.com/test")
                w.writerow(row)
        catalog(source, self.root / "agentic_ai_iocs.csv")
        self.status = manifest(source, self.root / "agentic_ai_iocs.csv",
                               self.root / "catalog_status.json")
        self.keyless = Path(self.temp.name) / "keyless.json"
        self.vt = Path(self.temp.name) / "vt.json"
        self.output = Path(self.temp.name) / "export"
        self.approved = self.root / "approved_iocs.csv"
        self.approved.write_text("test-only registry unchanged\n")

    def base_report(self):
        return {"schema_version": 1, "catalog_git_blob_sha1": self.status["catalog_git_blob_sha1"],
                "catalog_rows": self.status["catalog_record_count"], "promoted": 0,
                "completed_at": iso(NOW - timedelta(minutes=10))}

    def keyless_report(self):
        modified = NOW - timedelta(hours=1)
        expiry = modified + timedelta(hours=2)
        source = {"status": "success", "freshness": "current",
                  "last_modified": format_datetime(modified), "file_fresh_until": iso(expiry), "response_sha256": "d"*64}
        row = {"indicator": "8.8.8.8", "approved_for_blocking": False, "match_scope": "exact_ip",
               "disposition": "ti_matched", "provider_listings": ["blocklist_de"],
               "current_provider_listings": ["blocklist_de"],
               "provider_file_fresh_until": {"blocklist_de": iso(expiry)}}
        return dict(self.base_report(), sources={"blocklist_de": source}, matches=[row])

    def vt_report(self):
        rows = {}
        for kind, value in VALUES[:7]:
            if kind == "sha1":
                continue
            rows[kind + "|" + value] = {
                "indicator_type": kind, "indicator": value, "approved_for_blocking": False,
                "promoted": 0, "current_ti_match": True, "effective_status": "ti_matched",
                "result": "ti_matched", "exact_match": True, "http_status": 200,
                "engine_counts": {"malicious": 3}, "analysis_freshness": "current",
                "last_attempt_at": iso(NOW - timedelta(hours=1)),
                "analysis_valid_until": iso(NOW + timedelta(hours=1))}
        return dict(self.base_report(), provider="virustotal", records=rows)

    def save(self, path, report):
        path.write_text(json.dumps(report))

    def run_export(self, **kwargs):
        return generate(self.root, self.output, now=NOW, **kwargs)

    def objects(self, name):
        return json.loads((self.output / name).read_text()).get("objects", [])

    def test_eligible_observables_no_indicators_or_blocking(self):
        m = self.run_export()
        self.assertEqual(m["eligible_observables"], 7)
        self.assertEqual(m["excluded_candidates"], 2)  # private IP not in catalog
        self.assertEqual(m["approved_for_blocking"], 0)
        self.assertEqual(len(self.objects("candidate-observables.stix.json")), 7)
        self.assertTrue(all(x["type"] != "indicator" for x in self.objects("candidate-observables.stix.json")))
        self.assertEqual(self.objects("keyless-detection-only.stix.json"), [])
        self.assertFalse((self.output / "vt-personal-detection-only.stix.json").exists())
        self.assertEqual(self.approved.read_text(), "test-only registry unchanged\n")

    def test_separate_manual_and_approved_entries_not_exported(self):
        manual_value = "f" * 64
        manual_dir = self.root.parent / "manual-iocs"
        manual_dir.mkdir()
        manual = manual_dir / "manual_iocs.csv"
        manual.write_text(f"indicator,indicator_type\n{manual_value},sha256\n")
        self.approved.write_text(f"indicator,indicator_type\n{manual_value},sha256\n")
        before = (manual.read_bytes(), self.approved.read_bytes())
        result = self.run_export()
        self.assertEqual(result["eligible_observables"], 7)
        for output in self.output.glob("*.json"):
            self.assertNotIn(manual_value, output.read_text())
        self.assertEqual((manual.read_bytes(), self.approved.read_bytes()), before)

    def test_combined_catalog_user_agent_is_not_a_stix_indicator(self):
        source = self.root / "pending_review.csv"
        ua = dict.fromkeys(FIELDS, "")
        ua.update(indicator_type="user_agent", indicator="SyntheticAgent/1.0", framework="test",
                  classification="http_fingerprint", match_type="review_required",
                  reported="2026-12-20", status="pending_review", recommended_action="review_only")
        with source.open("a", newline="", encoding="utf-8") as f:
            csv.DictWriter(f, fieldnames=FIELDS).writerow(ua)
        (self.root / "agentic_ai_iocs.csv").unlink()
        (self.root / "catalog_status.json").unlink()
        catalog(source, self.root / "agentic_ai_iocs.csv")
        manifest(source, self.root / "agentic_ai_iocs.csv", self.root / "catalog_status.json")
        result = self.run_export()
        self.assertEqual(result["eligible_observables"], 7)
        for output in self.output.glob("*.stix.json"):
            self.assertNotIn("SyntheticAgent/1.0", output.read_text())

    def test_stable_observable_id_and_pattern_escape(self):
        self.assertEqual(observable("ipv4", "8.8.8.8"), observable("ipv4", "8.8.8.8"))
        self.assertEqual(pattern("sha256", "c"*64), "[file:hashes.'SHA-256' = '"+"c"*64+"']")
        self.assertIn("\\'", pattern("url", "https://example.com/o'hara"))
        self.assertIn("\\\\", pattern("url", "https://example.com/a\\b"))

    def test_positive_keyless_and_personal_vt_separate(self):
        self.save(self.keyless, self.keyless_report())
        self.save(self.vt, self.vt_report())
        m = self.run_export(keyless=self.keyless, vt=self.vt, personal=True)
        self.assertEqual(m["keyless_detection_indicators"], 1)
        self.assertEqual(m["vt_personal_detection_indicators"], 6)
        keyless = self.objects("keyless-detection-only.stix.json")
        vt = self.objects("vt-personal-detection-only.stix.json")
        self.assertEqual(keyless[0]["valid_until"], iso(NOW + timedelta(hours=1)))
        self.assertTrue(all("virustotal-personal" in row["labels"] for row in vt))
        self.assertTrue(all("detection-only" in row["labels"] for row in keyless + vt))

    def test_vt_is_opt_in(self):
        self.save(self.vt, self.vt_report())
        with self.assertRaises(PermissionError):
            self.run_export(vt=self.vt)
        self.assertFalse(self.output.exists())

    def test_stale_keyless_and_vt_evidence_excluded(self):
        self.save(self.keyless, self.keyless_report())
        self.save(self.vt, self.vt_report())
        m = generate(self.root, self.output, self.keyless, self.vt, True, NOW + timedelta(hours=2))
        self.assertEqual(m["keyless_detection_indicators"], 0)
        self.assertEqual(m["vt_personal_detection_indicators"], 0)

    def test_negative_and_non_exact_evidence(self):
        report = self.vt_report()
        for row in report["records"].values():
            row.update(result="report_found", effective_status="report_found", current_ti_match=False)
        self.save(self.vt, report)
        self.assertEqual(self.run_export(vt=self.vt, personal=True)["vt_personal_detection_indicators"], 0)

    def test_wrong_catalog_fails_before_output(self):
        report = self.keyless_report()
        report["catalog_git_blob_sha1"] = "0"*40
        self.save(self.keyless, report)
        with self.assertRaises(ValueError):
            self.run_export(keyless=self.keyless)
        self.assertFalse(self.output.exists())

    def test_inconsistent_positive_fails_before_output(self):
        report = self.vt_report()
        report["records"]["ipv4|8.8.8.8"]["exact_match"] = False
        self.save(self.vt, report)
        with self.assertRaises(ValueError):
            self.run_export(vt=self.vt, personal=True)
        self.assertFalse(self.output.exists())

    def test_tampered_catalog_fails_before_output(self):
        with (self.root / "agentic_ai_iocs.csv").open("a") as stream:
            stream.write("tampered")
        with self.assertRaises(ValueError):
            self.run_export()
        self.assertFalse(self.output.exists())

    def test_freshness_mismatch_fails(self):
        report = self.keyless_report()
        report["matches"][0]["provider_file_fresh_until"]["blocklist_de"] = iso(NOW + timedelta(days=90))
        self.save(self.keyless, report)
        with self.assertRaises(ValueError):
            self.run_export(keyless=self.keyless)


if __name__ == "__main__":
    unittest.main()
