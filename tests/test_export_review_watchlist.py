import csv
import json
import tempfile
import unittest
from pathlib import Path

from scripts.agentic_ai.sync_iocs import FIELDS, ROOT
from scripts.agentic_ai.export_review_watchlist import build
from scripts.agentic_ai.publish_candidate_catalog import candidate_rows, EXACT_TYPES
from scripts.agentic_ai.operational_sync import read_previous

SNAP = ROOT / "data/agentic-ai/pending_review.csv"
MASTER = ROOT / "data/agentic-ai/approved_iocs.csv"


def row(**changes):
    r = dict.fromkeys(FIELDS, "")
    r.update(indicator="1.1.1.1", indicator_type="ipv4", framework="artex",
             classification="ioc_candidate", match_type="exact",
             status="pending_review", recommended_action="review_only",
             reported="2026-10-01")
    r.update(changes)
    return r


def write(path, rows):
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


class ReviewWatchlistExportTests(unittest.TestCase):
    def test_pinned_candidate_snapshot_is_not_approved(self):
        before = MASTER.read_bytes()
        source_before = SNAP.read_bytes()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            report = build(SNAP, p / "export")
            catalog = candidate_rows(SNAP)
            eligible = {(r["indicator_type"], r["indicator"]) for r in catalog if r["indicator_type"] in EXACT_TYPES}
            ip_eligible = {k for k in eligible if k[0] in ("ipv4", "ipv6")}
            self.assertEqual(report["source_rows"], len(read_previous(SNAP)))
            self.assertEqual(report["exact_match_candidate_count"], len(eligible))
            self.assertEqual(report["ip_candidate_count"], len(ip_eligible))
            self.assertEqual(report["watchlist_search_key_column"], "Indicator")
            self.assertEqual(report["analyst_approved"], 0)
            self.assertEqual(report["promoted"], 0)
            self.assertFalse(report["azure_deployed"])
            with (p / "export/sentinel_review_iocs.csv").open(newline="",encoding="utf-8") as f:
                items = list(csv.DictReader(f))
            self.assertEqual(len(items), len(eligible))
            self.assertEqual(len({(r["IndicatorType"], r["Indicator"]) for r in items}), len(eligible))
            self.assertTrue(all(r["VerificationStatus"] == "unverified_pending_review"
                                and r["Maliciousness"] == "unknown"
                                and r["RecommendedAction"] == "review_only" for r in items))
            with (p / "export/sentinel_review_ips.csv").open(newline="",encoding="utf-8") as f:
                ip_items = list(csv.DictReader(f))
            self.assertEqual(len(ip_items), len(ip_eligible))
            self.assertTrue(all(r["IndicatorType"] in ("ipv4","ipv6") for r in ip_items))
            self.assertEqual(MASTER.read_bytes(), before)
            self.assertEqual(SNAP.read_bytes(), source_before)
            with self.assertRaises(FileExistsError):
                build(SNAP, p / "export")

    def test_malformed_or_promoted_input_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            for change in (
                {"recommended_action":"block"},
                {"malicious_confidence":"99"},
                {"match_type":"substring"},
                {"framework":"=HYPERLINK(\"https://evil.invalid\")"},
                {"indicator":"1.1.1.1\nunwanted"},
            ):
                write(p / "data.csv", [row(**change)])
                with self.assertRaises(ValueError):
                    build(p / "data.csv", p / "export")
                self.assertFalse((p / "export").exists())

    def test_duplicates_are_merged_with_provenance(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            write(p / "data.csv", [
                row(framework="artex",reported="2026-10-01"),
                row(framework="pentagi",reported="2026-11-01")])
            report=build(p / "data.csv",p / "export")
            self.assertEqual(report["exact_match_candidate_count"],1)
            with (p / "export/sentinel_review_ips.csv").open(newline="",encoding="utf-8") as f:
                entries=list(csv.DictReader(f))
            self.assertEqual(entries[0]["Framework"],"artex;pentagi")
            self.assertEqual(entries[0]["ReportedDate"],"2026-11-01")
