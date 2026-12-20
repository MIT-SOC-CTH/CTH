"""Repository status must be reproducible and valid as upstream indicators change."""
import csv
import tempfile
import unittest
from pathlib import Path

from scripts.agentic_ai.catalog_integrity import generate, make_status, verify
from scripts.agentic_ai.publish_candidate_catalog import generate as generate_catalog
from scripts.agentic_ai.sync_iocs import FIELDS, ROOT

SOURCE = ROOT / "data/agentic-ai/pending_review.csv"
CATALOG = ROOT / "data/agentic-ai/agentic_ai_iocs.csv"
STATUS = ROOT / "data/agentic-ai/catalog_status.json"
APPROVED = ROOT / "data/agentic-ai/approved_iocs.csv"


def write_rows(path, records):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(records)


def sample(value):
    row = dict.fromkeys(FIELDS, "")
    row.update({
        "indicator": value,
        "indicator_type": "ipv4",
        "framework": "synthetic-test",
        "classification": "ioc_candidate",
        "match_type": "exact",
        "reported": "2026-11-01",
        "status": "pending_review",
        "recommended_action": "review_only",
    })
    return row


class CatalogStatusTests(unittest.TestCase):
    def test_committed_status_matches_actual_catalog_and_snapshot(self):
        before = APPROVED.read_bytes()
        data = verify(SOURCE, CATALOG, STATUS)
        self.assertEqual(data["catalog_record_count"], len([
            r for r in csv.DictReader(CATALOG.open(encoding="utf-8", newline=""))
        ]))
        self.assertGreater(data["source_record_count"], data["catalog_record_count"])
        self.assertEqual(data["status"], "unverified_pending_review")
        self.assertEqual(data["maliciousness"], "unknown")
        self.assertEqual(data["approved_count_in_catalog"], 0)
        self.assertFalse(data["auto_promote"])
        self.assertFalse(data["reported_date_is_last_seen"])
        self.assertEqual(APPROVED.read_bytes(), before)

    def test_future_source_growth_rebuilds_status_without_fixed_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            src = d / "source.csv"
            cat = d / "catalog.csv"
            status = d / "status.json"
            write_rows(src, [sample("1.1.1.1")])
            generate_catalog(src, cat)
            generated = generate(src, cat, status)
            self.assertEqual(generated["catalog_record_count"], 1)
            self.assertEqual(generated["public_ip_count"], 1)
            verify(src, cat, status)

            write_rows(src, [sample("1.1.1.1"), sample("8.8.8.8")])
            with self.assertRaisesRegex(ValueError, "catalog does not match"):
                verify(src, cat, status)
            cat.unlink()
            generate_catalog(src, cat)
            with self.assertRaisesRegex(ValueError, "stale or tampered"):
                verify(src, cat, status)
            status.unlink()
            report = generate(src, cat, status)
            self.assertEqual(report["catalog_record_count"], 2)
            self.assertEqual(report["public_ip_count"], 2)
            verify(src, cat, status)

    def test_tampered_status_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "status.json"
            generate(SOURCE, CATALOG, p)
            p.write_text(p.read_text().replace("unverified_pending_review", "approved"))
            with self.assertRaises(ValueError):
                verify(SOURCE, CATALOG, p)

    def test_mismatched_catalog_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = root / "ioc.csv"
            bad.write_bytes(CATALOG.read_bytes().replace(b"pending_review", b"approved", 1))
            with self.assertRaisesRegex(ValueError, "catalog does not match"):
                make_status(SOURCE, bad)
