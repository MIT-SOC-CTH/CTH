"""Pinned source regression: exact IOC catalog is NOT the approved IOC registry."""
import csv
import tempfile
import unittest
from pathlib import Path

from scripts.agentic_ai.sync_iocs import ROOT, FIELDS
from scripts.agentic_ai.publish_candidate_catalog import candidate_rows, encode_catalog, generate

SOURCE = ROOT / "data/agentic-ai/pending_review.csv"
CATALOG = ROOT / "data/agentic-ai/agentic_ai_iocs.csv"
APPROVED = ROOT / "data/agentic-ai/approved_iocs.csv"


class CandidateCatalogTests(unittest.TestCase):
    def test_committed_catalog_matches_pinned_source_exactly(self):
        before = APPROVED.read_bytes()
        rows = candidate_rows(SOURCE)
        self.assertGreater(len(rows), 0)
        self.assertLessEqual(len(rows), sum(1 for _ in csv.DictReader(SOURCE.open(encoding="utf-8", newline=""))))
        self.assertEqual(CATALOG.read_text(encoding="utf-8"), encode_catalog(rows))
        self.assertTrue(all(r["status"] == "pending_review"
                            and r["recommended_action"] == "review_only"
                            and not r["malicious_confidence"]
                            and not r["framework_confidence"] for r in rows))
        self.assertEqual(APPROVED.read_bytes(), before)
        # The independently maintained registry may contain operator entries.
        # Catalog generation must not use, promote, or edit them.

    def test_replay_does_not_modify_existing_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "catalog.csv"
            report = generate(SOURCE, output)
            self.assertEqual(report["catalog_records"], len(candidate_rows(SOURCE)))
            self.assertEqual(output.read_bytes(), CATALOG.read_bytes())
            with self.assertRaises(FileExistsError):
                generate(SOURCE, output)

    def test_maliciousness_assertion_fails_before_output(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            with SOURCE.open(encoding="utf-8", newline="") as handle:
                reader = csv.DictReader(handle)
                first = next(r for r in reader if r["indicator_type"] == "ipv4")
            first["malicious_confidence"] = "100"
            input_path = base / "source.csv"
            with input_path.open("w", encoding="utf-8", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=FIELDS)
                writer.writeheader()
                writer.writerow(first)
            with self.assertRaises(ValueError):
                generate(input_path, base / "output.csv")
            self.assertFalse((base / "output.csv").exists())
