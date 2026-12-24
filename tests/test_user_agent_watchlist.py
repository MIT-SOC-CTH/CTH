import csv
import io
import json
import tempfile
import unittest
from pathlib import Path

from scripts.agentic_ai.sync_iocs import ROOT, FIELDS
from scripts.agentic_ai.publish_candidate_catalog import candidate_rows, encode_catalog, generate
from scripts.agentic_ai.catalog_integrity import generate as status, verify
from scripts.agentic_ai.export_user_agent_watchlist import build

SOURCE = ROOT / "data/agentic-ai/pending_review.csv"
CATALOG = ROOT / "data/agentic-ai/agentic_ai_iocs.csv"


def row(kind, value, **changes):
    r = dict.fromkeys(FIELDS, "")
    r.update(indicator_type=kind, indicator=value, framework="fixture",
             reported="2026-12-20", source_url="https://example.invalid/source",
             classification="http_fingerprint" if kind == "user_agent" else "ioc_candidate",
             match_type="review_required" if kind == "user_agent" else "exact",
             status="pending_review", recommended_action="review_only")
    r.update(changes)
    return r


def write(path, rows):
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)


class UserAgentWatchlistTests(unittest.TestCase):
    def test_committed_catalog_has_all_safe_public_fingerprints(self):
        projected = candidate_rows(SOURCE)
        with CATALOG.open(encoding="utf-8", newline="") as f:
            committed = list(csv.DictReader(f))
        self.assertEqual(projected, committed)
        expected = {r["indicator"] for r in projected if r["indicator_type"] == "user_agent"}
        self.assertTrue(expected)
        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "user_agents.csv"
            report = build(SOURCE, output)
            with output.open(encoding="utf-8", newline="") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual({r["UserAgent"] for r in rows}, expected)
            self.assertEqual(len(rows), report["unique_user_agents"])
            self.assertEqual(len(rows), len(expected))
            self.assertTrue(all(r["Maliciousness"] == "unknown" and r["RecommendedAction"] == "review_only" for r in rows))
            self.assertFalse(report["live_enrichment"])
            self.assertEqual(report["promoted"], 0)

    def test_literal_case_provenance_duplicate_and_formula_safety(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            src = p / "source.csv"
            literal = 'SyntheticBrowser/1.0 ("a,b")'
            write(src, [row("ipv4", "8.8.8.8"), row("user_agent", literal),
                        row("user_agent", literal, framework="other", reported="2026-12-21"),
                        row("user_agent", literal.lower()),
                        row("user_agent", "=2+2"),
                        row("user_agent", "@formula"),
                        row("user_agent", "x"*2049),
                        row("user_agent", "not-current", status="invalid"),
                        row("http_header", "not-a-user-agent")])
            catalog = p / "agentic_ai_iocs.csv"
            generate(src, catalog)
            manifest = p / "catalog_status.json"
            report = status(src, catalog, manifest)
            self.assertEqual(report["exact_ioc_count"], 1)
            self.assertEqual(report["user_agent_record_count"], 3)
            self.assertEqual(report["distinct_user_agents"], 2)
            verify(src, catalog, manifest)
            out = p / "watchlist.csv"
            result = build(src, out)
            self.assertEqual(result["unique_user_agents"], 2)
            with out.open(encoding="utf-8", newline="") as f:
                rows = {r["UserAgent"]:r for r in csv.DictReader(f)}
            self.assertEqual(set(rows), {literal, literal.lower()})
            self.assertEqual(rows[literal]["Framework"], "fixture;other")
            self.assertEqual(rows[literal]["ReportedDate"], "2026-12-21")
            self.assertEqual(len(json.loads(rows[literal]["SourceEvidence"])), 2)
            self.assertEqual(rows[literal]["MatchMode"], "literal_case_sensitive")
            with self.assertRaises(FileExistsError):
                build(src, out)
            bad = catalog.read_bytes().replace(b"SyntheticBrowser/1.0", b"tampered", 1)
            catalog.write_bytes(bad)
            # A changed header string must not pass the source-bound gate.
            with self.assertRaises(ValueError):
                verify(src, catalog, manifest)

    def test_reject_unverified_fingerprint_promotion(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            source = p / "source.csv"
            write(source, [row("ipv4", "8.8.8.8"),
                           row("user_agent", "Fixture/1", recommended_action="block")])
            with self.assertRaises(ValueError):
                build(source, p / "result.csv")
            self.assertFalse((p / "result.csv").exists())
