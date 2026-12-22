import csv
import json
import tempfile
import unittest
from pathlib import Path
from scripts.agentic_ai.enrichment.review_cli import run
from scripts.agentic_ai.intelligence_engine import V2_FIELDS
from scripts.agentic_ai.intelligence_models import Candidate

class BoundedMockIntegrationTests(unittest.TestCase):
    def exercise(self, candidates):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            source = root / "input.csv"
            with source.open("w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=V2_FIELDS)
                writer.writeheader()
                for candidate in candidates:
                    row = dict.fromkeys(V2_FIELDS, "")
                    row.update(indicator_type=candidate.indicator_type, indicator=candidate.indicator,
                               framework=candidate.framework, indicator_id=candidate.indicator_id,
                               status="pending_review")
                    writer.writerow(row)
            output = root / "output"
            run(source, output)
            return json.loads((output / "report.json").read_text())

    def test_large_input_is_bounded_by_mock_budget(self):
        candidates = [Candidate("sha256", f"{i:064x}", "synthetic") for i in range(101)]
        result = self.exercise(candidates)
        self.assertEqual(result["eligible_unique_candidates"], 101)
        self.assertEqual(result["tested_unique_candidates"], 100)
        self.assertEqual(result["first_pass_requests"], 100)
        self.assertEqual(result["second_pass_requests"], 0)
        self.assertEqual(result["live_requests"], 0)

    def test_no_hashes_does_not_block_collection_regression(self):
        result = self.exercise([Candidate("domain", "example.invalid", "synthetic")])
        self.assertEqual(result["tested_unique_candidates"], 0)
        self.assertEqual(result["first_pass_requests"], 0)
        self.assertEqual(result["promoted"], 0)
