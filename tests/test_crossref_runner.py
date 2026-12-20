import csv
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from scripts.agentic_ai.sync_iocs import FIELDS
from scripts.agentic_ai.intelligence_models import Candidate
from scripts.agentic_ai.enrichment.crossref_runner import run

class RunnerTests(unittest.TestCase):
    def test_review_only(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            c=Candidate("domain","example.invalid","test")
            row=dict.fromkeys(FIELDS,"")
            row.update(indicator=c.indicator,indicator_type=c.indicator_type,framework=c.framework,status="pending_review")
            with (p/"input.csv").open("w",newline="") as f:
                w=csv.DictWriter(f,fieldnames=FIELDS)
                w.writeheader()
                w.writerow(row)
            claim=dict(indicator_id=c.indicator_id,indicator=c.indicator,framework=c.framework,source_url="https://example.invalid/report",result="association",origin_reference="synthetic",excerpt_reference="section",retrieved_at="2026-12-19T00:00:00+00:00",observed_at="2026-12-19T00:00:00+00:00",expires_at="2026-12-21T00:00:00+00:00")
            (p/"claims.jsonl").write_text(json.dumps(claim)+"\n")
            before=(p/"input.csv").read_bytes()
            r=run(p/"input.csv",p/"claims.jsonl",p/"out",datetime(2026,12,20,tzinfo=timezone.utc))
            self.assertEqual(r["with_pending_evidence"],1)
            self.assertEqual(r["independently_validated"],0)
            self.assertEqual(r["live_requests"],0)
            self.assertEqual(r["promoted"],0)
            self.assertEqual((p/"input.csv").read_bytes(),before)
            with self.assertRaises(FileExistsError):
                run(p/"input.csv",p/"claims.jsonl",p/"out",datetime(2026,12,20,tzinfo=timezone.utc))
