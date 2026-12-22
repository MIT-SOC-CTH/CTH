import unittest
from datetime import datetime, timezone
from dataclasses import replace
from scripts.agentic_ai.intelligence_models import Candidate, Evidence
from scripts.agentic_ai.enrichment.crossref import aggregate

class CrossrefTests(unittest.TestCase):
    def setUp(self):
        self.c=Candidate("domain","example.invalid","test")
        self.now=datetime(2026,12,20,tzinfo=timezone.utc)
        self.e=Evidence(self.c.indicator_id,"mock","malicious","2026-12-19T00:00:00+00:00",expires_at="2026-12-21T00:00:00+00:00",queried_indicator=self.c.indicator,matched_indicator=self.c.indicator,match_scope="exact",independence_group="origin")
    def test_duplicate(self):
        r=aggregate(self.c,[self.e,self.e],self.now)
        self.assertEqual(len(r["evidence_ids"]),1)
    def test_shared_origin(self):
        r=aggregate(self.c,[self.e,replace(self.e,provider="other")],self.now)
        self.assertEqual(r["provider_count"],2)
        self.assertEqual(r["claimed_origin_groups"],["origin"])
        self.assertEqual(r["independent_verified_groups"],0)
    def test_mismatch(self):
        self.assertEqual(aggregate(self.c,[replace(self.e,matched_indicator="other.invalid")],self.now)["rejected"],1)
    def test_expired(self):
        self.assertEqual(aggregate(self.c,[replace(self.e,expires_at="2026-12-19T00:00:00+00:00")],self.now)["rejected"],1)
    def test_known_file_not_malicious(self):
        r=aggregate(self.c,[replace(self.e,result="known_file")],self.now)
        self.assertEqual(r["results"],["known_file"])
        self.assertFalse(r["promoted"])
    def test_no_result(self):
        r=aggregate(self.c,[replace(self.e,result="not_found")],self.now)
        self.assertEqual(r["results"],[])
        self.assertEqual(r["status"],"pending_review")
