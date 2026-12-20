import unittest
import json
from datetime import datetime, timezone
from pathlib import Path
from scripts.agentic_ai.intelligence_models import Candidate
from scripts.agentic_ai.validation_assessment import assess

class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.policy = json.loads(Path("config/ioc_validation.json").read_text())
        self.c = Candidate("domain", "example.invalid", "test")
        self.now = datetime(2026,12,20,tzinfo=timezone.utc)
    def claim(self, axis, group, **kw):
        return dict(indicator_id=self.c.indicator_id, review_status="verified", matched_indicator=self.c.indicator, match_scope="exact", axis=axis, independence_group=group, source_url="https://example.invalid/report", reviewer="test", observed_at="2026-12-19T00:00:00+00:00", expires_at="2026-12-21T00:00:00+00:00", verdict="supports", strength="primary") | kw
    def full(self):
        return [self.claim(a,g) for a in ("framework","malicious") for g in ("a","b")]
    def test_unknown(self):
        self.assertIsNone(assess(self.c, [], self.policy,self.now)["scores"]["malicious"])
    def test_eligible_never_promoted(self):
        r=assess(self.c,self.full(),self.policy,self.now)
        self.assertEqual(r["disposition"],"awaiting_analyst_approval")
        self.assertFalse(r["promoted"])
    def test_duplicate_group(self):
        r=assess(self.c,[self.claim("framework","a")]*4,self.policy,self.now)
        self.assertEqual(r["scores"]["framework"],60)
    def test_expired_and_unverified(self):
        r=assess(self.c,[self.claim("framework","a",expires_at="2026-12-19T00:00:00+00:00"),self.claim("malicious","b",review_status="pending")],self.policy,self.now)
        self.assertEqual(r["scores"],{"framework":None,"malicious":None})
    def test_conflict(self):
        r=assess(self.c,self.full()+[self.claim("malicious","c",verdict="contradicted")],self.policy,self.now)
        self.assertEqual(r["disposition"],"conflicting_evidence")
    def test_fingerprint(self):
        c=Candidate("user_agent","test","test")
        self.assertEqual(assess(c,[],self.policy,self.now)["disposition"],"hunt_only")
    def test_network_denied(self):
        with self.assertRaises(ValueError):
            assess(self.c,[],self.policy | {"network_enabled":True},self.now)
