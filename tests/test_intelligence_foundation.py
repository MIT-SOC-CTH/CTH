import unittest
from scripts.agentic_ai.intelligence_models import Candidate, Evidence
from scripts.agentic_ai.intelligence_cache import EvidenceCache
from scripts.agentic_ai.intelligence_engine import migrate, collect
from scripts.agentic_ai.sync_iocs import parse

class MockProvider:
    name = "fixture"
    supported_types = frozenset({"domain"})
    calls = 0
    def lookup(self, candidate):
        self.calls += 1
        return Evidence(candidate.indicator_id, self.name, "not_found", "2026-01-01T00:00:00+00:00")

class TestFoundation(unittest.TestCase):
    def setUp(self):
        self.cache = EvidenceCache(":memory:")
        self.c = Candidate("domain","example.org","fixture")
        self.policy = {"network_enabled":False,"auto_promote":False,"cache_ttl_seconds":60}
    def tearDown(self):
        self.cache.close()
    def test_cache(self):
        e = MockProvider().lookup(self.c)
        self.cache.put(e, 60, now=100)
        self.assertEqual(self.cache.get("fixture",self.c.indicator_id,now=101),e)
        self.assertIsNone(self.cache.get("fixture",self.c.indicator_id,now=160))
    def test_collect(self):
        p = MockProvider()
        self.assertEqual(collect(self.c,[p],self.cache,self.policy)[0].result,"not_found")
        collect(self.c,[p],self.cache,self.policy)
        self.assertEqual(p.calls,1)
    def test_fail_closed(self):
        with self.assertRaises(ValueError):
            collect(self.c,[],self.cache,dict(self.policy,auto_promote=True))
    def test_migration(self):
        raw = b"type,value,confidence,context,actor,source,source_url,reported,review_by,framework\ndomain,example.org,high,test,,fixture,,,,fixture\n"
        row = migrate(parse(raw)[0])
        self.assertEqual(row["indicator_id"],self.c.indicator_id)
        self.assertEqual(row["approval_status"],"pending")
        self.assertEqual(row["malicious_confidence"],"")
    def test_evidence(self):
        with self.assertRaises(ValueError):
            Evidence(self.c.indicator_id,"fixture","benign","2026-01-01")
        with self.assertRaises(ValueError):
            Evidence(self.c.indicator_id,"fixture","benign","2026-01-01T00:00:00+00:00",verification_status="verified")
    def test_failure_not_cached(self):
        e = Evidence(self.c.indicator_id,"fixture","unavailable","2026-01-01T00:00:00+00:00")
        self.cache.put(e,60)
        self.assertIsNone(self.cache.get("fixture",self.c.indicator_id))
