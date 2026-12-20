import unittest
import json
import tempfile
from pathlib import Path
from scripts.agentic_ai.intelligence_models import Candidate
from scripts.agentic_ai.enrichment.circl_hashlookup import CIRCL
from scripts.agentic_ai.enrichment.rate_limiter import RateLimiter, BudgetExhausted
from scripts.agentic_ai.enrichment.evidence_store import export_evidence
from scripts.agentic_ai.enrichment.http_client import lookup_hash

class Limiter:
    def cooldown(self):
        pass
    def acquire(self):
        pass

class TestOSINT(unittest.TestCase):
    def setUp(self):
        self.config=json.loads(Path("config/enrichment_providers.json").read_text())
        self.c=Candidate("md5","a"*32,"artex")
        self.config["network_enabled"]=True
        self.config["providers"]["circl_hashlookup"]["enabled"]=True
    def provider(self,status,raw):
        return CIRCL(self.config,Limiter(),lambda *args:(status,raw))
    def test_exact(self):
        e=self.provider(200,json.dumps({"MD5":"A"*32}).encode()).lookup(self.c)
        self.assertEqual(e.result,"known_file")
        self.assertEqual(e.match_scope,"exact")
        self.assertEqual(e.verification_status,"pending")
    def test_mismatch(self):
        self.assertEqual(self.provider(200,b'{"MD5":"wrong"}').lookup(self.c).result,"invalid_response")
    def test_disabled(self):
        self.config["network_enabled"]=False
        p=CIRCL(self.config,Limiter(),lambda *args:self.fail("network called"))
        self.assertEqual(p.lookup(self.c).result,"license_blocked")
    def test_status(self):
        for status,result in [(404,"not_found"),(429,"rate_limited"),(403,"authentication_failed"),(500,"unavailable")]:
            self.assertEqual(self.provider(status,b"").lookup(self.c).result,result)
    def test_stop(self):
        p=self.provider(429,b"")
        p.lookup(self.c)
        p.transport=lambda *args:self.fail("network called")
        self.assertEqual(p.lookup(self.c).result,"rate_limited")
    def test_invalid_hash(self):
        with self.assertRaises(ValueError):
            lookup_hash("md5","https://example.org")
    def test_budget(self):
        t=[100.0]
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"budget.db"
            r=RateLimiter(path,2,2,lambda:t[0],lambda n:t.__setitem__(0,t[0]+n))
            r.acquire()
            r.acquire()
            self.assertEqual(t[0],102)
            r.close()
            r=RateLimiter(path,2,2,lambda:t[0],lambda n:None)
            with self.assertRaises(BudgetExhausted):
                r.acquire()
            r.close()
    def test_persistent_cooldown(self):
        from scripts.agentic_ai.enrichment.rate_limiter import CooldownActive
        t=[100.0]
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"budget.db"
            r=RateLimiter(path,clock=lambda:t[0])
            r.cooldown(60)
            r.close()
            r=RateLimiter(path,clock=lambda:t[0])
            with self.assertRaises(CooldownActive):
                r.acquire()
            t[0]=160
            r.acquire()
            r.close()
    def test_export(self):
        e=self.provider(200,json.dumps({"MD5":"a"*32}).encode()).lookup(self.c)
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(export_evidence(Path(d)/"out",[e],self.config),1)
            self.config["providers"]["circl_hashlookup"]["redistribution_allowed"]=False
            self.assertEqual(export_evidence(Path(d)/"blocked",[e],self.config),0)

    def test_documented_hash_fields(self):
        # Synthetic fixtures based on CIRCL API response documentation.
        vectors = [
            ("md5","a"*32,b'{"MD5":"'+b'A'*32+b'"}'),
            ("sha1","b"*40,b'{"SHA-1":"'+b'B'*40+b'"}'),
            ("sha256","c"*64,b'{"SHA-256":"'+b'C'*64+b'"}'),
        ]
        for kind,value,raw in vectors:
            with self.subTest(kind=kind):
                e=self.provider(200,raw).lookup(Candidate(kind,value,"fixture"))
                self.assertEqual(e.result,"known_file")
                self.assertEqual(e.matched_indicator,value)
                self.assertEqual(e.match_scope,"exact")
                self.assertEqual(e.verification_status,"pending")

    def test_reject_invalid_schema_all_hashes(self):
        for kind,field,size in [("md5","MD5",32),("sha1","SHA-1",40),("sha256","SHA-256",64)]:
            value="a"*size
            c=Candidate(kind,value,"fixture")
            bad=[b'{',b'[]',b'null',b'{}',json.dumps({field:123}).encode(),
                 json.dumps({field:"b"*size}).encode(),
                 json.dumps({"nested":{field:value}}).encode()]
            if kind!="md5":
                bad.append(json.dumps({kind.upper():value}).encode())
            for raw in bad:
                with self.subTest(kind=kind,raw=raw):
                    e=self.provider(200,raw).lookup(c)
                    self.assertEqual(e.result,"invalid_response")
                    self.assertEqual(e.match_scope,"")
