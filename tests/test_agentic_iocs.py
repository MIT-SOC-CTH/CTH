import unittest
from scripts.agentic_ai.validate_iocs import normalize
from scripts.agentic_ai.sync_iocs import parse

HEADER = b"type,value,confidence,context,actor,source,source_url,reported,review_by,framework\n"
ROW = b"user_agent,artex-pentest/1.0,high,example,,test,https://example.org,2026-01-01,,artex\n"

class TestIOC(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(normalize("domain","Example.COM."), ("domain","example.com"))
        self.assertEqual(normalize("ipv6","2001:0db8::1"), ("ipv6","2001:db8::1"))
    def test_invalid(self):
        for kind,value in [("ipv4","999.1.1.1"),("sha256","abc"),("domain","a/b.com"),("url","file:///tmp/a")]:
            with self.assertRaises(ValueError):
                normalize(kind,value)
    def test_review_only_and_dedup(self):
        rows = parse(HEADER+ROW+ROW)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["status"],"pending_review")
        self.assertEqual(rows[0]["malicious_confidence"],"")
    def test_fail_closed(self):
        for raw in (b"bad,header\n", HEADER, HEADER+b"short,row\n"):
            with self.assertRaises(ValueError):
                parse(raw)
