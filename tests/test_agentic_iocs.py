import unittest
from scripts.agentic_ai.validate_iocs import normalize, semantics, UnsupportedType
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

    def test_all_text_types(self):
        for kind in ("string","file_path","file_name","docker_image","http_header","account_name","user_agent","uri_string"):
            with self.subTest(kind=kind):
                self.assertEqual(normalize(kind,"Example"), (kind,"Example"))
                self.assertEqual(semantics(kind,"Example")[1], "review_required")
                with self.assertRaises(ValueError):
                    normalize(kind," ")
    def test_ranges(self):
        self.assertEqual(normalize("ipv4","192.0.2.0/24"), ("ipv4_cidr","192.0.2.0/24"))
        self.assertEqual(normalize("ipv6","2001:db8::/32"), ("ipv6_cidr","2001:db8::/32"))
        self.assertEqual(normalize("port","080 - 443"), ("port","80-443"))
        self.assertEqual(semantics("port","80-443"), ("network_context","numeric_range"))
        for kind,value in [("ipv4","2001:db8::/32"),("ipv4","192.0.2.1/24"),("port","0"),("port","65536"),("port","443-80")]:
            with self.assertRaises(ValueError):
                normalize(kind,value)
    def test_mmh3(self):
        for value in ("-2147483648","2147483647","0"):
            self.assertEqual(normalize("favicon_mmh3",value), ("favicon_mmh3",value))
        for value in ("2147483648","-2147483649","abc"):
            with self.assertRaises(ValueError):
                normalize("favicon_mmh3",value)
    def test_classification_and_status(self):
        rows = parse(HEADER+ROW+ROW.replace(b"user_agent",b"unknown")+ROW.replace(b"user_agent",b"port"))
        self.assertEqual({r["status"] for r in rows}, {"pending_review","unsupported","invalid"})
        self.assertTrue(all(r["recommended_action"]=="review_only" for r in rows))
        self.assertEqual(next(r for r in rows if r["status"]=="pending_review")["classification"],"http_fingerprint")
        with self.assertRaises(UnsupportedType):
            normalize("unknown","x")
    def test_conventional_types(self):
        for kind,value in [("ipv4","192.0.2.1"),("ipv6","2001:db8::1"),("domain","example.org"),("url","https://example.org/a"),("md5","a"*32),("sha256","b"*64)]:
            with self.subTest(kind=kind):
                self.assertEqual(normalize(kind,value),(kind,value))
                self.assertEqual(semantics(kind,value),("ioc_candidate","exact"))
