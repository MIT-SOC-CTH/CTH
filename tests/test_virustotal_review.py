import base64
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from scripts.agentic_ai.enrichment.public_feed_review import _blob_id
from scripts.agentic_ai.enrichment.virustotal_review import assess, request_for, run

NOW = datetime(2026, 12, 22, 6, tzinfo=timezone.utc)
HASH = "a" * 64
MD5 = "b" * 32
KEY = "synthetic-key"


def payload(ident=HASH, kind="file", days=1, attrs=None):
    data = {"last_analysis_date": int((NOW-timedelta(days=days)).timestamp()),
            "last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 5}}
    data.update(attrs or {})
    return json.dumps({"data": {"id": ident, "type": kind, "attributes": data}}).encode()


class VirusTotalTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out = self.root / "result"
        data = f"indicator,indicator_type,status\n{HASH},sha256,pending_review\n{MD5},md5,pending_review\n8.8.8.8,ipv4,pending_review\nexample.invalid,domain,pending_review\n".encode()
        (self.root / "agentic_ai_iocs.csv").write_bytes(data)
        (self.root / "catalog_status.json").write_text(json.dumps({
            "catalog_git_blob_sha1": _blob_id(data), "catalog_record_count": 4,
            "status": "unverified_pending_review", "auto_promote": False}))
        self.calls = []

    def transport(self, status, body):
        def perform(kind, value, key):
            self.calls.append((kind, value, key))
            return status, body
        return perform

    def test_exact_hash_current_auto_recorded_without_approval(self):
        report = run(self.root, self.out, "sha256", HASH, KEY, True, True,
                     self.transport(200, payload()), clock=lambda: NOW)
        self.assertEqual(report["result"], "ti_matched")
        self.assertEqual(report["engine_counts"]["malicious"], 2)
        self.assertFalse(report["analyst_review_required_for_cross_reference"])
        self.assertFalse(report["approved_for_blocking"])
        self.assertEqual(report["independently_verified_groups"], 0)
        self.assertEqual(self.calls, [("sha256", HASH, KEY)])
        artifact = (self.out / "report.json").read_text()
        self.assertNotIn(HASH, artifact)
        self.assertNotIn(KEY, artifact)

    def test_md5_binds_to_exact_returned_md5(self):
        self.assertEqual(assess("md5", MD5, 200, payload(attrs={"md5": MD5}), NOW)["result"], "ti_matched")
        self.assertEqual(assess("md5", MD5, 200, payload(attrs={"md5": "c"*32}), NOW)["result"], "invalid_response")

    def test_stale_reports_are_not_ti_matched(self):
        report = assess("sha256", HASH, 200, payload(days=91), NOW)
        self.assertEqual(report["analysis_freshness"], "stale")
        self.assertEqual(report["result"], "report_found")

    def test_network_reports_exact_only(self):
        for kind, value, object_type in [("ipv4", "8.8.8.8", "ip_address"),
                                         ("domain", "example.invalid", "domain")]:
            self.assertEqual(assess(kind,value,200,payload(value,object_type),NOW)["result"], "ti_matched")
            self.assertEqual(assess(kind,value,200,payload("unrelated",object_type),NOW)["result"], "invalid_response")

    def test_get_metadata_only(self):
        for kind, value, resource in [("sha256",HASH,"files"),("ipv4","8.8.8.8","ip_addresses"),
                                      ("domain","example.invalid","domains")]:
            req = request_for(kind,value,KEY)
            self.assertEqual(req.get_method(),"GET")
            self.assertEqual(req.full_url, f"https://www.virustotal.com/api/v3/{resource}/{value}")
            self.assertIsNone(req.data)
        for kind, value in [("ipv4","127.0.0.1"),("ipv4","10.0.0.1"),("url","https://example.invalid/path?token=secret")]:
            with self.assertRaises(ValueError):
                request_for(kind,value,KEY)

    def test_public_approval_and_personal_terms_and_membership(self):
        for key, public, personal, value, expected in [
            (KEY,False,True,HASH,PermissionError),(KEY,True,False,HASH,PermissionError),
            ("",True,True,HASH,PermissionError),(KEY,True,True,"f"*64,ValueError)]:
            with self.assertRaises(expected):
                run(self.root,self.out,"sha256",value,key,public,personal,self.transport(404,b""),clock=lambda:NOW)
        self.assertEqual(self.calls,[])

    def test_url_get_uses_encoded_identifier_and_exact_response(self):
        url = "https://example.invalid/path"
        req = request_for("url",url,KEY)
        expected = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        self.assertEqual(req.full_url,"https://www.virustotal.com/api/v3/urls/"+expected)
        self.assertEqual(req.get_method(),"GET")
        self.assertEqual(assess("url",url,200,payload(HASH,"url",attrs={"url":url}),NOW)["result"],"ti_matched")
        self.assertEqual(assess("url",url,200,payload(HASH,"url",attrs={"url":url+"/other"}),NOW)["result"],"invalid_response")
        for value in ("https://example.invalid/a?q=token","https://example.invalid/a#frag","http://127.0.0.1/a"):
            with self.assertRaises(ValueError):
                request_for("url",value,KEY)

    def test_rate_limit_is_not_retried(self):
        report = run(self.root,self.out,"sha256",HASH,KEY,True,True,self.transport(429,b""),clock=lambda:NOW)
        self.assertEqual(report["result"],"quota_or_rate_limit")
        self.assertFalse(report["passed"])
        self.assertEqual(len(self.calls),1)
        self.assertEqual(assess("sha256",HASH,404,b"",NOW)["result"],"not_found")

    def test_bad_payload_never_becomes_match(self):
        for b in (b'{}', b'{"data":null}', payload(attrs={"last_analysis_stats":{"malicious":True}}), payload("f"*64)):
            self.assertEqual(assess("sha256",HASH,200,b,NOW)["result"],"invalid_response")
