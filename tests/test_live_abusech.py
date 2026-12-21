import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from urllib.parse import parse_qs

from scripts.agentic_ai.enrichment.live_abusech import (
    MALWAREBAZAAR, THREATFOX, _classify, _request, run,
)
from scripts.agentic_ai.enrichment.live_candidate import CONFIG, SOURCE

DOMAIN = "example.invalid"
HASH = "a" * 64
KEY = "test-key-not-real"


def response(data):
    return json.dumps(data).encode()


class AbusechReviewTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "review"
        (self.root / SOURCE).parent.mkdir(parents=True)
        (self.root / SOURCE).write_text(
            f"indicator,indicator_type,status\n{DOMAIN},domain,pending_review\n"
            f"{HASH},sha256,pending_review\n" + "b" * 64 + ",sha256,approved\n")
        self.calls = []
        (self.root / CONFIG).parent.mkdir()
        (self.root / CONFIG).write_text(json.dumps({
            "network_enabled": False, "auto_promote": False,
            "providers": {THREATFOX: {"enabled": False}, MALWAREBAZAAR: {"enabled": False}},
        }))

    def transport(self, status, body):
        def call(provider, value, key):
            self.calls.append((provider, value, key))
            return status, body
        return call

    def test_transport_constructs_only_fixed_lookup_operations(self):
        req = _request(THREATFOX, DOMAIN, KEY)
        self.assertEqual(req.full_url, "https://threatfox-api.abuse.ch/api/v1/")
        self.assertEqual(req.get_method(), "POST")
        self.assertEqual(req.get_header("Auth-key"), KEY)
        self.assertEqual(json.loads(req.data), {
            "query": "search_ioc", "search_term": DOMAIN, "exact_match": True})
        req = _request(MALWAREBAZAAR, HASH, KEY)
        self.assertEqual(req.full_url, "https://mb-api.abuse.ch/api/v1/")
        self.assertEqual(parse_qs(req.data.decode()), {"query": ["get_info"], "hash": [HASH]})

    def test_exact_threatfox_domain_is_provider_assertion_only(self):
        body = response({"query_status": "ok", "data": [
            {"ioc": DOMAIN, "ioc_type": "domain", "malware": "raw-data"}]})
        report = run(self.root, self.out, THREATFOX, DOMAIN, KEY, True, True,
                     self.transport(200, body))
        self.assertEqual(self.calls, [(THREATFOX, DOMAIN, KEY)])
        self.assertEqual(report["result"], "provider_listed")
        self.assertEqual(report["source_family"], "abuse.ch")
        self.assertEqual(report["independent_verified_groups"], 0)
        self.assertEqual(report["maliciousness"], "not_assessed")
        self.assertTrue(report["protected_files_unchanged"])
        saved = (self.out / "report.json").read_text()
        for private in (DOMAIN, KEY, "raw-data"):
            self.assertNotIn(private, saved)

    def test_exact_malwarebazaar_sha256_can_be_read_without_sample_download(self):
        body = response({"query_status": "ok", "data": [{"sha256_hash": HASH.upper()}]})
        report = run(self.root, self.out, MALWAREBAZAAR, HASH, KEY, True, True,
                     self.transport(200, body))
        self.assertTrue(report["exact_match"])
        self.assertEqual(report["promoted"], 0)
        self.assertNotIn(HASH, (self.out / "report.json").read_text())

    def test_related_values_wrong_types_and_other_hashes_do_not_match(self):
        for provider, value, data in [
            (THREATFOX, DOMAIN, [{"ioc": "x." + DOMAIN, "ioc_type": "domain"}]),
            (THREATFOX, DOMAIN, [{"ioc": DOMAIN, "ioc_type": "url"}]),
            (MALWAREBAZAAR, HASH, [{"sha256_hash": "b" * 64}]),
        ]:
            with self.subTest(provider=provider, data=data):
                self.assertEqual(_classify(provider, value, 200, response({
                    "query_status": "ok", "data": data})), "no_exact_match")

    def test_no_hit_is_not_a_verdict_and_errors_are_separate(self):
        self.assertEqual(_classify(MALWAREBAZAAR, HASH, 200, response({
            "query_status": "hash_not_found"})), "not_found")
        self.assertEqual(_classify(THREATFOX, DOMAIN, 200, response({
            "query_status": "no_result", "data": []})), "not_found")
        self.assertEqual(_classify(THREATFOX, DOMAIN, 401, b""), "authentication_failed")
        self.assertEqual(_classify(THREATFOX, DOMAIN, 200, response({
            "query_status": "no_api_key"})), "authentication_failed")
        self.assertEqual(_classify(THREATFOX, DOMAIN, 404, b""), "unavailable")
        self.assertEqual(_classify(THREATFOX, DOMAIN, 200, b'{"query_status":"ok","query_status":"no_result"}'),
                         "invalid_response")

    def test_no_ip_literals_or_already_enabled_provider(self):
        with self.assertRaises(ValueError):
            _request(THREATFOX, "192.0.2.1", KEY)
        cfg = self.root / CONFIG
        content = json.loads(cfg.read_text())
        content["providers"][THREATFOX]["enabled"] = True
        cfg.write_text(json.dumps(content))
        with self.assertRaisesRegex(ValueError, "activation"):
            run(self.root, self.out, THREATFOX, DOMAIN, KEY, True, True,
                self.transport(200, b""))
        self.assertEqual(self.calls, [])

    def test_throttle_is_not_retried(self):
        report = run(self.root, self.out, MALWAREBAZAAR, HASH, KEY, True, True,
                     self.transport(429, b""))
        self.assertEqual(report["result"], "rate_limited")
        self.assertFalse(report["passed"])
        self.assertEqual(len(self.calls), 1)

    def test_clearance_entitlement_key_and_exact_pending_membership_are_required(self):
        for candidate, key, public, entitled, error in [
            (HASH, KEY, False, True, PermissionError),
            (HASH, KEY, True, False, PermissionError),
            (HASH, "", True, True, PermissionError),
            (HASH, "header\r\ninjection", True, True, PermissionError),
            ("b" * 64, KEY, True, True, ValueError),
        ]:
            with self.subTest(error=error):
                with self.assertRaises(error):
                    run(self.root, self.out, MALWAREBAZAAR, candidate, key, public,
                        entitled, self.transport(200, b""))
        self.assertFalse(self.calls)
        self.assertFalse(self.out.exists())
