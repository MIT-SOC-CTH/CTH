import json
import tempfile
import unittest
from unittest.mock import patch
from datetime import datetime, timedelta, timezone
from pathlib import Path
from scripts.agentic_ai.enrichment.public_feed_review import _blob_id
from scripts.agentic_ai.enrichment.virustotal_batch import run, UTC_DAILY_LIMIT, refresh_due

NOW = datetime(2026, 12, 22, 8, tzinfo=timezone.utc)
KEY = "synthetic-key"
HASHES = [f"{n:064x}" for n in range(1, 8)]
TYPED = [("ipv4", "8.8.8.8"), ("domain", "example.invalid"), ("url", "https://example.invalid/test")]
PUBLIC_SOURCE = "https://example.invalid/research"


class VTBatchTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        rows = "indicator,indicator_type,status\n" + "".join(f"{h},sha256,pending_review\n" for h in HASHES) + "".join(f"{value},{kind},pending_review\n" for kind,value in TYPED)
        data = rows.encode()
        (self.root / "agentic_ai_iocs.csv").write_bytes(data)
        (self.root / "pending_review.csv").write_bytes(data)
        (self.root / "catalog_status.json").write_text(json.dumps({
            "catalog_git_blob_sha1": _blob_id(data), "source_git_blob_sha1": _blob_id(data), "catalog_record_count": len(HASHES)+len(TYPED),
            "auto_promote": False, "status": "unverified_pending_review"}))
        self.policy = {"schema_version": 1, "enabled": True, "approved_public_iocs": [
            {"indicator_type":"sha256", "indicator": h, "public_source": PUBLIC_SOURCE} for h in HASHES]}
        self.calls = []
        self.sleeps = []

    def transport(self, kind, value, key):
        self.calls.append(value)
        return 200, json.dumps({"data": {"id": value, "type": "file",
            "attributes": {"last_analysis_date": int(NOW.timestamp()),
                           "last_analysis_stats": {"malicious": 3}}}}).encode()

    def run_case(self, previous=None, name="out", now=NOW, transport=None):
        return run(self.root, self.policy, previous, self.root / name, KEY,
                   transport or self.transport, clock=lambda: now, sleep=self.sleeps.append)

    @patch("scripts.agentic_ai.enrichment.virustotal_batch.BATCH_LIMIT",5)
    def test_bounded_requests_and_cache_new_hashes_first(self):
        first = self.run_case()
        self.assertEqual(first["requests_this_run"], 5)
        self.assertEqual(first["current_ti_matched_iocs"], 5)
        self.assertEqual(first["pending_unqueried"], 2)
        self.assertEqual(self.sleeps, [21]*4)
        second = self.run_case(first, "next", NOW + timedelta(hours=6))
        self.assertEqual(second["requests_this_run"], 2)
        self.assertEqual(second["current_ti_matched_iocs"], 7)
        self.assertEqual(second["attempts_today"], 7)
        self.assertEqual(len(set(self.calls)), 7)

    def test_all_requested_types_in_one_bounded_batch(self):
        self.policy["approved_public_iocs"] = [
            {"indicator_type": k,"indicator": x,"public_source": PUBLIC_SOURCE}
            for k,x in [("sha256", HASHES[0]), *TYPED]]
        reported = []
        def transport(kind, value, key):
            reported.append((kind, value))
            obj_type = {"sha256":"file","ipv4":"ip_address","domain":"domain","url":"url"}[kind]
            ident = HASHES[1] if kind=="url" else value
            return 200,json.dumps({"data":{"id":ident,"type":obj_type,"attributes":{
                "url":value if kind=="url" else None,
                "last_analysis_date":int(NOW.timestamp()),
                "last_analysis_stats":{"malicious":2}}}}).encode()
        r=self.run_case(transport=transport)
        self.assertEqual(set(reported),{("sha256",HASHES[0]), *TYPED})
        self.assertEqual(r["requests_this_run"],4)
        self.assertEqual(r["current_ti_matched_iocs"],4)

    def test_explicitly_disabled_policy_never_queries(self):
        self.policy["enabled"] = False
        with self.assertRaises(PermissionError):
            self.run_case()
        self.assertFalse(self.calls)

    def test_production_batch_cap_and_spacing(self):
        hashes = [f"{i:064x}" for i in range(1,52)]
        data = ("indicator,indicator_type,status\n" + "".join(
            f"{h},sha256,pending_review\n" for h in hashes)).encode()
        (self.root / "agentic_ai_iocs.csv").write_bytes(data)
        (self.root / "pending_review.csv").write_bytes(data)
        (self.root / "catalog_status.json").write_text(json.dumps({
            "catalog_git_blob_sha1":_blob_id(data), "source_git_blob_sha1":_blob_id(data),
            "catalog_record_count":51, "auto_promote":False,"status":"unverified_pending_review"}))
        self.policy["approved_public_iocs"]=[{"indicator_type":"sha256","indicator":h,"public_source":PUBLIC_SOURCE} for h in hashes]
        r=self.run_case()
        self.assertEqual(r["requests_this_run"],50)
        self.assertEqual(self.sleeps,[21]*49)
        self.assertEqual(r["pending_unqueried"],1)

    def test_new_public_candidates_queued_without_disclosure(self):
        r = self.run_case()
        self.assertEqual(r["newly_discovered_public_iocs"], 1)
        self.assertEqual(r["pending_public_clearance"][0]["indicator"], "8.8.8.8")
        self.assertNotIn("8.8.8.8", self.calls)

    def test_new_public_auto_gate_and_source_provenance(self):
        self.policy["auto_include_future_public_upstream_iocs"] = True
        def transport(kind,value,key):
            self.calls.append(value)
            if kind == "ipv4":
                return 404,b""
            return 404,b""
        r=self.run_case(transport=transport)
        self.assertIn("8.8.8.8",self.calls)
        self.assertEqual(r["pending_public_clearance"],[])
        self.calls.clear()
        (self.root / "pending_review.csv").write_bytes(b"tampered")
        second=self.run_case(name="other",transport=transport)
        self.assertNotIn("8.8.8.8",self.calls)
        self.assertEqual(second["newly_discovered_public_iocs"],0)

    def test_manual_and_approved_only_iocs_do_not_enter_public_batch(self):
        # A manual IOC can be a syntactically valid global value without
        # having clearance for external queries. Keep it outside the catalog.
        manual_only = "f" * 64
        manual_dir = self.root / "manual-iocs"
        manual_dir.mkdir()
        manual = manual_dir / "manual_iocs.csv"
        manual.write_text(f"indicator,indicator_type\n{manual_only},sha256\n")
        approved = self.root / "approved_iocs.csv"
        approved.write_text(f"indicator,indicator_type\n{manual_only},sha256\n")
        before = (manual.read_bytes(), approved.read_bytes())
        self.policy["auto_include_future_public_upstream_iocs"] = True
        r = self.run_case(transport=lambda k,v,key:(self.calls.append(v) or (404,b"")))
        self.assertIn("8.8.8.8", self.calls)  # public discovery still operates
        self.assertNotIn(manual_only, self.calls)
        self.assertNotIn(manual_only, json.dumps(r))
        self.assertEqual((manual.read_bytes(), approved.read_bytes()), before)

    def test_combined_catalog_user_agent_never_queries(self):
        ua = "SyntheticAgent/1.0"
        raw = (self.root / "agentic_ai_iocs.csv").read_bytes()
        data = raw + f"{ua},user_agent,pending_review\n".encode()
        (self.root / "agentic_ai_iocs.csv").write_bytes(data)
        (self.root / "pending_review.csv").write_bytes(data)
        (self.root / "catalog_status.json").write_text(json.dumps({
            "catalog_git_blob_sha1": _blob_id(data), "source_git_blob_sha1": _blob_id(data),
            "catalog_record_count": len(HASHES)+len(TYPED)+1,
            "auto_promote": False, "status": "unverified_pending_review"}))
        self.policy["auto_include_future_public_upstream_iocs"] = True
        r = self.run_case(transport=lambda k,v,key:(self.calls.append(v) or (404,b"")))
        self.assertNotIn(ua, self.calls)
        self.assertNotIn(ua, json.dumps(r))
        self.assertEqual(r["eligible_iocs"], len(HASHES)+1)

    def test_fresh_positive_cached_and_new_recheck_intervals(self):
        row={"last_attempt_at":NOW.isoformat(),"result":"ti_matched",
             "analysis_valid_until":(NOW+timedelta(days=90)).isoformat()}
        self.assertFalse(refresh_due("sha256",row,NOW+timedelta(days=2)))
        self.assertTrue(refresh_due("sha256",row,NOW+timedelta(days=84)))
        row["result"]="not_found"
        self.assertFalse(refresh_due("ipv4",row,NOW+timedelta(days=2)))
        self.assertTrue(refresh_due("ipv4",row,NOW+timedelta(days=7)))

    @patch("scripts.agentic_ai.enrichment.virustotal_batch.BATCH_LIMIT",1)
    def test_never_checked_category_beats_older_recheck(self):
        old = {"schema_version":1,"provider":"virustotal","attempt_day":NOW.date().isoformat(),
               "attempts_today":0,"records":{"sha256|"+h:{"last_attempt_at":(NOW-timedelta(days=40)).isoformat(),
               "result":"not_found","approved_for_blocking":False} for h in HASHES}}
        self.policy["approved_public_iocs"].append({"indicator_type":"ipv4","indicator":"8.8.8.8","public_source": PUBLIC_SOURCE})
        r=self.run_case(previous=old,transport=lambda k,v,key:(self.calls.append(v) or (404,b"")))
        self.assertEqual(self.calls,["8.8.8.8"])
        self.assertEqual(r["requests_this_run"],1)

    def test_empty_allowlist_never_queries(self):
        self.policy["approved_public_iocs"] = []
        with self.assertRaises(ValueError):
            self.run_case()
        self.assertFalse(self.calls)

    def test_removed_candidate_never_leaves(self):
        self.policy["approved_public_iocs"].append({"indicator_type":"sha256", "indicator": "f"*64, "public_source": PUBLIC_SOURCE})
        r = self.run_case()
        self.assertEqual(r["removed_or_absent_iocs"], 1)
        self.assertNotIn("f"*64, self.calls)

    def test_rate_limit_stops_and_is_counted(self):
        def throttled(kind,value,key):
            self.calls.append(value)
            return 429,b""
        r = self.run_case(transport=throttled)
        self.assertEqual(r["requests_this_run"], 1)
        self.assertEqual(r["attempts_today"], 1)
        self.assertEqual(r["stop_reason"], "quota_or_rate_limit")

    def test_previous_daily_cap_and_expired_cached_match(self):
        previous = {"schema_version": 1, "provider": "virustotal",
            "attempts_today": UTC_DAILY_LIMIT, "attempt_day": NOW.date().isoformat(),
            "records": {"sha256|"+HASHES[0]: {"last_attempt_at": (NOW-timedelta(hours=1)).isoformat(),
                "result":"ti_matched", "analysis_valid_until": (NOW-timedelta(seconds=1)).isoformat(),
                "approved_for_blocking":False}}}
        r = self.run_case(previous)
        self.assertEqual(r["requests_this_run"], 0)
        self.assertEqual(r["current_ti_matched_iocs"], 0)
        self.assertEqual(r["records"]["sha256|"+HASHES[0]]["effective_status"], "historical_ti_match")
        self.assertEqual(r["stop_reason"], "daily_budget_exhausted")
