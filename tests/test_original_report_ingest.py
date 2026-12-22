"""Tests use reviewed article references, never fetch source or indicator URLs."""
import json
import unittest
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path

from scripts.agentic_ai.intelligence_models import Candidate
from scripts.agentic_ai.enrichment.original_report_ingest import audit_references
from scripts.agentic_ai.sync_iocs import ROOT

NOW = datetime(2026,12,20,tzinfo=timezone.utc)
REPORTS = ROOT / "data/agentic-ai/artex_report_claims.json"
REGISTRY = ROOT / "config/primary_report_sources.json"


class OriginalReportIngestTests(unittest.TestCase):
    def setUp(self):
        self.claims=json.loads(REPORTS.read_text(encoding="utf-8"))
        self.registry=json.loads(REGISTRY.read_text(encoding="utf-8"))
        self.candidates=[Candidate("ipv4",ip,"artex") for ip in sorted({
            r["indicator"] for r in self.claims["claims"]})]

    def check(self):
        return audit_references(self.claims,self.registry,self.candidates,NOW)

    def test_real_primary_sources_are_historical_and_not_approved(self):
        details,records,report=self.check()
        self.assertEqual(len(records),14)
        self.assertEqual(report["curated_reference_count"],14)
        self.assertEqual(len(report["original_publication_sources"]),5)
        self.assertEqual(report["secondary_citation_count"],3)
        self.assertEqual(report["historical_reference_count"],14)
        self.assertEqual(report["candidates_with_two_or_more_original_historical_sources"],2)
        self.assertEqual(next(x for x in details.values() if x["indicator"]=="144.172.64.99")["original_historical_group_count"],4)
        self.assertEqual(next(x for x in details.values() if x["indicator"]=="144.172.64.128")["original_historical_group_count"],2)
        self.assertTrue(all(x["independent_verified_groups"]==0 for x in details.values()))
        self.assertFalse(any(x["promotion_allowed"] for x in details.values()))
        self.assertTrue(all(not r["current_maliciousness_verified"] for r in records))
        self.assertTrue(all(not r["framework_directly_verified"] for r in records))
        self.assertEqual(report["live_requests"],0)

    def test_wiz_citations_do_not_create_original_groups(self):
        details,records,_=self.check()
        refs=[r for r in records if r["source"]=="Wiz Research" and r["citation_of_other_source"]]
        self.assertEqual(len(refs),3)
        self.assertTrue(all(r["original_source_group"]=="microsoft-storm0940-2026-10-21" for r in refs))
        self.assertTrue(all(not r["original_telemetry"] for r in refs))

    def test_masquerading_report_url_fails(self):
        self.claims["claims"][0]["source_url"]="https://attacker.invalid/citation"
        with self.assertRaisesRegex(ValueError,"allowlist"):
            self.check()

    def test_original_source_forgery_fails(self):
        self.claims["claims"][2]["source_role"]="original_reporting"
        with self.assertRaisesRegex(ValueError,"linkage"):
            self.check()

    def test_disabled_source_fails(self):
        self.registry["sources"]["Expel"]["enabled"]=False
        with self.assertRaisesRegex(ValueError,"not approved"):
            self.check()

    def test_replay_of_same_reference_fails(self):
        self.claims["claims"].append(deepcopy(self.claims["claims"][0]))
        with self.assertRaisesRegex(ValueError,"duplicate"):
            self.check()

    def test_future_report_and_mismatched_date_fail(self):
        self.claims["claims"][0]["report_published"]="2099-01-01"
        with self.assertRaises(ValueError):
            self.check()

    def test_network_or_promotion_enabled_fails(self):
        self.registry["network_enabled"]=True
        with self.assertRaisesRegex(ValueError,"metadata-only"):
            self.check()
        self.registry["network_enabled"]=False
        self.registry["auto_promote"]=True
        with self.assertRaisesRegex(ValueError,"metadata-only"):
            self.check()
