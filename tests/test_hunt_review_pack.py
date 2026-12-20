"""Tests for non-actionable historical hunting packs."""
import json
import unittest
from copy import deepcopy
from datetime import datetime, timezone

from scripts.agentic_ai.intelligence_models import Candidate
from scripts.agentic_ai.enrichment.hunt_review_pack import build, focused_queries

NOW = datetime(2026, 12, 20, tzinfo=timezone.utc)
C = Candidate("ipv4", "144.172.64.99", "artex")

def row():
    return dict(indicator_id=C.indicator_id,indicator=C.indicator,indicator_type=C.indicator_type,
                framework=C.framework, status="pending_review", approval_status="pending",
                freshness="historical")

def ref(name, origin, secondary=False):
    return dict(indicator_id=C.indicator_id, indicator=C.indicator,
                source=name, original_source_group=origin,
                original_telemetry=not secondary,citation_of_other_source=secondary,
                freshness="historical",valid_until="2026-10-22T00:00:00+00:00")

class HuntReviewPackTests(unittest.TestCase):
    def test_two_first_hand_historical_observations_only_produce_hunt(self):
        queue,ips,report=build([row()],[ref("Microsoft","ms"),ref("Okta","okta"),
                                 ref("Wiz","ms",True)],NOW)
        self.assertEqual(ips,["144.172.64.99"])
        self.assertEqual(queue[0]["distinct_historical_original_groups"],2)
        self.assertEqual(queue[0]["source_reference_count"],3)
        self.assertFalse(queue[0]["approved"])
        self.assertFalse(queue[0]["promotion_eligible"])
        self.assertFalse(queue[0]["deployment_eligible"])
        self.assertEqual(report["analyst_approved"],0)
        sentinel,defender,meta=focused_queries(ips)
        self.assertIn("CommonSecurityLog",sentinel)
        self.assertIn("TimeGenerated >= ago(90d)",sentinel)
        self.assertIn("DeviceNetworkEvents",defender)
        self.assertIn("Timestamp >= ago(30d)",defender)
        self.assertFalse(meta["automated_deployment"])
        self.assertTrue(meta["requires_tenant_schema_testing"])

    def test_duplicate_second_hand_citation_not_independent(self):
        records=[ref("Microsoft","ms"),ref("Wiz","ms",True)]
        queue,ips,_=build([row()],records,NOW)
        self.assertEqual(queue[0]["distinct_historical_original_groups"],1)
        self.assertEqual(ips,[])

    def test_identity_tampering_fails_closed(self):
        bad=row()
        bad["indicator_id"]="wrong"
        with self.assertRaises(ValueError):
            build([bad],[],NOW)
        bad_ref=ref("Okta","okta")
        bad_ref["indicator"]="8.8.8.8"
        with self.assertRaises(ValueError):
            build([row()],[bad_ref],NOW)

    def test_approval_state_change_fails_closed(self):
        bad=row()
        bad["approval_status"]="approved"
        with self.assertRaises(ValueError):
            build([bad],[],NOW)

    def test_secondary_forgery_fails_closed(self):
        claim=ref("Wiz","ms",True)
        claim["original_telemetry"]=True
        with self.assertRaises(ValueError):
            build([row()],[claim],NOW)

    def test_freshness_tampering_fails_closed(self):
        claim=ref("Microsoft","ms")
        claim["freshness"]="within_window"
        with self.assertRaises(ValueError):
            build([row()],[claim],NOW)

    def test_no_evidence_yields_no_focused_ips(self):
        queue,ips,report=build([row()],[],NOW)
        self.assertEqual(queue[0]["triage_priority"],"unverified_upstream")
        self.assertEqual(ips,[])
        self.assertEqual(report["promotion_eligible"],0)

    def test_untrusted_or_duplicate_ip_rejected_by_kql(self):
        with self.assertRaises(ValueError):
            focused_queries(["10.0.0.1"])
        with self.assertRaises(ValueError):
            focused_queries(["144.172.64.99","144.172.64.99"])
