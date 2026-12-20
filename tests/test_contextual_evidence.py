import unittest
from scripts.agentic_ai.intelligence_models import Candidate
from scripts.agentic_ai.enrichment.contextual_evidence import vendor_claim, rdap_context

class ContextTests(unittest.TestCase):
    def test_report_pending(self):
        c=Candidate("domain","example.invalid","artex")
        claim=dict(indicator=c.indicator,framework=c.framework,source_url="https://example.invalid/report",result="association",origin_reference="report-1",excerpt_reference="section-2",retrieved_at="2026-12-20T00:00:00+00:00",observed_at="2026-12-19T00:00:00+00:00",expires_at="2027-01-20T00:00:00+00:00")
        e=vendor_claim(c,claim)
        self.assertEqual(e.verification_status,"pending")
        self.assertFalse(e.redistribution_allowed)
        with self.assertRaises(ValueError):
            vendor_claim(c,claim | {"framework":"other"})
    def test_ip_context(self):
        c=Candidate("ipv4","8.8.8.8","test")
        r=rdap_context(c,dict(objectClassName="ip network",startAddress="8.8.8.0",endAddress="8.8.8.255"))
        self.assertEqual(r["maliciousness"],"unknown")
        self.assertEqual(r["match_scope"],"containing_range")
    def test_ip_mismatch(self):
        with self.assertRaises(ValueError):
            rdap_context(Candidate("ipv4","8.8.8.8","test"),dict(objectClassName="ip network",startAddress="1.1.1.0",endAddress="1.1.1.255"))
    def test_domain(self):
        c=Candidate("domain","example.com","test")
        self.assertEqual(rdap_context(c,dict(objectClassName="domain",ldhName="EXAMPLE.COM"))["framework_attribution"],"unknown")
        with self.assertRaises(ValueError):
            rdap_context(c,dict(objectClassName="domain",ldhName="other.com"))
