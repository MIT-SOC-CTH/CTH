"""Offline-only evidence normalization. No fetching or publication."""
import ipaddress
from datetime import datetime
from urllib.parse import urlsplit
from scripts.agentic_ai.intelligence_models import Evidence

def vendor_claim(candidate, claim):
    url = urlsplit(claim["source_url"])
    if url.scheme != "https" or not url.hostname or url.username or url.password:
        raise ValueError("HTTPS source reference required")
    if claim["indicator"] != candidate.indicator or claim["framework"] != candidate.framework:
        raise ValueError("claim mismatch")
    if claim["result"] not in {"association", "malicious", "contradicted", "related_indicator"}:
        raise ValueError("unsupported claim")
    if not claim["origin_reference"] or not claim["excerpt_reference"]:
        raise ValueError("original report and passage reference required")
    return Evidence(candidate.indicator_id, "vendor_report", claim["result"],
        claim["retrieved_at"], source_url=claim["source_url"],
        independence_group=claim.get("origin_group", ""),
        observed_at=claim["observed_at"], expires_at=claim["expires_at"],
        queried_indicator=candidate.indicator, matched_indicator=candidate.indicator,
        match_scope="exact", origin_reference=claim["origin_reference"],
        provider_record_id=claim["excerpt_reference"])

def rdap_context(candidate, response):
    """Return minimal registration context from supplied JSON, never a verdict."""
    if candidate.indicator_type in {"ipv4", "ipv6"}:
        address = ipaddress.ip_address(candidate.indicator)
        if not address.is_global or response.get("objectClassName") != "ip network":
            raise ValueError("public IP network required")
        start = ipaddress.ip_address(response["startAddress"])
        end = ipaddress.ip_address(response["endAddress"])
        if start.version != address.version or end.version != address.version or not start <= address <= end:
            raise ValueError("RDAP range mismatch")
        match = "containing_range"
    elif candidate.indicator_type == "domain":
        if response.get("objectClassName") != "domain" or response["ldhName"].rstrip(".").lower() != candidate.indicator.rstrip(".").lower():
            raise ValueError("RDAP domain mismatch")
        match = "exact"
    else:
        raise ValueError("unsupported RDAP type")
    return {"indicator_id":candidate.indicator_id, "provider":"rdap",
        "match_scope":match, "handle":str(response.get("handle",""))[:256],
        "classification":"registration_context", "maliciousness":"unknown",
        "framework_attribution":"unknown", "verification_status":"pending",
        "redistribution_allowed":False}
