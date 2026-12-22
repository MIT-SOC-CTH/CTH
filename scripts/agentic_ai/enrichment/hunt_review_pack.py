"""Build a review-only hunt pack from historical original-report citations.

The pack never approves an indicator, publishes an analytic rule, or implies
compromise. Only first-hand source groups are considered for focused *hunting*.
"""
import ipaddress
import json
from datetime import datetime, timezone
from scripts.agentic_ai.intelligence_models import Candidate

def build(manifest, original_records, now):
    if now.utcoffset() is None:
        raise ValueError("timezone-aware as-of required")
    indexed={}
    for row in manifest:
        c=Candidate(row["indicator_type"], row["indicator"], row["framework"])
        if c.indicator_id != row["indicator_id"] or c.indicator_id in indexed:
            raise ValueError("ambiguous review manifest identity")
        if row["status"]!="pending_review" or row["approval_status"]!="pending":
            raise ValueError("only pending candidates allowed")
        indexed[c.indicator_id]=row
    sources={key: [] for key in indexed}
    for evidence in original_records:
        eid=evidence["indicator_id"]
        if eid not in indexed or evidence["indicator"]!=indexed[eid]["indicator"]:
            raise ValueError("original report evidence identity mismatch")
        if evidence["citation_of_other_source"] and evidence["original_telemetry"]:
            raise ValueError("a secondary citation cannot be an original observation")
        end=datetime.fromisoformat(evidence["valid_until"])
        if end.utcoffset() is None:
            raise ValueError("timezone required for source expiry")
        if evidence["freshness"] != ("historical" if end<=now else "within_window"):
            raise ValueError("source freshness mismatch")
        sources[eid].append(evidence)
    review=[]
    corroborated=[]
    for eid,row in sorted(indexed.items(),key=lambda item:(item[1]["indicator_type"],item[1]["indicator"])):
        evidence=sources[eid]
        origins=sorted({x["original_source_group"] for x in evidence
                       if x["original_telemetry"] and not x["citation_of_other_source"]
                       and x["original_source_group"]})
        has_historical=bool(evidence) and all(x["freshness"]=="historical" for x in evidence)
        # This only means historical infra reuse was observed by multiple publishers,
        # not that their ARTEX framework attribution or current verdict is verified.
        candidate_ip=(row["indicator_type"] in ("ipv4","ipv6") and
                      ipaddress.ip_address(row["indicator"]).is_global)
        focused=candidate_ip and has_historical and len(origins)>=2
        review.append({
            "indicator_id":eid, "indicator":row["indicator"],
            "indicator_type":row["indicator_type"],"framework":row["framework"],
            "source_reference_count":len(evidence),
            "distinct_historical_original_groups":len(origins),
            "original_source_groups":origins,
            "freshness":row["freshness"],
            "evidence_freshness":"historical" if has_historical else "mixed_or_unverified",
            "triage_priority":"retrospective_hunt" if focused else
                              "source_review" if evidence else "unverified_upstream",
            "review_reason":"historical_infrastructure_overlap_not_current_maliciousness"
                             if focused else "insufficient_independent_current_evidence",
            "framework_attribution_verified":False,
            "current_maliciousness_verified":False,
            "independent_verified_groups":0,
            "approved":False, "promotion_eligible":False,
            "deployment_eligible":False,"status":"pending_review",
        })
        if focused: corroborated.append(row["indicator"])
    return review, sorted(corroborated), {
        "review_queue_size":len(review),
        "candidates_with_public_references":sum(bool(sources[eid]) for eid in sources),
        "historical_correlated_hunt_ips":len(corroborated),
        "analyst_approved":0,"promotion_eligible":0,"deployment_eligible":0,
    }

def focused_queries(ips):
    if len(set(ips)) != len(ips):
        raise ValueError("duplicate focus IP")
    for ip in ips:
        if not ipaddress.ip_address(ip).is_global:
            raise ValueError("nonpublic focus IP")
    values=json.dumps(sorted(ips))
    note=("// HUNT ONLY - expired October 2026 research; NOT a current IOC verdict, "
          "confirmed ARTEX execution, or a production detection.\n"
          "// Review actual timestamps, owners, allowlists and context before conclusions.\n")
    sentinel=(note+
        "// Sentinel/CommonSecurityLog requires source retention covering October 2026.\n"+
        "let HistoricalIPs = dynamic("+values+");\n"+
        "CommonSecurityLog\n"+
        "| where TimeGenerated >= ago(90d)\n"+
        "| where SourceIP in (HistoricalIPs) or DestinationIP in (HistoricalIPs)\n"+
        "| extend MatchedIP = iff(SourceIP in (HistoricalIPs), SourceIP, DestinationIP)\n"+
        "| project TimeGenerated, MatchedIP, SourceIP, DestinationIP, DeviceAction, DeviceVendor, DeviceProduct\n"+
        "| order by TimeGenerated desc\n")
    defender=(note+
        "// Defender advanced hunting commonly has a shorter retention window (often 30d).\n"+
        "// A zero result does NOT disprove October activity; use retained historic telemetry.\n"+
        "let HistoricalIPs = dynamic("+values+");\n"+
        "DeviceNetworkEvents\n"+
        "| where Timestamp >= ago(30d)\n"+
        "| where RemoteIP in (HistoricalIPs)\n"+
        "| project Timestamp, DeviceName, RemoteIP, RemoteUrl, InitiatingProcessFileName, ActionType\n"+
        "| order by Timestamp desc\n")
    metadata={
        "category":"historical_hunt_only","status":"unapproved",
        "indicator_count":len(ips),"target":"ARTEX-associated historical infrastructure overlap",
        "freshness":"historical_expired","verified_maliciousness":False,
        "verified_framework_attribution":False,"requires_tenant_schema_testing":True,
        "requires_analyst_review":True,"automated_deployment":False,
        "windows":{"sentinel":"last 90d; subject to retention",
                   "defender":"last 30d; may not include Oct 2026 observations"},
        "queries":{
            "sentinel_correlated_historical_ips.kql":{
                "tables":["CommonSecurityLog"],"platform":"Microsoft Sentinel",
                "purpose":"retrospective matching only"},
            "defender_correlated_historical_ips.kql":{
                "tables":["DeviceNetworkEvents"],"platform":"Microsoft Defender XDR",
                "purpose":"retrospective matching only"},
        }
    }
    return sentinel,defender,metadata
