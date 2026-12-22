"""Original-source provenance audit for curated, historical, public research.

Offline citation metadata only: no report bodies, API calls, scoring,
independent framework verification, promotion or blocking.
"""
from collections import defaultdict
from datetime import date, datetime, time, timedelta, timezone
import ipaddress

ORIGINAL_ROLES = frozenset({"original_reporting", "original_telemetry",
                            "original_telemetry_correlated"})
SECONDARY_ROLE = "secondary_citation_of_microsoft"


def audit_references(claim_manifest, registry, candidates, now):
    if now.utcoffset() is None:
        raise ValueError("timezone-aware as-of time required")
    if (registry.get("schema_version") != 1 or
            registry.get("network_enabled") is not False or
            registry.get("auto_promote") is not False or
            registry.get("publication_mode") != "historical_citation_metadata_only"):
        raise ValueError("historical, metadata-only policy required")
    sources = registry.get("sources")
    claims = claim_manifest.get("claims")
    if (claim_manifest.get("schema_version") != 1 or
            not isinstance(sources, dict) or not isinstance(claims, list)):
        raise ValueError("invalid source registry or claim manifest")
    limit = registry.get("max_report_claims")
    if type(limit) is not int or not 0 < limit <= 1000 or len(claims) > limit:
        raise ValueError("report claim budget exceeded")
    indexed = {(c.indicator_type, c.indicator, c.framework):c for c in candidates}
    if len(indexed) != len(candidates):
        raise ValueError("ambiguous candidate identities")
    seen = set()
    findings = defaultdict(list)
    summary = {"accepted":0, "expired":0, "source_names":set(),
               "secondary_citations":0}
    for i, ref in enumerate(claims, 1):
        try:
            key = (ref["indicator_type"],ref["indicator"],ref["framework"])
            candidate = indexed.get(key)
            if candidate is None:
                raise ValueError("indicator is not an ARTEX review candidate")
            if candidate.indicator_type not in {"ipv4", "ipv6"}:
                raise ValueError("pilot source audit supports IPs only")
            addr = ipaddress.ip_address(candidate.indicator)
            if addr.version != (4 if candidate.indicator_type=="ipv4" else 6) or not addr.is_global:
                raise ValueError("source IP must be globally routable")
            name = ref["source"]
            policy = sources.get(name)
            if not isinstance(policy, dict) or policy.get("enabled") is not True:
                raise ValueError("source not approved")
            if policy.get("body_redistribution_allowed") is not False:
                raise ValueError("only citation metadata is permitted")
            if ref["source_url"] != policy["source_url"]:
                raise ValueError("report URL not on exact allowlist")
            if ref["report_published"] != policy["report_published"]:
                raise ValueError("report publication date mismatch")
            role = ref["source_role"]
            if role not in policy["allowed_roles"]:
                raise ValueError("unsupported source attribution role")
            expected = (policy["secondary_references"].get(role) if role == SECONDARY_ROLE
                        else policy["origin_group"])
            if ref["origin_group"] != expected or not isinstance(expected, str) or not expected:
                raise ValueError("improper original-source linkage")
            if role in ORIGINAL_ROLES and ref.get("claim") not in {
                "framework_association", "historical_infrastructure_overlap"}:
                raise ValueError("unexpected original report claim")
            if role == SECONDARY_ROLE and ref.get("claim") != "framework_association":
                raise ValueError("secondary citation must only claim association")
            if not isinstance(ref.get("passage_reference"), str) or not ref["passage_reference"].strip():
                raise ValueError("missing passage reference")
            published = date.fromisoformat(ref["report_published"])
            observed = (date.fromisoformat(ref["observation_end"])
                        if ref.get("observation_end") else published)
            if observed > published or published > now.date():
                raise ValueError("future observation or publication")
            expiration = datetime.combine(observed, time.max, timezone.utc) + timedelta(days=7)
            dedupe = (name, candidate.indicator_id, role)
            if dedupe in seen:
                raise ValueError("duplicate source observation")
            seen.add(dedupe)
            expired = expiration <= now
            record = {
                "indicator_id": candidate.indicator_id,
                "indicator": candidate.indicator,
                "source": name,
                "source_url": ref["source_url"],
                "report_date": ref["report_published"],
                "observed_until": observed.isoformat(),
                "observation_basis": ("explicit_reported_end" if ref.get("observation_end")
                                      else "report_date_proxy"),
                "source_role": role,
                "original_source_group": expected,
                "original_telemetry": role in ORIGINAL_ROLES,
                "citation_of_other_source": role == SECONDARY_ROLE,
                "freshness": "historical" if expired else "within_window",
                "valid_until": expiration.isoformat(),
                "framework_directly_verified": False,
                "current_maliciousness_verified": False,
                "redistributed_source_body": False,
                "passage_reference": ref["passage_reference"],
            }
            findings[candidate.indicator_id].append(record)
            summary["accepted"] += 1
            summary["source_names"].add(name)
            summary["expired"] += int(expired)
            summary["secondary_citations"] += int(role == SECONDARY_ROLE)
        except (KeyError, ValueError, TypeError, OverflowError) as exc:
            raise ValueError("invalid curated report reference " + str(i) + ": " + str(exc)) from exc
    details = {}
    for candidate in candidates:
        records = findings.get(candidate.indicator_id, [])
        groups = sorted({r["original_source_group"] for r in records
                         if r["original_telemetry"]})
        details[candidate.indicator_id] = {
            "indicator_id":candidate.indicator_id, "indicator":candidate.indicator,
            "original_historical_source_groups":groups,
            "original_historical_group_count":len(groups),
            "reviewed_publication_refs":len(records),
            "historical_refs":sum(r["freshness"]=="historical" for r in records),
            "independent_verified_groups":0,
            "approval_status":"pending", "promotion_allowed":False,
        }
    result = {
        "curated_reference_count":summary["accepted"],
        "original_publication_sources":sorted(summary["source_names"]),
        "secondary_citation_count":summary["secondary_citations"],
        "historical_reference_count":summary["expired"],
        "candidates_with_two_or_more_original_historical_sources":sum(
            d["original_historical_group_count"]>=2 for d in details.values()),
        "independent_verified_groups":0, "promoted":0, "live_requests":0,
        "metadata_only":True,
    }
    return details, [r for recs in findings.values() for r in recs], result
