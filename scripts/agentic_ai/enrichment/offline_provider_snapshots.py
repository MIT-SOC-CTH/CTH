"""Offline TI snapshot ingestion and provisional, non-actionable assessments.

No network requests, no live credentials, no promotions, no source text replay.
Third-party assertions are NOT proof of origin independence or maliciousness.
"""
import ipaddress
import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from scripts.agentic_ai.intelligence_models import Candidate, Evidence

SUPPORTED = frozenset({"ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5"})
AXIS = {"malicious": "maliciousness", "association": "framework"}
CONTEXT_ONLY = frozenset({"known_file"})
CONFLICT = frozenset({"benign", "contradicted"})
ALLOWED_RESULTS = frozenset(AXIS) | CONTEXT_ONLY | CONFLICT
FRESHNESS_DAYS = {"ipv4": 7, "ipv6": 7, "url": 7, "domain": 30,
                  "sha256": 365, "sha1": 365, "md5": 365}
SCHEMA_VERSION = 1


def _parse_utc(value):
    if not isinstance(value, str) or not value:
        raise ValueError("missing evidence timestamp")
    try:
        dt = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("invalid evidence timestamp") from exc
    if dt.utcoffset() is None:
        raise ValueError("timestamp must have a timezone")
    return dt.astimezone(timezone.utc)


def _pairs(items):
    out = {}
    for key, value in items:
        if key in out:
            raise ValueError("duplicate JSON key in provider snapshot")
        out[key] = value
    return out


def _policy(policy):
    if not isinstance(policy, dict) or policy.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("invalid offline snapshot policy")
    if policy.get("network_enabled") is not False or policy.get("auto_promote") is not False:
        raise ValueError("offline and no-promotion controls required")
    if not isinstance(policy.get("providers"), dict):
        raise ValueError("snapshot provider registry required")
    limit = policy.get("max_records")
    if type(limit) is not int or not 1 <= limit <= 10000:
        raise ValueError("invalid snapshot record limit")
    return limit


def ingest(candidates, snapshot_path, policy, as_of):
    """Return minimal accepted evidence and diagnostics; never write to disk.

    Source-specific assertions must be from a locally enabled, licensed registry.
    A claimed origin_group is never *verified* merely by being supplied.
    """
    if as_of.utcoffset() is None:
        raise ValueError("timezone-aware as-of required")
    as_of = as_of.astimezone(timezone.utc)
    max_records = _policy(policy)
    lookup = {(c.indicator_type, c.indicator, c.framework): c for c in candidates}
    if len(lookup) != len(candidates):
        raise ValueError("ambiguous duplicate candidate identities")
    data = Path(snapshot_path).read_bytes()
    if len(data) > 5_000_000:
        raise ValueError("snapshot too large")
    try:
        lines = data.decode("utf-8-sig").splitlines()
    except UnicodeError as exc:
        raise ValueError("UTF-8 snapshot required") from exc
    lines = [line for line in lines if line.strip()]
    if len(lines) > max_records:
        raise ValueError("snapshot record limit exceeded")
    accepted = defaultdict(list)
    identifiers = set()
    scored_reference_origins = {}
    for n, line in enumerate(lines, 1):
        try:
            claim = json.loads(line, object_pairs_hook=_pairs)
            if not isinstance(claim, dict) or claim.get("schema_version") != 1:
                raise ValueError("unexpected snapshot record schema")
            name = claim["provider"]
            p = policy["providers"].get(name)
            if not isinstance(p, dict) or p.get("offline_ingest_enabled") is not True:
                raise ValueError("provider not enabled for offline ingestion")
            if p.get("license_status") not in {"eligible", "eligible_context_only"}:
                raise ValueError("provider license not authorized")
            if not p.get("data_license") or not p.get("attribution"):
                raise ValueError("license attribution missing")
            key = (claim["indicator_type"], claim["indicator"], claim["framework"])
            candidate = lookup.get(key)
            if candidate is None or candidate.indicator_type not in SUPPORTED:
                raise ValueError("unknown or unsupported candidate")
            if candidate.indicator_type not in p.get("allowed_types", []):
                raise ValueError("provider type not allowed")
            result = claim["result"]
            if result not in ALLOWED_RESULTS or result not in p.get("allowed_results", []):
                raise ValueError("result not permitted for this provider")
            if p.get("license_status") == "eligible_context_only" and result not in CONTEXT_ONLY:
                raise ValueError("context source cannot assert maliciousness")
            if not isinstance(claim.get("record_id"), str) or not 1 <= len(claim["record_id"]) <= 256:
                raise ValueError("invalid provider record ID")
            origin = claim.get("origin_group")
            if (not isinstance(origin, str) or not 1 <= len(origin) <= 128
                    or origin != origin.strip()):
                raise ValueError("invalid source origin")
            if result in AXIS and origin == name:
                raise ValueError("provider label alone is not original-source provenance")
            url = urlsplit(claim["source_url"])
            if (url.scheme != "https" or not url.hostname or url.username or url.password
                    or url.hostname.lower() not in p.get("source_hosts", [])
                    or any(x in claim["source_url"] for x in ("\n", "\r", "\t"))):
                raise ValueError("provider reference URL not approved")
            observed = _parse_utc(claim["observed_at"])
            retrieved = _parse_utc(claim["retrieved_at"])
            expiry = _parse_utc(claim["expires_at"])
            if observed > retrieved or retrieved > as_of or expiry <= observed:
                raise ValueError("invalid observation chronology")
            validity = FRESHNESS_DAYS[candidate.indicator_type]
            if expiry > observed + timedelta(days=validity):
                raise ValueError("expiry exceeds indicator-type TTL")
            if expiry > retrieved + timedelta(days=validity):
                raise ValueError("expiry exceeds evidence age limit")
            if candidate.indicator_type in {"ipv4", "ipv6"}:
                if not ipaddress.ip_address(candidate.indicator).is_global:
                    raise ValueError("non-global IP not eligible")
            ident = (name, candidate.indicator_id, claim["record_id"])
            if ident in identifiers:
                raise ValueError("duplicate provider record")
            identifiers.add(ident)
            if result in AXIS:
                # A report URL is not proof of independence. Conservatively
                # treat the same host/path as one reference, even when tracking
                # queries, section fragments or provider labels differ.
                reference = (candidate.indicator_id, url.hostname.lower(),
                             url.path.rstrip("/") or "/")
                previous_origin = scored_reference_origins.setdefault(reference, origin)
                if previous_origin != origin:
                    raise ValueError("conflicting origin groups for the same source reference")
            evidence = Evidence(
                candidate.indicator_id, name, result,
                retrieved.isoformat(), source_url=claim["source_url"],
                independence_group=origin,
                observed_at=observed.isoformat(), expires_at=expiry.isoformat(),
                queried_indicator=candidate.indicator, matched_indicator=candidate.indicator,
                match_scope="exact", provider_record_id=claim["record_id"],
                data_license=p["data_license"], attribution=p["attribution"],
                redistribution_allowed=False,
                origin_reference=origin)
            accepted[candidate.indicator_id].append(evidence)
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            raise ValueError("invalid offline snapshot at line " + str(n) + ": " + str(exc)) from exc
    return accepted, len(lines)


def assess(candidate, records, as_of):
    """Heuristic points are triage aids only, never validated confidence."""
    if as_of.utcoffset() is None:
        raise ValueError("timezone-aware as-of required")
    as_of = as_of.astimezone(timezone.utc)
    groups = {"framework": set(), "maliciousness": set()}
    historical = 0
    context = 0
    conflicts = 0
    seen_ids = set()
    for e in records:
        if (e.indicator_id != candidate.indicator_id or
                e.queried_indicator != candidate.indicator or
                e.matched_indicator != candidate.indicator or e.match_scope != "exact"):
            raise ValueError("evidence identity mismatch")
        eid = e.record()["evidence_id"]
        if eid in seen_ids:
            continue
        seen_ids.add(eid)
        expiry = _parse_utc(e.expires_at)
        if expiry <= as_of:
            historical += 1
            continue
        if e.result in AXIS:
            groups[AXIS[e.result]].add(e.independence_group)
        elif e.result in CONTEXT_ONLY:
            context += 1
        elif e.result in CONFLICT:
            conflicts += 1
    # Points are intentionally capped and not probabilistic confidence.
    points = {axis: min(100, 60 if len(origins) == 1 else
                 100 if len(origins) >= 2 else 0)
              for axis, origins in groups.items()}
    return {
        "indicator_id": candidate.indicator_id,
        "provisional_framework_points": points["framework"],
        "provisional_maliciousness_points": points["maliciousness"],
        "claimed_framework_origin_groups": len(groups["framework"]),
        "claimed_maliciousness_origin_groups": len(groups["maliciousness"]),
        "independent_verified_groups": 0,
        "historical_records": historical,
        "context_only_records": context,
        "contradicting_records": conflicts,
        "disposition": "conflicting_claims_hunt_only" if conflicts else "pending_analyst_review",
        "status": "pending_review",
        "approval_status": "pending",
        "promoted": False,
        "auto_block": False,
    }


def run_candidates(candidates, snapshot_path, policy_path, as_of):
    policy = json.loads(Path(policy_path).read_text(encoding="utf-8"), object_pairs_hook=_pairs)
    claims, count = ingest(candidates, snapshot_path, policy, as_of)
    results = [assess(c, claims.get(c.indicator_id, []), as_of) for c in candidates]
    return results, {
        "offline_snapshot_records": count,
        "candidates_assessed": len(results),
        "provider_names": sorted({e.provider for records in claims.values() for e in records}),
        "provisional_only": True,
        "verified_independent_groups": 0,
        "promoted": 0,
        "live_requests": 0,
    }
