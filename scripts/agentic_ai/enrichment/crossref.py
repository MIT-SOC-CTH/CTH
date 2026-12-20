"""Offline aggregation only. Provider claims never establish independent attribution."""
from datetime import datetime

def aggregate(candidate, records, now):
    if now.utcoffset() is None:
        raise ValueError("timezone required")
    accepted = {}
    rejected = 0
    for e in records:
        if (e.indicator_id != candidate.indicator_id or
            e.queried_indicator != candidate.indicator or
            e.matched_indicator != candidate.indicator or e.match_scope != "exact"):
            rejected += 1
            continue
        try:
            retrieved = datetime.fromisoformat(e.retrieved_at)
            expiry = datetime.fromisoformat(e.expires_at)
            if not retrieved <= now < expiry:
                raise ValueError("stale")
        except (ValueError, TypeError):
            rejected += 1
            continue
        if e.result not in {"malicious","benign","association","contradicted","known_file"}:
            rejected += 1
            continue
        accepted[e.record()["evidence_id"]] = e
    # Provider labels are not proof of independent original observations.
    return {"indicator_id": candidate.indicator_id,
            "evidence_ids": sorted(accepted),
            "provider_count": len({e.provider for e in accepted.values()}),
            "claimed_origin_groups": sorted({e.independence_group for e in accepted.values() if e.independence_group}),
            "results": sorted({e.result for e in accepted.values()}),
            "rejected": rejected, "independent_verified_groups": 0,
            "status": "pending_review", "promoted": False}
