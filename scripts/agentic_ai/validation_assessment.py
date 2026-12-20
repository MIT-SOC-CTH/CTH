"""Offline assessment of analyst-reviewed claims; never publishes indicators."""
from datetime import datetime

def assess(candidate, claims, policy, now):
    if policy.get("network_enabled") is not False or policy.get("auto_promote") is not False or policy.get("require_analyst_review") is not True:
        raise ValueError("review-only policy required")
    if now.utcoffset() is None:
        raise ValueError("timezone required")
    scores = {"framework": {}, "malicious": {}}
    conflicts = set()
    for claim in claims:
        if claim.get("indicator_id") != candidate.indicator_id or claim.get("review_status") != "verified":
            continue
        if claim.get("matched_indicator") != candidate.indicator or claim.get("match_scope") != "exact":
            continue
        axis = claim.get("axis")
        if axis not in scores or not claim.get("independence_group") or not claim.get("source_url") or not claim.get("reviewer"):
            continue
        try:
            expiry = datetime.fromisoformat(claim["expires_at"])
            observed = datetime.fromisoformat(claim["observed_at"])
            if not observed <= now < expiry:
                continue
        except (ValueError, TypeError, KeyError):
            continue
        if claim.get("verdict") == "contradicted":
            conflicts.add(axis)
        elif claim.get("verdict") == "supports" and claim.get("strength") in policy["weights"]:
            group = claim["independence_group"]
            scores[axis][group] = max(scores[axis].get(group, 0), policy["weights"][claim["strength"]])
    totals = {axis: min(100, sum(groups.values())) if groups else None for axis, groups in scores.items()}
    eligible = not conflicts and all(totals[a] is not None and totals[a] >= policy[a+"_threshold"] and len(scores[a]) >= policy["minimum_independent_groups"] for a in scores)
    disposition = "pending_review"
    if candidate.indicator_type not in policy["eligible_types"]:
        disposition = "hunt_only"
    elif conflicts:
        disposition = "conflicting_evidence"
    elif eligible:
        disposition = "awaiting_analyst_approval"
    return {"scores": totals, "independent_groups": {a: len(g) for a,g in scores.items()}, "conflicts": sorted(conflicts), "disposition": disposition, "promoted": False}
