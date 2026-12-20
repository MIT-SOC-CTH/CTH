"""Offline-first foundation. No scoring, approval or publication."""
import csv
import json
from pathlib import Path
from scripts.agentic_ai.intelligence_models import Candidate, Evidence, utc_now
from scripts.agentic_ai.intelligence_cache import EvidenceCache
from scripts.agentic_ai.sync_iocs import FIELDS

V2_FIELDS = FIELDS + ["schema_version", "indicator_id", "verdict", "evidence_count", "independent_source_count", "evidence_ids", "first_seen", "last_seen", "first_added", "last_validated", "valid_until", "false_positive_risk", "mitre_attack", "approval_status"]

def migrate(row):
    if None in row or not set(FIELDS).issubset(row) or any(not isinstance(row[k], str) for k in FIELDS):
        raise ValueError("missing Phase 1 fields")
    if row["status"] not in {"pending_review", "invalid", "unsupported"}:
        raise ValueError("unexpected Phase 1 status")
    c = Candidate(row["indicator_type"], row["indicator"], row["framework"])
    result = {k: row[k] for k in FIELDS}
    result.update({k: "" for k in V2_FIELDS if k not in FIELDS})
    result.update(schema_version=2, indicator_id=c.indicator_id, verdict="unknown",
                  evidence_count=0, independent_source_count=0, approval_status="pending",
                  framework_confidence="", malicious_confidence="", recommended_action="review_only")
    return result

def collect(candidate, providers, cache, policy):
    if policy.get("network_enabled") is not False or policy.get("auto_promote") is not False:
        raise ValueError("Phase 2.1 is offline and review-only")
    results = []
    for provider in providers:
        if candidate.indicator_type not in provider.supported_types:
            continue
        evidence = cache.get(provider.name, candidate.indicator_id)
        if evidence is None:
            try:
                evidence = provider.lookup(candidate)
                if not isinstance(evidence, Evidence) or evidence.indicator_id != candidate.indicator_id or evidence.provider != provider.name:
                    raise ValueError("provider evidence mismatch")
            except Exception:
                evidence = Evidence(candidate.indicator_id, provider.name, "unavailable", utc_now().isoformat())
            cache.put(evidence, policy["cache_ttl_seconds"])
        results.append(evidence)
    return results

def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    policy = json.loads(Path("config/intelligence_policy.json").read_text())
    if policy["network_enabled"] or policy["auto_promote"] or policy["providers"]:
        raise ValueError("live providers not implemented")
    # New directory only: never overwrite Phase 1 or master datasets.
    args.output.mkdir(parents=True, exist_ok=False)
    with args.input.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f, strict=True)
        if not reader.fieldnames or len(reader.fieldnames) != len(set(reader.fieldnames)) or not set(FIELDS).issubset(reader.fieldnames):
            raise ValueError("invalid input schema")
        rows = [migrate(row) for row in reader]
    with (args.output/"candidates_v2.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=V2_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    (args.output/"evidence.jsonl").write_text("", encoding="utf-8")
    (args.output/"report.json").write_text(json.dumps({"schema_version":2,"candidates":len(rows),"independently_validated":0,"promoted":0}, indent=2))
    cache = EvidenceCache(args.output/"cache.sqlite3")
    cache.close()

if __name__ == "__main__":
    main()
