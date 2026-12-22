"""Bounded, explicitly allowlisted public IOC cross-reference for personal use."""
import argparse
import csv
import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from scripts.agentic_ai.enrichment.public_feed_review import catalog
from scripts.agentic_ai.enrichment.virustotal_review import assess, lookup, request_for, normalize_public, SPECS

BATCH_LIMIT = 5
UTC_DAILY_LIMIT = 20
MIN_INTERVAL = 21
MIN_REFRESH = timedelta(hours=24)


def _timestamp(value):
    dt = datetime.fromisoformat(value)
    if dt.utcoffset() is None:
        raise ValueError("missing timezone")
    return dt.astimezone(timezone.utc)


def approved_iocs(policy):
    entries = policy.get("approved_public_iocs")
    if policy.get("schema_version") != 1 or not isinstance(entries, list) or not entries:
        raise ValueError("nonempty explicitly approved public IOC allowlist required")
    approved = {}
    for entry in entries:
        kind = entry["indicator_type"]
        value = normalize_public(kind, entry["indicator"])
        ident = kind + "|" + value
        origin = urlsplit(entry["public_source"])
        if (origin.scheme != "https" or not origin.hostname or origin.username or origin.password
                or value != entry["indicator"] or ident in approved):
            raise ValueError("invalid or duplicate public clearance")
        approved[ident] = (kind, value, entry["public_source"])
    return approved


def run(root, policy, previous, output, key, transport=lookup,
        clock=lambda: datetime.now(timezone.utc), sleep=time.sleep):
    if policy.get("enabled") is not True:
        raise PermissionError("scheduled VirusTotal is disabled in configuration")
    now = clock().astimezone(timezone.utc)
    approved = approved_iocs(policy)
    _, count, blob = catalog(root)  # validates integrity of complete prepared snapshot
    with (root / "agentic_ai_iocs.csv").open(encoding="utf-8-sig", newline="") as stream:
        rows = csv.DictReader(stream, strict=True)
        candidates = {row["indicator_type"] + "|" + row["indicator"] for row in rows if row["indicator_type"] in SPECS}
    selected = sorted(set(approved) & candidates)
    if selected:
        kind, value, _ = approved[selected[0]]
        request_for(kind, value, key)  # authorization/format check before network
    today = now.date().isoformat()
    attempts = 0
    cached = {}
    if previous is not None:
        if previous.get("schema_version") != 1 or previous.get("provider") != "virustotal":
            raise ValueError("invalid previous VT report")
        attempts = previous["attempts_today"] if previous["attempt_day"] == today else 0
        if type(attempts) is not int or not 0 <= attempts <= UTC_DAILY_LIMIT:
            raise ValueError("invalid previous quota ledger")
        for h, row in previous["records"].items():
            if h in selected:
                last = _timestamp(row["last_attempt_at"])
                if last > now or row.get("approved_for_blocking") is not False:
                    raise ValueError("invalid previous evidence state")
                cached[h] = row
    # Oldest and previously unqueried hashes first; retry at most daily.
    due = sorted([h for h in selected if h not in cached
                  or now - _timestamp(cached[h]["last_attempt_at"]) >= MIN_REFRESH],
                 key=lambda h: (_timestamp(cached[h]["last_attempt_at"]) if h in cached
                                else datetime.min.replace(tzinfo=timezone.utc), h))
    budget = min(BATCH_LIMIT, UTC_DAILY_LIMIT - attempts)
    # Cover all four requested categories early, rather than exhausting one
    # type alphabetically. Within each category, keep oldest/unqueried first.
    buckets = {name: [] for name in ('ip', 'hash', 'domain', 'url')}
    for h in due:
        kind = approved[h][0]
        category = 'ip' if kind in {'ipv4','ipv6'} else 'hash' if kind in {'sha256','md5'} else kind
        buckets[category].append(h)
    ordered = []
    while any(buckets.values()) and len(ordered) < budget:
        for bucket in buckets.values():
            if bucket and len(ordered) < budget:
                ordered.append(bucket.pop(0))
    made = 0
    stop_reason = "completed"
    for h in ordered:
        if made:
            sleep(MIN_INTERVAL)
        if clock().astimezone(timezone.utc).date().isoformat() != today:
            stop_reason = "utc_day_boundary"
            break
        attempted = clock().astimezone(timezone.utc)
        made += 1
        attempts += 1
        status = None
        try:
            kind, value, _ = approved[h]
            status, body = transport(kind, value, key)
            result = assess(kind, value, status, body, attempted)
        except OSError:
            result = {"result": "unavailable"}
        except ValueError:
            result = {"result": "invalid_response"}
        result.update(last_attempt_at=attempted.isoformat(), http_status=status,
                      approved_for_blocking=False, promoted=0)
        cached[h] = result
        if result["result"] not in {"ti_matched", "report_found", "not_found"}:
            stop_reason = result["result"]
            break
    if due and not budget:
        stop_reason = "daily_budget_exhausted"
    completed = clock().astimezone(timezone.utc)
    results = {}
    for h in selected:
        if h not in cached:
            continue
        row = dict(cached[h])
        expiration = row.get("analysis_valid_until")
        current_match = (row.get("result") == "ti_matched" and expiration
                         and completed < _timestamp(expiration))
        row["current_ti_match"] = bool(current_match)
        row["effective_status"] = ("ti_matched" if current_match else
                                   "historical_ti_match" if row.get("result") == "ti_matched"
                                   else row["result"])
        row["indicator_type"], row["indicator"], row["public_source"] = approved[h]
        results[h] = row
    report = {
        "schema_version": 1, "provider": "virustotal", "completed_at": completed.isoformat(),
        "catalog_git_blob_sha1": blob, "catalog_rows": count,
        "approved_public_iocs": len(approved), "eligible_iocs": len(selected),
        "removed_or_absent_iocs": len(set(approved) - candidates),
        "requests_this_run": made, "attempt_day": today, "attempts_today": attempts,
        "daily_budget": UTC_DAILY_LIMIT, "per_run_budget": BATCH_LIMIT,
        "stop_reason": stop_reason, "records": results,
        "current_ti_matched_iocs": sum(row["current_ti_match"] for row in results.values()),
        "pending_unqueried": len(set(selected) - results.keys()),
        "promoted": 0, "no_match_means_safe": False,
        "framework_attribution": "not_assessed",
    }
    output.mkdir(parents=True, exist_ok=False)
    (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--catalog-dir", type=Path, required=True)
    p.add_argument("--policy", type=Path, default=Path("config/virustotal_public_iocs.json"))
    p.add_argument("--previous", type=Path)
    p.add_argument("--output", type=Path, default=Path("virustotal-batch-report"))
    args = p.parse_args()
    result = run(args.catalog_dir, json.loads(args.policy.read_text()),
                 json.loads(args.previous.read_text()) if args.previous else None,
                 args.output, os.environ.get("VT_API_KEY"))
    print(json.dumps({k: v for k, v in result.items() if k != "records"}, indent=2))
