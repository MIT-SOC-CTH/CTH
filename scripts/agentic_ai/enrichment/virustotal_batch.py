"""Bounded, explicitly allowlisted public IOC cross-reference for personal use."""
import argparse
import csv
import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit
import ipaddress

from scripts.agentic_ai.enrichment.public_feed_review import catalog, _blob_id
from scripts.agentic_ai.enrichment.virustotal_review import assess, lookup, request_for, normalize_public, SPECS

BATCH_LIMIT = 50
UTC_DAILY_LIMIT = 200
MIN_INTERVAL = 21
MIN_REFRESH = timedelta(hours=24)
PUBLIC_UPSTREAM = 'https://github.com/ThreatDefence/agentic-attack-detections/blob/main/iocs/indicators.csv'
PRIVATE_SUFFIXES = ('.local', '.internal', '.lan', '.home', '.localhost', '.invalid', '.test', '.example', '.onion')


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


def _source_blob(root):
    status = json.loads((root / "catalog_status.json").read_text(encoding="utf-8"))
    data = (root / "pending_review.csv").read_bytes()
    blob = _blob_id(data)
    if status.get("source_git_blob_sha1") != blob:
        raise ValueError("review snapshot provenance mismatch")
    return blob


def discover_public(candidates, approved, root):
    """Only derive candidates from the verified public-upstream prepared catalog."""
    pending, excluded = {}, 0
    try:
        source_blob = _source_blob(root)
    except (OSError, ValueError):
        return pending, len(candidates - approved.keys()), None
    for ident in sorted(candidates - approved.keys()):
        kind, value = ident.split("|", 1)
        try:
            if normalize_public(kind, value) != value:
                raise ValueError("noncanonical")
            host = urlsplit(value).hostname if kind == "url" else value if kind == "domain" else None
            if host:
                try:
                    address = ipaddress.ip_address(host)
                except ValueError:
                    if host.lower().endswith(PRIVATE_SUFFIXES):
                        raise ValueError("private or reserved name")
                else:
                    if not address.is_global:
                        raise ValueError("private address")
            pending[ident] = (kind, value, PUBLIC_UPSTREAM)
        except (ValueError, TypeError):
            excluded += 1
    return pending, excluded, source_blob


def refresh_due(kind, row, now):
    last = _timestamp(row["last_attempt_at"])
    if now - last < MIN_REFRESH:
        return False
    result = row.get("result")
    if result in {"authentication_or_access_failed", "quota_or_rate_limit", "unavailable", "invalid_response"}:
        return True
    expiry = row.get("analysis_valid_until")
    if result == "ti_matched" and expiry:
        valid_until = _timestamp(expiry)
        # Revalidate shortly before current evidence expires; still avoid daily
        # churn for persistent historical provider reports.
        lead = timedelta(days=7 if kind in {"sha256", "md5"} else 1)
        if valid_until > last:
            return now >= valid_until - lead
    delay = timedelta(days=30 if kind in {"sha256", "md5"} else 7)
    return now - last >= delay


def round_robin(due, approved, limit):
    buckets = {name: [] for name in ('ip', 'hash', 'domain', 'url')}
    for ident in due:
        kind = approved[ident][0]
        category = 'ip' if kind in {'ipv4','ipv6'} else 'hash' if kind in {'sha256','md5'} else kind
        buckets[category].append(ident)
    ordered = []
    while any(buckets.values()) and len(ordered) < limit:
        for bucket in buckets.values():
            if bucket and len(ordered) < limit:
                ordered.append(bucket.pop(0))
    return ordered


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
    explicitly_approved = set(approved)
    discovered, excluded, source_blob = discover_public(candidates, approved, root)
    auto_include = policy.get("auto_include_future_public_upstream_iocs") is True
    if auto_include:
        approved.update(discovered)
    selected = sorted(set(approved) & candidates)
    if selected:
        kind, value, _ = approved[selected[0]]
        request_for(kind, value, key)  # authorization/format check before network
    today = now.date().isoformat()
    attempts = 0
    cached = {}
    last_request = None
    if previous is not None:
        if previous.get("schema_version") != 1 or previous.get("provider") != "virustotal":
            raise ValueError("invalid previous VT report")
        attempts = previous["attempts_today"] if previous["attempt_day"] == today else 0
        if type(attempts) is not int or not 0 <= attempts <= UTC_DAILY_LIMIT:
            raise ValueError("invalid previous quota ledger")
        last_request = (_timestamp(previous["last_request_at"])
                        if previous.get("last_request_at") else None)
        for row in previous["records"].values():
            observed_attempt = _timestamp(row["last_attempt_at"])
            if last_request is None or observed_attempt > last_request:
                last_request = observed_attempt
        if last_request is not None and last_request > now:
            raise ValueError("future quota ledger")
        for h, row in previous["records"].items():
            if h in selected:
                last = _timestamp(row["last_attempt_at"])
                if last > now or row.get("approved_for_blocking") is not False:
                    raise ValueError("invalid previous evidence state")
                cached[h] = row
    # No already-checked IOC can consume a slot while a new eligible value waits.
    never_checked = sorted(h for h in selected if h not in cached)
    recheck = sorted([h for h in selected if h in cached and refresh_due(approved[h][0], cached[h], now)],
                     key=lambda h: (_timestamp(cached[h]["last_attempt_at"]), h))
    due = never_checked + recheck
    budget = min(BATCH_LIMIT, UTC_DAILY_LIMIT - attempts)
    ordered = round_robin(never_checked, approved, budget)
    ordered += round_robin(recheck, approved, budget - len(ordered))
    made = 0
    stop_reason = "completed"
    for h in ordered:
        if made:
            sleep(MIN_INTERVAL)
        elif last_request is not None:
            wait = MIN_INTERVAL - (clock().astimezone(timezone.utc) - last_request).total_seconds()
            if wait > 0:
                sleep(wait)
        if clock().astimezone(timezone.utc).date().isoformat() != today:
            stop_reason = "utc_day_boundary"
            break
        attempted = clock().astimezone(timezone.utc)
        last_request = attempted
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
        "approved_public_iocs": len(approved), "explicitly_approved_iocs": len(explicitly_approved),
        "eligible_iocs": len(selected), "source_snapshot_blob": source_blob,
        "future_public_auto_include": auto_include,
        "pending_public_clearance": [] if auto_include else [
            {"indicator_type": k, "indicator": value, "public_source": src}
            for k, value, src in discovered.values()],
        "excluded_new_values": excluded, "newly_discovered_public_iocs": len(discovered),
        "removed_or_absent_iocs": len(set(approved) - candidates),
        "requests_this_run": made, "attempt_day": today, "attempts_today": attempts,
        "daily_budget": UTC_DAILY_LIMIT, "per_run_budget": BATCH_LIMIT,
        "last_request_at": last_request.isoformat() if last_request else None,
        "stop_reason": stop_reason, "records": results,
        "current_ti_matched_iocs": sum(row["current_ti_match"] for row in results.values()),
        "pending_unqueried": len(set(selected) - results.keys()),
        "never_checked_due_at_start": len(never_checked), "revalidation_due_at_start": len(recheck),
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
    print(json.dumps({k: v for k, v in result.items() if k not in {"records", "pending_public_clearance"}}, indent=2))
