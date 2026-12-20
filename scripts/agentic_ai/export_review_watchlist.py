"""Export unverified IOC *candidates* as Sentinel-compatible, review-only CSVs.

This never calls Azure, changes the approved IOC master, marks items malicious,
or creates detection/blocking rules. Source columns are intentionally minimal.
"""
import argparse
import csv
import hashlib
import ipaddress
import json
import re
from collections import Counter
from pathlib import Path
from scripts.agentic_ai.sync_iocs import FIELDS
from scripts.agentic_ai.validate_iocs import normalize, semantics

TYPES = frozenset({"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"})
COLS = ["Indicator", "IndicatorType", "Framework", "ReportedDate",
        "VerificationStatus", "Maliciousness", "RecommendedAction"]
MAX_BYTES = 3_800_000
MAX_LINE = 10_000


def _read(path):
    raw = path.read_bytes()
    if len(raw) > 10_000_000:
        raise ValueError("input snapshot too large")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError as exc:
        raise ValueError("input must be UTF-8 CSV") from exc
    import io
    reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
    if reader.fieldnames != FIELDS:
        raise ValueError("unexpected candidate schema")
    rows = list(reader)
    if not rows or any(None in r or any(v is None for v in r.values()) for r in rows):
        raise ValueError("empty or malformed input snapshot")
    return rows, hashlib.sha256(raw).hexdigest()


def _safe_metadata(value):
    if not isinstance(value, str) or not value or len(value) > 250:
        raise ValueError("invalid review metadata")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_. +:/-]*", value):
        raise ValueError("untrusted CSV metadata")
    return value


def _format(rows):
    exact = {}
    by_type = Counter()
    for r in rows:
        if r["status"] != "pending_review":
            continue
        if r["indicator_type"] not in TYPES:
            continue
        kind, indicator = normalize(r["indicator_type"], r["indicator"])
        if (kind, indicator) != (r["indicator_type"], r["indicator"]):
            raise ValueError("noncanonical candidate")
        classification, match = semantics(kind, indicator)
        if (classification, match) != ("ioc_candidate", "exact"):
            raise ValueError("non-exact candidate")
        if r["classification"] != classification or r["match_type"] != match:
            raise ValueError("mismatched upstream classification")
        if r["recommended_action"] != "review_only":
            raise ValueError("unexpected proposed action")
        if r["malicious_confidence"] or r["framework_confidence"]:
            raise ValueError("unapproved confidence must not be distributed")
        frm = _safe_metadata(r["framework"])
        reported = r["reported"]
        # Report date is a date of publication/claim, NOT evidence of last-seen.
        from datetime import date
        date.fromisoformat(reported)
        if kind in ("ipv4", "ipv6") and not ipaddress.ip_address(indicator).is_global:
            # Non-global addresses are contextual, not cross-tenant IP indicators.
            continue
        key = (kind, indicator)
        prior = exact.get(key)
        if prior is None:
            exact[key] = {
                "Indicator": indicator, "IndicatorType": kind,
                "_frameworks": {frm}, "_reported": {reported},
                "VerificationStatus": "unverified_pending_review",
                "Maliciousness": "unknown", "RecommendedAction": "review_only"}
        else:
            prior["_frameworks"].add(frm)
            prior["_reported"].add(reported)
    out = []
    for (kind, _), item in sorted(exact.items()):
        item["Framework"] = ";".join(sorted(item.pop("_frameworks")))
        item["ReportedDate"] = max(item.pop("_reported"))
        out.append(item)
        by_type[kind] += 1
    if not out:
        raise ValueError("no eligible exact-match IOC candidates")
    return out, dict(sorted(by_type.items()))


def _write(path, records):
    with path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLS, lineterminator="\n",
                                extrasaction="raise")
        writer.writeheader()
        writer.writerows(records)
    contents = path.read_bytes()
    if len(contents) > MAX_BYTES or any(len(line) > MAX_LINE for line in contents.splitlines()):
        raise ValueError("watchlist exceeds local Sentinel CSV limits")
    return hashlib.sha256(contents).hexdigest()


def build(source, output):
    rows, digest = _read(source)
    data, counts = _format(rows)
    ip_data = [r for r in data if r["IndicatorType"] in ("ipv4", "ipv6")]
    if output.exists():
        raise FileExistsError("output directory already exists")
    output.mkdir(parents=True, exist_ok=False)
    all_sha = _write(output / "sentinel_review_iocs.csv", data)
    ip_sha = _write(output / "sentinel_review_ips.csv", ip_data)
    report = {
        "schema_version": 1, "source_sha256": digest,
        "source_rows": len(rows), "exact_match_candidate_count": len(data),
        "ip_candidate_count": len(ip_data), "by_type": counts,
        "non_ioc_context_or_excluded_rows": len(rows) - len(data),
        "watchlist_search_key_column": "Indicator",
        "status": "review_only", "maliciousness": "unknown",
        "master_modified": False, "live_enrichment": False,
        "analyst_approved": 0, "promoted": 0, "azure_deployed": False,
        "csv_sha256": {"sentinel_review_iocs.csv": all_sha,
                       "sentinel_review_ips.csv": ip_sha},
    }
    (output / "feed_report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                            encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.input, args.output), sort_keys=True))
