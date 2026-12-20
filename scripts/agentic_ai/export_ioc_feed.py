"""Build deterministic, platform-neutral review feeds from pinned IOC candidates.

NO automatic trust, maliciousness assertion, outbound calls or approved-master writes.
The master IOC dataset is intentionally separate from this candidate feed.
"""
import argparse
import csv
from datetime import date
from hashlib import sha256
import io
import ipaddress
import json
from pathlib import Path
import re
from scripts.agentic_ai.sync_iocs import FIELDS
from scripts.agentic_ai.validate_iocs import normalize, semantics

TYPES = frozenset({"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"})
COLUMNS = ("indicator", "indicator_type", "framework", "reported",
           "verification_status", "maliciousness", "recommended_action")
OUTPUT_FILES = ("review_iocs.csv", "review_ips.csv", "review_iocs.jsonl")
MAX_FILE_BYTES = 5_000_000


def _safe_framework(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_. +:/-]{0,249}", value):
        raise ValueError("invalid or unsafe framework label")
    return value


def _snapshot(path):
    raw = path.read_bytes()
    if not raw or len(raw) > 10_000_000:
        raise ValueError("empty or oversized review snapshot")
    try:
        reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
        if reader.fieldnames != FIELDS:
            raise ValueError("unexpected IOC candidate CSV schema")
        rows = list(reader)
    except (UnicodeError, csv.Error) as exc:
        raise ValueError("malformed candidate CSV") from exc
    if not rows or any(None in r or any(v is None for v in r.values()) for r in rows):
        raise ValueError("empty or malformed IOC candidate rows")
    return raw, rows


def select(rows):
    chosen = {}
    for row in rows:
        if row["status"] != "pending_review" or row["indicator_type"] not in TYPES:
            continue
        kind, indicator = normalize(row["indicator_type"], row["indicator"])
        if (kind, indicator) != (row["indicator_type"], row["indicator"]):
            raise ValueError("noncanonical indicator")
        classification, match_type = semantics(kind, indicator)
        if (classification, match_type) != ("ioc_candidate", "exact"):
            raise ValueError("unsupported exact-match semantics")
        if (row["classification"], row["match_type"]) != (classification, match_type):
            raise ValueError("candidate semantics conflict")
        if (row["recommended_action"] != "review_only" or
                row["framework_confidence"] or row["malicious_confidence"]):
            raise ValueError("unreviewed candidate must not be promoted")
        if kind in ("ipv4", "ipv6") and not ipaddress.ip_address(indicator).is_global:
            continue
        framework = _safe_framework(row["framework"])
        reported = row["reported"]
        if date.fromisoformat(reported).isoformat() != reported:
            raise ValueError("reported date must use YYYY-MM-DD")
        item = chosen.setdefault((kind, indicator), {
            "frameworks": set(), "dates": set()
        })
        item["frameworks"].add(framework)
        item["dates"].add(reported)
    if not chosen:
        raise ValueError("no eligible exact IOC candidates")
    records = []
    for (kind, indicator), values in sorted(chosen.items()):
        records.append({
            "indicator": indicator,
            "indicator_type": kind,
            "framework": ";".join(sorted(values["frameworks"])),
            # Upstream report/publication date, NOT last seen.
            "reported": max(values["dates"]),
            "verification_status": "unverified_pending_review",
            "maliciousness": "unknown",
            "recommended_action": "review_only",
        })
    return records


def _encode_csv(records):
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(records)
    return buffer.getvalue().encode("utf-8")


def _encode_jsonl(records):
    return "".join(json.dumps(item, ensure_ascii=True, sort_keys=True,
                              separators=(",", ":")) + "\n"
                   for item in records).encode("utf-8")


def generate(source, output):
    raw, rows = _snapshot(source)
    records = select(rows)
    ips = [r for r in records if r["indicator_type"] in ("ipv4", "ipv6")]
    outputs = {
        "review_iocs.csv": _encode_csv(records),
        "review_ips.csv": _encode_csv(ips),
        "review_iocs.jsonl": _encode_jsonl(records),
    }
    if any(len(contents) > MAX_FILE_BYTES for contents in outputs.values()):
        raise ValueError("feed output exceeds size cap")
    by_type = {kind: sum(r["indicator_type"] == kind for r in records)
               for kind in sorted({r["indicator_type"] for r in records})}
    manifest = {
        "schema_version": 1, "source_sha256": sha256(raw).hexdigest(),
        "source_row_count": len(rows), "candidate_count": len(records),
        "ip_count": len(ips), "non_ioc_context_or_excluded_rows": len(rows)-len(records),
        "by_type": by_type,
        "sha256": {name: sha256(contents).hexdigest()
                   for name, contents in sorted(outputs.items())},
        "status": "unverified_pending_review",
        "maliciousness": "unknown", "recommended_action": "review_only",
        "reported_is_last_seen": False, "source_type": "upstream_review_snapshot",
        "analyst_approved": 0, "promoted": 0, "master_modified": False,
        "live_enrichment": False,
    }
    outputs["feed_manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if output.exists():
        raise FileExistsError("output directory already exists")
    output.mkdir(parents=True, exist_ok=False)
    for name, contents in outputs.items():
        with (output / name).open("xb") as handle:
            handle.write(contents)
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(generate(args.input, args.output), sort_keys=True))
