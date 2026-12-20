"""Build the repository's review-only exact-match IOC catalog.

This file is the candidate list, NOT the approved IOC registry.
No enrichment, reputation claim, automated promotion or network requests.
"""
import argparse
import csv
import io
import ipaddress
import json
from datetime import date
from pathlib import Path

from scripts.agentic_ai.sync_iocs import FIELDS
from scripts.agentic_ai.validate_iocs import normalize, semantics

TYPES = frozenset({"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"})


def _safe_for_csv(value):
    """Prevent spreadsheet formula injection in descriptive text without altering IOC."""
    if value and value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def candidate_rows(source):
    raw = source.read_bytes()
    if not raw or len(raw) > 10_000_000:
        raise ValueError("source snapshot missing or oversized")
    try:
        reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
        if reader.fieldnames != FIELDS:
            raise ValueError("candidate CSV schema changed")
        rows = list(reader)
    except (UnicodeError, csv.Error) as exc:
        raise ValueError("malformed snapshot CSV") from exc
    if not rows or any(None in r or any(v is None for v in r.values()) for r in rows):
        raise ValueError("malformed candidate record")
    result = []
    identities = set()
    for r in rows:
        if r["status"] != "pending_review" or r["indicator_type"] not in TYPES:
            continue
        kind, indicator = normalize(r["indicator_type"], r["indicator"])
        if (kind, indicator) != (r["indicator_type"], r["indicator"]):
            raise ValueError("noncanonical IOC candidate")
        if semantics(kind, indicator) != ("ioc_candidate", "exact"):
            raise ValueError("candidate cannot be exact-matched")
        if (r["classification"] != "ioc_candidate" or
                r["match_type"] != "exact" or
                r["recommended_action"] != "review_only" or
                r["malicious_confidence"] or r["framework_confidence"] or
                r["validation_error"]):
            raise ValueError("unverified IOC requires pending-review state")
        if kind in ("ipv4", "ipv6") and not ipaddress.ip_address(indicator).is_global:
            continue
        if date.fromisoformat(r["reported"]).isoformat() != r["reported"]:
            raise ValueError("invalid claim/report date")
        key = tuple(r[f] for f in ("indicator_type", "indicator", "framework", "source_url"))
        if key in identities:
            continue
        identities.add(key)
        out = {f: r[f] for f in FIELDS}
        # Source metadata is descriptive, not a validated maliciousness finding.
        for field in ("source", "actor", "description", "review_by"):
            out[field] = _safe_for_csv(out[field])
        out["status"] = "pending_review"
        out["recommended_action"] = "review_only"
        out["framework_confidence"] = ""
        out["malicious_confidence"] = ""
        result.append(out)
    if not result:
        raise ValueError("no exact-match IOC candidates")
    return sorted(result, key=lambda x: (x["indicator_type"], x["indicator"],
                                          x["framework"], x["source_url"]))


def encode_catalog(rows):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=FIELDS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue()


def generate(source, destination):
    rows = candidate_rows(source)
    payload = encode_catalog(rows)
    if len(payload.encode("utf-8")) > 5_000_000:
        raise ValueError("candidate catalog exceeds size cap")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise FileExistsError("output catalog must not already exist")
    with destination.open("x", encoding="utf-8", newline="") as f:
        f.write(payload)
    return {"catalog_records": len(rows),
            "status": "pending_review", "promoted": 0,
            "approved_master_modified": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(generate(args.input, args.output), sort_keys=True))
