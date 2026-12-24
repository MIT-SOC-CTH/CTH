"""Build the repository's review-only IOC and HTTP fingerprint catalog.

This file is the candidate list, NOT the approved IOC registry.
No enrichment, reputation claim, automated promotion or network requests.
"""
import argparse
import csv
import io
import ipaddress
import json
import unicodedata
from datetime import date
from pathlib import Path

from scripts.agentic_ai.sync_iocs import FIELDS
from scripts.agentic_ai.validate_iocs import normalize, semantics

EXACT_TYPES = frozenset({"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"})
TYPES = EXACT_TYPES | {"user_agent"}


def safe_user_agent(value):
    """Keep literal normalized values; leave unsafe CSV cells in the source."""
    return (0 < len(value.encode("utf-8")) <= 2048
            and not value.lstrip().startswith(("=", "+", "-", "@"))
            and not any(unicodedata.category(c).startswith("C") for c in value))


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
        expected = ("http_fingerprint", "review_required") if kind == "user_agent" else ("ioc_candidate", "exact")
        if semantics(kind, indicator) != expected:
            raise ValueError("unexpected candidate semantics")
        if (r["classification"] != expected[0] or
                r["match_type"] != expected[1] or
                r["recommended_action"] != "review_only" or
                r["malicious_confidence"] or r["framework_confidence"] or
                r["validation_error"]):
            raise ValueError("unverified IOC requires pending-review state")
        if kind == "user_agent" and not safe_user_agent(indicator):
            # Never mutate a literal request header or export a spreadsheet formula.
            continue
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
        if kind == "user_agent":
            # Keep the full original source in pending_review.csv; sanitize
            # optional descriptive fields only, never the literal User-Agent.
            for field in ("framework", "source_confidence", "source_url", "source_snapshot_sha256"):
                out[field] = _safe_for_csv(out[field])
        out["status"] = "pending_review"
        out["recommended_action"] = "review_only"
        out["framework_confidence"] = ""
        out["malicious_confidence"] = ""
        result.append(out)
    if not any(row["indicator_type"] in EXACT_TYPES for row in result):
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
            "exact_ioc_records": sum(r["indicator_type"] in EXACT_TYPES for r in rows),
            "user_agent_records": sum(r["indicator_type"] == "user_agent" for r in rows),
            "status": "pending_review", "promoted": 0,
            "approved_master_modified": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(generate(args.input, args.output), sort_keys=True))
