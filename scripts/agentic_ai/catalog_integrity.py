"""Deterministic on-repo IOC catalog status and consistency gate.

The committed catalog is unverified reference data, NOT an approved blocklist.
This module never fetches a feed or promotes an IOC.
"""
import argparse
import csv
import hashlib
import io
import json
from collections import Counter
from pathlib import Path

from scripts.agentic_ai.publish_candidate_catalog import candidate_rows, encode_catalog
from scripts.agentic_ai.sync_iocs import FIELDS


def _blob_sha1(data):
    """Git blob object identity for reproducible source/catalog comparison."""
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()


def make_status(source, catalog):
    source_bytes = source.read_bytes()
    if not source_bytes or len(source_bytes) > 10_000_000:
        raise ValueError("invalid review snapshot size")
    try:
        reader = csv.DictReader(io.StringIO(source_bytes.decode("utf-8-sig"), newline=""), strict=True)
        if reader.fieldnames != FIELDS:
            raise ValueError("unexpected source schema")
        source_rows = list(reader)
    except (UnicodeError, csv.Error) as exc:
        raise ValueError("malformed source CSV") from exc
    if not source_rows or any(None in row or any(v is None for v in row.values()) for row in source_rows):
        raise ValueError("invalid source records")
    rows = candidate_rows(source)
    expected = encode_catalog(rows).encode("utf-8")
    actual = catalog.read_bytes()
    if actual != expected:
        raise ValueError("catalog does not match the source's pending-review IOC and fingerprint projection")
    kind_counts = Counter(row["indicator_type"] for row in rows)
    return {
        "schema_version": 1,
        "source_file": "data/agentic-ai/pending_review.csv",
        "source_record_count": len(source_rows),
        "source_git_blob_sha1": _blob_sha1(source_bytes),
        "catalog_file": "data/agentic-ai/agentic_ai_iocs.csv",
        "catalog_record_count": len(rows),
        "catalog_git_blob_sha1": _blob_sha1(actual),
        "indicator_type_counts": dict(sorted(kind_counts.items())),
        "public_ip_count": kind_counts["ipv4"] + kind_counts["ipv6"],
        "exact_ioc_count": len(rows) - kind_counts["user_agent"],
        "user_agent_record_count": kind_counts["user_agent"],
        "distinct_user_agents": len({r["indicator"] for r in rows if r["indicator_type"] == "user_agent"}),
        "status": "unverified_pending_review",
        "maliciousness": "unknown",
        "reported_date_is_last_seen": False,
        "approved_registry_file": "data/agentic-ai/approved_iocs.csv",
        "approved_count_in_catalog": 0,
        "auto_promote": False,
    }


def encode_status(status):
    return (json.dumps(status, indent=2, sort_keys=True) + "\n").encode("utf-8")


def generate(source, catalog, output):
    payload = encode_status(make_status(source, catalog))
    if output.exists():
        raise FileExistsError("catalog status already exists")
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as f:
        f.write(payload)
    return json.loads(payload)


def verify(source, catalog, status_file):
    actual = status_file.read_bytes()
    expected = encode_status(make_status(source, catalog))
    if actual != expected:
        raise ValueError("catalog status manifest is missing, stale or tampered")
    return json.loads(expected)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("generate", "verify"))
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--status", type=Path, required=True)
    args = parser.parse_args()
    report = (generate(args.source, args.catalog, args.status)
              if args.mode == "generate" else
              verify(args.source, args.catalog, args.status))
    print(json.dumps({"source_records": report["source_record_count"],
                      "catalog_records": report["catalog_record_count"],
                      "public_ips": report["public_ip_count"],
                      "exact_iocs": report["exact_ioc_count"],
                      "user_agents": report["distinct_user_agents"],
                      "status": report["status"]}, sort_keys=True))


if __name__ == "__main__":
    main()
