"""Offline watchlist view of unverified User-Agent fingerprints in CTH."""
import argparse
import csv
import hashlib
import io
import json
from collections import defaultdict
from pathlib import Path

from scripts.agentic_ai.publish_candidate_catalog import candidate_rows

COLS = ("UserAgent", "IndicatorType", "Framework", "ReportedDate",
        "SourceEvidence", "VerificationStatus", "Maliciousness", "MatchMode",
        "RecommendedAction")
MAX_OUTPUT = 3_800_000
MAX_ROW = 10_000


def render(source):
    groups = defaultdict(set)
    for row in candidate_rows(source):
        if row["indicator_type"] != "user_agent":
            continue
        provenance = {k: row[k] for k in ("framework", "reported", "source",
                      "source_url", "source_confidence", "source_snapshot_sha256")}
        groups[row["indicator"]].add(json.dumps(provenance, ensure_ascii=True,
            sort_keys=True, separators=(",", ":")))
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=COLS, lineterminator="\n")
    writer.writeheader()
    for value, evidence in sorted(groups.items()):
        items = [json.loads(item) for item in sorted(evidence)]
        writer.writerow(dict(
            UserAgent=value, IndicatorType="user_agent",
            Framework=";".join(sorted({x["framework"] for x in items})),
            ReportedDate=max(x["reported"] for x in items),
            SourceEvidence=json.dumps(items, ensure_ascii=True, sort_keys=True,
                                      separators=(",", ":")),
            VerificationStatus="unverified_pending_review", Maliciousness="unknown",
            MatchMode="literal_case_sensitive", RecommendedAction="review_only"))
    payload = out.getvalue().encode("utf-8")
    if len(payload) > MAX_OUTPUT or any(len(line) > MAX_ROW for line in payload.splitlines()):
        raise ValueError("User-Agent watchlist exceeds local CSV size limits")
    return payload, {
        "schema_version": 1, "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "unique_user_agents": len(groups), "watchlist_search_key": "UserAgent",
        "match_mode": "literal_case_sensitive", "maliciousness": "unknown",
        "recommended_action": "review_only", "csv_sha256": hashlib.sha256(payload).hexdigest(),
        "promoted": 0, "live_enrichment": False, "azure_deployed": False,
    }


def build(source, output):
    payload, report = render(source)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as handle:
        handle.write(payload)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.input, args.output), sort_keys=True))
