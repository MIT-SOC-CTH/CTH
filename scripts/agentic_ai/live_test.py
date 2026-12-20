"""Live upstream smoke test; writes artifacts only, never publishes IOCs."""
import csv
import hashlib
import io
import json
from collections import Counter
from pathlib import Path
from urllib.request import urlopen
from scripts.agentic_ai.sync_iocs import parse, write_csv

URL = "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/iocs/indicators.csv"

def main():
    out = Path("agentic-live-report")
    out.mkdir(exist_ok=True)
    with urlopen(URL, timeout=30) as response:
        raw = response.read(10_000_001)
    if len(raw) > 10_000_000:
        raise ValueError("snapshot too large")
    rows = parse(raw)
    original = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline="")))
    valid = [r for r in rows if r["status"] == "pending_review"]
    invalid = [r for r in rows if r["status"] != "pending_review"]
    keys = {(r["indicator_type"], r["indicator"], r["framework"]) for r in valid}
    report = {
        "source": URL,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "upstream_rows": len(original),
        "unique_evidence_records": len(rows),
        "exact_duplicate_records_removed": len(original)-len(rows),
        "structurally_valid": len(valid),
        "invalid_or_unsupported": len(invalid),
        "unique_valid_indicator_framework_keys": len(keys),
        "records_by_type": dict(Counter(r["indicator_type"] for r in rows)),
        "records_by_framework": dict(Counter(f for r in rows for f in set(r["framework"].split()) or {"unattributed"})),
        "validation_errors": dict(Counter(r["validation_error"] for r in invalid)),
        "unsupported_types": dict(Counter(r["indicator_type"] for r in invalid if r["validation_error"] == "unsupported type")),
        "malformed_records": sum(r["status"] == "invalid" for r in rows),
        "unsupported_records": sum(r["status"] == "unsupported" for r in rows),
        "records_by_classification": dict(Counter(r["classification"] for r in rows)),
        "records_by_match_type": dict(Counter(r["match_type"] for r in rows)),
        "baseline": {"upstream_rows": 2017, "structurally_valid": 782, "invalid_or_unsupported": 1235},
        "delta_vs_baseline": {"upstream_rows": len(original)-2017, "structurally_valid": len(valid)-782,
                              "invalid_or_unsupported": len(invalid)-1235},
        "independently_validated": 0,
    }
    write_csv(out/"pending_review.csv", rows)
    (out/"report.json").write_text(json.dumps(report, indent=2, sort_keys=True)+"\n", encoding="utf-8")
    (out/"NOTICE.txt").write_text("Untrusted review-only CSV; use formula-safe import. No independent maliciousness validation. See upstream MIT notice.\n")
    (out/"LICENSE.txt").write_text(Path("docs/agentic-ai-third-party-notices.md").read_text())
    print(json.dumps({k:v for k,v in report.items() if isinstance(v,int)}, indent=2))
    print(json.dumps({"validation_errors": report["validation_errors"],
                      "unsupported_types": report["unsupported_types"],
                      "records_by_classification": report["records_by_classification"],
                      "delta_vs_baseline": report["delta_vs_baseline"]}, indent=2))
    if not valid:
        raise ValueError("no structurally valid indicators")

if __name__ == "__main__":
    main()
