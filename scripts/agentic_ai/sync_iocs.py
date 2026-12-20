"""Refresh a review-only snapshot; never fetch indicator URLs."""
import csv
import io
import json
import hashlib
import os
from pathlib import Path
from urllib.request import urlopen
from scripts.agentic_ai.validate_iocs import normalize, semantics, UnsupportedType

ROOT = Path(__file__).resolve().parents[2]
FIELDS = ["indicator","indicator_type","framework","classification","match_type","framework_confidence","malicious_confidence","source_confidence","source_url","source","actor","reported","review_by","description","status","recommended_action","source_snapshot_sha256","validation_error"]
REQUIRED = {"type","value","confidence","context","actor","source","source_url","reported","review_by","framework"}

def parse(raw):
    digest = hashlib.sha256(raw).hexdigest()
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
    if not reader.fieldnames or len(reader.fieldnames)!=len(set(reader.fieldnames)) or not REQUIRED.issubset(reader.fieldnames):
        raise ValueError("unexpected upstream schema")
    rows = {}
    for r in reader:
        if None in r or any(r.get(k) is None for k in REQUIRED):
            raise ValueError("malformed CSV row")
        error = ""
        status = "pending_review"
        classification, match_type = "unverified", "review_required"
        try:
            kind, value = normalize(r["type"], r["value"])
            classification, match_type = semantics(kind, value)
        except UnsupportedType as exc:
            kind, value, error = r["type"], r["value"], str(exc)
            status = "unsupported"
        except ValueError as exc:
            kind, value, error = r["type"], r["value"], str(exc)
            status = "invalid"
        framework = " ".join(sorted(set(r["framework"].lower().split())))
        row = dict(indicator=value, indicator_type=kind, framework=framework,
            classification=classification, match_type=match_type,
            framework_confidence="", malicious_confidence="", source_confidence=r["confidence"],
            source_url=r["source_url"], source=r["source"], actor=r["actor"],
            reported=r["reported"], review_by=r["review_by"], description=r["context"],
            status=status, recommended_action="review_only",
            source_snapshot_sha256=digest, validation_error=error)
        # Preserve distinct evidence records rather than discard conflicting context.
        key = tuple(row[k] for k in FIELDS if k != "source_snapshot_sha256")
        rows[key] = row
    if not rows:
        raise ValueError("empty upstream snapshot")
    return [rows[k] for k in sorted(rows)]

def write_csv(path, rows):
    tmp = path.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    os.replace(tmp, path)

def main():
    config = json.loads((ROOT/"config/agentic_sources.json").read_text())
    sources = [s for s in config["sources"] if s["enabled"]]
    if len(sources)!=1 or sources[0]["auto_trust"]:
        raise ValueError("Phase 1 supports one untrusted source")
    s = sources[0]
    if (s["repository"],s["branch"],s["file_path"]) != ("ThreatDefence/agentic-attack-detections","main","iocs/indicators.csv"):
        raise ValueError("source not allowlisted")
    url = "https://raw.githubusercontent.com/"+s["repository"]+"/"+s["branch"]+"/"+s["file_path"]
    with urlopen(url, timeout=30) as response:
        raw = response.read(10_000_001)
    if len(raw)>10_000_000:
        raise ValueError("snapshot too large")
    rows = parse(raw)
    out = ROOT/"data/agentic-ai"
    out.mkdir(parents=True, exist_ok=True)
    write_csv(out/"pending_review.csv", rows)
    print(f"Review snapshot: {len(rows)} evidence records; no automatic promotion")

if __name__ == "__main__":
    main()
