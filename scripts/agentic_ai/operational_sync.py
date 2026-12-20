"""Single-snapshot review preparation. Never writes the approved master."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
from urllib.request import urlopen
from scripts.agentic_ai.sync_iocs import parse, write_csv, FIELDS

URL = "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/iocs/indicators.csv"
MASTER = Path("data/agentic-ai/agentic_ai_iocs.csv")

def identity(row):
    return tuple(row[k] for k in ("indicator_type", "indicator", "framework"))

def index(rows):
    result = {}
    for row in rows:
        key = identity(row)
        payload = tuple(row[k] for k in FIELDS if k != "source_snapshot_sha256")
        result.setdefault(key, set()).add(payload)
    return result

def delta(old, new):
    a, b = index(old), index(new)
    return {"new": sorted(b.keys()-a.keys()), "removed": sorted(a.keys()-b.keys()),
            "modified": sorted(k for k in a.keys() & b.keys() if a[k]!=b[k]),
            "unchanged": sorted(k for k in a.keys() & b.keys() if a[k]==b[k])}

def read_previous(path):
    with path.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f, strict=True)
        if reader.fieldnames != FIELDS:
            raise ValueError("invalid previous schema")
        rows = list(reader)
        if any(None in r or any(v is None for v in r.values()) for r in rows):
            raise ValueError("invalid previous row")
        return rows

def prepare(raw, previous, output):
    before = hashlib.sha256(MASTER.read_bytes()).hexdigest()
    rows = parse(raw)
    valid = sum(r["status"]=="pending_review" for r in rows)
    old_valid = sum(r["status"]=="pending_review" for r in previous)
    if not valid or (old_valid and valid * 10 < old_valid * 8):
        raise ValueError("source quality guard: empty or >20% valid-record decline")
    changes = delta(previous, rows)
    changed = any(changes[k] for k in ("new","removed","modified"))
    # Retain previous row provenance for identical evidence records.
    fields = [k for k in FIELDS if k!="source_snapshot_sha256"]
    prior = {tuple(r[k] for k in fields):r for r in previous}
    rows = [prior.get(tuple(r[k] for k in fields),r) for r in rows]
    output.mkdir(parents=True, exist_ok=False)
    write_csv(output/"pending_review.csv", rows)
    report = {"snapshot_sha256":hashlib.sha256(raw).hexdigest(),
              "records":len(rows),"valid":valid,"changed":changed,
              "counts":{k:len(v) for k,v in changes.items()},
              "master_sha256":before,"master_unchanged":hashlib.sha256(MASTER.read_bytes()).hexdigest()==before,
              "live_enrichment":False,"promoted":0}
    (output/"changes.json").write_text(json.dumps(changes,indent=2)+"\n")
    (output/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    if not report["master_unchanged"]:
        raise RuntimeError("master changed")
    print(json.dumps(report))
    return report

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--previous",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    previous=read_previous(a.previous)
    config=json.loads(Path("config/enrichment_providers.json").read_text())
    if config["network_enabled"] is not False or config["auto_promote"] is not False or any(x["enabled"] is not False for x in config["providers"].values()):
        raise ValueError("enrichment must remain disabled")
    with urlopen(URL,timeout=30) as response:
        raw=response.read(10_000_001)
    if len(raw)>10_000_000:
        raise ValueError("snapshot too large")
    prepare(raw,previous,a.output)
    from datetime import datetime, timezone
    from scripts.agentic_ai.persistent_state import prepare_state
    state_report = prepare_state(a.output/"pending_review.csv", a.output/"report.json", Path("data/agentic-ai/candidate_state.json"), a.output/"candidate_state.json", datetime.now(timezone.utc).isoformat())
    (a.output/"state-report.json").write_text(json.dumps(state_report,indent=2)+"\n")
    # Replay the exact downloaded bytes against the prepared baseline.
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        replay = Path(tmp)/"replay"
        result = prepare(raw,read_previous(a.output/"pending_review.csv"),replay)
        if result["changed"] or (replay/"pending_review.csv").read_bytes() != (a.output/"pending_review.csv").read_bytes():
            raise RuntimeError("identical snapshot replay failed")
        (a.output/"replay.json").write_text(json.dumps(result,indent=2)+"\n")

if __name__=="__main__":
    main()
