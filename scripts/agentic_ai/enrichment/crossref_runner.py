"""Review-only runner. No network access, provider calls or master writes."""
import argparse
import csv
import json
from collections import defaultdict, Counter
from pathlib import Path
from scripts.agentic_ai.intelligence_models import Candidate, utc_now
from scripts.agentic_ai.enrichment.contextual_evidence import vendor_claim
from scripts.agentic_ai.enrichment.crossref import aggregate
from scripts.agentic_ai.sync_iocs import FIELDS

def run(source, manifest, output, now):
    policy=json.loads(Path("config/crossref_sources.json").read_text())
    if policy.get("network_enabled") is not False or policy.get("auto_promote") is not False:
        raise ValueError("offline review only")
    with source.open(encoding="utf-8-sig",newline="") as f:
        reader=csv.DictReader(f,strict=True)
        if reader.fieldnames != FIELDS:
            raise ValueError("invalid candidate schema")
        candidates={}
        for row in reader:
            if None in row or any(v is None for v in row.values()):
                raise ValueError("malformed candidate")
            if row["status"]=="pending_review":
                c=Candidate(row["indicator_type"],row["indicator"],row["framework"])
                candidates[c.indicator_id]=c
    claims=defaultdict(list)
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        claim=json.loads(line)
        c=candidates.get(claim["indicator_id"])
        if c is None:
            raise ValueError("unknown candidate in manifest")
        claims[c.indicator_id].append(vendor_claim(c,claim))
    results=[aggregate(c,claims[c.indicator_id],now) for c in candidates.values()]
    output.mkdir(parents=True,exist_ok=False)
    with (output/"assessment.jsonl").open("x",encoding="utf-8") as f:
        for result in results:
            f.write(json.dumps(result,ensure_ascii=False)+"\n")
    # Only references and counts are exported; supplied report text is not copied.
    report={"candidates":len(results),"with_pending_evidence":sum(bool(r["evidence_ids"]) for r in results),"rejected_evidence":sum(r["rejected"] for r in results),"independently_validated":0,"live_requests":0,"promoted":0}
    (output/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    return report

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--input",type=Path,required=True)
    p.add_argument("--manifest",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(run(a.input,a.manifest,a.output,utc_now()),indent=2))
