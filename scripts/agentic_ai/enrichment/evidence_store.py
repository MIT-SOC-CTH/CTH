"""Export only approved, attributed evidence; never overwrite files."""
import json
from pathlib import Path
from scripts.agentic_ai.enrichment.license_policy import authorize

def export_evidence(directory, records, config):
    approved = []
    for e in records:
        p = authorize(config,e.provider)
        if (e.result == "known_file" and e.redistribution_allowed is True
            and p.get("redistribution_allowed") is True and e.data_license == p["data_license"]
            and e.attribution == p["attribution"] and e.license_reviewed_at == p["reviewed_at"]):
            approved.append(e.record())
    directory = Path(directory)
    directory.mkdir(parents=True,exist_ok=False)
    with (directory/"evidence.jsonl").open("x",encoding="utf-8") as f:
        for record in approved:
            f.write(json.dumps(record,ensure_ascii=False)+"\n")
    return len(approved)
