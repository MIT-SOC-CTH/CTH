"""Mock-only enrichment. No live transport or master writes."""
import argparse
import csv
import json
import hashlib
import sqlite3
from collections import Counter
from pathlib import Path
from dataclasses import replace
from scripts.agentic_ai.intelligence_models import Candidate
from scripts.agentic_ai.intelligence_cache import EvidenceCache
from scripts.agentic_ai.enrichment.circl_hashlookup import CIRCL
from scripts.agentic_ai.enrichment.rate_limiter import RateLimiter
from scripts.agentic_ai.enrichment.license_policy import authorize
from scripts.agentic_ai.intelligence_engine import V2_FIELDS

def run(source, output):
    config=json.loads(Path("config/enrichment_providers.json").read_text())
    if config["network_enabled"] is not False or config["auto_promote"] is not False or any(p["enabled"] for p in config["providers"].values()):
        raise ValueError("mock CLI requires disabled configuration")
    # In-memory authorization for synthetic fixtures only; no live transport.
    config["network_enabled"]=True
    config["providers"]["circl_hashlookup"]["enabled"]=True
    policy=authorize(config,"circl_hashlookup")
    master=Path("data/agentic-ai/approved_iocs.csv")
    digest=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
    before=digest(master)
    source_before=digest(source)
    with source.open(newline="",encoding="utf-8") as f:
        reader=csv.DictReader(f,strict=True)
        if reader.fieldnames!=V2_FIELDS:
            raise ValueError("invalid candidate schema")
        rows=list(reader)
    # This is a regression exercise, not the live feed pipeline. Bound the
    # deterministic fixture sample to the configured daily budget so a larger
    # catalog cannot break CI merely because it contains more file hashes.
    eligible_ids = set()
    for row in rows:
        if row["status"] == "pending_review" and row["indicator_type"] in CIRCL.supported_types:
            c = Candidate(row["indicator_type"], row["indicator"], row["framework"])
            if c.indicator_id != row["indicator_id"]:
                raise ValueError("candidate ID mismatch")
            eligible_ids.add(c.indicator_id)
    selected_ids = set(sorted(eligible_ids)[:policy["daily_budget"]])
    output.mkdir(parents=True,exist_ok=False)
    counts=Counter()
    clock=[100.0]
    def transport(kind,value):
        counts["mock_requests"]+=1
        # Independent documented response shapes, not derived from parser.
        fixtures = {"md5": {"MD5": value}, "sha1": {"SHA-1": value}, "sha256": {"SHA-256": value}}
        return 200,json.dumps(fixtures[kind]).encode()
    def pass_once():
        cache=EvidenceCache(output/"mock-cache.sqlite3")
        limiter=RateLimiter(output/"mock-budget.sqlite3",policy["daily_budget"],policy["minimum_interval"],lambda:clock[0],lambda n:clock.__setitem__(0,clock[0]+n))
        provider=CIRCL(config,limiter,transport)
        with sqlite3.connect(output/"mock-evidence.sqlite3") as db:
            db.execute("CREATE TABLE IF NOT EXISTS mock_evidence (id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
            try:
                for row in rows:
                    if row["status"]!="pending_review" or row["indicator_type"] not in provider.supported_types:
                        counts["skipped"]+=1
                        continue
                    c=Candidate(row["indicator_type"],row["indicator"],row["framework"])
                    if c.indicator_id!=row["indicator_id"]:
                        raise ValueError("candidate ID mismatch")
                    if c.indicator_id not in selected_ids:
                        counts["budget_sample_skipped"] += 1
                        continue
                    authorize(config,provider.name)
                    e=cache.get(provider.name,c.indicator_id)
                    if e is not None:
                        counts["cache_hits"]+=1
                    else:
                        e=provider.lookup(c)
                        if e.result=="known_file":
                            # Synthetic evidence cannot be redistributed as real intelligence.
                            e=replace(e,redistribution_allowed=False,origin_reference="synthetic_fixture")
                            cache.put(e,604800)
                    counts[e.result]+=1
                    if e.result=="known_file" and e.data_license==policy["data_license"] and e.attribution==policy["attribution"] and e.license_reviewed_at==policy["reviewed_at"] and e.origin_reference=="synthetic_fixture" and not e.redistribution_allowed:
                        record=e.record()
                        record["synthetic"]=True
                        db.execute("INSERT OR IGNORE INTO mock_evidence VALUES (?,?)",(record["evidence_id"],json.dumps(record)))
            finally:
                cache.close()
                limiter.close()
            return db.execute("SELECT count(*) FROM mock_evidence").fetchone()[0]
    first=pass_once()
    first_requests=counts["mock_requests"]
    second=pass_once()
    if first!=len(selected_ids) or first!=second or counts["mock_requests"]!=first_requests or digest(master)!=before or digest(source)!=source_before:
        raise RuntimeError("integration invariant failed")
    report=dict(counts,input_rows=len(rows),eligible_unique_candidates=len(eligible_ids),tested_unique_candidates=len(selected_ids),unique_mock_evidence=second,first_pass_requests=first_requests,second_pass_requests=counts["mock_requests"]-first_requests,master_unchanged=True,source_unchanged=True,master_sha256=before,source_sha256=source_before,live_requests=0,promoted=0,independently_validated=0,synthetic=True)
    (output/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--input",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--mock",action="store_true",required=True)
    a=p.parse_args()
    run(a.input,a.output)
