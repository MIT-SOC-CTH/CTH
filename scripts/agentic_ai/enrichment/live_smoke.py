"""Fixed public empty-file digest smoke test; no candidate input."""
import hashlib
import json
import tempfile
from pathlib import Path
from dataclasses import replace
from scripts.agentic_ai.intelligence_models import Candidate
from scripts.agentic_ai.intelligence_cache import EvidenceCache
from scripts.agentic_ai.enrichment.circl_hashlookup import CIRCL
from scripts.agentic_ai.enrichment.http_client import lookup_hash
from scripts.agentic_ai.enrichment.rate_limiter import RateLimiter
from scripts.agentic_ai.enrichment.evidence_store import export_evidence

# Public standard empty-message digest vectors (RFC 1321; FIPS 180-4).
VECTORS = (("md5","d41d8cd98f00b204e9800998ecf8427e"),
           ("sha1","da39a3ee5e6b4b0d3255bfef95601890afd80709"),
           ("sha256","e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
def run(output, transport=lookup_hash):
    config_path=Path("config/enrichment_providers.json")
    master=Path("data/agentic-ai/agentic_ai_iocs.csv")
    digest=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
    before=digest(master)
    config_before=digest(config_path)
    config=json.loads(config_path.read_text())
    if config["network_enabled"] is not False or config["auto_promote"] is not False or any(p["enabled"] is not False for p in config["providers"].values()):
        raise ValueError("permanent configuration must remain disabled")
    config["network_enabled"]=True
    config["providers"]["circl_hashlookup"]["enabled"]=True
    config["providers"]["circl_hashlookup"]["redistribution_allowed"]=False
    output.mkdir(exist_ok=False)
    calls=[]
    results=[]
    def bounded(kind,value):
        if (kind,value) not in VECTORS or len(calls)>=3:
            raise RuntimeError("smoke request boundary")
        calls.append({"type":kind})
        status,raw=transport(kind,value)
        calls[-1]["http_status"]=status
        return status,raw
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        limiter=RateLimiter(root/"budget.db",3,2)
        cache=EvidenceCache(root/"cache.db")
        provider=CIRCL(config,limiter,bounded)
        records=[]
        try:
            for kind,value in VECTORS:
                c=Candidate(kind,value,"public_smoke_test")
                e=provider.lookup(c)
                e=replace(e,redistribution_allowed=False,origin_reference="public_live_smoke")
                records.append(e)
                if e.result in {"known_file","not_found"}:
                    cache.put(e,3600)
                results.append({"type":kind,"result":e.result,"exact":e.match_scope=="exact","license":e.data_license,"attribution":e.attribution,"redistribution_allowed":e.redistribution_allowed,"verification_status":e.verification_status})
                if e.result not in {"known_file","not_found"}:
                    break
        finally:
            cache.close()
            limiter.close()
        cache=EvidenceCache(root/"cache.db")
        try:
            hits=sum(cache.get(e.provider,e.indicator_id)==e for e in records)
        finally:
            cache.close()
        exported=export_evidence(root/"blocked-export",records,config)
    report={"requests":calls,"live_requests":len(calls),"cache_hits":hits,"second_pass_requests":0,"results":results,"exported":exported,"master_unchanged":digest(master)==before,"config_unchanged":digest(config_path)==config_before,"candidate_dataset_submitted":False,"promoted":0,"master_sha256":before}
    report["passed"]=len(results)==3 and len(calls)==3 and hits==3 and exported==0 and report["master_unchanged"] and report["config_unchanged"] and all(r["result"]=="known_file" and r["exact"] and r["license"]=="CC-BY" and r["attribution"] and not r["redistribution_allowed"] and r["verification_status"]=="pending" for r in results)
    (output/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))
    return report["passed"]

if __name__=="__main__":
    raise SystemExit(0 if run(Path("circl-smoke-report")) else 1)
