"""Pure lifecycle transition; Git commits provide durable atomic publication."""
import json
import os
import tempfile
from pathlib import Path
from datetime import datetime
from scripts.agentic_ai.intelligence_models import stable_id
from scripts.agentic_ai.operational_sync import read_previous

def empty():
    return {"version":1,"manifest":None,"candidates":{},"evidence":{},"history":[]}

def load(path):
    if not path.exists():
        return empty()
    state=json.loads(path.read_text())
    if state["version"]!=1:
        raise ValueError("unsupported state version")
    return state

def transition(state, rows, digest, observed):
    if datetime.fromisoformat(observed).utcoffset() is None:
        raise ValueError("timezone required")
    if state["manifest"] and observed < state["manifest"]["observed_at"]:
        raise ValueError("observation out of order")
    if state["manifest"] and state["manifest"]["snapshot_sha256"] == digest:
        observed=state["manifest"]["observed_at"]
    state=json.loads(json.dumps(state))
    groups={}
    for row in rows:
        if row["status"]!="pending_review":
            continue
        kind,value,framework=(row[k] for k in ("indicator_type","indicator","framework"))
        aid=stable_id(kind,value,framework)
        payload={k:v for k,v in row.items() if k!="source_snapshot_sha256"}
        eid=stable_id("threatdefence",sorted(payload.items()))
        state["evidence"].setdefault(eid,{"record":payload,"verification_status":"pending","first_seen":observed})
        group=groups.setdefault(aid,{"indicator_id":stable_id(kind,value),"association_id":aid,"indicator_type":kind,"indicator":value,"framework":framework,"evidence_ids":[]})
        group["evidence_ids"].append(eid)
    if not groups:
        raise ValueError("empty valid state")
    for aid in sorted(set(groups)|set(state["candidates"])):
        old=state["candidates"].get(aid)
        new=groups.get(aid)
        if new is None:
            if old["present"]:
                old["present"]=False
                old["review_required"]=True
                event="removed"
            else:
                continue
        else:
            new["evidence_ids"]=sorted(set(new["evidence_ids"]))
            event="new" if old is None else "reappeared" if not old["present"] else "modified" if old["evidence_ids"]!=new["evidence_ids"] else "unchanged"
            new.update(first_seen=old["first_seen"] if old else observed,last_seen=observed,present=True,review_required=True)
            state["candidates"][aid]=new
        if event!="unchanged":
            state["history"].append({"association_id":aid,"event":event,"observed_at":observed,"snapshot_sha256":digest})
    if state["manifest"] and state["manifest"]["snapshot_sha256"] == digest:
        # Identical accepted snapshot: retain observation timestamps to avoid PR churn.
        if any(x["observed_at"] == observed for x in state["history"] if x["snapshot_sha256"] != digest):
            raise ValueError("inconsistent snapshot")
    state["manifest"]={"source":"threatdefence","snapshot_sha256":digest,"observed_at":observed,"active":len(groups)}
    return state

def prepare_state(csv_path, report_path, baseline, output, observed):
    report=json.loads(report_path.read_text())
    if not report["master_unchanged"] or report["promoted"]!=0:
        raise ValueError("unsafe report")
    old=load(baseline)
    rows=read_previous(csv_path)
    state=transition(old,rows,report["snapshot_sha256"],observed)
    if transition(state,rows,report["snapshot_sha256"],observed)!=state:
        raise RuntimeError("state replay not idempotent")
    atomic_write(output, json.dumps(state,sort_keys=True,separators=(",",":"))+"\n")
    return {"active":state["manifest"]["active"],"historical":len(state["candidates"]),"evidence":len(state["evidence"]),"events":len(state["history"]),"idempotent":True,"promoted":0}


def atomic_write(path, content):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".candidate-")
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name,path)
    finally:
        if os.path.exists(name):
            os.unlink(name)
