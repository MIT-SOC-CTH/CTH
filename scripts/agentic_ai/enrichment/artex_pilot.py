"""Offline historical pilot. Feed provenance is not independent verification."""
import csv
import json
import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from collections import Counter
from scripts.agentic_ai.intelligence_models import Candidate

def run(source, output, now):
    if now.utcoffset() is None:
        raise ValueError("timezone required")
    rows=[]
    with source.open(encoding="utf-8-sig",newline="") as f:
        for r in csv.DictReader(f):
            if "artex" not in r["framework"].split() or r["status"]!="pending_review":
                continue
            c=Candidate(r["indicator_type"],r["indicator"],r["framework"])
            try:
                observed=datetime.fromisoformat(r["reported"]).replace(tzinfo=timezone.utc)
                expiry=observed+timedelta(days={"ipv4":7,"ipv6":7,"url":7,"domain":30,"sha256":365,"md5":365}.get(c.indicator_type,90))
                freshness="historical" if expiry<=now else "within_window" if observed<=now else "unknown"
            except ValueError:
                expiry=None
                freshness="unknown"
            rows.append(dict(indicator_id=c.indicator_id,indicator=c.indicator,indicator_type=c.indicator_type,framework=c.framework,source_url=r["source_url"],reported=r["reported"],expires_at=expiry.isoformat() if expiry else "",freshness=freshness,provenance="upstream_claim",independent_verified_groups=0,status="pending_review",approval_status="pending"))
    output.mkdir(parents=True,exist_ok=False)
    with (output/"manifest.jsonl").open("x",encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r)+"\n")
    fields=["indicator_id","indicator","indicator_type","framework","freshness","status","approval_status"]
    with (output/"sentinel_review.csv").open("x",encoding="utf-8",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
        w.writeheader()
        # Restrict to IPs, domains and hashes; no arbitrary spreadsheet formulas.
        w.writerows(r for r in rows if r["indicator_type"] in {"ipv4","ipv6","domain","sha256","md5"} and r["indicator"] and r["indicator"][0].isalnum())
    ips=sorted({r["indicator"] for r in rows if r["indicator_type"] in {"ipv4","ipv6"}})
    import ipaddress
    ips=[str(ipaddress.ip_address(i)) for i in ips]
    literal=json.dumps(ips)
    (output/"defender_historical_ip.kql").write_text("// Historical candidate matches only; not confirmed compromise\nlet ips = dynamic("+literal+");\nDeviceNetworkEvents\n| where Timestamp > ago(30d)\n| where RemoteIP in (ips)\n| project Timestamp, DeviceName, RemoteIP, RemoteUrl, InitiatingProcessFileName\n")
    (output/"sentinel_historical_ip.kql").write_text("// Historical candidate matches only; not confirmed compromise\nlet ips = dynamic("+literal+");\nCommonSecurityLog\n| where TimeGenerated > ago(30d)\n| where SourceIP in (ips) or DestinationIP in (ips)\n| project TimeGenerated, SourceIP, DestinationIP, DeviceAction\n")
    report={"candidates":len(rows),"freshness":dict(Counter(r["freshness"] for r in rows)),"independently_validated":0,"live_requests":0,"promoted":0}
    (output/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    return report

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--input",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(run(a.input,a.output,datetime.now(timezone.utc))))
