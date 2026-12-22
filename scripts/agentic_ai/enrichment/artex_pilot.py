"""Offline historical pilot. Feed provenance is not independent verification."""
import csv
import json
import argparse
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from collections import Counter
from scripts.agentic_ai.intelligence_models import Candidate
from scripts.agentic_ai.sync_iocs import FIELDS, ROOT
from scripts.agentic_ai.enrichment.contextual_evidence import vendor_claim, rdap_context
from scripts.agentic_ai.enrichment.crossref import aggregate
from scripts.agentic_ai.enrichment.original_report_ingest import audit_references
from scripts.agentic_ai.enrichment.offline_provider_snapshots import run_candidates
from scripts.agentic_ai.enrichment.hunt_review_pack import build as build_hunt_review, focused_queries

def run(source, output, now, claims_path=ROOT / 'data/agentic-ai/artex_report_claims.json', rdap_path=None,
        provider_snapshot=None, snapshot_policy=ROOT / 'config/offline_provider_snapshots.json',
        report_registry=ROOT / 'config/primary_report_sources.json'):
    if now.utcoffset() is None:
        raise ValueError("timezone required")
    policy = json.loads((ROOT / 'config/crossref_sources.json').read_text())
    if policy.get('network_enabled') is not False or policy.get('auto_promote') is not False:
        raise ValueError('cross-reference policy must remain offline')
    rows=[]
    with source.open(encoding="utf-8-sig",newline="") as f:
        reader=csv.DictReader(f, strict=True)
        if reader.fieldnames != FIELDS:
            raise ValueError('unexpected review CSV schema')
        for r in reader:
            if None in r or any(v is None for v in r.values()):
                raise ValueError('malformed review CSV row')
            if "artex" not in r["framework"].split() or r["status"]!="pending_review":
                continue
            c=Candidate(r["indicator_type"],r["indicator"],r["framework"])
            try:
                observed=datetime.combine(date.fromisoformat(r["reported"]), time.max, timezone.utc)
                expiry=observed+timedelta(days={"ipv4":7,"ipv6":7,"url":7,"domain":30,"sha256":365,"md5":365}.get(c.indicator_type,90))
                freshness="historical" if expiry<=now else "within_window" if observed<=now else "unknown"
            except ValueError:
                expiry=None
                freshness="unknown"
            rows.append(dict(indicator_id=c.indicator_id,indicator=c.indicator,indicator_type=c.indicator_type,framework=c.framework,source_url=r["source_url"],reported=r["reported"],expires_at=expiry.isoformat() if expiry else "",freshness=freshness,provenance="upstream_claim",independent_verified_groups=0,status="pending_review",approval_status="pending"))
    if not rows:
        raise ValueError('no ARTEX review candidates')
    if len({r['indicator_id'] for r in rows}) != len(rows):
        raise ValueError('duplicate ARTEX indicator identity')
    rows.sort(key=lambda r:(r['indicator_type'],r['indicator']))
    key_index={(r['indicator_type'],r['indicator'],r['framework']):r for r in rows}
    claims=json.loads(claims_path.read_text(encoding='utf-8'))
    if claims.get('schema_version') != 1 or not isinstance(claims.get('claims'),list):
        raise ValueError('invalid curated source references')
    original_detail, original_records, original_summary = audit_references(
        claims, json.loads(report_registry.read_text(encoding='utf-8')),
        [Candidate(x['indicator_type'],x['indicator'],x['framework']) for x in rows], now)
    vendor_records=[]
    byid={}
    for ref in claims['claims']:
        key=(ref['indicator_type'],ref['indicator'],ref['framework'])
        row=key_index.get(key)
        if row is None:
            raise ValueError('curated reference not in ARTEX dataset: '+str(key))
        published=datetime.combine(date.fromisoformat(ref['report_published']),time.max,timezone.utc)
        observed=(datetime.combine(date.fromisoformat(ref['observation_end']),time.max,timezone.utc)
                  if ref['observation_end'] else published)
        if published>now or observed>now:
            raise ValueError('future source reference')
        expires=observed+timedelta(days=7)
        c=Candidate(*key)
        # Independent infrastructure overlap is *not* independent ARTEX attribution.
        claim_result=('association' if ref['claim']=='framework_association'
                      else 'related_indicator')
        claim=dict(indicator=c.indicator,framework=c.framework,source_url=ref['source_url'],
            result=claim_result,origin_reference=ref['origin_group'],
            excerpt_reference=ref['passage_reference'],retrieved_at=now.isoformat(),
            observed_at=observed.isoformat(),expires_at=expires.isoformat(),
            origin_group=ref['origin_group'])
        evidence=vendor_claim(c,claim)
        rec=evidence.record()
        rec.update(source_role=ref['source_role'],source_name=ref['source'],
            observation_basis='observed_end' if ref['observation_end'] else 'report_date_proxy',
            freshness='historical' if expires<=now else 'within_window',
            original_observation_independently_verified=False)
        vendor_records.append(rec)
        byid.setdefault(c.indicator_id,[]).append(evidence)
    for row in rows:
        c=Candidate(row['indicator_type'],row['indicator'],row['framework'])
        check=aggregate(c,byid.get(c.indicator_id,[]),now)
        original_groups=original_detail[c.indicator_id]['original_historical_source_groups']
        row.update(active_evidence_ids=check['evidence_ids'],
            source_reference_count=len(byid.get(c.indicator_id,[])),
            claimed_original_source_groups=original_groups,
            independently_reviewed_source_groups=0,
            independent_verified_groups=0,
            freshness_basis='upstream_reported_date_proxy')
    rdap_records=[]
    if rdap_path is not None:
        for line in rdap_path.read_text(encoding='utf-8').splitlines():
            if not line.strip(): continue
            item=json.loads(line)
            key=(item['indicator_type'],item['indicator'],item['framework'])
            if key not in key_index: raise ValueError('unknown RDAP candidate')
            rdap_records.append(rdap_context(Candidate(*key),item['response']))
    if provider_snapshot is not None:
        snapshot_results, snapshot_report = run_candidates(
            [Candidate(r['indicator_type'],r['indicator'],r['framework']) for r in rows],
            provider_snapshot,snapshot_policy,now)
    else:
        snapshot_results=[]
        snapshot_report={'offline_snapshot_records':0,'candidates_assessed':0,
            'provider_names':[],'provisional_only':True,
            'verified_independent_groups':0,'promoted':0,'live_requests':0}
    review_queue, focused_ips, review_summary = build_hunt_review(rows, original_records, now)
    focused_sentinel, focused_defender, hunt_metadata = focused_queries(focused_ips)
    output.mkdir(parents=True,exist_ok=False)
    with (output/"manifest.jsonl").open("x",encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r)+"\n")
    with (output/'vendor_evidence.jsonl').open('x',encoding='utf-8') as f:
        for rec in vendor_records:
            f.write(json.dumps(rec,sort_keys=True)+'\n')
    with (output/'original_source_audit.jsonl').open('x',encoding='utf-8') as f:
        for rec in original_records:
            f.write(json.dumps(rec,sort_keys=True)+'\n')
    with (output/'rdap_context.jsonl').open('x',encoding='utf-8') as f:
        for rec in rdap_records:
            f.write(json.dumps(rec,sort_keys=True)+'\n')
    with (output/'offline_provider_assessments.jsonl').open('x',encoding='utf-8') as f:
        for rec in snapshot_results:
            f.write(json.dumps(rec,sort_keys=True)+'\n')
    with (output/'analyst_review_queue.jsonl').open('x',encoding='utf-8') as f:
        for rec in review_queue:
            f.write(json.dumps(rec,sort_keys=True)+'\n')
    (output/'sentinel_correlated_historical_ips.kql').write_text(focused_sentinel,encoding='utf-8')
    (output/'defender_correlated_historical_ips.kql').write_text(focused_defender,encoding='utf-8')
    (output/'historical_hunt_metadata.json').write_text(json.dumps(hunt_metadata,indent=2)+'\n',encoding='utf-8')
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
    (output/"defender_historical_ip.kql").write_text("// HUNT ONLY: historical candidate matches, not confirmed compromise\nlet ips = dynamic("+literal+");\nDeviceNetworkEvents\n| where Timestamp > ago(30d)\n| where RemoteIP in (ips)\n| project Timestamp, DeviceName, RemoteIP, RemoteUrl, InitiatingProcessFileName\n")
    (output/"sentinel_historical_ip.kql").write_text("// HUNT ONLY: historical candidate matches, not confirmed compromise\nlet ips = dynamic("+literal+");\nCommonSecurityLog\n| where TimeGenerated > ago(30d)\n| where SourceIP in (ips) or DestinationIP in (ips)\n| project TimeGenerated, SourceIP, DestinationIP, DeviceAction\n")
    report={"candidates":len(rows),"freshness":dict(Counter(r["freshness"] for r in rows)),
        "curated_report_references":len(vendor_records),
        "referenced_candidates":len(byid),
        "historical_report_references":sum(x['freshness']=='historical' for x in vendor_records),
        "historical_candidates_with_two_claimed_original_groups":sum(
            len(r['claimed_original_source_groups'])>=2 for r in rows),
        "rdap_context_records":len(rdap_records),"independently_validated":0,
        "live_requests":0,"promoted":0,"master_modified":False,
        "original_report_ingestion":original_summary,
        "analyst_hunt_review":review_summary,
        "offline_provider":snapshot_report}
    (output/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    return report

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--input",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument('--claims',type=Path,default=ROOT/'data/agentic-ai/artex_report_claims.json')
    p.add_argument('--rdap-fixtures',type=Path)
    p.add_argument('--provider-snapshot',type=Path)
    p.add_argument('--snapshot-policy',type=Path,default=ROOT/'config/offline_provider_snapshots.json')
    p.add_argument('--as-of',default=datetime.now(timezone.utc).isoformat())
    a=p.parse_args()
    print(json.dumps(run(a.input,a.output,datetime.fromisoformat(a.as_of),a.claims,a.rdap_fixtures,
        a.provider_snapshot,a.snapshot_policy)))
