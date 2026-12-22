"""Offline, private STIX 2.1 exports. Never publish, query or authorize blocking."""
import argparse
from collections import Counter
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID, uuid4, uuid5

from scripts.agentic_ai.catalog_integrity import verify
from scripts.agentic_ai.enrichment.public_feed_review import FEEDS, _file_timestamp
from scripts.agentic_ai.enrichment.virustotal_review import SPECS, normalize_public
from scripts.agentic_ai.enrichment.virustotal_batch import PRIVATE_SUFFIXES
from scripts.agentic_ai.validate_iocs import normalize

SCO_NAMESPACE = UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
HASH_NAMES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}
SCO_TYPES = {"ipv4": "ipv4-addr", "ipv6": "ipv6-addr",
             "domain": "domain-name", "url": "url"}


def timestamp(value):
    dt = datetime.fromisoformat(value)
    if dt.utcoffset() is None:
        raise ValueError("timezone-aware time required")
    return dt.astimezone(timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def json_bytes(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()


def load_report(path):
    with path.open('rb') as stream:
        raw = stream.read(10_000_001)
    if len(raw) > 10_000_000:
        raise ValueError("report too large")
    def unique(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("duplicate JSON key")
            obj[k] = v
        return obj
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique), hashlib.sha256(raw).hexdigest()


def public_value(kind, value):
    """Conservative output eligibility. No URL query, fragment or private host."""
    if kind == "sha1":
        return normalize(kind, value) == (kind, value)
    try:
        if normalize_public(kind, value) != value:
            return False
        host = urlsplit(value).hostname if kind == "url" else value if kind == "domain" else None
        if host and (host.endswith(PRIVATE_SUFFIXES) or host.lower() == "localhost"):
            return False
        # Even empty query/fragment delimiters are not exported.
        if kind == "url" and ("?" in value or "#" in value):
            return False
        return True
    except (ValueError, TypeError):
        return False


def read_catalog(root):
    status = verify(root / "pending_review.csv", root / "agentic_ai_iocs.csv",
                    root / "catalog_status.json")
    with (root / "agentic_ai_iocs.csv").open(encoding="utf-8", newline="") as stream:
        rows = csv.DictReader(stream, strict=True)
        candidates = {(r["indicator_type"], r["indicator"]) for r in rows}
    eligible = {(kind, value) for kind, value in candidates if public_value(kind, value)}
    return status, candidates, eligible


def observable(kind, value):
    """SCOs describe values; unlike Indicators they assert no malicious pattern."""
    if kind in HASH_NAMES:
        obj_type, properties = "file", {"hashes": {HASH_NAMES[kind]: value}}
    else:
        obj_type, properties = SCO_TYPES[kind], {"value": value}
    # STIX 2.1 SCO UUIDv5 over canonical ID-contributing properties.
    name = json.dumps(properties, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {"type": obj_type, "spec_version": "2.1",
            "id": obj_type + "--" + str(uuid5(SCO_NAMESPACE, name)), **properties}


def pattern(kind, value):
    value = value.replace("\\", "\\\\").replace("'", "\\'")
    target = ("file:hashes.'" + HASH_NAMES[kind] + "'" if kind in HASH_NAMES
              else SCO_TYPES[kind] + ":value")
    return "[" + target + " = '" + value + "']"


def bundle(objects):
    return {"type": "bundle", "id": "bundle--" + str(uuid4()),
            **({"objects": objects} if objects else {})}


def indicator(kind, value, provider, evidence_at, valid_until, reference, description):
    if valid_until <= evidence_at:
        raise ValueError("indicator expiry precedes evidence")
    # Prototype export: UUIDv4 IDs are not persistent across runs. TAXII publication
    # must add a durable ID/version store and explicit retirement handling.
    return {"type": "indicator", "spec_version": "2.1",
            "id": "indicator--" + str(uuid4()),
            "created": iso(evidence_at), "modified": iso(evidence_at),
            "name": "CTH " + provider + " exact " + kind + " match",
            "description": description + " Detection only; not an independent verdict or authorization to block.",
            "pattern": pattern(kind, value), "pattern_type": "stix",
            "pattern_version": "2.1", "valid_from": iso(evidence_at),
            "valid_until": iso(valid_until),
            "labels": ["cth-ti-matched", "detection-only", provider],
            "external_references": [reference]}


def check_report(report, status, now):
    if (report.get("schema_version") != 1
            or report.get("catalog_git_blob_sha1") != status["catalog_git_blob_sha1"]
            or report.get("catalog_rows") != status["catalog_record_count"]
            or report.get("promoted") != 0):
        raise ValueError("report does not match the verified candidate snapshot")
    complete = timestamp(report["completed_at"])
    if complete > now:
        raise ValueError("future report")
    return complete


def keyless_indicators(report, status, eligible, now):
    complete = check_report(report, status, now)
    results = []
    seen = set()
    for row in report["matches"]:
        value = row["indicator"]
        kind = "ipv6" if ":" in value else "ipv4"
        if row.get("approved_for_blocking") is not False or row.get("match_scope") != "exact_ip":
            raise ValueError("unexpected IP evidence scope")
        if (kind, value) not in eligible:
            raise ValueError("IP evidence is not in the eligible catalog")
        if row.get("disposition") != "ti_matched":
            continue
        for provider in row["current_provider_listings"]:
            spec = FEEDS.get(provider)
            if spec is None or (kind, value, provider) in seen:
                raise ValueError("unknown or duplicate provider evidence")
            seen.add((kind, value, provider))
            source = report["sources"][provider]
            if (source.get("status") != "success" or source.get("freshness") != "current"
                    or provider not in row["provider_listings"]):
                raise ValueError("inconsistent current provider evidence")
            modified = _file_timestamp(source.get("last_modified"))
            if modified is None or modified > complete + timedelta(minutes=5):
                raise ValueError("invalid provider source time")
            expiry = modified + timedelta(hours=spec["max_age_hours"])
            if (timestamp(source["file_fresh_until"]) != expiry
                    or timestamp(row["provider_file_fresh_until"][provider]) != expiry
                    or complete > expiry):
                raise ValueError("inconsistent provider freshness")
            if expiry <= now:
                continue
            digest = source.get("response_sha256", "")
            if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
                raise ValueError("missing provider feed digest")
            reference = {"source_name": provider, "url": spec["url"], "hashes": {"SHA-256": digest}}
            results.append(indicator(kind, value, provider, complete, expiry, reference,
                                     "Current exact IP occurrence in " + provider + " public threat feed."))
    return results


def personal_vt_indicators(report, status, eligible, now):
    complete = check_report(report, status, now)
    if report.get("provider") != "virustotal":
        raise ValueError("not a VirusTotal batch report")
    results = []
    for ident, row in sorted(report["records"].items()):
        kind, value = row["indicator_type"], row["indicator"]
        if (kind, value) not in eligible or ident != kind + "|" + value:
            raise ValueError("VirusTotal result is not in the eligible catalog")
        if row.get("approved_for_blocking") is not False or row.get("promoted") != 0:
            raise ValueError("unexpected VirusTotal evidence scope")
        if (row.get("current_ti_match") is not True or row.get("effective_status") != "ti_matched"
                or row.get("result") != "ti_matched"):
            continue
        count = row.get("engine_counts", {}).get("malicious")
        if (row.get("exact_match") is not True or row.get("http_status") != 200
                or row.get("analysis_freshness") != "current"
                or type(count) is not int or not 0 < count <= 10000 or kind not in SPECS):
            raise ValueError("inconsistent VirusTotal positive evidence")
        attempt = timestamp(row["last_attempt_at"])
        expiry = timestamp(row["analysis_valid_until"])
        if attempt > complete or expiry > attempt + timedelta(days=SPECS[kind][2]) or expiry <= complete:
            raise ValueError("invalid VirusTotal evidence timing")
        if expiry <= now:
            continue
        results.append(indicator(kind, value, "virustotal-personal", attempt, expiry,
                                 {"source_name": "virustotal", "description": "Personal API batch evidence; see private export manifest."},
                                 "Personal non-commercial VirusTotal evidence; provider engines reported detections."))
    return results


def generate(root, output, keyless=None, vt=None, personal=False, now=None):
    if vt is not None and personal is not True:
        raise PermissionError("VirusTotal export requires explicit personal-use flag")
    now = now or datetime.now(timezone.utc)
    if now.utcoffset() is None:
        raise ValueError("timezone-aware export time required")
    status, candidates, eligible = read_catalog(root)
    observables = [observable(kind, value) for kind, value in sorted(eligible)]
    evidence = {}
    keyless_matches, vt_matches = [], []
    if keyless:
        report, evidence["keyless"] = load_report(keyless)
        keyless_matches = keyless_indicators(report, status, eligible, now)
    if vt:
        report, evidence["virustotal_personal"] = load_report(vt)
        vt_matches = personal_vt_indicators(report, status, eligible, now)
    files = {"candidate-observables.stix.json": json_bytes(bundle(observables)),
             "keyless-detection-only.stix.json": json_bytes(bundle(keyless_matches))}
    if vt is not None:
        files["vt-personal-detection-only.stix.json"] = json_bytes(bundle(vt_matches))
    counts = Counter(kind for kind, _ in eligible)
    manifest = {"schema_version": 1, "stix_version": "2.1", "generated_at": iso(now),
                "catalog_git_blob_sha1": status["catalog_git_blob_sha1"],
                "catalog_distinct_candidates": len(candidates),
                "eligible_observables": len(eligible), "excluded_candidates": len(candidates - eligible),
                "by_type": dict(sorted(counts.items())),
                "keyless_detection_indicators": len(keyless_matches),
                "vt_personal_detection_indicators": len(vt_matches),
                "keyless_report_supplied": keyless is not None, "vt_report_supplied": vt is not None,
                "evidence_sha256": evidence,
                "approved_for_blocking": 0, "production_publication": False,
                "sha256": {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}}
    files["manifest.json"] = json_bytes(manifest)
    output.mkdir(parents=True, exist_ok=False)
    for name, data in files.items():
        with (output / name).open("xb") as stream:
            stream.write(data)
    return manifest


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--catalog-dir", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--keyless-report", type=Path)
    p.add_argument("--vt-report", type=Path)
    p.add_argument("--personal-vt", action="store_true")
    a = p.parse_args()
    print(json.dumps(generate(a.catalog_dir, a.output, a.keyless_report, a.vt_report,
                              a.personal_vt), sort_keys=True))


if __name__ == "__main__":
    main()
