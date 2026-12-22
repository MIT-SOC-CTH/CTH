"""Review-only comparison of the current CTH catalog with fixed public feeds."""
import argparse
import csv
import gzip
import hashlib
import io
import ipaddress
import json
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.request import Request, ProxyHandler, build_opener
from urllib.error import HTTPError
from scripts.agentic_ai.enrichment.http_client import NoRedirect

FEEDS = {
    "sans_dshield": {
        "url": "https://feeds.dshield.org/feeds/top10.txt",
        "attribution": "SANS Technology Institute, Internet Storm Center, https://isc.sans.edu",
        "coverage": "top source IPs; limited sample of observed activity",
        "max_age_hours": 24, "claim": "reported_attack_source",
    },
    "blocklist_de": {
        "url": "https://lists.blocklist.de/lists/all.txt",
        "attribution": "blocklist.de, https://www.blocklist.de/en/export.html",
        "coverage": "provider-reported attack activity within the last 48 hours and listed spam networks",
        "max_age_hours": 2, "claim": "reported_attack_or_spam_source",
    },
}
MAX_BYTES = 4 * 1024 * 1024


def _blob_id(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def catalog(root):
    data = (root / "agentic_ai_iocs.csv").read_bytes()
    status = json.loads((root / "catalog_status.json").read_text(encoding="utf-8"))
    if (status.get("catalog_git_blob_sha1") != _blob_id(data)
            or status.get("auto_promote") is not False
            or status.get("status") != "unverified_pending_review"):
        raise ValueError("catalog status does not match the review-only catalog")
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True)
    if not {"indicator", "indicator_type", "status"} <= set(reader.fieldnames or []):
        raise ValueError("invalid catalog schema")
    addresses = set()
    count = 0
    for row in reader:
        count += 1
        if None in row or any(value is None for value in row.values()) or row["status"] != "pending_review":
            raise ValueError("unexpected catalog row")
        if row["indicator_type"] in {"ipv4", "ipv6"}:
            address = ipaddress.ip_address(row["indicator"])
            if address.version != int(row["indicator_type"][-1]) or not address.is_global:
                raise ValueError("invalid public IP candidate")
            addresses.add(address)
    if count != status.get("catalog_record_count"):
        raise ValueError("catalog row count mismatch")
    return addresses, count, _blob_id(data)


def download(name):
    spec = FEEDS[name]
    req = Request(spec["url"], headers={"Accept": "text/plain",
        "Accept-Encoding": "identity", "User-Agent": "CTH-public-feed-review/1"})
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(req, timeout=20) as response:
            if response.geturl() != spec["url"] or response.status != 200:
                raise ValueError("unexpected feed response")
            if response.headers.get_content_type() != "text/plain":
                raise ValueError("unexpected feed media type")
            raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("feed exceeds size limit")
            encoding = response.headers.get("Content-Encoding", "identity").lower()
            if encoding == "gzip":
                with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
                    raw = stream.read(MAX_BYTES + 1)
            elif encoding != "identity":
                raise ValueError("unsupported content encoding")
            if len(raw) > MAX_BYTES:
                raise ValueError("feed exceeds expanded size limit")
            return raw, response.headers.get("Last-Modified")
    except HTTPError as exc:
        status = exc.code
        exc.close()
        raise ValueError("feed HTTP " + str(status)) from None


def parse_ips(raw):
    if not isinstance(raw, bytes) or len(raw) > MAX_BYTES:
        raise ValueError("invalid feed size")
    values = set()
    for line in raw.decode("utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        address = ipaddress.ip_address(line)
        if address.is_global:
            values.add(address)
    if not values:
        raise ValueError("empty or unusable feed")
    return values


def _file_timestamp(last_modified):
    if not last_modified:
        return None
    try:
        modified = parsedate_to_datetime(last_modified)
        if modified.utcoffset() is None:
            return None
        return modified.astimezone(timezone.utc)
    except (ValueError, TypeError, OverflowError):
        return None


def feed_freshness(last_modified, now, max_age_hours):
    modified = _file_timestamp(last_modified)
    if modified is None or now - modified < -timedelta(minutes=5):
        return "unknown"
    return "current" if now - modified <= timedelta(hours=max_age_hours) else "stale"


def run(root, output, transport=download, clock=lambda: datetime.now(timezone.utc)):
    candidates, count, blob = catalog(root)
    output.mkdir(parents=True, exist_ok=False)
    sources = {}
    matched = {}
    retrieved = clock()
    if retrieved.utcoffset() is None:
        raise ValueError("timezone-aware clock required")
    for name, spec in FEEDS.items():
        fetched = retrieved.isoformat()
        source = dict(spec, retrieved_at=fetched, status="unavailable", freshness="unknown")
        try:
            raw, modified = transport(name)  # fixed URL only, no candidate data
            values = parse_ips(raw)
            hits = candidates & values
            freshness = feed_freshness(modified, clock(), spec["max_age_hours"])
            modified_at = _file_timestamp(modified)
            fresh_until = ((modified_at + timedelta(hours=spec["max_age_hours"])).isoformat()
                           if modified_at is not None and freshness != "unknown" else None)
            source.update(status="success", freshness=freshness, file_fresh_until=fresh_until,
                          feed_ip_count=len(values), match_count=len(hits),
                          response_sha256=hashlib.sha256(raw).hexdigest(),
                          last_modified=modified)
            for address in hits:
                matched.setdefault(str(address), []).append(name)
        except (OSError, ValueError, EOFError):
            source["status"] = "unavailable_or_invalid"
        sources[name] = source
    results = []
    for address, names in sorted(matched.items()):
        current = [name for name in names if sources[name]["freshness"] == "current"]
        results.append({
            "indicator": address,
            "provider_listings": names,
            "current_provider_listings": current,
            "provider_file_fresh_until": {name: sources[name]["file_fresh_until"] for name in current},
            "match_scope": "exact_ip",
            "disposition": "ti_matched" if current else "historical_or_undated_listing",
            "analyst_review_required_for_cross_reference": False if current else None,
            "provider_claims": [sources[name]["claim"] for name in current],
            "maliciousness": "provider_reported_activity" if current else "not_assessed",
            "verified_independent_groups": 0,
            "approved_for_blocking": False,
        })
    report = {
        "schema_version": 1,
        "completed_at": clock().isoformat(),
        "catalog_git_blob_sha1": blob, "catalog_rows": count,
        "distinct_public_ips_reviewed": len(candidates),
        "sources": sources, "matches": results,
        "matched_distinct_ips": len(matched),
        "current_ti_matched_ips": sum(bool(row["current_provider_listings"]) for row in results),
        "historical_or_undated_matched_ips": sum(not row["current_provider_listings"] for row in results),
        "all_feeds_current": all(s["freshness"] == "current" for s in sources.values()),
        "no_match_means_safe": False, "maliciousness": "not_assessed",
        "framework_attribution": "not_assessed", "promoted": 0,
        "passed": all(s["status"] == "success" for s in sources.values()),
    }
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--catalog-dir", required=True, type=Path)
    p.add_argument("--output", type=Path, default=Path("public-feed-review-report"))
    p.add_argument("--allow-partial", action="store_true", help="publish explicit feed failures rather than stale positives")
    args = p.parse_args()
    result = run(args.catalog_dir, args.output)
    print(json.dumps({k: v for k, v in result.items() if k != "matches"}, indent=2))
    raise SystemExit(0 if result["passed"] or args.allow_partial else 1)
