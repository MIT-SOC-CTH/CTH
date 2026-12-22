"""Explicit, one-public-IOC VirusTotal v3 metadata lookup; no uploads or rescans."""
import argparse
import base64
import csv
import io
import ipaddress
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from scripts.agentic_ai.enrichment.http_client import NoRedirect
from scripts.agentic_ai.enrichment.public_feed_review import _blob_id
from scripts.agentic_ai.validate_iocs import normalize

BASE = "https://www.virustotal.com/api/v3/"
SPECS = {"sha256": ("files", "file", 90), "md5": ("files", "file", 90),
         "ipv4": ("ip_addresses", "ip_address", 7), "ipv6": ("ip_addresses", "ip_address", 7),
         "domain": ("domains", "domain", 7), "url": ("urls", "url", 7)}
MAX_BYTES = 2 * 1024 * 1024


def normalize_public(kind, value):
    if kind not in SPECS or not isinstance(value, str) or not value.isascii() or value != value.strip():
        raise ValueError("unsupported or malformed IOC")
    normalized_kind, normalized_value = normalize(kind, value)
    if normalized_kind != kind:
        raise ValueError("indicator type mismatch")
    if kind in {"ipv4", "ipv6"} and not ipaddress.ip_address(normalized_value).is_global:
        raise ValueError("only global IPs are eligible")
    if kind == "domain":
        try:
            ipaddress.ip_address(normalized_value)
        except ValueError:
            pass
        else:
            raise ValueError("IP literals are not domains")
    if kind == "url":
        u = urlsplit(normalized_value)
        if len(normalized_value) > 2048 or u.query or u.fragment:
            raise ValueError("URLs with query data, fragments or excessive length are excluded")
        try:
            host_ip = ipaddress.ip_address(u.hostname)
        except ValueError:
            normalize_public("domain", u.hostname)
        else:
            if not host_ip.is_global:
                raise ValueError("URL host must be public")
    return normalized_value


def _require_candidate(root, kind, value):
    data = (root / "agentic_ai_iocs.csv").read_bytes()
    status = json.loads((root / "catalog_status.json").read_text(encoding="utf-8"))
    if (status.get("catalog_git_blob_sha1") != _blob_id(data)
            or status.get("status") != "unverified_pending_review"
            or status.get("auto_promote") is not False):
        raise ValueError("catalog status mismatch")
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True)
    header = reader.fieldnames or []
    if len(set(header)) != len(header) or not {"indicator", "indicator_type", "status"} <= set(header):
        raise ValueError("malformed catalog")
    found = False
    count = 0
    for row in reader:
        count += 1
        if None in row or any(x is None for x in row.values()) or row["status"] != "pending_review":
            raise ValueError("malformed or non-pending catalog row")
        if row["indicator_type"] == kind and row["indicator"] == value:
            found = True
    if not found or count != status.get("catalog_record_count"):
        raise ValueError("one exact candidate in the verified catalog is required")
    return _blob_id(data)


def request_for(kind, value, key):
    value = normalize_public(kind, value)
    if not isinstance(key, str) or re.fullmatch(r"[!-~]{1,256}", key) is None:
        raise PermissionError("a valid VirusTotal API key is required")
    identifier = (base64.urlsafe_b64encode(value.encode("utf-8")).decode().rstrip("=")
                  if kind == "url" else quote(value, safe=""))
    return Request(BASE + SPECS[kind][0] + "/" + identifier,
                   method="GET", headers={"x-apikey": key, "Accept": "application/json",
                                          "Accept-Encoding": "identity"})


def lookup(kind, value, key):
    req = request_for(kind, value, key)
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(req, timeout=15) as response:
            if (response.geturl() != req.full_url
                    or response.headers.get_content_type() != "application/json"
                    or response.headers.get("Content-Encoding", "identity").lower() != "identity"):
                raise ValueError("unexpected VirusTotal response")
            body = response.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise ValueError("response too large")
            return response.status, body
    except HTTPError as exc:
        status = exc.code
        exc.close()
        return status, b""


def _unique(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate JSON key")
        obj[k] = v
    return obj


def assess(kind, value, status, body, now):
    if status in (401, 403):
        return {"result": "authentication_or_access_failed"}
    if status == 429:
        return {"result": "quota_or_rate_limit"}
    if status == 404:
        return {"result": "not_found"}
    if status != 200:
        return {"result": "unavailable"}
    try:
        if not isinstance(body, bytes) or len(body) > MAX_BYTES:
            raise ValueError("response size")
        data = json.loads(body, object_pairs_hook=_unique)["data"]
        attrs = data["attributes"]
        if data["type"] != SPECS[kind][1] or not isinstance(attrs, dict):
            raise ValueError("object type mismatch")
        if kind == "md5":
            if re.fullmatch(r"[0-9a-f]{64}", data["id"]) is None or attrs.get("md5", "").lower() != value:
                raise ValueError("hash mismatch")
        elif kind == "url":
            if re.fullmatch(r"[0-9a-f]{64}", data["id"]) is None or attrs.get("url") != value:
                raise ValueError("URL object identity mismatch")
        elif data["id"] != value:
            raise ValueError("object identity mismatch")
        stats = attrs["last_analysis_stats"]
        allowed = ("malicious", "suspicious", "harmless", "undetected")
        if not isinstance(stats, dict) or "malicious" not in stats:
            raise ValueError("invalid engine stats")
        counts = {k: stats.get(k, 0) for k in allowed}
        if any(type(n) is not int or not 0 <= n <= 10000 for n in counts.values()):
            raise ValueError("invalid engine count")
        date = attrs.get("last_analysis_date")
        expires = None
        freshness = "unknown"
        if type(date) is int and date > 0:
            observed = datetime.fromtimestamp(date, timezone.utc)
            if observed <= now:
                expiration = observed + timedelta(days=SPECS[kind][2])
                freshness = "current" if now < expiration else "stale"
                expires = expiration.isoformat()
        matched = freshness == "current" and counts["malicious"] > 0
        return {"result": "ti_matched" if matched else "report_found",
                "exact_match": True, "engine_counts": counts, "analysis_freshness": freshness,
                "analysis_valid_until": expires,
                "analyst_review_required_for_cross_reference": False if matched else None,
                "maliciousness": "provider_reported_engine_detections" if matched else "not_assessed"}
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, OSError, RecursionError, UnicodeError):
        return {"result": "invalid_response"}


def run(root, output, kind, candidate, key, confirmed_public, confirmed_personal,
        transport=lookup, clock=lambda: datetime.now(timezone.utc)):
    if confirmed_public is not True or confirmed_personal is not True:
        raise PermissionError("confirm public dataset disclosure and personal API terms")
    value = normalize_public(kind, candidate)
    request_for(kind, value, key)  # validate before accessing the network
    blob = _require_candidate(root, kind, value)
    now = clock()
    if now.utcoffset() is None:
        raise ValueError("timezone-aware clock required")
    output.mkdir(parents=True, exist_ok=False)
    status = None
    try:
        status, body = transport(kind, value, key)
        report = assess(kind, value, status, body, now)
    except OSError:
        report = {"result": "unavailable"}
    except ValueError:
        report = {"result": "invalid_response"}
    unchanged = _require_candidate(root, kind, value) == blob
    report.update(provider="virustotal", indicator_type=kind, http_status=status,
                  attempted_requests=1, catalog_git_blob_sha1=blob, catalog_unchanged=unchanged,
                  framework_attribution="not_assessed", independently_verified_groups=0,
                  approved_for_blocking=False, promoted=0, no_match_means_safe=False)
    report["passed"] = unchanged and report["result"] in {"ti_matched", "report_found", "not_found"}
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--catalog-dir", type=Path, default=Path("data/agentic-ai"))
    parser.add_argument("--output", type=Path, default=Path("virustotal-review-report"))
    args = parser.parse_args()
    report = run(args.catalog_dir, args.output,
                 os.environ.get("CTH_VT_KIND"), os.environ.get("CTH_VT_PUBLIC_IOC"),
                 os.environ.get("VT_API_KEY"), os.environ.get("CTH_VT_PUBLIC_CONFIRMED") == "true",
                 os.environ.get("CTH_VT_PERSONAL_CONFIRMED") == "true")
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report["passed"] else 1)
