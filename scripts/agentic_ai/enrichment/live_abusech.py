"""Opt-in read-only metadata lookup for one cleared public IOC; never auto-runs."""
import ipaddress
import json
import os
import re
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

from scripts.agentic_ai.enrichment.http_client import NoRedirect
from scripts.agentic_ai.enrichment.live_candidate import (
    CONFIG, SOURCE, _fingerprints, _require_pending_candidate,
)
from scripts.agentic_ai.validate_iocs import normalize

THREATFOX = "threatfox"
MALWAREBAZAAR = "malwarebazaar"
SPECS = {
    THREATFOX: ("domain", "https://threatfox-api.abuse.ch/api/v1/"),
    MALWAREBAZAAR: ("sha256", "https://mb-api.abuse.ch/api/v1/"),
}
MAX_RESPONSE = 256 * 1024


def _candidate_value(provider, value):
    if provider not in SPECS:
        raise ValueError("unsupported provider")
    if not isinstance(value, str) or not value.isascii() or value != value.strip():
        raise ValueError("provide exactly one normalized IOC")
    kind = SPECS[provider][0]
    if kind == "sha256" and re.fullmatch(r"[0-9a-fA-F]{64}", value) is None:
        raise ValueError("provide exactly one SHA-256")
    try:
        normalized = normalize(kind, value)[1]
        if kind == 'domain':
            try:
                ipaddress.ip_address(normalized)
            except ValueError:
                pass
            else:
                raise ValueError('IP literals are not domain IOCs')
        return normalized
    except (ValueError, UnicodeError) as exc:
        raise ValueError("invalid IOC for the selected provider") from exc


def _check_key(key):
    if not isinstance(key, str) or re.fullmatch(r"[!-~]{1,256}", key) is None:
        raise PermissionError("a valid abuse.ch Auth-Key is required")


def _request(provider, value, key):
    value = _candidate_value(provider, value)
    _check_key(key)
    if provider == THREATFOX:
        data = json.dumps({"query": "search_ioc", "search_term": value, "exact_match": True}).encode()
        media = "application/json"
    else:
        data = urlencode({"query": "get_info", "hash": value}).encode()
        media = "application/x-www-form-urlencoded"
    return Request(SPECS[provider][1], data=data, method="POST", headers={
        "Auth-Key": key, "Content-Type": media, "Accept": "application/json",
        "User-Agent": "CTH-review-lookup/1",
    })


def _lookup(provider, value, key):
    req = _request(provider, value, key)
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(req, timeout=15) as response:
            if (response.geturl() != req.full_url
                    or response.headers.get_content_type() != "application/json"
                    or response.headers.get("Content-Encoding", "identity").lower() != "identity"):
                raise ValueError("unexpected provider response")
            body = response.read(MAX_RESPONSE + 1)
            if len(body) > MAX_RESPONSE:
                raise ValueError("provider response exceeds limit")
            return response.status, body
    except HTTPError as exc:
        status = exc.code
        exc.close()
        return status, b""


def _no_duplicates(pairs):
    data = {}
    for name, value in pairs:
        if name in data:
            raise ValueError("duplicate response key")
        data[name] = value
    return data


def _classify(provider, value, status, body):
    if status in {401, 403}:
        return "authentication_failed"
    if status == 429:
        return "rate_limited"
    if status != 200:
        return "unavailable"
    try:
        if not isinstance(body, bytes) or len(body) > MAX_RESPONSE:
            return "invalid_response"
        payload = json.loads(body, object_pairs_hook=_no_duplicates)
        if not isinstance(payload, dict):
            return "invalid_response"
        state = payload.get("query_status")
        if state in ("no_api_key", "invalid_auth_key", "user_blacklisted", "permission_denied"):
            return "authentication_failed"
        no_match = ("no_result", "no_results") if provider == THREATFOX else ("hash_not_found",)
        if state in no_match:
            return "not_found" if payload.get("data") in (None, []) else "invalid_response"
        rows = payload.get("data")
        if state != "ok" or not isinstance(rows, list) or not rows or len(rows) > 500:
            return "invalid_response"
        field = "ioc" if provider == THREATFOX else "sha256_hash"
        if not all(isinstance(row, dict) and isinstance(row.get(field), str) for row in rows):
            return "invalid_response"
        for row in rows:
            if provider == THREATFOX and row.get("ioc_type") != "domain":
                continue
            if row[field].lower() == value:
                return "provider_listed"
        return "no_exact_match"
    except (ValueError, UnicodeError, RecursionError):
        return "invalid_response"


def run(root, output, provider, indicator, key, confirmed_public, entitled, transport=_lookup):
    if confirmed_public is not True or entitled is not True:
        raise PermissionError("public IOC disclosure and API entitlement must be confirmed")
    value = _candidate_value(provider, indicator)
    _check_key(key)
    before = _fingerprints(root)
    config = json.loads((root / CONFIG).read_text(encoding='utf-8'))
    if (config.get('network_enabled') is not False or config.get('auto_promote') is not False
            or config['providers'][provider].get('enabled') is not False):
        raise ValueError('keep managed provider activation and auto-promotion disabled')
    _require_pending_candidate(root / SOURCE, value, SPECS[provider][0])
    output.mkdir(parents=True, exist_ok=False)
    http_status = None
    # One request; no retry, no endpoint from the candidate or response.
    try:
        http_status, payload = transport(provider, value, key)
        result = _classify(provider, value, http_status, payload)
    except OSError:
        result = "unavailable"
    except ValueError:
        result = "invalid_response"
    unchanged = before == _fingerprints(root)
    report = {
        "provider": provider, "source_family": "abuse.ch",
        "indicator_type": SPECS[provider][0], "attempted_requests": 1,
        "http_status": http_status, "result": result,
        "exact_match": result == "provider_listed",
        "maliciousness": "not_assessed", "framework_attribution": "not_assessed",
        "independent_verified_groups": 0, "promoted": 0, "auto_block": False,
        "protected_files_unchanged": unchanged,
        "passed": unchanged and result in {"provider_listed", "not_found", "no_exact_match"},
    }
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    result = run(
        Path.cwd(), Path("abusech-review-report"),
        os.environ.get("CTH_TI_PROVIDER"), os.environ.get("CTH_PUBLIC_IOC"),
        os.environ.get("ABUSECH_AUTH_KEY"),
        os.environ.get("CTH_PUBLIC_IOC_CONFIRMED") == "true",
        os.environ.get("CTH_ABUSECH_ENTITLEMENT_CONFIRMED") == "true",
    )
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["passed"] else 1)
