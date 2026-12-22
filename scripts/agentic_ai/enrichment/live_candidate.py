"""Manual CIRCL check of one explicitly cleared, already-public SHA-256 candidate."""
import csv
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

from scripts.agentic_ai.enrichment.circl_hashlookup import CIRCL
from scripts.agentic_ai.enrichment.http_client import lookup_hash
from scripts.agentic_ai.enrichment.rate_limiter import RateLimiter
from scripts.agentic_ai.intelligence_models import Candidate

SOURCE = Path("data/agentic-ai/pending_review.csv")
CONFIG = Path("config/enrichment_providers.json")
PROTECTED = (
    SOURCE, CONFIG,
    Path("data/agentic-ai/agentic_ai_iocs.csv"),
    Path("data/agentic-ai/approved_iocs.csv"),
    Path("data/agentic-ai/analyst_decisions.jsonl"),
)


def _fingerprints(root):
    return {
        path: hashlib.sha256((root / path).read_bytes()).digest()
        if (root / path).is_file() else None
        for path in PROTECTED
    }


def _require_pending_candidate(source, indicator, kind="sha256"):
    with source.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        header = reader.fieldnames or []
        if len(set(header)) != len(header) or not {"indicator", "indicator_type", "status"} <= set(header):
            raise ValueError("invalid candidate snapshot schema")
        found = False
        for row in reader:
            if None in row or any(value is None for value in row.values()):
                raise ValueError("malformed candidate snapshot")
            if (row["indicator_type"] == kind and row["status"] == "pending_review"
                    and row["indicator"].lower() == indicator):
                found = True
    if not found:
        raise ValueError("indicator is not an exact pending-review candidate")


def run(root, output, digest, confirmed_public, transport=lookup_hash):
    if confirmed_public is not True:
        raise PermissionError("confirm this exact hash is publicly documented and approved for submission")
    if not isinstance(digest, str) or re.fullmatch(r"[0-9a-fA-F]{64}", digest) is None:
        raise ValueError("provide exactly one SHA-256")
    digest = digest.lower()
    before = _fingerprints(root)
    _require_pending_candidate(root / SOURCE, digest)
    config = json.loads((root / CONFIG).read_text(encoding="utf-8"))
    if (config.get("network_enabled") is not False or config.get("auto_promote") is not False
            or any(provider.get("enabled") is not False for provider in config["providers"].values())):
        raise ValueError("committed live providers and auto-promotion must remain disabled")
    config["network_enabled"] = True
    config["providers"]["circl_hashlookup"].update(enabled=True, redistribution_allowed=False)

    output.mkdir(parents=True, exist_ok=False)
    requests = []

    def bounded(kind, value):
        if requests or (kind, value) != ("sha256", digest):
            raise RuntimeError("candidate lookup exceeds authorization")
        requests.append(None)
        status, body = transport(kind, value)
        requests[0] = status
        return status, body

    with tempfile.TemporaryDirectory() as directory:
        limiter = RateLimiter(Path(directory) / "budget.db", 1, 2)
        try:
            result = CIRCL(config, limiter, bounded).lookup(
                Candidate("sha256", digest, "manual_public_candidate"))
        finally:
            limiter.close()

    unchanged = _fingerprints(root) == before
    report = {
        "provider": "circl_hashlookup",
        "attribution": "CIRCL Hashlookup (https://www.circl.lu/services/hashlookup/)",
        "submitted_indicators": len(requests),
        "http_status": requests[0] if requests else None,
        "result": result.result,
        "exact_match": result.result == "known_file" and result.match_scope == "exact",
        "maliciousness": "not_assessed",
        "framework_attribution": "not_assessed",
        "independent_verified_groups": 0,
        "promoted": 0,
        "auto_block": False,
        "protected_files_unchanged": unchanged,
        "passed": unchanged and len(requests) == 1 and (
            (result.result == "known_file" and result.match_scope == "exact")
            or result.result == "not_found"),
    }
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    outcome = run(
        Path.cwd(), Path("circl-candidate-report"),
        os.environ.get("CTH_CANDIDATE_SHA256"),
        os.environ.get("CTH_PUBLIC_HASH_CONFIRMED") == "true",
    )
    print(json.dumps(outcome, indent=2))
    raise SystemExit(0 if outcome["passed"] else 1)
