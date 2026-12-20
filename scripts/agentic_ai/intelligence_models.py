"""Versioned evidence contract; provider claims are not analyst verification."""
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from hashlib import sha256
import json

RESULTS = {"malicious", "benign", "not_found", "rate_limited", "unavailable", "unsupported", "association", "contradicted", "known_file", "related_indicator", "authentication_failed", "license_blocked", "budget_exhausted", "invalid_response"}

def utc_now():
    return datetime.now(timezone.utc)

def stable_id(*parts):
    return sha256(json.dumps(parts, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()

@dataclass(frozen=True)
class Candidate:
    indicator_type: str
    indicator: str
    framework: str

    @property
    def indicator_id(self):
        return stable_id(self.indicator_type, self.indicator, self.framework)

@dataclass(frozen=True)
class Evidence:
    indicator_id: str
    provider: str
    result: str
    retrieved_at: str
    source_url: str = ""
    independence_group: str = ""
    observed_at: str = ""
    expires_at: str = ""
    redistribution_allowed: bool = False
    verification_status: str = "pending"

    queried_indicator: str = ""
    matched_indicator: str = ""
    match_scope: str = ""
    data_license: str = ""
    attribution: str = ""
    license_reviewed_at: str = ""
    response_sha256: str = ""
    provider_record_id: str = ""
    provider_confidence: str = ""
    provider_status: str = ""
    origin_reference: str = ""

    def __post_init__(self):
        if self.result not in RESULTS or not self.provider or not self.indicator_id:
            raise ValueError("invalid evidence")
        if self.verification_status != "pending":
            raise ValueError("provider evidence must be pending")
        for value in (self.retrieved_at, self.observed_at, self.expires_at):
            if value and datetime.fromisoformat(value).utcoffset() is None:
                raise ValueError("timezone required")
        if not self.retrieved_at:
            raise ValueError("retrieval time required")

    def record(self):
        data = asdict(self)
        data["evidence_id"] = stable_id(data)
        data["schema_version"] = 3
        return data
