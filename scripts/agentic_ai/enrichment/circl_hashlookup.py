"""Known-file context only; no maliciousness or framework inference."""
import hashlib
import json
from scripts.agentic_ai.intelligence_models import Evidence, utc_now
from scripts.agentic_ai.intelligence_provider import Provider
from scripts.agentic_ai.enrichment.license_policy import authorize
from scripts.agentic_ai.enrichment.http_client import lookup_hash
from scripts.agentic_ai.enrichment.rate_limiter import BudgetExhausted, CooldownActive
from scripts.agentic_ai.validate_iocs import normalize

RESPONSE_HASH_FIELDS = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}

class CIRCL(Provider):
    name = "circl_hashlookup"
    supported_types = frozenset({"md5","sha1","sha256"})

    def __init__(self, config, limiter, transport=lookup_hash):
        self.config, self.limiter, self.transport = config, limiter, transport
        self.stopped = False

    def lookup(self, candidate):
        def evidence(result, **extra):
            return Evidence(candidate.indicator_id,self.name,result,utc_now().isoformat(),**extra)
        try:
            p = authorize(self.config,self.name)
        except PermissionError:
            return evidence("license_blocked")
        if candidate.indicator_type not in self.supported_types:
            return evidence("unsupported")
        try:
            kind, value = normalize(candidate.indicator_type,candidate.indicator)
        except ValueError:
            return evidence("invalid_response")
        if self.stopped:
            return evidence("rate_limited")
        try:
            self.limiter.acquire()
            status, raw = self.transport(kind,value)
        except CooldownActive:
            return evidence("rate_limited")
        except BudgetExhausted:
            return evidence("budget_exhausted")
        except (OSError, TimeoutError):
            return evidence("unavailable")
        except ValueError:
            return evidence("invalid_response")
        if status == 429:
            self.limiter.cooldown()
            self.stopped = True
            return evidence("rate_limited")
        if status in (401,403):
            self.limiter.cooldown()
            self.stopped = True
            return evidence("authentication_failed")
        if status == 404:
            return evidence("not_found")
        if status != 200:
            return evidence("unavailable")
        try:
            data = json.loads(raw)
            if not isinstance(data,dict) or not isinstance(data.get(RESPONSE_HASH_FIELDS[kind]),str) or data[RESPONSE_HASH_FIELDS[kind]].lower()!=value:
                raise ValueError("mismatch")
        except (ValueError, UnicodeError):
            return evidence("invalid_response")
        return evidence("known_file",source_url="https://hashlookup.circl.lu/lookup/"+kind+"/"+value,
            independence_group="circl_hashlookup",queried_indicator=value,matched_indicator=value,
            match_scope="exact",data_license=p["data_license"],attribution=p["attribution"],
            license_reviewed_at=p["reviewed_at"],redistribution_allowed=p.get("redistribution_allowed") is True,
            response_sha256=hashlib.sha256(raw).hexdigest())
