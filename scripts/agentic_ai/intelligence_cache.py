"""Local SQLite cache, not a committed intelligence database."""
import sqlite3
import json
from dataclasses import asdict
from scripts.agentic_ai.intelligence_models import Evidence, utc_now

class EvidenceCache:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS evidence_cache (provider TEXT, indicator_id TEXT, expires REAL, payload TEXT, PRIMARY KEY(provider, indicator_id))")

    def get(self, provider, indicator_id, now=None):
        now = utc_now().timestamp() if now is None else now
        row = self.db.execute("SELECT payload FROM evidence_cache WHERE provider=? AND indicator_id=? AND expires>?", (provider, indicator_id, now)).fetchone()
        return Evidence(**json.loads(row[0])) if row else None

    def put(self, evidence, ttl, now=None):
        if ttl <= 0 or evidence.result in {"rate_limited", "unavailable"}:
            return
        now = utc_now().timestamp() if now is None else now
        self.db.execute("INSERT OR REPLACE INTO evidence_cache VALUES (?,?,?,?)", (evidence.provider, evidence.indicator_id, now+ttl, json.dumps(asdict(evidence))))
        self.db.commit()

    def close(self):
        self.db.close()
