"""Read-only integration assertions against the committed review snapshot."""
import csv
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from scripts.agentic_ai.intelligence_engine import V2_FIELDS, migrate
from scripts.agentic_ai.intelligence_models import Candidate, Evidence
from scripts.agentic_ai.intelligence_cache import EvidenceCache
from scripts.agentic_ai.sync_iocs import FIELDS

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def read(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f, strict=True)
        return reader.fieldnames, list(reader)

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    source = Path("data/agentic-ai/pending_review.csv")
    master = Path("data/agentic-ai/approved_iocs.csv")
    manual = Path("data/manual-iocs/manual_iocs.csv")
    before = digest(master)
    manual_before = digest(manual)
    source_before = digest(source)
    fields, rows = read(source)
    require(fields == FIELDS and bool(rows), "invalid source")
    # The independently maintained operator registry may use its compact
    # schema or the legacy full schema. No registry entries enter migration.
    master_fields, master_rows = read(master)
    require(master_fields in (FIELDS, ["indicator", "indicator_type", "framework", "source", "published_date"]),
            "unexpected approved registry schema")
    require(all(None not in row and all(v is not None for v in row.values()) for row in master_rows),
            "malformed approved registry row")
    status = json.loads(Path("data/agentic-ai/catalog_status.json").read_text())
    raw = source.read_bytes()
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    require(blob == status["source_git_blob_sha1"], "committed review snapshot status mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)/"migration"
        subprocess.run([sys.executable, "-m", "scripts.agentic_ai.intelligence_engine", "--input", str(source), "--output", str(out)], check=True)
        header, migrated = read(out/"candidates_v2.csv")
        require(header == V2_FIELDS and len(rows) == len(migrated), "migration schema/count mismatch")
        ids = {}
        for old, new in zip(rows, migrated):
            require(all(old[k] == new[k] for k in FIELDS), "original field changed")
            key = (old["indicator_type"], old["indicator"], old["framework"])
            expected = hashlib.sha256(json.dumps(key, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
            require(new["indicator_id"] == expected, "ID mismatch")
            require(ids.setdefault(expected,key) == key, "ID collision")
            require(new["approval_status"] == "pending" and new["verdict"] == "unknown" and new["evidence_count"] == "0", "unexpected promotion")
        require([migrate(r)["indicator_id"] for r in reversed(rows)] == [r["indicator_id"] for r in reversed(migrated)], "unstable IDs")
        require((out/"evidence.jsonl").read_bytes() == b"", "unexpected evidence")
        report = json.loads((out/"report.json").read_text())
        require(report["promoted"] == report["independently_validated"] == 0, "unexpected promotion")
        cache = EvidenceCache(out/"cache.sqlite3")
        c = Candidate("domain","example.org","fixture")
        e = Evidence(c.indicator_id,"fixture","not_found","2026-01-01T00:00:00+00:00",expires_at="2026-01-01T00:00:05+00:00")
        t = datetime(2026,1,1,tzinfo=timezone.utc).timestamp()
        cache.put(e,60,now=t)
        require(cache.get("fixture",c.indicator_id,now=t+4)==e,"cache hit failed")
        cache.close()
        cache = EvidenceCache(out/"cache.sqlite3")
        require(cache.get("fixture",c.indicator_id,now=t+4)==e,"cache reopen failed")
        require(cache.get("fixture",c.indicator_id,now=t+5) is None,"expired evidence returned")
        cache.close()
        require(digest(master)==before and digest(source)==source_before and digest(manual)==manual_before,
                "input modified")
        report.update(unique_indicator_ids=len(ids), repeated_identity_records=len(rows)-len(ids), input_rows=len(rows), schema_fields=len(header), stable_ids=True, cache_expiry=True, cache_reopen=True, master_unchanged=True, manual_unchanged=True, master_sha256=before, input_csv_sha256=source_before, input_git_blob_sha1=blob, source_kind="committed_review_snapshot")
        dest = Path("intelligence-integration-report")
        dest.mkdir()
        (dest/"report.json").write_text(json.dumps(report,indent=2)+"\n")
        print(json.dumps(report,indent=2))

if __name__ == "__main__":
    main()
