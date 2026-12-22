"""Private transactional STIX Indicator version store for the TAXII lab."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
from uuid import uuid4

from scripts.agentic_ai.export_stix import (
    check_report, iso, keyless_indicators, load_report, personal_vt_indicators,
    read_catalog, timestamp,
)

# Stable collection IDs, unrelated to IOC values.
KEYLESS = "9eebdaf6-4832-4ee0-a260-4b794070a978"
PERSONAL = "6a1a36ce-042d-4fb2-99d5-4fb7e4b25513"
COLLECTIONS = {
    KEYLESS: ("CTH keyless detection-only", "Fresh exact public-source matches; not a blocklist."),
    PERSONAL: ("CTH VirusTotal personal detection-only", "Personal non-commercial lab only; not a blocklist."),
}
MAX_VERSIONS = 50_000
SCHEMA = """
CREATE TABLE IF NOT EXISTS versions (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, collection TEXT NOT NULL, identity TEXT NOT NULL,
    object_id TEXT NOT NULL, version TEXT NOT NULL, date_added TEXT NOT NULL,
    object_json TEXT NOT NULL, UNIQUE(collection, object_id, version)
);
CREATE INDEX IF NOT EXISTS collection_sequence ON versions(collection, seq);
CREATE TABLE IF NOT EXISTS latest (
    collection TEXT NOT NULL, identity TEXT NOT NULL, seq INTEGER NOT NULL,
    PRIMARY KEY(collection, identity), FOREIGN KEY(seq) REFERENCES versions(seq)
);
CREATE TABLE IF NOT EXISTS snapshots (
    collection TEXT PRIMARY KEY, completed TEXT NOT NULL, digest TEXT NOT NULL
);
"""


def utc(value):
    if value.utcoffset() is None:
        raise ValueError("timezone-aware time required")
    return value.astimezone(timezone.utc)


def added_stamp(value):
    return utc(value).isoformat(timespec="microseconds").replace("+00:00", "Z")


def open_db(path, readonly=False):
    path = Path(path)
    if readonly:
        db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
    else:
        if not path.exists():
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        db = sqlite3.connect(path, timeout=10)
        db.executescript(SCHEMA)
    db.row_factory = sqlite3.Row
    return db


def identity(obj):
    # The same exact pattern reported by different providers remains distinct.
    return json.dumps([obj["external_references"][0]["source_name"], obj["pattern"]],
                      separators=(",", ":"), ensure_ascii=True)


def _next_modified(previous, now):
    floor = timestamp(previous) + timedelta(milliseconds=1)
    return iso(max(floor, now))


def _insert(db, collection, ident, obj, now):
    prior = db.execute("SELECT date_added FROM versions ORDER BY seq DESC LIMIT 1").fetchone()
    if prior:
        now = max(now, timestamp(prior[0]) + timedelta(microseconds=1))
    if db.execute("SELECT count(*) FROM versions").fetchone()[0] >= MAX_VERSIONS:
        raise ValueError("lab version store limit reached; archive before importing")
    cur = db.execute(
        "INSERT INTO versions(collection,identity,object_id,version,date_added,object_json) VALUES(?,?,?,?,?,?)",
        (collection, ident, obj["id"], obj["modified"], added_stamp(now),
         json.dumps(obj, sort_keys=True, separators=(",", ":"))))
    db.execute("INSERT INTO latest VALUES(?,?,?) ON CONFLICT(collection,identity) DO UPDATE SET seq=excluded.seq",
               (collection, ident, cur.lastrowid))


def sync_collection(db, collection, current, completed, digest, now):
    if collection not in COLLECTIONS:
        raise ValueError("unknown collection")
    now, completed = utc(now), utc(completed)
    if completed > now:
        raise ValueError("future evidence report")
    saved = db.execute("SELECT completed,digest FROM snapshots WHERE collection=?", (collection,)).fetchone()
    if saved:
        old_time = timestamp(saved[0])
        if completed < old_time or (completed == old_time and digest != saved[1]):
            raise ValueError("out-of-order or conflicting evidence snapshot")
    incoming = {}
    for obj in current:
        if (obj.get("type") != "indicator" or obj.get("spec_version") != "2.1"
                or "detection-only" not in obj.get("labels", [])
                or obj.get("revoked") or timestamp(obj["valid_until"]) <= now):
            raise ValueError("only fresh detection-only indicators may enter the lab")
        personal = "virustotal-personal" in obj["labels"]
        if personal != (collection == PERSONAL):
            raise ValueError("personal evidence collection mismatch")
        ident = identity(obj)
        if ident in incoming:
            raise ValueError("duplicate source and pattern")
        incoming[ident] = obj
    old = {row["identity"]: json.loads(row["object_json"]) for row in db.execute(
        "SELECT l.identity,v.object_json FROM latest l JOIN versions v ON l.seq=v.seq WHERE l.collection=?",
        (collection,))}
    counts = dict(new=0, updated=0, revoked=0, unchanged=0)
    # Retire an expired or disappeared indicator; STIX revocation is irreversible.
    for ident, previous in old.items():
        if previous.get("revoked"):
            continue
        if ident not in incoming or timestamp(previous["valid_until"]) <= now:
            obj = dict(previous, revoked=True, modified=_next_modified(previous["modified"], now))
            _insert(db, collection, ident, obj, now)
            old[ident] = obj
            counts["revoked"] += 1
    for ident, candidate in sorted(incoming.items()):
        previous = old.get(ident)
        if previous is None or previous.get("revoked"):
            obj = dict(candidate, id="indicator--" + str(uuid4()), created=iso(now), modified=iso(now))
            _insert(db, collection, ident, obj, now)
            counts["new"] += 1
            continue
        # Preserve ID and original valid_from while evidence remains continuously
        # current. The new evidence expiry and source/reference may change.
        obj = dict(candidate, id=previous["id"], created=previous["created"],
                   modified=previous["modified"], valid_from=previous["valid_from"])
        if obj == previous:
            counts["unchanged"] += 1
        else:
            obj["modified"] = _next_modified(previous["modified"], now)
            _insert(db, collection, ident, obj, now)
            counts["updated"] += 1
    db.execute("INSERT INTO snapshots VALUES(?,?,?) ON CONFLICT(collection) DO UPDATE SET completed=excluded.completed,digest=excluded.digest",
               (collection, added_stamp(completed), digest))
    return counts


def ingest(path, catalog_dir, keyless=None, vt=None, personal=False, now=None):
    if not (keyless or vt):
        raise ValueError("at least one evidence report is required")
    if vt and not personal:
        raise PermissionError("VirusTotal public API evidence requires explicit personal-use flag")
    now = utc(now or datetime.now(timezone.utc))
    catalog_status, _, eligible = read_catalog(catalog_dir)
    prepared = []
    for collection, report_path, selector in (
            (KEYLESS, keyless, keyless_indicators), (PERSONAL, vt, personal_vt_indicators)):
        if report_path:
            report, digest = load_report(report_path)
            completed = check_report(report, catalog_status, now)
            prepared.append((collection, selector(report, catalog_status, eligible, now), completed, digest))
    # Validate every input before changing state; all collections are transactional.
    db = open_db(path)
    try:
        db.execute("BEGIN IMMEDIATE")
        results = {collection: sync_collection(db, collection, objects, completed, digest, now)
                   for collection, objects, completed, digest in prepared}
        db.commit()
        return results
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def read_versions(path, collection, highwater=None):
    db = open_db(path, readonly=True)
    try:
        db.execute("BEGIN")
        latest = db.execute("SELECT coalesce(max(seq),0) FROM versions").fetchone()[0]
        if highwater is None:
            highwater = latest
        elif not 0 <= highwater <= latest:
            raise ValueError("invalid page snapshot")
        rows = db.execute(
            "SELECT seq,object_id,version,date_added,object_json FROM versions WHERE collection=? AND seq<=? ORDER BY seq",
            (collection, highwater))
        return highwater, [dict(seq=r["seq"], id=r["object_id"], version=r["version"],
                               date_added=r["date_added"], object=json.loads(r["object_json"])) for r in rows]
    finally:
        db.close()
