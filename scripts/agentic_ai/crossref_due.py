"""Conservative one-hour cooldown for repeated public feed downloads."""
import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

# First production run must not overlap today's manual pilot at 05:32 UTC.
FIRST_FETCH_NOT_BEFORE = datetime(2026, 12, 22, 6, 33, tzinfo=timezone.utc)


def due(previous, now):
    if now.utcoffset() is None:
        raise ValueError("timezone-aware time required")
    if now < FIRST_FETCH_NOT_BEFORE:
        return False
    if previous is None:
        return True
    if previous.get("schema_version") != 1:
        raise ValueError("unknown previous result schema")
    completed = datetime.fromisoformat(previous["completed_at"])
    if completed.utcoffset() is None or completed > now:
        raise ValueError("invalid previous completion time")
    return now - completed >= timedelta(hours=1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--previous", type=Path)
    args = parser.parse_args()
    last = json.loads(args.previous.read_text(encoding="utf-8")) if args.previous else None
    print("true" if due(last, datetime.now(timezone.utc)) else "false")
