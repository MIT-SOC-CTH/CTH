"""Import matching reports from a local, previously fetched CTH Git mirror.

No network requests, remote executions, Git writes, credentials or deployments.
Only fixed origin refs and exact committed file paths are read.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import tempfile

from scripts.agentic_ai.export_stix import load_report, read_catalog
from scripts.agentic_ai.taxii_store import ingest, open_db

MAIN = "refs/remotes/origin/main"
CATALOG_FILES = ("pending_review.csv", "agentic_ai_iocs.csv", "catalog_status.json")
REPORTS = {
    "keyless": ("refs/remotes/origin/automation/ti-crossref-results", "cross_reference_results.json"),
    "personal_vt": ("refs/remotes/origin/automation/vt-crossref-results", "virustotal_cross_reference_results.json"),
}
MAX_BLOB = 10_000_000


def git(repo, *args):
    # Fixed commands/refs/paths only; no checkout or processing of untrusted hooks.
    return subprocess.run(["git", "-C", str(repo), *args], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=True, timeout=30).stdout


def commit(repo, ref, optional=False):
    try:
        sha = git(repo, "rev-parse", "--verify", ref + "^{commit}").decode("ascii").strip()
    except subprocess.CalledProcessError:
        if optional:
            return None
        raise ValueError("required main ref missing") from None
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("expected SHA-1 Git commit")
    return sha


def blob(repo, sha, path):
    target = sha + ":" + path
    if git(repo, "cat-file", "-t", target).strip() != b"blob":
        raise ValueError("expected Git blob")
    size = int(git(repo, "cat-file", "-s", target))
    if not 0 < size <= MAX_BLOB:
        raise ValueError("invalid Git blob size")
    data = git(repo, "cat-file", "blob", target)
    if len(data) != size:
        raise ValueError("Git blob read mismatch")
    return data


def refresh(repo, database, personal=False, now=None):
    now = now or datetime.now(timezone.utc)
    main = commit(repo, MAIN)
    # Pin each report ref before reading any report data.
    selected = ["keyless"] + (["personal_vt"] if personal else [])
    refs = {name: commit(repo, REPORTS[name][0], optional=True) for name in selected}
    result = {"main_commit": main, "reports": {}, "personal_vt_enabled": personal,
              "catalog_git_blob_sha1": None, "approved_for_blocking": 0}
    with tempfile.TemporaryDirectory(prefix="cth-taxii-import-") as directory:
        root = Path(directory)
        for name in CATALOG_FILES:
            (root / name).write_bytes(blob(repo, main, "data/agentic-ai/" + name))
        status, _, _ = read_catalog(root)
        result["catalog_git_blob_sha1"] = status["catalog_git_blob_sha1"]
        # Initialize a valid empty store even if no eligible report has arrived.
        db = open_db(database)
        db.close()
        # Fail independently: a missing/mismatched/invalid VT report cannot
        # prevent an eligible keyless import, or retire another collection.
        for name in selected:
            ref = refs[name]
            row = {"report_commit": ref, "state": "missing"}
            if ref:
                try:
                    report_path = root / REPORTS[name][1]
                    report_path.write_bytes(blob(repo, ref, REPORTS[name][1]))
                    report, _ = load_report(report_path)
                    if (report.get("catalog_git_blob_sha1") != status["catalog_git_blob_sha1"]
                            or report.get("catalog_rows") != status["catalog_record_count"]):
                        row["state"] = "awaiting_matching_main_catalog"
                    else:
                        kwargs = ({"keyless": report_path} if name == "keyless"
                                  else {"vt": report_path, "personal": True})
                        row["changes"] = ingest(database, root, now=now, **kwargs)
                        row["state"] = "imported"
                except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                    row["state"] = "invalid_or_out_of_order"
            result["reports"][name] = row
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--database", type=Path, required=True)
    p.add_argument("--personal-vt", action="store_true")
    a = p.parse_args()
    result = refresh(a.repo, a.database, a.personal_vt)
    print(json.dumps(result, sort_keys=True))
    # Missing/mismatched reports may be normal while a catalog PR awaits review;
    # malformed/out-of-order evidence should trigger operator investigation.
    raise SystemExit(1 if any(r["state"] == "invalid_or_out_of_order"
                              for r in result["reports"].values()) else 0)


if __name__ == "__main__":
    main()
