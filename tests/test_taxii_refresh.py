"""Local Git mirror fixture tests; no GitHub network access or real IOC claims."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from datetime import timedelta

import test_export_stix as fixture
from scripts.agentic_ai.taxii_refresh import refresh, MAIN, REPORTS
from scripts.agentic_ai.taxii_store import read_versions, KEYLESS, PERSONAL


@unittest.skipUnless(shutil.which("git"), "git executable required")
class GitRefresh(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.repo = root / "mirror"
        self.repo.mkdir()
        self.database = root / "state.db"
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Synthetic test")
        self.t = fixture.ExportSTIXTests()
        self.t.setUp()
        self.addCleanup(self.t.doCleanups)
        catalog = self.repo / "data/agentic-ai"
        shutil.copytree(self.t.root, catalog)
        self.git("add", "data")
        self.git("commit", "-qm", "synthetic catalog")
        self.git("update-ref", MAIN, "HEAD")

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

    def add_report(self, name, report):
        ref, filename = REPORTS[name]
        (self.repo / filename).write_text(json.dumps(report))
        self.git("add", filename)
        self.git("commit", "-qm", "synthetic report")
        self.git("update-ref", ref, "HEAD")

    def run_refresh(self, personal=False, now=fixture.NOW):
        return refresh(self.repo, self.database, personal, now)

    def test_matching_reports_and_stable_reimport(self):
        self.add_report("keyless", self.t.keyless_report())
        self.add_report("personal_vt", self.t.vt_report())
        first = self.run_refresh()
        self.assertEqual(first["reports"]["keyless"]["changes"][KEYLESS]["new"], 1)
        self.assertNotIn("personal_vt", first["reports"])
        self.assertEqual(read_versions(self.database, PERSONAL)[1], [])
        second = self.run_refresh(True, fixture.NOW + timedelta(minutes=1))
        self.assertEqual(second["reports"]["keyless"]["changes"][KEYLESS]["unchanged"], 1)
        self.assertEqual(second["reports"]["personal_vt"]["changes"][PERSONAL]["new"], 6)

    def test_missing_reports_initialize_no_indicators(self):
        result = self.run_refresh(True)
        self.assertEqual([x["state"] for x in result["reports"].values()], ["missing", "missing"])
        self.assertEqual(read_versions(self.database, KEYLESS)[1], [])
        self.assertEqual(read_versions(self.database, PERSONAL)[1], [])

    def test_mismatched_report_never_imports_or_retires(self):
        original = self.t.keyless_report()
        self.add_report("keyless", original)
        self.run_refresh()
        mismatch = dict(original, catalog_git_blob_sha1="f"*40, matches=[])
        self.add_report("keyless", mismatch)
        r = self.run_refresh()
        self.assertEqual(r["reports"]["keyless"]["state"], "awaiting_matching_main_catalog")
        rows = read_versions(self.database, KEYLESS)[1]
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["object"].get("revoked", False))

    def test_invalid_vt_does_not_prevent_keyless(self):
        self.add_report("keyless", self.t.keyless_report())
        vt = self.t.vt_report()
        vt["records"]["ipv4|8.8.8.8"]["exact_match"] = False
        self.add_report("personal_vt", vt)
        r = self.run_refresh(True)
        self.assertEqual(r["reports"]["keyless"]["state"], "imported")
        self.assertEqual(r["reports"]["personal_vt"]["state"], "invalid_or_out_of_order")
        self.assertEqual(len(read_versions(self.database, KEYLESS)[1]), 1)

    def test_out_of_order_report_rejected(self):
        report = self.t.keyless_report()
        self.add_report("keyless", report)
        self.run_refresh()
        report["completed_at"] = "2026-12-22T11:00:00Z"
        report["matches"] = []
        self.add_report("keyless", report)
        r = self.run_refresh()
        self.assertEqual(r["reports"]["keyless"]["state"], "invalid_or_out_of_order")
        self.assertEqual(len(read_versions(self.database, KEYLESS)[1]), 1)

    def test_expiry_on_reimport(self):
        self.add_report("keyless", self.t.keyless_report())
        self.run_refresh()
        r = self.run_refresh(now=fixture.NOW + timedelta(hours=2))
        self.assertEqual(r["reports"]["keyless"]["changes"][KEYLESS]["revoked"], 1)
        self.assertTrue(read_versions(self.database, KEYLESS)[1][-1]["object"]["revoked"])


if __name__ == "__main__":
    unittest.main()
