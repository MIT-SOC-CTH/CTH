import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/agentic_ai/publish_vt_result.sh"
BRANCH = "automation/vt-crossref-results"

class PublishVTTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.remote = self.root / "remote.git"
        self.local = self.root / "local"
        self.git("init", "--bare", str(self.remote))
        self.git("init", "-b", "main", str(self.local))
        self.git("-C", str(self.local), "config", "user.name", "test")
        self.git("-C", str(self.local), "config", "user.email", "test@example.invalid")
        self.git("-C", str(self.local), "commit", "--allow-empty", "-m", "main")
        self.git("-C", str(self.local), "remote", "add", "origin", str(self.remote))
        self.git("-C", str(self.local), "push", "origin", "main")
        self.main = self.ref("main")
        self.report = self.root / "report.json"

    def git(self, *args):
        return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()

    def ref(self, branch):
        return self.git("--git-dir", str(self.remote), "rev-parse", "refs/heads/" + branch)

    def write(self, matched=0, blocked=False):
        self.report.write_text(json.dumps({"schema_version":1,"provider":"virustotal","promoted":0,
            "no_match_means_safe":False,"records":{"fixture":{"approved_for_blocking":blocked}} if matched else {}}))
        return hashlib.sha256(self.report.read_bytes()).hexdigest()

    def publish(self, digest):
        return subprocess.run(["bash", str(SCRIPT), str(self.report), digest], cwd=self.local,
                              capture_output=True, text=True)

    def test_publish_only_report_and_append_not_force(self):
        r = self.publish(self.write())
        self.assertEqual(r.returncode,0,r.stderr)
        first = self.ref(BRANCH)
        self.assertEqual(self.main,self.ref("main"))
        self.assertEqual(self.git("--git-dir",str(self.remote),"ls-tree","--name-only",first),
                         "virustotal_cross_reference_results.json")
        r = self.publish(self.write(matched=1))
        self.assertEqual(r.returncode,0,r.stderr)
        second = self.ref(BRANCH)
        self.assertEqual(self.git("--git-dir",str(self.remote),"rev-parse",second+"^"),first)
        self.assertEqual(self.main,self.ref("main"))

    def test_refuses_tampered_or_blocking_report(self):
        self.write()
        self.assertNotEqual(self.publish("0"*64).returncode,0)
        self.assertNotEqual(self.publish(self.write(matched=1,blocked=True)).returncode,0)
        self.assertEqual(self.main,self.ref("main"))
        self.assertEqual(self.git("--git-dir",str(self.remote),"branch","--list",BRANCH),"")
