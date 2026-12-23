import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/agentic_ai/publication_git.sh"

class PublicationGitTests(unittest.TestCase):
    def test_publish_replay_and_reject_foreign_branch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote = root / "remote.git"
            work = root / "work"
            subprocess.run(["git", "init", "--bare", str(remote)], check=True, capture_output=True)
            work.mkdir()
            def git(*args):
                return subprocess.check_output(["git", *args], cwd=work, text=True, stderr=subprocess.PIPE).strip()
            git("init", "-b", "main")
            git("config", "user.name", "Fixture")
            git("config", "user.email", "fixture@example.invalid")
            data = work / "data/agentic-ai"
            data.mkdir(parents=True)
            names = ("pending_review.csv", "candidate_state.json", "agentic_ai_iocs.csv", "catalog_status.json")
            for name in names:
                (data / name).write_text("baseline")
            (data / "approved_iocs.csv").write_text("protected")
            manual = work / "data/manual-iocs"
            manual.mkdir()
            (manual / "manual_iocs.csv").write_text("manual-only fixture")
            git("add", ".")
            git("commit", "-m", "baseline")
            git("remote", "add", "origin", str(remote))
            git("push", "origin", "main")
            base = git("rev-parse", "HEAD")
            report = work / "operational-report"
            report.mkdir()
            for name in names:
                (report / name).write_text("baseline")
            env = dict(os.environ, GITHUB_SHA=base)
            def publish():
                return subprocess.run(["bash", str(SCRIPT)], cwd=work, env=env, text=True, capture_output=True)
            self.assertEqual(publish().stdout.strip(), "unchanged")
            for name in names:
                (report / name).write_text("changed")
            first = publish()
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(first.stdout.strip(), "published")
            self.assertEqual(git("show", "HEAD:data/manual-iocs/manual_iocs.csv"), "manual-only fixture")
            self.assertEqual(git("show", "HEAD:data/agentic-ai/approved_iocs.csv"), "protected")
            ref = "refs/heads/automation/agentic-ioc-review"
            head = git("ls-remote", "origin", ref)
            git("reset", "--hard", base)
            second = publish()
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(second.stdout.strip(), "existing")
            self.assertEqual(git("ls-remote", "origin", ref), head)
            git("reset", "--hard", base)
            self.assertEqual((data / "approved_iocs.csv").read_text(), "protected")
            self.assertEqual((manual / "manual_iocs.csv").read_text(), "manual-only fixture")
            git("config", "user.email", "human@example.invalid")
            git("commit", "--allow-empty", "-m", "human change")
            git("push", "--force", "origin", "HEAD:" + ref)
            foreign = git("ls-remote", "origin", ref)
            git("reset", "--hard", base)
            self.assertNotEqual(publish().returncode, 0)
            self.assertEqual(git("ls-remote", "origin", ref), foreign)
