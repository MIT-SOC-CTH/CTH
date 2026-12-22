"""Static schema and safety checks; NOT a substitute for running KQL in a tenant."""
import unittest
from pathlib import Path

from scripts.agentic_ai.sync_iocs import ROOT

SENTINEL = ROOT / "hunting/sentinel/entra_password_spray_review.kql"
DEFENDER = ROOT / "hunting/defender/entra_password_spray_review.kql"

class BehavioralHuntingChecks(unittest.TestCase):
    def test_enra_password_spray_is_hunt_only(self):
        for path in (SENTINEL, DEFENDER):
            kql=path.read_text(encoding="utf-8")
            self.assertIn("HUNT ONLY", kql)
            self.assertIn("T1110.003", kql)
            self.assertIn("DistinctAccounts >= 8", kql)
            self.assertIn("FailedAttempts >= 20", kql)
            self.assertIn("bin(", kql)
            self.assertNotIn("watchlist(", kql.lower())
            self.assertNotIn("automated block", kql.lower())

    def test_sentinel_column_types(self):
        kql=SENTINEL.read_text()
        self.assertIn("SigninLogs\n", kql)
        self.assertIn("ResultType in (\"50126\", \"50053\")", kql)
        self.assertIn("TimeGenerated", kql)
        self.assertIn("UserPrincipalName", kql)

    def test_defender_column_types(self):
        kql=DEFENDER.read_text()
        self.assertIn("EntraIdSignInEvents\n", kql)
        self.assertIn("ErrorCode in (50126, 50053)", kql)
        self.assertIn("Timestamp", kql)
        self.assertIn("AccountUpn", kql)
        self.assertIn("P2", kql)
