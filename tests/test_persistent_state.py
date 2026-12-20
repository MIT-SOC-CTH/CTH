import json
import unittest
from tempfile import TemporaryDirectory
from pathlib import Path
from scripts.agentic_ai.persistent_state import empty, transition, load
from scripts.agentic_ai.sync_iocs import parse
from test_operational_sync import snapshot

T="2026-12-20T00:00:00+00:00"
U="2026-12-20T06:00:00+00:00"
V="2026-12-20T12:00:00+00:00"

class StateTests(unittest.TestCase):
    def test_lifecycle(self):
        a=transition(empty(),parse(snapshot(["192.0.2.1","192.0.2.2"])),"a",T)
        with TemporaryDirectory() as d:
            p=Path(d)/"state.json"
            p.write_text(json.dumps(a))
            b=transition(load(p),parse(snapshot(["192.0.2.2","192.0.2.3"],"changed")),"b",U)
            self.assertEqual([x["event"] for x in b["history"]].count("removed"),1)
            self.assertEqual([x["event"] for x in b["history"]].count("modified"),1)
            c=transition(b,parse(snapshot(["192.0.2.1","192.0.2.2"])),"c",V)
            self.assertIn("reappeared",[x["event"] for x in c["history"]])
            first=next(x for x in c["candidates"].values() if x["indicator"]=="192.0.2.1")
            self.assertEqual(first["first_seen"],T)
            self.assertEqual(first["last_seen"],V)
            self.assertEqual(transition(c,parse(snapshot(["192.0.2.1","192.0.2.2"])),"c",V),c)
            self.assertEqual(load(p),a)
    def test_failure(self):
        a=transition(empty(),parse(snapshot(["192.0.2.1"])),"a",T)
        before=json.dumps(a)
        with self.assertRaises(ValueError):
            transition(a,[],"b",U)
        self.assertEqual(json.dumps(a),before)
    def test_stable_evidence(self):
        rows=parse(snapshot(["192.0.2.1"]))
        a=transition(empty(),rows,"a",T)
        b=transition(a,rows,"b",U)
        self.assertEqual(set(a["evidence"]),set(b["evidence"]))
        self.assertEqual(set(a["candidates"]),set(b["candidates"]))
        self.assertEqual(a["history"],b["history"])

    def test_identical_later_observation(self):
        rows=parse(snapshot(["192.0.2.1"]))
        a=transition(empty(),rows,"a",T)
        self.assertEqual(transition(a,rows,"a",U),a)

    def test_atomic_recovery(self):
        from unittest.mock import patch
        from scripts.agentic_ai.persistent_state import atomic_write
        with TemporaryDirectory() as d:
            p=Path(d)/"state.json"
            atomic_write(p,"old")
            with patch("scripts.agentic_ai.persistent_state.os.replace",side_effect=OSError("interrupted")):
                with self.assertRaises(OSError):
                    atomic_write(p,"new")
            self.assertEqual(p.read_text(),"old")
            self.assertEqual(list(Path(d).iterdir()),[p])
            atomic_write(p,"new")
            self.assertEqual(p.read_text(),"new")

    def test_decision_preservation(self):
        from scripts.agentic_ai.persistent_state import prepare_state
        from scripts.agentic_ai.sync_iocs import write_csv
        with TemporaryDirectory() as d:
            p=Path(d)
            ledger=p/"analyst_decisions.jsonl"
            ledger.write_text('{"decision":"rejected"}\n')
            rows=parse(snapshot(["192.0.2.1"]))
            write_csv(p/"pending.csv",rows)
            (p/"report.json").write_text(json.dumps({"master_unchanged":True,"promoted":0,"snapshot_sha256":"a"}))
            prepare_state(p/"pending.csv",p/"report.json",p/"missing.json",p/"state.json",T)
            prepare_state(p/"pending.csv",p/"report.json",p/"state.json",p/"next.json",U)
            self.assertEqual((p/"state.json").read_bytes(),(p/"next.json").read_bytes())
            self.assertEqual(ledger.read_text(),'{"decision":"rejected"}\n')
