import unittest
import tempfile
from pathlib import Path
from scripts.agentic_ai.operational_sync import prepare, delta, read_previous, MASTER
from scripts.agentic_ai.sync_iocs import parse

HEADER = "type,value,confidence,context,actor,source,source_url,reported,review_by,framework\n"
def snapshot(values, context="test"):
    return (HEADER+"".join(f"ipv4,{v},high,{context},,fixture,,,,artex\n" for v in values)).encode()

class OperationalTests(unittest.TestCase):
    def test_delta(self):
        a=parse(snapshot(["192.0.2.1","192.0.2.2"]))
        b=parse(snapshot(["192.0.2.2","192.0.2.3"],"changed"))
        self.assertEqual({k:len(v) for k,v in delta(a,b).items()},
                         {"new":1,"removed":1,"modified":1,"unchanged":0})
    def test_reorder_and_provenance(self):
        a=parse(snapshot(["192.0.2.1","192.0.2.2"]))
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/"report"
            r=prepare(snapshot(["192.0.2.2","192.0.2.1"]),a,out)
            self.assertFalse(r["changed"])
            self.assertEqual(read_previous(out/"pending_review.csv"),a)
    def test_failure_preserves_master(self):
        before=MASTER.read_bytes()
        old=parse(snapshot([f"192.0.2.{i}" for i in range(1,11)]))
        with tempfile.TemporaryDirectory() as d:
            for raw in (b"bad",snapshot([]),snapshot(["192.0.2.1"])):
                out=Path(d)/"report"
                with self.assertRaises(ValueError):
                    prepare(raw,old,out)
                self.assertFalse(out.exists())
        self.assertEqual(MASTER.read_bytes(),before)
    def test_initial(self):
        with tempfile.TemporaryDirectory() as d:
            r=prepare(snapshot(["192.0.2.1"]),[],Path(d)/"report")
            self.assertEqual(r["counts"]["new"],1)
            self.assertTrue(r["master_unchanged"])
            self.assertEqual(r["promoted"],0)
