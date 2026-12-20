import tempfile
import unittest
from pathlib import Path
from scripts.agentic_ai.publication_integrity import seal, verify, FILES

class PublicationIntegrityTests(unittest.TestCase):
    def test_roundtrip_and_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in FILES:
                (root / name).write_text(name)
            expected = seal(root)
            verify(root, expected)
            (root / FILES[0]).write_text("tampered")
            with self.assertRaises(ValueError):
                verify(root, expected)
            seal(root)
            with self.assertRaises(ValueError):
                verify(root, expected)

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(FileNotFoundError):
                seal(root)
