"""Synthetic, local-only lifecycle and read API tests (never live IOC assertions)."""
from datetime import datetime, timedelta, timezone
import base64
import json
import importlib.util
import os
import shutil
import ssl
import subprocess
from unittest.mock import patch
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from scripts.agentic_ai.export_stix import indicator, iso
from scripts.agentic_ai.taxii_store import (
    KEYLESS, PERSONAL, open_db, sync_collection, read_versions, ingest,
)
from scripts.agentic_ai.taxii_server import LabServer, TAXII, ROOT
import test_export_stix as fixture

NOW = datetime(2026, 12, 22, 12, tzinfo=timezone.utc)
PW = "synthetic-test-password-only"
AUTH = "Basic " + base64.b64encode(("test:" + PW).encode()).decode()


def sample(value="8.8.8.8", provider="blocklist_de", end=None):
    return indicator("ipv4", value, provider, NOW - timedelta(minutes=10),
                     end or NOW + timedelta(hours=1),
                     {"source_name": provider, "description": "synthetic fixture, not real evidence"},
                     "Synthetic fixture, not real maliciousness")


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "lab.sqlite3"

    def sync(self, current, now=NOW, collection=KEYLESS, completed=None, digest=None):
        db = open_db(self.path)
        try:
            with db:
                return sync_collection(db, collection, current, completed or now,
                                       digest or iso(now), now)
        finally:
            db.close()

    def contents(self, collection=KEYLESS):
        return [r["object"] for r in read_versions(self.path, collection)[1]]

    def test_duplicate_and_version_preservation(self):
        self.assertEqual(self.sync([sample()])["new"], 1)
        first = self.contents()[0]
        self.assertEqual(self.sync([sample()])["unchanged"], 1)
        self.assertEqual(len(self.contents()), 1)
        later = NOW + timedelta(minutes=15)
        self.assertEqual(self.sync([sample(end=NOW + timedelta(hours=2))], later)["updated"], 1)
        a, b = self.contents()
        self.assertEqual(a["id"], b["id"])
        self.assertEqual(a["created"], b["created"])
        self.assertEqual(a["valid_from"], b["valid_from"])
        self.assertGreater(b["modified"], a["modified"])
        self.assertEqual(first, a)

    def test_withdraw_and_reappearance(self):
        self.sync([sample()])
        first = self.contents()[0]
        later = NOW + timedelta(minutes=15)
        self.assertEqual(self.sync([], later)["revoked"], 1)
        self.assertTrue(self.contents()[-1]["revoked"])
        self.assertEqual(self.sync([sample()], later + timedelta(minutes=1))["new"], 1)
        self.assertNotEqual(self.contents()[-1]["id"], first["id"])

    def test_expiry_and_reappearance_create_new_id(self):
        self.sync([sample()])
        first = self.contents()[0]
        later = NOW + timedelta(hours=2)
        result = self.sync([sample(end=later + timedelta(hours=1))], later)
        self.assertEqual((result["new"], result["revoked"]), (1, 1))
        self.assertNotEqual(self.contents()[-1]["id"], first["id"])

    def test_out_of_order_and_conflicting_reports_rejected(self):
        self.sync([sample()])
        later = NOW + timedelta(minutes=15)
        with self.assertRaises(ValueError):
            self.sync([], later, completed=NOW - timedelta(seconds=1))
        with self.assertRaises(ValueError):
            self.sync([], later, completed=NOW, digest="different")
        self.assertEqual(len(self.contents()), 1)

    def test_personal_collection_segregation(self):
        self.sync([sample()])
        vt = sample(provider="virustotal-personal")
        with self.assertRaises(ValueError):
            self.sync([vt])
        self.sync([vt], collection=PERSONAL)
        self.assertEqual(len(self.contents()), 1)
        self.assertEqual(len(self.contents(PERSONAL)), 1)

    def test_real_ingest_entry_point_with_synthetic_verified_catalog(self):
        t = fixture.ExportSTIXTests()
        t.setUp()
        self.addCleanup(t.doCleanups)
        t.save(t.keyless, t.keyless_report())
        t.save(t.vt, t.vt_report())
        with self.assertRaises(PermissionError):
            ingest(self.path, t.root, keyless=t.keyless, vt=t.vt, now=NOW)
        self.assertFalse(self.path.exists())
        result = ingest(self.path, t.root, keyless=t.keyless, vt=t.vt, personal=True, now=NOW)
        self.assertEqual(result[KEYLESS]["new"], 1)
        self.assertEqual(result[PERSONAL]["new"], 6)
        # Resupply only one report: the other collection must remain unchanged.
        ingest(self.path, t.root, keyless=t.keyless, now=NOW + timedelta(minutes=1))
        self.assertEqual(len(self.contents(PERSONAL)), 6)
        self.assertEqual(len(self.contents()), 1)


class API(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "lab.sqlite3"
        db = open_db(self.path)
        try:
            with db:
                sync_collection(db, KEYLESS, [sample("8.8.8.8"), sample("1.1.1.1"), sample("9.9.9.9")],
                                NOW, "test1", NOW)
                sync_collection(db, PERSONAL, [sample(provider="virustotal-personal")],
                                NOW, "test-personal", NOW)
        finally:
            db.close()
        # The public CLI requires TLS. HTTP is used only inside isolated loopback tests.
        self.server = LabServer(0, self.path, "test", PW)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.close)
        self.host = "http://127.0.0.1:" + str(self.server.server_port)
        self.base = ROOT + "collections/" + KEYLESS + "/"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def get(self, path, auth=True, accept=TAXII, method="GET"):
        headers = {"Accept": accept}
        if auth:
            headers["Authorization"] = AUTH
        request = Request(self.host + path, headers=headers, method=method)
        try:
            with urlopen(request, timeout=3) as r:
                return r.status, json.loads(r.read()), dict(r.headers)
        except HTTPError as r:
            try:
                return r.code, json.loads(r.read()), dict(r.headers)
            finally:
                r.close()

    def test_auth_discovery_and_collection_isolation(self):
        self.assertEqual(self.get("/taxii2/", auth=False)[0], 401)
        self.assertEqual(self.get("/taxii2/", accept="application/taxii+json;version=2.0")[0], 406)
        status, body, headers = self.get("/taxii2/")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], TAXII)
        self.assertEqual(body["default"], ROOT)
        root = self.get(ROOT)[1]
        self.assertGreater(root["max_content_length"], 0)
        self.assertEqual([c["id"] for c in self.get(ROOT+"collections/")[1]["collections"]], [KEYLESS])
        self.assertEqual(self.get(ROOT+"collections/"+PERSONAL+"/objects/")[0], 404)
        self.assertEqual(self.get(self.base)[1]["can_write"], False)
        self.assertEqual(self.get(self.base+"objects/", method="POST")[0], 403)

    def test_object_manifest_filters_and_empty_envelope(self):
        code, body, headers = self.get(self.base+"objects/")
        self.assertEqual(code, 200)
        self.assertEqual(len(body["objects"]), 3)
        self.assertIn("X-TAXII-Date-Added-First", headers)
        self.assertIn("X-TAXII-Date-Added-Last", headers)
        oid = body["objects"][0]["id"]
        self.assertEqual(self.get(self.base+"objects/"+oid+"/")[1]["objects"][0]["id"], oid)
        self.assertEqual(len(self.get(self.base+"objects/"+oid+"/versions/")[1]["versions"]), 1)
        self.assertEqual(self.get(self.base+"manifest/?match%5Bid%5D="+oid)[1]["objects"][0]["id"], oid)
        self.assertEqual(self.get(self.base+"objects/?match%5Btype%5D=malware")[1], {})
        self.assertEqual(self.get(self.base+"objects/?match%5Bspec_version%5D=2.0")[1], {})
        self.assertEqual(self.get(self.base+"objects/?limit=0")[0], 400)
        self.assertEqual(self.get(self.base+"objects/?limit=1&limit=2")[0], 400)

    def test_paginated_snapshot_and_incremental_updates(self):
        status, first, headers = self.get(self.base+"objects/?limit=1")
        self.assertTrue(first["more"])
        self.assertIn("next", first)
        baseline = self.get(self.base+"objects/")[2]["X-TAXII-Date-Added-Last"]
        # Importing during pagination must not mutate the current page snapshot.
        db = open_db(self.path)
        try:
            with db:
                sync_collection(db, KEYLESS,
                    [sample("8.8.8.8", end=NOW+timedelta(hours=2)), sample("1.1.1.1"),
                     sample("9.9.9.9"), sample("4.2.2.2")],
                    NOW+timedelta(minutes=1), "test2", NOW+timedelta(minutes=1))
        finally:
            db.close()
        ids = [first["objects"][0]["id"]]
        page = first
        while page.get("more"):
            code, page, _ = self.get(self.base+"objects/?"+urlencode(dict(limit=1,next=page["next"])))
            self.assertEqual(code, 200)
            ids.extend(o["id"] for o in page["objects"])
        self.assertEqual(len(ids), 3)
        self.assertEqual(len(set(ids)), 3)
        code, altered, _ = self.get(self.base+"objects/?"+urlencode(dict(limit=2,next=first["next"])))
        self.assertEqual(code, 400)
        delta = self.get(self.base+"objects/?"+urlencode(dict(added_after=baseline)))[1]["objects"]
        self.assertEqual(len(delta), 2)
        updated = next(o for o in delta if o["id"] in ids)
        all_versions = self.get(self.base+"objects/"+updated["id"]+"/?match%5Bversion%5D=all")[1]["objects"]
        self.assertEqual(len(all_versions), 2)
        self.assertEqual({o["id"] for o in all_versions}, {updated["id"]})

    def test_cursor_tamper_rejected(self):
        first = self.get(self.base+"objects/?limit=1")[1]
        token = first["next"]
        replacement = "A" if token[0] != "A" else "B"
        self.assertEqual(self.get(self.base+"objects/?"+urlencode(dict(limit=1,next=replacement+token[1:])))[0], 400)

@unittest.skipUnless(importlib.util.find_spec("taxii2client") and shutil.which("openssl"),
                     "optional independent HTTPS client test requires taxii2-client and openssl")
class IndependentHTTPSClient(unittest.TestCase):
    def test_https_taxii_client(self):
        from taxii2client.v21 import Server, as_pages
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path, cert, key = root/"test.sqlite3", root/"cert.pem", root/"key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-days", "1", "-subj", "/CN=127.0.0.1", "-addext",
                            "subjectAltName=IP:127.0.0.1", "-keyout", str(key), "-out", str(cert)],
                           check=True, capture_output=True)
            db = open_db(path)
            try:
                with db:
                    sync_collection(db, KEYLESS, [sample("8.8.8.8"), sample("1.1.1.1"), sample("9.9.9.9")],
                                    NOW, "synthetic1", NOW)
                    sync_collection(db, PERSONAL, [sample(provider="virustotal-personal")],
                                    NOW, "synthetic-personal", NOW)
            finally:
                db.close()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(cert, key)
            server = LabServer(0, path, "test", PW, True, context)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with patch.dict(os.environ, {"REQUESTS_CA_BUNDLE": str(cert), "NO_PROXY": "127.0.0.1"}):
                    client = Server("https://127.0.0.1:"+str(server.server_port)+"/taxii2/",
                                    user="test", password=PW, verify=str(cert))
                    collections = client.api_roots[0].collections
                    self.assertEqual(len(collections), 2)
                    keyless = next(c for c in collections if c.id == KEYLESS)
                    personal = next(c for c in collections if c.id == PERSONAL)
                    self.assertTrue(keyless.can_read)
                    self.assertFalse(keyless.can_write)
                    objects = [o for page in as_pages(keyless.get_objects, per_request=1) for o in page["objects"]]
                    manifests = [o for page in as_pages(keyless.get_manifest, per_request=1) for o in page["objects"]]
                    self.assertEqual(len(objects), 3)
                    self.assertEqual(len(manifests), 3)
                    self.assertEqual(len(personal.get_objects()["objects"]), 1)
                    self.assertEqual(keyless.get_object(objects[0]["id"])["objects"][0]["id"], objects[0]["id"])
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
