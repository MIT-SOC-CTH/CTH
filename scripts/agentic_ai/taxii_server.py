"""Loopback-only TLS TAXII 2.1 lab server, no remote writes or deployment."""
import argparse
import base64
from collections import defaultdict
from email.message import Message
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import ssl
from urllib.parse import parse_qs, urlsplit

from scripts.agentic_ai.export_stix import timestamp
from scripts.agentic_ai.taxii_store import COLLECTIONS, KEYLESS, PERSONAL, ingest, read_versions, open_db

TAXII = "application/taxii+json;version=2.1"
STIX = "application/stix+json;version=2.1"
ROOT = "/cth/"
PAGE_LIMIT = 100
DATE_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)\Z")
ID_RE = re.compile(r"indicator--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")


def date(value):
    if not DATE_RE.fullmatch(value):
        raise ValueError("invalid timestamp")
    return timestamp(value)


def accepts(value):
    for item in (value or "*/*").split(","):
        m = Message()
        m["content-type"] = item.strip()
        try:
            q = float(m.get_param("q", 1))
        except (ValueError, TypeError):
            continue
        if 0 < q <= 1 and (m.get_content_type() in ("*/*", "application/*")
                           or (m.get_content_type() == "application/taxii+json"
                               and m.get_param("version", "2.1") == "2.1")):
            return True
    return False


def collection_resource(collection):
    title, desc = COLLECTIONS[collection]
    return dict(id=collection, title=title, description=desc,
                can_read=True, can_write=False, media_types=[STIX])


def query_parameters(query, endpoint):
    if len(query) > 4096:
        raise ValueError("query too long")
    raw = parse_qs(query, keep_blank_values=True, strict_parsing=True, max_num_fields=12)
    allowed = {"added_after", "limit", "next", "match[spec_version]"}
    if endpoint != "versions":
        allowed.add("match[version]")
    if endpoint in ("objects", "manifest"):
        allowed.update(("match[id]", "match[type]"))
    if set(raw) - allowed or any(len(v) != 1 or not v[0] for v in raw.values()):
        raise ValueError("unsupported, duplicate or empty query parameter")
    params = {k: v[0] for k, v in raw.items()}
    if "limit" in params and (not re.fullmatch(r"[0-9]{1,9}", params["limit"]) or int(params["limit"]) < 1):
        raise ValueError("invalid limit")
    if "added_after" in params:
        date(params["added_after"])
    for k, v in params.items():
        if k.startswith("match["):
            values = v.split(",")
            if any(not x or any(c.isspace() for c in x) for x in values) or len(set(values)) != len(values):
                raise ValueError("invalid match list")
    if "match[version]" in params:
        versions = params["match[version]"].split(",")
        if "all" in versions and len(versions) > 1:
            raise ValueError("all versions cannot be combined")
        for v in versions:
            if v not in ("all", "first", "last"):
                date(v)
    return params


def filtered(rows, params, endpoint, oid):
    ids = params.get("match[id]", "").split(",")
    types = params.get("match[type]", "").split(",")
    specs = params.get("match[spec_version]", "2.1").split(",")
    after = date(params["added_after"]) if "added_after" in params else None
    if "2.1" not in specs or (types != [""] and "indicator" not in types):
        return []
    rows = [r for r in rows if (oid is None or r["id"] == oid)
            and (ids == [""] or r["id"] in ids) and (after is None or date(r["date_added"]) > after)]
    versions = params.get("match[version]", "last").split(",")
    if endpoint == "versions" or versions == ["all"]:
        return rows
    groups = defaultdict(list)
    for row in rows:
        groups[row["id"]].append(row)
    selected = set()
    explicit = [date(v) for v in versions if v not in ("first", "last")]
    for group in groups.values():
        if "first" in versions:
            selected.add(min(group, key=lambda r: date(r["version"]))["seq"])
        if "last" in versions:
            selected.add(max(group, key=lambda r: date(r["version"]))["seq"])
        selected.update(r["seq"] for r in group if explicit and date(r["version"]) in explicit)
    return [r for r in rows if r["seq"] in selected]


def query_fingerprint(path, params):
    data = json.dumps([path, {k: v for k, v in params.items() if k != "next"}], sort_keys=True).encode()
    return hashlib.sha256(data).hexdigest()


def encode_cursor(secret, fingerprint, highwater, last):
    raw = json.dumps([fingerprint, highwater, last], separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw + hmac.digest(secret, raw, "sha256")).decode().rstrip("=")


def decode_cursor(secret, fingerprint, token):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,1024}", token):
        raise ValueError("invalid cursor")
    raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
    body, signature = raw[:-32], raw[-32:]
    if not hmac.compare_digest(signature, hmac.digest(secret, body, "sha256")):
        raise ValueError("invalid cursor signature")
    fp, highwater, last = json.loads(body)
    if fp != fingerprint or type(highwater) is not int or type(last) is not int or not 0 < last <= highwater:
        raise ValueError("invalid cursor scope")
    return highwater, last


class LabServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, port, database, username, password, personal=False, tls_context=None):
        if not (username and ":" not in username and username.isascii()
                and password and len(password) >= 16 and password.isascii()):
            raise ValueError("use an ASCII username and a password of at least 16 characters")
        db = open_db(database, readonly=True)
        try:
            db.execute("SELECT count(*) FROM versions").fetchone()
        finally:
            db.close()
        self.database = Path(database)
        self.authorization = "Basic " + base64.b64encode((username + ":" + password).encode()).decode()
        self.cursor_key = secrets.token_bytes(32)
        self.collections = [KEYLESS] + ([PERSONAL] if personal else [])
        super().__init__(("127.0.0.1", port), Handler)
        if tls_context is not None:
            self.socket = tls_context.wrap_socket(self.socket, server_side=True)


class Handler(BaseHTTPRequestHandler):
    # Avoid logging indicator IDs, request query values, or auth data.
    def log_message(self, *args):
        pass

    def reply(self, status, body, extra=None):
        payload = json.dumps(body, separators=(",", ":"), ensure_ascii=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", TAXII)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(payload)

    def error(self, status, title, extra=None):
        self.reply(status, dict(title=title, http_status=str(status)), extra)

    def authorize(self):
        values = self.headers.get_all("Authorization", [])
        if (len(values) != 1 or not hmac.compare_digest(values[0].encode(),
                                                         self.server.authorization.encode())):
            self.error(401, "Authentication required", {"WWW-Authenticate": 'Basic realm="CTH TAXII lab"'})
            return False
        if not accepts(self.headers.get("Accept")):
            self.error(406, "TAXII 2.1 media type required")
            return False
        return True

    def do_POST(self):
        if self.authorize():
            self.error(403, "Read-only collection")

    do_PUT = do_POST
    do_DELETE = do_POST
    do_PATCH = do_POST

    def do_GET(self):
        if not self.authorize():
            return
        try:
            self.route()
        except (ValueError, KeyError, TypeError, UnicodeError):
            self.error(400, "Invalid TAXII request")
        except sqlite3.Error:
            self.error(503, "Collection unavailable")

    def route(self):
        url = urlsplit(self.path)
        if url.scheme or url.netloc or url.fragment:
            raise ValueError("expected origin-form path")
        path = url.path
        if path in ("/taxii2/", ROOT, ROOT + "collections/"):
            if url.query:
                raise ValueError("no filters here")
            if path == "/taxii2/":
                body = dict(title="CTH private TAXII lab", default=ROOT, api_roots=[ROOT])
            elif path == ROOT:
                body = dict(title="CTH detection-only", versions=[TAXII], max_content_length=1048576)
            else:
                body = dict(collections=[collection_resource(c) for c in self.server.collections])
            self.reply(200, body)
            return
        prefix = ROOT + "collections/"
        if not path.startswith(prefix) or not path.endswith("/"):
            self.error(404, "Not found")
            return
        parts = path[len(prefix):-1].split("/")
        collection = parts[0]
        if collection not in self.server.collections:
            self.error(404, "Not found")
            return
        if len(parts) == 1:
            if url.query:
                raise ValueError("no filters here")
            self.reply(200, collection_resource(collection))
            return
        oid = None
        if len(parts) == 2 and parts[1] in ("objects", "manifest"):
            endpoint = parts[1]
        elif len(parts) == 3 and parts[1] == "objects" and ID_RE.fullmatch(parts[2]):
            endpoint, oid = "object", parts[2]
        elif len(parts) == 4 and parts[1] == "objects" and ID_RE.fullmatch(parts[2]) and parts[3] == "versions":
            endpoint, oid = "versions", parts[2]
        else:
            self.error(404, "Not found")
            return
        params = query_parameters(url.query, endpoint)
        fp = query_fingerprint(path, params)
        highwater, last = (decode_cursor(self.server.cursor_key, fp, params["next"])
                           if "next" in params else (None, 0))
        highwater, rows = read_versions(self.server.database, collection, highwater)
        if oid and not any(row["id"] == oid for row in rows):
            self.error(404, "Object not found")
            return
        rows = [r for r in filtered(rows, params, endpoint, oid) if r["seq"] > last]
        limit = min(PAGE_LIMIT, int(params.get("limit", PAGE_LIMIT)))
        page = rows[:limit]
        headers = {}
        body = {}
        if page:
            headers = {"X-TAXII-Date-Added-First": page[0]["date_added"],
                       "X-TAXII-Date-Added-Last": page[-1]["date_added"]}
            if endpoint == "manifest":
                body["objects"] = [dict(id=r["id"], version=r["version"], date_added=r["date_added"], media_type=STIX)
                                   for r in page]
            elif endpoint == "versions":
                body["versions"] = [r["version"] for r in page]
            else:
                body["objects"] = [r["object"] for r in page]
            if len(rows) > limit:
                body["more"] = True
                body["next"] = encode_cursor(self.server.cursor_key, fp, highwater, page[-1]["seq"])
        self.reply(200, body, headers)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    load = sub.add_parser("ingest", help="import verified evidence from local files")
    load.add_argument("--database", type=Path, required=True)
    load.add_argument("--catalog-dir", type=Path, required=True)
    load.add_argument("--keyless-report", type=Path)
    load.add_argument("--vt-report", type=Path)
    load.add_argument("--personal-vt", action="store_true")
    serve = sub.add_parser("serve", help="run authenticated TLS loopback server")
    serve.add_argument("--database", type=Path, required=True)
    serve.add_argument("--port", type=int, default=8443)
    serve.add_argument("--cert", type=Path, required=True)
    serve.add_argument("--key", type=Path, required=True)
    serve.add_argument("--personal-vt", action="store_true")
    args = parser.parse_args()
    if args.command == "ingest":
        print(json.dumps(ingest(args.database, args.catalog_dir, args.keyless_report,
                                args.vt_report, args.personal_vt), sort_keys=True))
        return
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    with LabServer(args.port, args.database, os.environ.get("CTH_TAXII_USER"),
                   os.environ.get("CTH_TAXII_PASSWORD"), args.personal_vt, context) as server:
        print("CTH TAXII 2.1 lab listening on https://127.0.0.1:%s/taxii2/" % server.server_port, flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
