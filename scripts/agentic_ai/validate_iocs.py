"""Structural checks only; never infer maliciousness."""
import ipaddress
import re
from urllib.parse import urlsplit

def normalize(kind, value):
    kind, value = kind.strip().lower(), value.strip()
    if not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("empty or control character")
    if kind in ("ip", "ipv4", "ipv6"):
        ip = ipaddress.ip_address(value)
        if kind != "ip" and kind != f"ipv{ip.version}":
            raise ValueError("IP version mismatch")
        return f"ipv{ip.version}", str(ip)
    if kind in ("md5", "sha1", "sha256"):
        if not re.fullmatch(r"[0-9a-fA-F]{%d}" % {"md5":32,"sha1":40,"sha256":64}[kind], value):
            raise ValueError("invalid hash")
        return kind, value.lower()
    if kind == "domain":
        value = value.rstrip(".").encode("idna").decode("ascii").lower()
        if len(value)>253 or "." not in value or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in value.split(".")):
            raise ValueError("invalid domain")
        return kind, value
    if kind == "url":
        u = urlsplit(value)
        if u.scheme not in ("http","https") or not u.hostname or u.username or u.password or any(c.isspace() for c in value):
            raise ValueError("invalid URL")
        _ = u.port
        return kind, value
    if kind in ("user_agent","uri_string"):
        return kind, value
    raise ValueError("unsupported type")
