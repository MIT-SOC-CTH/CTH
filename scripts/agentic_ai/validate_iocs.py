"""Structural checks only; never infer maliciousness."""
import ipaddress
import re
from urllib.parse import urlsplit

class UnsupportedType(ValueError):
    pass

TEXT_TYPES = {"user_agent", "uri_string", "string", "file_path", "file_name",
              "docker_image", "http_header", "account_name"}
SUPPORTED = TEXT_TYPES | {"ip", "ipv4", "ipv6", "cidr", "ipv4_cidr", "ipv6_cidr",
                          "domain", "url", "md5", "sha1", "sha256", "port", "favicon_mmh3"}

def normalize(kind, value):
    kind, value = kind.strip().lower(), value.strip()
    if kind not in SUPPORTED:
        raise UnsupportedType("unsupported type")
    if not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("empty or control character")
    if kind in ("cidr", "ipv4_cidr", "ipv6_cidr") or (kind in ("ip", "ipv4", "ipv6") and "/" in value):
        if "/" not in value or "%" in value:
            raise ValueError("invalid CIDR")
        net = ipaddress.ip_network(value, strict=True)
        if kind not in ("ip", "cidr", f"ipv{net.version}", f"ipv{net.version}_cidr"):
            raise ValueError("IP version mismatch")
        return f"ipv{net.version}_cidr", str(net)
    if kind in ("ip", "ipv4", "ipv6"):
        if "%" in value:
            raise ValueError("scoped IP unsupported")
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
    if kind == "port":
        m = re.fullmatch(r"([0-9]{1,5})(?:\s*-\s*([0-9]{1,5}))?", value)
        if not m:
            raise ValueError("invalid port or range")
        lo, hi = int(m[1]), int(m[2] or m[1])
        if not 1 <= lo <= hi <= 65535:
            raise ValueError("invalid port or range")
        return kind, str(lo) if lo == hi else f"{lo}-{hi}"
    if kind == "favicon_mmh3":
        if not re.fullmatch(r"-?[0-9]{1,10}", value) or not -(2**31) <= int(value) < 2**31:
            raise ValueError("invalid signed MMH3")
        return kind, str(int(value))
    if kind in TEXT_TYPES:
        # Opaque fingerprints: no inference of glob, regex or header grammar.
        return kind, value
    raise UnsupportedType("unsupported type")

def semantics(kind, value):
    if kind in ("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"):
        return "ioc_candidate", "exact"
    if kind in ("ipv4_cidr", "ipv6_cidr"):
        return "network_range_candidate", "cidr"
    if kind == "port":
        return "network_context", "numeric_range" if "-" in value else "numeric_exact"
    if kind == "favicon_mmh3":
        return "infrastructure_fingerprint", "numeric_exact"
    categories = {"user_agent":"http_fingerprint", "http_header":"http_fingerprint",
        "uri_string":"http_fingerprint", "file_path":"endpoint_fingerprint",
        "file_name":"endpoint_fingerprint", "docker_image":"container_fingerprint",
        "account_name":"identity_fingerprint", "string":"behavioral_fingerprint"}
    return categories[kind], "review_required"
