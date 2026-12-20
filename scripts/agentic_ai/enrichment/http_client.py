"""Fixed HTTPS endpoint, no redirects, no candidate URL fetching."""
import re
from urllib.request import build_opener, HTTPRedirectHandler, Request, ProxyHandler
from urllib.error import HTTPError

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def lookup_hash(kind, value):
    sizes = {"md5":32,"sha1":40,"sha256":64}
    if kind not in sizes or not re.fullmatch("[0-9a-f]{%d}" % sizes[kind], value):
        raise ValueError("invalid hash")
    url = "https://hashlookup.circl.lu/lookup/"+kind+"/"+value
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(Request(url, headers={"Accept":"application/json","User-Agent":"CTH-Hashlookup/2.2"}), timeout=15) as response:
            if response.geturl() != url:
                raise ValueError("unexpected response URL")
            if response.headers.get("Content-Encoding","identity").lower() != "identity":
                raise ValueError("unexpected encoding")
            if response.headers.get_content_type() != "application/json":
                raise ValueError("unexpected content type")
            raw = response.read(262145)
            if len(raw)>262144:
                raise ValueError("oversized response")
            return response.status, raw
    except HTTPError as exc:
        status = exc.code
        exc.close()
        return status, b""
