"""A small urllib wrapper that never raises: every source goes through it, so tests mock one place."""
import json
import time
import urllib.error
import urllib.request

USER_AGENT = "advisory-watch/1.0 (self-hosted security dashboard; +https://github.com/bothamad/advisory-watch)"
MAX_BODY = 16 * 1024 * 1024


class Resp:
    def __init__(self, status, body=b"", headers=None, error=None):
        self.status, self.body, self.headers, self.error = status, body, headers or {}, error

    @property
    def ok(self):
        return 200 <= self.status < 300

    def json(self):
        return json.loads(self.body or b"null")

    def text(self):
        return self.body.decode("utf-8", "replace")


def fetch(url, method="GET", headers=None, data=None, timeout=30):
    """→ Resp. A connection error is Resp(0, error=...). `data` may be a dict (sent as JSON) or bytes."""
    body = json.dumps(data).encode() if isinstance(data, (dict, list)) else data
    hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if isinstance(data, (dict, list)):
        hdrs["Content-Type"] = "application/json"
    hdrs.update(headers or {})
    req = urllib.request.Request(url, data=body, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return Resp(r.status, r.read(MAX_BODY), {k.lower(): v for k, v in r.headers.items()})
    except urllib.error.HTTPError as e:
        return Resp(e.code, e.read(65536) if e.fp else b"", {k.lower(): v for k, v in (e.headers or {}).items()})
    except (urllib.error.URLError, OSError, ValueError) as e:
        return Resp(0, error=str(getattr(e, "reason", e))[:200])


class FetchError(Exception):
    pass


def get_ok(url, headers=None, timeout=30, what=None):
    """GET that must succeed: → Resp, or raise FetchError with a short reason (never the URL's query: it may hold a key)."""
    r = fetch(url, headers=headers, timeout=timeout)
    if not r.ok:
        raise FetchError(f"{what or url.split('?')[0]}: " + (r.error or f"HTTP {r.status}"))
    return r


def sleep(seconds):
    """time.sleep, patched out in tests."""
    time.sleep(seconds)
