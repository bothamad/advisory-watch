"""Silent-patch watch: the newest version of each winget package, from the microsoft/winget-pkgs repository on GitHub.

The first time a package is read its version is only remembered. After that a newer version is an item:
INFO, or HIGH for a product flagged high_risk. 60 GitHub API requests an hour without a token, one per package.
"""
import re
import urllib.parse

from advisories import http
from advisories.http import FetchError
from advisories.model import Item
from advisories.sources import Source

API = "https://api.github.com/repos/microsoft/winget-pkgs/contents/manifests"
WEB = "https://github.com/microsoft/winget-pkgs/tree/master/manifests"


def manifest_path(winget_id):
    """TeamViewer.TeamViewer → t/TeamViewer/TeamViewer (each part URL-quoted: Notepad++ → Notepad%2B%2B)."""
    return "/".join([winget_id[0].lower()] + [urllib.parse.quote(p, safe="") for p in winget_id.split(".")])


def version_key(v):
    """Numeric-aware: 8.9.10 > 8.9.9 > 8.9; 'beta' parts sort below numbers."""
    return tuple((int(p), "") if p.isdigit() else (-1, p.lower()) for p in re.split(r"[.\-_+]", v))


def latest(names):
    vs = [n for n in names if n[:1].isdigit()]
    return max(vs, key=version_key) if vs else None


class WingetSource(Source):
    name, label, kind, interval = "winget", "winget", "winget", 6 * 3600

    def fetch(self, ctx):
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if ctx.github_token:
            headers["Authorization"] = f"Bearer {ctx.github_token}"
        items, errors = [], []
        for p in ctx.watchlist.products:
            if "winget" not in p.sources:
                continue
            for wid in p.winget_ids:
                path = manifest_path(wid)
                r = http.fetch(f"{API}/{path}", headers=headers, timeout=30)
                if r.status == 403 and r.headers.get("x-ratelimit-remaining") == "0":
                    raise FetchError("GitHub rate limit reached (a token raises it to 5,000 an hour)")
                if r.status == 404:
                    errors.append(f"{wid} not in winget-pkgs")
                    continue
                if not r.ok:
                    raise FetchError(f"GitHub ({wid}): " + (r.error or f"HTTP {r.status}"))
                try:
                    new = latest([e["name"] for e in r.json() if e.get("type") == "dir"])
                except (ValueError, TypeError, KeyError):
                    raise FetchError(f"GitHub ({wid}): unexpected answer")
                if not new:
                    continue
                old = ctx.store.version(wid)
                if old != new and (old is None or version_key(new) > version_key(old)):
                    ctx.store.set_version(wid, new, ctx.now)
                    if old is not None:
                        items.append(Item(source=self.name, kind=self.kind, label=self.label, id=f"{wid}@{new}",
                                          title=f"{p.name} {new} released", url=f"{WEB}/{path}/{urllib.parse.quote(new)}",
                                          product=p.name, published=ctx.now, summary=f"winget {wid}: {old} → {new}",
                                          version=(old, new), high_risk=p.high_risk))
        if errors and not items and len(errors) == sum(len(p.winget_ids) for p in ctx.watchlist.products if "winget" in p.sources):
            raise FetchError("; ".join(errors))
        for e in errors:
            ctx.log(f"[advisories] winget: {e}")
        return items
