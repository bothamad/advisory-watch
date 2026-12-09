"""The sources. Each one is a Source with a name, an interval and fetch(ctx) -> list[Item].

fetch raises on failure (advisories.http.FetchError for the expected ones); the engine catches it, so one
broken source never stops the others.
"""
from dataclasses import dataclass


@dataclass
class Ctx:
    """What a source gets: the watchlist, the store (cursors, versions, the KEV table) and the settings it needs."""
    watchlist: object
    store: object
    now: float
    backfill_days: int = 7
    nvd_api_key: str = ""
    github_token: str = ""
    log: object = print


class Source:
    name = ""          # unique, stable: the store keys health and cursors on it
    label = ""         # shown in alerts and on the page
    kind = ""          # vendor | nvd | kev | news | winget
    interval = 3600    # seconds between runs

    def fetch(self, ctx):
        raise NotImplementedError


def build(watchlist):
    """Every source for this watchlist, in the order they run (KEV first, so the others can look CVEs up in it)."""
    from advisories.sources import kev, nvd, rss, teamviewer, winget
    out = [kev.KevSource(), nvd.NvdSource(), teamviewer.TeamViewerSource(), winget.WingetSource()]
    out += [rss.FeedSource(f["name"], f["url"]) for f in watchlist.feeds if f["enabled"]]
    return out
