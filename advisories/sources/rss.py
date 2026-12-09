"""News and researcher feeds (RSS 2.0 or Atom). Only items whose title or summary names a watched product are kept;
one that also has an exploit keyword ("exploited in the wild", "zero-day", ...) is flagged as exploited."""
import html
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from advisories.http import FetchError, get_ok
from advisories.model import Item, find_cves
from advisories.sources import Source

ATOM = "{http://www.w3.org/2005/Atom}"
MAX_CVES = 5   # a roundup naming more CVEs than this isn't grouped with them (it would swallow unrelated alerts)


def _text(s):
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", s or "")).split())


def _when(s):
    if not s:
        return None
    try:
        return parsedate_to_datetime(s).timestamp()
    except (TypeError, ValueError, IndexError):
        pass
    try:
        d = datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
    except ValueError:
        return None


def parse(xml_bytes):
    """→ list of entries: dicts with id, title, url, summary, published."""
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as e:
        raise FetchError(f"not a feed ({e})")
    if root.tag not in (f"{ATOM}feed", "rss"):
        raise FetchError(f"not RSS or Atom (<{root.tag}>)")
    out = []
    if root.tag == f"{ATOM}feed":
        for e in root.findall(f"{ATOM}entry"):
            link = next((lk.get("href") for lk in e.findall(f"{ATOM}link") if lk.get("rel", "alternate") == "alternate"), None)
            out.append({"id": e.findtext(f"{ATOM}id") or link, "title": _text(e.findtext(f"{ATOM}title")), "url": link or "",
                        "summary": _text(e.findtext(f"{ATOM}summary") or e.findtext(f"{ATOM}content")),
                        "published": _when(e.findtext(f"{ATOM}published") or e.findtext(f"{ATOM}updated"))})
    else:
        for e in root.iter("item"):
            link = (e.findtext("link") or "").strip()
            out.append({"id": (e.findtext("guid") or link).strip(), "title": _text(e.findtext("title")), "url": link,
                        "summary": _text(e.findtext("description")), "published": _when(e.findtext("pubDate"))})
    return [x for x in out if x["id"] and x["title"]]


class FeedSource(Source):
    kind, interval = "news", 1800

    def __init__(self, name, url):
        self.name, self.label, self.url = f"news:{name}", name, url

    def fetch(self, ctx):
        r = get_ok(self.url, headers={"Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9, */*;q=0.5"},
                   what=self.label)
        try:
            entries = parse(r.body)
        except FetchError as e:
            raise FetchError(f"{self.label}: {e}")
        items = []
        for e in entries:
            text = f"{e['title']} {e['summary']}"
            prods = ctx.watchlist.match(text, "news")
            if not prods:
                continue
            cves = find_cves(text)
            items.append(Item(source=self.name, kind=self.kind, label=self.label, id=e["id"][:300], title=e["title"][:250],
                              url=e["url"], product=", ".join(p.name for p in prods), cves=cves if len(cves) <= MAX_CVES else [],
                              published=e["published"], summary=e["summary"][:1000],
                              exploited=bool(ctx.watchlist.exploit_hit(text)), high_risk=any(p.high_risk for p in prods)))
        return items
