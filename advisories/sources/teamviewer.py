"""TeamViewer's security bulletins: the table on the Trust Center page (ID, date, CVEs, title, CVSS, priority, products).

Columns are found by their header text, so a reordered table still parses; no table at all is an error
(the page changed), which the engine counts towards the five-failures warning.
"""
import re
import urllib.parse
from datetime import datetime
from html.parser import HTMLParser

from advisories.http import FetchError, get_ok
from advisories.model import Item, find_cves
from advisories.sources import Source

URL = "https://www.teamviewer.com/en/resources/trust-center/security-bulletins/"
_ID_RE = re.compile(r"(?<![A-Z0-9])[A-Z0-9]{2,4}-\d{4}-\d{4}(?!\d)")  # cells run text into the ID ("…ClientsTV-2026-1017")


class _Table(HTMLParser):
    """Rows of every table: (cells, first link). <time datetime> is kept as [datetime] in its cell."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.rows, self._row, self._cell, self._href = [], None, None, None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "tr":
            self._row, self._href = [], None
        elif tag in ("td", "th") and self._row is not None:
            self._cell = []
        elif tag == "a" and self._row is not None and a.get("href") and not self._href:
            self._href = a["href"]
        elif tag == "time" and self._cell is not None and a.get("datetime"):
            self._cell.append(f"[{a['datetime']}]")

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self._cell is not None and self._row is not None:
            self._row.append(" ".join(" ".join(self._cell).split()))  # parts joined with a space: "TeamViewer Remote TeamViewer ONE"
            self._cell = None
        elif tag == "tr" and self._row is not None:
            self.rows.append((self._row, self._href))
            self._row = None

    def handle_data(self, data):
        if self._cell is not None:
            self._cell.append(data)


def parse(html):
    """→ list of bulletins: dicts with id, title, date (epoch), cves, cvss, priority, products, url."""
    p = _Table()
    p.feed(html)
    head = next((i for i, (cells, _) in enumerate(p.rows) if any(c.lower() == "bulletin id" for c in cells)), None)
    if head is None:
        raise FetchError("TeamViewer: no bulletin table on the page (the layout changed?)")
    cols = {c.lower(): i for i, c in enumerate(p.rows[head][0])}

    def col(cells, *names):
        for n in names:
            i = cols.get(n)
            if i is not None and i < len(cells):
                return cells[i]
        return ""
    out = []
    for cells, href in p.rows[head + 1:]:
        m = _ID_RE.search(col(cells, "bulletin id"))
        if not m:
            continue
        title = col(cells, "title")
        d = re.search(r"\[([^\]]+)\]", col(cells, "date published"))
        try:
            date = datetime.fromisoformat(d[1].replace("Z", "+00:00")).timestamp() if d else None
        except ValueError:
            date = None
        score = re.search(r"\d+(?:\.\d+)?", col(cells, "cvss"))
        out.append({"id": m[0], "title": title or m[0], "date": date,
                    "cves": find_cves(col(cells, "assigned cve", "cve") + " " + title),
                    "cvss": float(score[0]) if score else None, "priority": col(cells, "priority") or None,
                    "products": col(cells, "affected products"), "url": urllib.parse.urljoin(URL, href) if href else URL})
    if not out:
        raise FetchError("TeamViewer: the bulletin table has no rows")
    return out


class TeamViewerSource(Source):
    name, label, kind, interval = "teamviewer", "TeamViewer bulletin", "vendor", 7200

    def fetch(self, ctx):
        prods = ctx.watchlist.match("TeamViewer", "vendor")
        if not prods:
            return []  # TeamViewer isn't watched
        html = get_ok(URL, headers={"Accept": "text/html"}, timeout=45, what="TeamViewer bulletins").text()
        return [Item(source=self.name, kind=self.kind, label=self.label, id=b["id"], title=f"{b['id']}: {b['title']}", url=b["url"],
                     product=prods[0].name, cves=b["cves"], published=b["date"], cvss=b["cvss"], severity=b["priority"],
                     summary=f"Affected: {b['products']}" if b["products"] else "", high_risk=prods[0].high_risk)
                for b in parse(html)]
