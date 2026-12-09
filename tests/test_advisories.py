"""Advisory Watch: tiering, the watchlist, the source parsers, the engine (dedupe by CVE, baseline on first run,
escalation, EPSS promotion, failures), the store's history, the config, the CLI and the dashboard. All with mocked HTTP."""
import base64
import json
import os
import urllib.parse
from datetime import datetime, timezone

import pytest

from advisories import collector, http, web
from advisories import watchlist as wl
from advisories.__main__ import main as cli
from advisories.config import Config
from advisories.engine import Engine, Settings
from advisories.http import FetchError, Resp
from advisories.model import Item, find_cves
from advisories.sources import Ctx, Source, nvd, rss, teamviewer, winget
from advisories.store import Store
from advisories.tiering import CRITICAL, HIGH, INFO, decide

DAY = 86400
T0 = datetime(2026, 12, 9, 5, 0, tzinfo=timezone.utc).timestamp()



# ── tiering ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("alert, tier, code", [
    ({"kev_added": "2026-12-01", "kev_due": "2026-12-22", "cvss": 5.0}, CRITICAL, "kev"),
    ({"exploited": True}, CRITICAL, "exploited"),
    ({"cvss": 7.0}, HIGH, "cvss"),
    ({"cvss": 6.9}, INFO, "info"),
    ({"severity": "Important"}, HIGH, "priority"),
    ({"severity": " critical "}, HIGH, "priority"),
    ({"severity": "Moderate", "cvss": 5.5}, INFO, "info"),
    ({"version": ["1.0", "1.1"], "high_risk": True}, HIGH, "high_risk_version"),
    ({"version": ["1.0", "1.1"], "high_risk": False}, INFO, "info"),
    ({"cvss": 8.1, "epss": 0.5}, CRITICAL, "epss"),
    ({"cvss": 8.1, "epss": 0.49}, HIGH, "cvss"),
    ({"cvss": 4.0, "epss": 0.97}, INFO, "info"),          # EPSS only promotes HIGH
])
def test_tiers(alert, tier, code):
    d = decide(alert, epss_promote=0.5)
    assert (d.tier, d.code) == (tier, code)


# ── watchlist ─────────────────────────────────────────────────────────────

def test_default_watchlist_parses_and_matches():
    w = wl.parse(wl.default_text())
    names = [p.name for p in w.products]
    assert "TeamViewer" in names and "Notepad++" in names and len(names) >= 12
    assert [p.name for p in w.match("New Notepad++ 8.9 fixes a flaw", "news")] == ["Notepad++"]
    assert [p.name for p in w.match("7-Zip MotW bypass", "news")] == ["7-Zip"]
    assert w.match("anydeskish is not a product", "news") == []
    assert w.match("Microsoft Windows SMB", "news") == []           # Windows is KEV only
    assert [p.name for p in w.match("Microsoft Windows", "kev")] == ["Microsoft Windows"]
    assert w.exploit_hit("Hackers exploit a zero-day in ScreenConnect") == "zero-day"
    assert w.product("AnyDesk").winget_ids == ["AnyDesk.AnyDesk"]
    assert any(not f["enabled"] for f in w.feeds)                   # r/msp is off by default


@pytest.mark.parametrize("text, msg", [
    ("products: [", "not valid YAML"),
    ("products: []", "products"),
    ("products:\n  - aliases: [x]", "needs a name"),
    ("products:\n  - name: X\n    winget_id: nodot", "not a winget ID"),
    ("products:\n  - name: X\n    sources: [twitter]", "sources can be"),
    ("products:\n  - name: X\n  - name: X", "listed twice"),
])
def test_watchlist_errors(text, msg):
    with pytest.raises(wl.WatchlistError, match=msg):
        wl.parse(text)


def test_find_cves():
    assert find_cves("cve-2026-1234 and CVE-2026-125690, again CVE-2026-1234") == ["CVE-2026-1234", "CVE-2026-125690"]


# ── source parsers ────────────────────────────────────────────────────────

TV_HTML = """<html><body><table><thead><tr><th>Bulletin ID</th><th>Date Published</th><th>Assigned CVE</th><th>Title</th>
<th>CVSS</th><th>Priority</th><th>Affected Products</th><th>Last Update</th></tr></thead><tbody>
<tr><td><a href="/en/resources/trust-center/security-bulletins/tv-2026-1017/"><span class="sr-only">TV-2026-1017 – Critical chain</span></a>
<span>TV-2026-1017</span></td><td><time dateTime="2026-12-07T00:00:00.000Z">Dec 7, 2026</time></td><td>CVE-2026-125690</td>
<td>Critical Vulnerability Chain in TeamViewer Clients</td><td>10.0 (Critical)</td><td>Critical</td><td>TeamViewer Remote</td><td></td></tr>
<tr><td><a href="/en/x/tv-2026-1015/">x</a>TV-2026-1015</td><td><time dateTime="2026-12-03T00:00:00.000Z">Dec 3</time></td>
<td>CVE-2026-111586, CVE-2026-125686</td><td>Security Update</td><td>Up to 8.8 (High)</td><td>Important</td><td>TeamViewer</td><td></td></tr>
<tr><td>TV-2026-1014</td><td></td><td></td><td>Response to Oracle Java Vulnerability CVE-2026-114938</td><td></td><td>Informative</td><td></td><td></td></tr>
</tbody></table></body></html>"""


def test_teamviewer_table():
    bs = teamviewer.parse(TV_HTML)
    assert [b["id"] for b in bs] == ["TV-2026-1017", "TV-2026-1015", "TV-2026-1014"]
    assert bs[0]["cvss"] == 10.0 and bs[0]["priority"] == "Critical" and bs[0]["cves"] == ["CVE-2026-125690"]
    assert bs[0]["url"] == "https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/"
    assert bs[0]["date"] == datetime(2026, 12, 7, tzinfo=timezone.utc).timestamp()
    assert bs[1]["cves"] == ["CVE-2026-111586", "CVE-2026-125686"] and bs[1]["cvss"] == 8.8
    assert bs[2]["cves"] == ["CVE-2026-114938"] and bs[2]["cvss"] is None     # CVE from the title


def test_teamviewer_layout_change_is_an_error():
    with pytest.raises(FetchError, match="layout changed"):
        teamviewer.parse("<html><body><p>Coming soon</p></body></html>")


RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>News</title>
<item><title>Hackers exploit ScreenConnect zero-day CVE-2026-1111</title><link>https://news.example/a</link><guid>a</guid>
<pubDate>Tue, 08 Dec 2026 10:00:00 +0000</pubDate><description>&lt;p&gt;Attackers are &lt;b&gt;actively exploiting&lt;/b&gt; it.&lt;/p&gt;</description></item>
<item><title>Unrelated cloud story</title><link>https://news.example/b</link><guid>b</guid></item>
<item><title>AnyDesk 9.9 released</title><link>https://news.example/c</link></item>
</channel></rss>"""
ATOM = b"""<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Lab</title>
<entry><id>tag:lab,1</id><title>Splashtop deep dive</title><link rel="alternate" href="https://lab.example/1"/>
<updated>2026-12-08T09:00:00Z</updated><summary>A public exploit for Splashtop Streamer.</summary></entry></feed>"""


def test_rss_and_atom():
    r = rss.parse(RSS)
    assert [e["id"] for e in r] == ["a", "b", "https://news.example/c"]
    assert r[0]["summary"] == "Attackers are actively exploiting it." and r[0]["published"] == datetime(2026, 12, 8, 10, tzinfo=timezone.utc).timestamp()
    a = rss.parse(ATOM)
    assert a[0]["url"] == "https://lab.example/1" and a[0]["title"] == "Splashtop deep dive"
    with pytest.raises(FetchError, match="not RSS or Atom"):
        rss.parse(b"<html><body>hi</body></html>")


def test_feed_source_keeps_watched_items(monkeypatch, tmp_path):
    monkeypatch.setattr(http, "fetch", lambda url, **kw: Resp(200, RSS))
    w = wl.parse(wl.default_text())
    items = rss.FeedSource("News", "https://news.example/feed").fetch(Ctx(watchlist=w, store=Store(str(tmp_path / "s.db")), now=T0))
    assert [(i.product, i.exploited, i.cves) for i in items] == [("ScreenConnect", True, ["CVE-2026-1111"]), ("AnyDesk", False, [])]


def test_nvd_cvss_prefers_v4_then_v31_primary():
    m = {"cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}},
                           {"type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]}
    assert nvd.cvss(m) == (7.5, "HIGH")
    m["cvssMetricV40"] = [{"type": "Secondary", "cvssData": {"baseScore": 8.7, "baseSeverity": "HIGH"}}]
    assert nvd.cvss(m) == (8.7, "HIGH")
    assert nvd.cvss({}) == (None, None)


def test_nvd_source(monkeypatch, tmp_path):
    calls = []

    def fake(url, **kw):
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))
        calls.append(q)
        vulns = []
        if q["keywordSearch"] == "anydesk":
            vulns = [{"cve": {"id": "CVE-2026-2000", "published": "2026-12-08T10:00:00.000", "vulnStatus": "Analyzed",
                              "descriptions": [{"lang": "en", "value": "AnyDesk before 9.9 allows RCE. More text."}],
                              "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 8.8, "baseSeverity": "HIGH"}}]}}},
                     {"cve": {"id": "CVE-2019-1", "published": "2019-01-01T00:00:00.000", "descriptions": []}},   # old: skipped
                     {"cve": {"id": "CVE-2026-2001", "published": "2026-12-08T10:00:00.000", "vulnStatus": "Rejected"}}]
        return Resp(200, json.dumps({"totalResults": len(vulns), "vulnerabilities": vulns}).encode())
    monkeypatch.setattr(http, "fetch", fake)
    monkeypatch.setattr(http, "sleep", lambda s: None)
    w = wl.parse("products:\n  - name: AnyDesk\n    nvd_keywords: [anydesk]\n  - name: X\n    nvd_keywords: [x]\n")
    st = Store(str(tmp_path / "s.db"))
    items = nvd.NvdSource().fetch(Ctx(watchlist=w, store=st, now=T0, nvd_api_key="k"))
    assert [(i.id, i.cvss, i.title) for i in items] == [("CVE-2026-2000", 8.8, "AnyDesk before 9.9 allows RCE")]
    assert calls[0]["lastModEndDate"].startswith("2026-12-09T05:00:00") and st.cursor("nvd") == T0


def test_winget_versions():
    assert winget.manifest_path("Notepad++.Notepad++") == "n/Notepad%2B%2B/Notepad%2B%2B"
    assert winget.manifest_path("7zip.7zip") == "7/7zip/7zip"
    assert winget.latest(["8.9", "8.9.10", "8.9.9.1", "Host", "8.9.9"]) == "8.9.10"
    assert winget.latest(["3.9", "3.10", "Beta"]) == "3.10"
    assert winget.latest(["Host"]) is None


def test_winget_source_remembers_then_reports(monkeypatch, tmp_path):
    listing = {"v": ["15.1.0", "15.2.0", "Host"]}
    monkeypatch.setattr(http, "fetch", lambda url, **kw: Resp(200, json.dumps([{"name": n, "type": "dir"} for n in listing["v"]]).encode()))
    w = wl.parse("products:\n  - name: TeamViewer\n    winget_id: TeamViewer.TeamViewer\n    high_risk: true\n")
    st = Store(str(tmp_path / "s.db"))
    ctx = Ctx(watchlist=w, store=st, now=T0)
    assert winget.WingetSource().fetch(ctx) == [] and st.version("TeamViewer.TeamViewer") == "15.2.0"
    listing["v"].append("15.10.1")
    items = winget.WingetSource().fetch(ctx)
    assert [(i.version, i.high_risk) for i in items] == [(("15.2.0", "15.10.1"), True)]
    assert winget.WingetSource().fetch(ctx) == []


# ── Discord ───────────────────────────────────────────────────────────────



# ── engine ──────────────────────────────────────────────────────────────

class ListSource(Source):
    def __init__(self, name, kind, items=None, interval=60):
        self.name, self.label, self.kind, self.interval, self.items, self.error = name, name.upper(), kind, interval, items or [], None

    def fetch(self, ctx):
        if self.error:
            raise FetchError(self.error)
        return list(self.items)


def it(source, kind, iid, cves=(), **kw):
    base = dict(source=source, kind=kind, label=source.upper(), id=iid, title=f"{source} {iid}", url=f"https://{source}.example/{iid}",
                product="TeamViewer", cves=list(cves), published=T0 - 3600)
    base.update(kw)
    return Item(**base)




class Net:
    """Mocked network: EPSS answers from a table; anything else fails."""
    def __init__(self, epss=None):
        self.epss = epss or {}

    def fetch(self, url, method="GET", headers=None, data=None, timeout=30):
        if url.startswith("https://api.first.org/"):
            cves = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)["cve"][0].split(",")
            return Resp(200, json.dumps({"data": [{"cve": c, "epss": str(self.epss[c]), "percentile": "0.5"} for c in cves if c in self.epss]}).encode())
        return Resp(0, error="no route")


@pytest.fixture()
def env(monkeypatch, tmp_path):
    net = Net()
    monkeypatch.setattr(http, "fetch", net.fetch)
    monkeypatch.setattr(http, "sleep", lambda s: None)
    kev = ListSource("kev", "kev")
    nvd_s = ListSource("nvd", "nvd")
    news = ListSource("news:BC", "news")
    store = Store(str(tmp_path / "adv.db"))
    w = wl.parse(wl.default_text())
    eng = Engine(store, w, Settings(), sources=[kev, nvd_s, news], log=lambda m: None)
    return {"net": net, "kev": kev, "nvd": nvd_s, "news": news, "store": store, "eng": eng}


def _events(out):
    return sorted((ev, a["key"], a["tier"]) for ev, a in out["events"] if ev != "seen")


def test_first_run_is_baseline_except_recent_kev(env):
    env["kev"].items = [it("kev", "kev", "CVE-2026-1", ["CVE-2026-1"], published=T0 - 2 * DAY, kev={"added": "2026-12-07", "due": "2026-12-28"}),
                        it("kev", "kev", "CVE-2020-9", ["CVE-2020-9"], published=T0 - 400 * DAY, kev={"added": "2025-11-01", "due": "x"})]
    env["nvd"].items = [it("nvd", "nvd", "CVE-2026-5", ["CVE-2026-5"], cvss=9.1)]
    out = env["eng"].run_cycle(now=T0)
    assert _events(out) == [("baseline", "CVE-2020-9", CRITICAL), ("baseline", "CVE-2026-5", HIGH), ("new", "CVE-2026-1", CRITICAL)]
    assert out["new"] == {CRITICAL: 1, HIGH: 0, INFO: 0}
    assert env["store"].alert("CVE-2026-5")["baseline"] and not env["store"].alert("CVE-2026-1")["baseline"]
    assert env["store"].counts(T0 - DAY)["tiers"] == {CRITICAL: 1}


def test_dedupe_by_cve_and_escalation_to_kev(env):
    env["eng"].run_cycle(now=T0)                          # prime every source (nothing yet)
    env["nvd"].items = [it("nvd", "nvd", "CVE-2026-7", ["CVE-2026-7"], cvss=8.1)]
    env["news"].items = [it("news:BC", "news", "story", ["CVE-2026-7"], title="Patch now: TeamViewer flaw")]
    out = env["eng"].run_cycle(now=T0 + 120)
    assert _events(out) == [("new", "CVE-2026-7", HIGH)]  # one alert for the CVE, not one per source
    a = env["store"].alert("CVE-2026-7")
    assert a["sources"] == [["NVD", "https://nvd.example/CVE-2026-7"], ["NEWS:BC", "https://news:BC.example/story"]]
    assert a["url"] == "https://nvd.example/CVE-2026-7"   # NVD outranks news for the link
    assert _events(env["eng"].run_cycle(now=T0 + 240)) == []   # same items again: nothing new
    assert [ev for ev, _ in env["eng"].run_cycle(now=T0 + 241, force=True)["events"]] == ["seen"]
    env["kev"].items = [it("kev", "kev", "CVE-2026-7", ["CVE-2026-7"], kev={"added": "2026-12-09", "due": "2026-12-30"})]
    out = env["eng"].run_cycle(now=T0 + 360)
    assert _events(out) == [("escalated", "CVE-2026-7", CRITICAL)]
    a = env["store"].alert("CVE-2026-7")
    assert (a["tier"], a["prev_tier"], a["escalated"]) == (CRITICAL, HIGH, T0 + 360) and "KEV" in a["reason"]
    assert _events(env["eng"].run_cycle(now=T0 + 480)) == []
    assert env["store"].alert("CVE-2026-7")["escalated"] == T0 + 360, "escalated once, not every cycle"


def test_kev_table_escalates_an_alert_its_entry_did_not_match(env):
    """A CVE seen in the news is listed by CISA under a vendor name the watchlist doesn't match: still escalated."""
    env["eng"].run_cycle(now=T0)
    env["news"].items = [it("news:BC", "news", "s1", ["CVE-2026-8"])]
    env["eng"].run_cycle(now=T0 + 120)
    assert env["store"].alert("CVE-2026-8")["tier"] == INFO
    env["store"].kev_replace([("CVE-2026-8", "2026-12-09", "2026-12-30", "Unknown", "Some Vendor", "Agent")])
    env["eng"].run_cycle(now=T0 + 240)
    a = env["store"].alert("CVE-2026-8")
    assert a["tier"] == CRITICAL and a["prev_tier"] == INFO and a["kev_added"] == "2026-12-09"


def test_epss_promotes_high_to_critical(env):
    env["net"].epss = {"CVE-2026-9": 0.73}
    env["eng"].run_cycle(now=T0)
    env["nvd"].items = [it("nvd", "nvd", "CVE-2026-9", ["CVE-2026-9"], cvss=7.5)]
    env["eng"].run_cycle(now=T0 + 120)
    a = env["store"].alert("CVE-2026-9")
    assert a["tier"] == CRITICAL and a["epss"] == 0.73 and "EPSS 0.73" in a["reason"]


def test_a_failing_source_does_not_stop_the_others(env):
    env["eng"].run_cycle(now=T0)
    env["kev"].error = "HTTP 503"
    env["nvd"].items = [it("nvd", "nvd", "CVE-2026-3", ["CVE-2026-3"], cvss=9.8)]
    out = env["eng"].run_cycle(now=T0 + 120)
    assert "kev failed (1x)" in out["ran"] and _events(out) == [("new", "CVE-2026-3", HIGH)]
    env["eng"].run_cycle(now=T0 + 240)
    s = env["store"].source("kev")
    assert s["fails"] == 2 and s["error"] == "HTTP 503" and s["last_ok"] == T0
    env["kev"].error = None
    env["eng"].run_cycle(now=T0 + 360)
    assert env["store"].source("kev")["fails"] == 0


def test_sources_keep_their_interval(env):
    env["nvd"].interval = 7200
    assert "nvd 0" in env["eng"].run_cycle(now=T0)["ran"]
    assert not any(r.startswith("nvd") for r in env["eng"].run_cycle(now=T0 + 600)["ran"])
    assert any(r.startswith("nvd") for r in env["eng"].run_cycle(now=T0 + 7300)["ran"])


def test_prune_keeps_a_year(env):
    env["nvd"].items = [it("nvd", "nvd", "CVE-2025-1", ["CVE-2025-1"], cvss=5.0)]
    env["eng"].run_cycle(now=T0 - 400 * DAY)              # an alert last updated 400 days before T0
    env["nvd"].items = [it("nvd", "nvd", "CVE-2026-2", ["CVE-2026-2"], cvss=5.0)]
    env["eng"].run_cycle(now=T0)
    assert env["store"].alert("CVE-2026-2") is not None
    assert env["store"].alert("CVE-2025-1") is None and env["store"].key_for_cve("CVE-2025-1") is None


def test_nvd_retries_a_timeout_once(monkeypatch, tmp_path):
    calls = []

    def fake(url, **kw):
        calls.append(url)
        if len(calls) == 1:
            return Resp(0, error="The read operation timed out")
        return Resp(200, json.dumps({"totalResults": 0, "vulnerabilities": []}).encode())
    monkeypatch.setattr(http, "fetch", fake)
    monkeypatch.setattr(http, "sleep", lambda s: None)
    w = wl.parse("products:\n  - name: N\n    nvd_keywords: [notepad++]\n")
    st = Store(str(tmp_path / "s.db"))
    assert nvd.NvdSource().fetch(Ctx(watchlist=w, store=st, now=T0, nvd_api_key="")) == [] and len(calls) == 2
    calls.clear()
    monkeypatch.setattr(http, "fetch", lambda url, **kw: calls.append(url) or Resp(503))
    with pytest.raises(FetchError, match="HTTP 503"):
        nvd.NvdSource().fetch(Ctx(watchlist=w, store=st, now=T0, nvd_api_key=""))
    assert len(calls) == 2, "only one retry"
    calls.clear()
    monkeypatch.setattr(http, "fetch", lambda url, **kw: calls.append(url) or Resp(403))
    with pytest.raises(FetchError, match="rate limited"):
        nvd.NvdSource().fetch(Ctx(watchlist=w, store=st, now=T0, nvd_api_key=""))
    assert len(calls) == 1, "a refusal isn't retried"


def _stored(key, **kw):
    a = {"key": key, "product": "TeamViewer", "title": f"Advisory {key}", "url": f"https://example.org/{key}", "rank": 1,
         "cves": [key] if key.startswith("CVE-") else [], "cvss": 5.0, "severity": None, "epss": None, "kev_added": None,
         "kev_due": None, "kev_ransomware": None, "exploited": False, "version": None, "high_risk": False, "summary": "",
         "published": T0, "sources": [["NVD", f"https://nvd.example/{key}"]], "tier": INFO, "reason": "matches the watchlist",
         "baseline": False, "first_seen": T0, "updated": T0, "escalated": None, "prev_tier": None}
    a.update(kw)
    return a


# ── store ──────────────────────────────────────────────────────────────────

def test_store_history_filters(tmp_path):
    st = Store(str(tmp_path / "s.db"))
    st.save_alert(_stored("CVE-2026-1001", tier=CRITICAL, title="ScreenConnect auth bypass", published=T0 - DAY))
    st.save_alert(_stored("CVE-2026-1002", tier=HIGH, product="AnyDesk", published=T0 - 40 * DAY))
    st.save_alert(_stored("K3", baseline=True, title="Old 100%_done note", published=T0 - 2 * DAY, first_seen=T0 - 3 * DAY))
    st.save_alert(_stored("K4", baseline=True, published=T0 - 90 * DAY, first_seen=T0 - 3 * DAY, tier=CRITICAL, prev_tier=INFO,
                          escalated=T0 + 600))
    keys = lambda h: [a["key"] for a in h["items"]]
    h = st.history()
    assert h["total"] == 4 and keys(h) == ["CVE-2026-1001", "K3", "CVE-2026-1002", "K4"] and h["products"] == ["AnyDesk", "TeamViewer"]
    assert keys(st.history(tier=CRITICAL)) == ["CVE-2026-1001", "K4"]
    assert keys(st.history(product="AnyDesk")) == ["CVE-2026-1002"]
    assert keys(st.history(since=T0 - 30 * DAY)) == ["CVE-2026-1001", "K3"]
    assert keys(st.history(new_only=True)) == ["CVE-2026-1001", "CVE-2026-1002", "K4"], "escalated baseline counts as new"
    assert keys(st.history(new_only=True, order="seen")) == ["K4", "CVE-2026-1001", "CVE-2026-1002"]
    assert keys(st.history(new_only=True, order="seen"))[1:] == ["CVE-2026-1001", "CVE-2026-1002"], "same cycle: newest published first"
    assert keys(st.history(q="screenconnect")) == ["CVE-2026-1001"]
    assert keys(st.history(q="CVE-2026-1002")) == ["CVE-2026-1002"]
    assert keys(st.history(q="100%_")) == ["K3"], "% and _ are matched literally"
    assert st.history(q="Ad%K")["total"] == 0
    p = st.history(limit=2, offset=2)
    assert p["total"] == 4 and keys(p) == ["CVE-2026-1002", "K4"]
    assert st.counts(T0 - DAY)["tiers"] == {CRITICAL: 2, HIGH: 1}, "new since then, plus K4's escalation"


# ── config and CLI ─────────────────────────────────────────────────────────

def test_config_from_env():
    c = Config({})
    assert (c.data_dir, c.watchlist_file, c.epss_promote, c.backfill_days, c.keep_days, c.collector, c.auth) == \
        ("/data", "/config/watchlist.yaml", 0.5, 7, 365, True, False)
    c = Config({"DATA_DIR": "/x", "EPSS_PROMOTE": "0.3", "BACKFILL_DAYS": "3", "COLLECTOR": "off",
                "DASHBOARD_USER": "me", "DASHBOARD_PASSWORD": "pw", "NVD_API_KEY": " k "})
    assert (c.db, c.epss_promote, c.backfill_days, c.collector, c.auth, c.nvd_api_key) == ("/x/advisories.db", 0.3, 3, False, True, "k")
    assert c.settings().epss_promote == 0.3 and c.settings().nvd_api_key == "k"
    assert not Config({"DASHBOARD_USER": "me"}).auth, "a user without a password is no auth"
    with pytest.raises(SystemExit, match="EPSS_PROMOTE"):
        Config({"EPSS_PROMOTE": "2"})
    with pytest.raises(SystemExit, match="KEEP_DAYS: not a number"):
        Config({"KEEP_DAYS": "lots"})


def test_watchlist_file_replaces_the_defaults(tmp_path):
    p = tmp_path / "w.yaml"
    assert wl.load(str(p))[1] == wl.DEFAULT_FILE, "missing file: the defaults"
    p.write_text("products:\n  - name: Only\n    aliases: [only]\n", encoding="utf-8")
    w, path = wl.load(str(p))
    assert path == str(p) and [x.name for x in w.products] == ["Only"]
    p.write_text("products:\n  - name: X\n    winget_id: bad\n", encoding="utf-8")
    with pytest.raises(wl.WatchlistError):
        wl.load(str(p))


def test_cli_dry_run_and_watchlist(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("WATCHLIST_FILE", str(tmp_path / "none.yaml"))
    monkeypatch.setattr(http, "fetch", Net().fetch)
    monkeypatch.setattr(http, "sleep", lambda s: None)
    src = ListSource("nvd", "nvd", [it("nvd", "nvd", "CVE-2026-4", ["CVE-2026-4"], cvss=9.8, title="AnyDesk RCE")])
    from advisories import sources as sources_mod
    monkeypatch.setattr(sources_mod, "build", lambda w: [src])
    assert cli(["collect", "--dry-run", "--all-new"]) == 0
    out = capsys.readouterr()
    assert "HIGH     new" in out.out and "AnyDesk RCE" in out.out and "CVSS 9.8" in out.out
    assert not os.path.exists(tmp_path / "advisories.db"), "a dry run leaves the real database alone"
    assert cli(["collect"]) == 0 and Store(str(tmp_path / "advisories.db")).alert("CVE-2026-4")["baseline"]
    capsys.readouterr()
    assert cli(["collect", "--dry-run"]) == 0 and "AnyDesk RCE" not in capsys.readouterr().out
    assert cli(["collect", "--dry-run", "--all-items"]) == 0 and "HIGH     seen" in capsys.readouterr().out
    assert cli(["watchlist"]) == 0 and "TeamViewer (high risk)" in capsys.readouterr().out
    (tmp_path / "bad.yaml").write_text("products: 5\n", encoding="utf-8")
    monkeypatch.setenv("WATCHLIST_FILE", str(tmp_path / "bad.yaml"))
    assert cli(["watchlist"]) == 2


# ── dashboard ─────────────────────────────────────────────────────────────

@pytest.fixture()
def dash(tmp_path):
    def make(**env):
        cfg = Config({"DATA_DIR": str(tmp_path), "WATCHLIST_FILE": str(tmp_path / "watchlist.yaml"), **env})
        app = web.create_app(cfg, start_collector=False)
        return app.test_client(), Store(cfg.db), cfg
    return make


def test_overview_and_api(dash):
    c, st, _ = dash()
    r = c.get("/")
    assert r.status_code == 200 and b"Overview" in r.data and b"Nothing new yet" in r.data and b"TeamViewer" in r.data
    st.save_alert(_stored("CVE-2026-1001", tier=CRITICAL, title="Exploited <b>flaw</b>", first_seen=1e10))
    st.save_alert(_stored("K2", baseline=True, title="Baseline thing"))
    st.source_result("kev", "CISA KEV", 1e10, True, items=10)
    st.source_result("nvd", "NVD", 1e10, False, error="NVD (x): The read operation timed out")
    r = c.get("/")
    assert b"Exploited &lt;b&gt;flaw&lt;/b&gt;" in r.data, "titles are escaped"
    assert b"Baseline thing" not in r.data, "baseline items stay out of New and escalated"
    assert b"NVD failed 1 time in a row" in r.data
    d = c.get("/api/status").get_json()
    assert d["ok"] and d["counts"]["critical"] == 1 and [s["name"] for s in d["sources"]] == ["kev", "nvd"]
    assert d["sources"][0]["interval"] == 1800 and b">10<" in c.get("/").data and any(p["name"] == "AnyDesk" for p in d["products"])
    assert [a["key"] for a in d["latest"]] == ["CVE-2026-1001"] and not d["watchlist"]["custom"]


def test_history_page_and_api(dash):
    c, st, _ = dash()
    for i in range(55):
        st.save_alert(_stored(f"K{i:02d}", published=T0 - i * 3600, baseline=i % 2 == 1, tier=CRITICAL if i == 3 else INFO))
    r = c.get("/history")
    assert r.status_code == 200 and b"55 advisories" in r.data and b"page 1 of 2" in r.data and b"Older" in r.data
    d = c.get("/api/alerts?page=1").get_json()
    assert d["ok"] and d["total"] == 55 and len(d["items"]) == 5
    d = c.get("/api/alerts?new=1&tier=3&days=365&q=Advisory").get_json()
    assert d["total"] == 28 and all(not a["baseline"] for a in d["items"])
    d = c.get("/api/alerts?tier=9&days=12&page=-1&product=Nope").get_json()
    assert d["filters"] == {"q": "", "tier": 0, "product": "Nope", "days": 0, "new": False, "page": 0} and d["total"] == 0
    r = c.get("/history?q=<script>")
    assert r.status_code == 200 and b"<script>" not in r.data.split(b"</head>")[1] and b"&lt;script&gt;" in r.data
    assert c.get("/history?tier=1").data.count(b'<details class="alert">') == 1


def test_security_headers_and_no_writes(dash):
    c, _, _ = dash()
    r = c.get("/")
    assert "script-src 'self'" in r.headers["Content-Security-Policy"] and r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Referrer-Policy"] == "no-referrer"
    assert c.post("/").status_code == 405 and c.post("/history").status_code == 405, "read-only"
    assert c.get("/static/app.css").status_code == 200 and c.get("/static/app.js").status_code == 200


def test_basic_auth(dash):
    c, _, _ = dash(DASHBOARD_USER="me", DASHBOARD_PASSWORD="s3cret")
    assert c.get("/").status_code == 401 and "Basic" in c.get("/").headers["WWW-Authenticate"]
    assert c.get("/api/status").status_code == 401 and c.get("/static/app.css").status_code == 401
    bad = base64.b64encode(b"me:wrong").decode()
    good = base64.b64encode(b"me:s3cret").decode()
    assert c.get("/", headers={"Authorization": f"Basic {bad}"}).status_code == 401
    assert c.get("/", headers={"Authorization": "Basic !!!"}).status_code == 401
    assert c.get("/", headers={"Authorization": f"Basic {good}"}).status_code == 200
    assert c.get("/healthz").status_code == 200, "Docker's health check needs no password"


def test_broken_watchlist_shows_on_the_dashboard(dash, tmp_path):
    c, _, cfg = dash()
    (tmp_path / "watchlist.yaml").write_text("products:\n  - name: X\n    winget_id: bad\n", encoding="utf-8")
    d = c.get("/api/status").get_json()
    assert any("watchlist can't be read" in p["text"] for p in d["problems"]) and d["products"] == []
    assert c.get("/").status_code == 200
    assert collector.cycle(cfg, log=lambda m: None) is None and collector.state["watchlist_error"]


def test_healthz_reports_a_stalled_collector(dash, monkeypatch):
    c, _, _ = dash()
    monkeypatch.setitem(collector.state, "running", True)
    monkeypatch.setitem(collector.state, "last_cycle", 1.0)
    assert c.get("/healthz").status_code == 503
    monkeypatch.setitem(collector.state, "last_cycle", __import__("time").time())
    assert c.get("/healthz").get_json()["ok"]
