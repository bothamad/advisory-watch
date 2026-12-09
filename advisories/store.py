"""SQLite state: alerts and their tiers, the CVE → alert map, the CISA KEV table, cached EPSS scores,
last-known versions, and per-source health and cursors.

One connection per call, WAL mode: the collector writes while the dashboard reads.
"""
import json
import os
import sqlite3
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
  key TEXT PRIMARY KEY, product TEXT, title TEXT, url TEXT, rank INTEGER, cves TEXT, cvss REAL, severity TEXT,
  epss REAL, kev_added TEXT, kev_due TEXT, kev_ransomware TEXT, exploited INTEGER, version TEXT, high_risk INTEGER,
  summary TEXT, published REAL, sources TEXT, tier INTEGER, reason TEXT, baseline INTEGER DEFAULT 0,
  first_seen REAL, updated REAL, escalated REAL, prev_tier INTEGER);
CREATE INDEX IF NOT EXISTS alerts_updated ON alerts(updated);
CREATE INDEX IF NOT EXISTS alerts_first_seen ON alerts(first_seen);
CREATE TABLE IF NOT EXISTS cve_map (cve TEXT PRIMARY KEY, key TEXT);
CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY, added TEXT, due TEXT, ransomware TEXT, vendor TEXT, product TEXT);
CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, score REAL, percentile REAL, fetched REAL);
CREATE TABLE IF NOT EXISTS versions (id TEXT PRIMARY KEY, version TEXT, seen REAL);
CREATE TABLE IF NOT EXISTS sources (name TEXT PRIMARY KEY, label TEXT, last_run REAL, last_ok REAL, fails INTEGER DEFAULT 0,
  warned INTEGER DEFAULT 0, primed INTEGER DEFAULT 0, cursor REAL, items INTEGER, error TEXT);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
"""

_JSON = ("cves", "sources", "version")
COLUMNS = ("key", "product", "title", "url", "rank", "cves", "cvss", "severity", "epss", "kev_added", "kev_due", "kev_ransomware",
           "exploited", "version", "high_risk", "summary", "published", "sources", "tier", "reason", "baseline",
           "first_seen", "updated", "escalated", "prev_tier")


def _row_alert(row):
    a = dict(row)
    for k in _JSON:
        a[k] = json.loads(a[k]) if a.get(k) else ([] if k != "version" else None)
    a["exploited"], a["high_risk"], a["baseline"] = (bool(a[k]) for k in ("exploited", "high_risk", "baseline"))
    return a


class Store:
    def __init__(self, path):
        self.path = path
        d = os.path.dirname(os.path.abspath(path))
        os.makedirs(d, exist_ok=True)
        with self._c() as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript(SCHEMA)

    @contextmanager
    def _c(self):
        c = sqlite3.connect(self.path, timeout=15)
        c.row_factory = sqlite3.Row
        try:
            with c:
                yield c
        finally:
            c.close()

    # ── meta ──
    def meta_get(self, k, default=None):
        with self._c() as c:
            r = c.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return r[0] if r else default

    def meta_set(self, k, v):
        with self._c() as c:
            c.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (k, None if v is None else str(v)))

    # ── KEV and EPSS ──
    def kev_replace(self, rows):
        with self._c() as c:
            c.execute("DELETE FROM kev")
            c.executemany("INSERT OR REPLACE INTO kev VALUES (?, ?, ?, ?, ?, ?)", rows)

    def kev_get(self, cves):
        if not cves:
            return {}
        with self._c() as c:
            rows = c.execute(f"SELECT * FROM kev WHERE cve IN ({','.join('?' * len(cves))})", list(cves)).fetchall()
        return {r["cve"]: {"added": r["added"], "due": r["due"], "ransomware": r["ransomware"]} for r in rows}

    def kev_count(self):
        with self._c() as c:
            return c.execute("SELECT COUNT(*) FROM kev").fetchone()[0]

    def epss_get(self, cves, newer_than):
        if not cves:
            return {}
        with self._c() as c:
            rows = c.execute(f"SELECT cve, score FROM epss WHERE fetched >= ? AND cve IN ({','.join('?' * len(cves))})",
                             [newer_than, *cves]).fetchall()
        return {r["cve"]: r["score"] for r in rows}

    def epss_put(self, scores, now):
        with self._c() as c:
            c.executemany("INSERT OR REPLACE INTO epss VALUES (?, ?, ?, ?)", [(k, s, p, now) for k, (s, p) in scores.items()])

    # ── versions and cursors ──
    def version(self, wid):
        with self._c() as c:
            r = c.execute("SELECT version FROM versions WHERE id=?", (wid,)).fetchone()
        return r[0] if r else None

    def set_version(self, wid, v, now):
        with self._c() as c:
            c.execute("INSERT OR REPLACE INTO versions VALUES (?, ?, ?)", (wid, v, now))

    def versions(self):
        with self._c() as c:
            return {r["id"]: {"version": r["version"], "seen": r["seen"]} for r in c.execute("SELECT * FROM versions")}

    def cursor(self, name):
        with self._c() as c:
            r = c.execute("SELECT cursor FROM sources WHERE name=?", (name,)).fetchone()
        return r[0] if r else None

    def set_cursor(self, name, ts):
        with self._c() as c:
            c.execute("INSERT INTO sources (name, cursor) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET cursor=excluded.cursor", (name, ts))

    # ── source health ──
    def source(self, name):
        with self._c() as c:
            r = c.execute("SELECT * FROM sources WHERE name=?", (name,)).fetchone()
        return dict(r) if r else {"name": name, "last_run": None, "last_ok": None, "fails": 0, "warned": 0, "primed": 0,
                                  "cursor": None, "items": None, "error": None}

    def sources(self):
        with self._c() as c:
            return [dict(r) for r in c.execute("SELECT * FROM sources ORDER BY name")]

    def source_result(self, name, label, now, ok, items=None, error=None):
        """Record one run. → the source's row after it (fails counts consecutive failures)."""
        with self._c() as c:
            c.execute("INSERT INTO sources (name) VALUES (?) ON CONFLICT(name) DO NOTHING", (name,))
            if ok:
                c.execute("UPDATE sources SET label=?, last_run=?, last_ok=?, fails=0, warned=0, primed=1, items=?, error=NULL WHERE name=?",
                          (label, now, now, items, name))
            else:
                c.execute("UPDATE sources SET label=?, last_run=?, fails=fails+1, error=? WHERE name=?", (label, now, error, name))
        return self.source(name)

    def run_all_now(self):
        """Every source is due on the next cycle."""
        with self._c() as c:
            c.execute("UPDATE sources SET last_run=NULL")

    # ── alerts ──
    def alert(self, key):
        with self._c() as c:
            r = c.execute("SELECT * FROM alerts WHERE key=?", (key,)).fetchone()
        return _row_alert(r) if r else None

    def save_alert(self, a):
        vals = [json.dumps(a.get(k)) if k in _JSON and a.get(k) is not None else
                (int(a[k]) if isinstance(a.get(k), bool) else a.get(k)) for k in COLUMNS]
        with self._c() as c:
            c.execute(f"INSERT OR REPLACE INTO alerts ({','.join(COLUMNS)}) VALUES ({','.join('?' * len(COLUMNS))})", vals)
            for cve in a.get("cves") or []:
                c.execute("INSERT OR IGNORE INTO cve_map VALUES (?, ?)", (cve, a["key"]))

    def key_for_cve(self, cve):
        with self._c() as c:
            r = c.execute("SELECT key FROM cve_map WHERE cve=?", (cve,)).fetchone()
        return r[0] if r else None

    def kev_escalations(self):
        """Keys of alerts below CRITICAL that have a CVE now in the KEV table."""
        with self._c() as c:
            return [r[0] for r in c.execute("SELECT DISTINCT m.key FROM cve_map m JOIN kev k ON k.cve = m.cve "
                                            "JOIN alerts a ON a.key = m.key WHERE a.tier > 1")]

    def history(self, q="", tier=None, product="", since=None, new_only=False, limit=50, offset=0, order="published"):
        """Alerts matching the filters, newest first, with how many match in all and every product seen.
        `order` is "published" (the advisory's date) or "seen" (when this app first saw it, then the latest escalation)."""
        where, args = [], []
        if q:
            like = "%" + q.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"
            where.append("(" + " OR ".join(f"{col} LIKE ? ESCAPE '!'" for col in ("title", "summary", "cves", "product")) + ")")
            args += [like] * 4
        if tier:
            where.append("tier=?")
            args.append(int(tier))
        if product:
            where.append("product=?")
            args.append(product)
        if since:
            where.append("COALESCE(published, first_seen) >= ?" if order == "published" else "MAX(first_seen, COALESCE(escalated, 0)) >= ?")
            args.append(since)
        if new_only:
            where.append("(baseline=0 OR escalated IS NOT NULL)")
        w = (" WHERE " + " AND ".join(where)) if where else ""
        by = "COALESCE(published, first_seen)" if order == "published" else "MAX(first_seen, COALESCE(escalated, 0))"
        with self._c() as c:
            total = c.execute("SELECT COUNT(*) FROM alerts" + w, args).fetchone()[0]
            rows = c.execute(f"SELECT * FROM alerts{w} ORDER BY {by} DESC, COALESCE(published, first_seen) DESC, key LIMIT ? OFFSET ?",
                             args + [int(limit), int(offset)])
            items = [_row_alert(r) for r in rows]
            products = [r[0] for r in c.execute("SELECT DISTINCT product FROM alerts WHERE product IS NOT NULL ORDER BY product")]
        return {"total": total, "items": items, "products": products}

    def counts(self, since):
        """New alerts (not baseline) or escalations since `since`, per tier; and the total kept."""
        with self._c() as c:
            tiers = {r[0]: r[1] for r in c.execute(
                "SELECT tier, COUNT(*) FROM alerts WHERE (baseline=0 AND first_seen >= ?) OR escalated >= ? GROUP BY tier", (since, since))}
            total = c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        return {"tiers": tiers, "total": total}

    def prune(self, before):
        with self._c() as c:
            c.execute("DELETE FROM alerts WHERE updated < ?", (before,))
            c.execute("DELETE FROM cve_map WHERE key NOT IN (SELECT key FROM alerts)")
            c.execute("DELETE FROM epss WHERE fetched < ?", (before,))
