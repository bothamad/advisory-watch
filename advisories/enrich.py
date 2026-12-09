"""Enrichment for any CVE: the CISA KEV entry (from the store, refreshed by the KEV source) and the EPSS score
(api.first.org, cached for a day). A failed EPSS lookup leaves the score empty; it never blocks an alert."""
import urllib.parse

from advisories import http

EPSS_API = "https://api.first.org/data/v1/epss"
EPSS_MAX_AGE = 86400
BATCH = 50


def epss(store, cves, now, log=print):
    """→ {cve: score} for the CVEs EPSS knows."""
    cves = sorted(set(cves))
    have = store.epss_get(cves, now - EPSS_MAX_AGE)
    missing = [c for c in cves if c not in have]
    for i in range(0, len(missing), BATCH):
        chunk = missing[i:i + BATCH]
        r = http.fetch(f"{EPSS_API}?" + urllib.parse.urlencode({"cve": ",".join(chunk)}), headers={"Accept": "application/json"}, timeout=20)
        try:
            rows = r.json().get("data") or [] if r.ok else None
        except ValueError:
            rows = None
        if rows is None:
            log(f"[advisories] EPSS lookup failed: {r.error or f'HTTP {r.status}'}")
            break
        got = {}
        for d in rows:
            try:
                got[str(d["cve"]).upper()] = (float(d["epss"]), float(d.get("percentile") or 0))
            except (KeyError, TypeError, ValueError):
                continue
        # remember "no score yet" too (as None), so a fresh CVE isn't asked about every cycle
        store.epss_put({c: got.get(c, (None, None)) for c in chunk}, now)
        have.update({c: s for c, (s, _) in got.items()})
    return {c: s for c, s in have.items() if s is not None}


def kev(store, cves):
    """The earliest KEV entry among the CVEs, or None."""
    hits = store.kev_get(sorted(set(cves)))
    if not hits:
        return None
    return min(hits.values(), key=lambda k: k.get("added") or "9999")
