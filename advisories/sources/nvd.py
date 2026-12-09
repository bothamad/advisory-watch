"""NVD CVE API 2.0: CVEs changed since the last run that match a product's nvd_keywords.

Without an API key NVD allows 5 requests in 30 s, so requests are 6 s apart (0.7 s with a key).
A CVE published more than MAX_AGE_DAYS ago is skipped even when NVD changed it: old CVEs are re-analysed
all the time, and the ones that matter come back through CISA KEV.
"""
import urllib.parse
from datetime import datetime, timezone

from advisories import http
from advisories.http import FetchError
from advisories.model import Item
from advisories.sources import Source

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_AGE_DAYS = 30
MAX_RANGE_DAYS = 119      # NVD refuses ranges over 120 days
OVERLAP = 600             # re-read the last 10 minutes: NVD's lastModified can land late
PAGE = 2000


def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def _ts(s):
    try:
        d = datetime.fromisoformat(s)
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
    except (TypeError, ValueError):
        return None


def cvss(metrics):
    """(score, severity) from NVD metrics: v4.0, else v3.1, else v3.0; the NVD's own (Primary) score first."""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        ms = (metrics or {}).get(key) or []
        if ms:
            m = next((x for x in ms if x.get("type") == "Primary"), ms[0])
            d = m.get("cvssData") or {}
            if d.get("baseScore") is not None:
                return float(d["baseScore"]), d.get("baseSeverity") or m.get("baseSeverity")
    return None, None


def _description(cve):
    return next((d.get("value", "") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")


class NvdSource(Source):
    name, label, kind, interval = "nvd", "NVD", "nvd", 7200

    def fetch(self, ctx):
        end = ctx.now
        start = ctx.store.cursor(self.name) or end - max(1, ctx.backfill_days) * 86400
        start = max(start - OVERLAP, end - MAX_RANGE_DAYS * 86400)
        headers = {"Accept": "application/json"}
        if ctx.nvd_api_key:
            headers["apiKey"] = ctx.nvd_api_key
        gap = 0.7 if ctx.nvd_api_key else 6.0
        found, first = {}, True
        for p in ctx.watchlist.products:
            if "nvd" not in p.sources:
                continue
            for kw in p.nvd_keywords:
                idx = 0
                while True:
                    if not first:
                        http.sleep(gap)
                    first = False
                    q = urllib.parse.urlencode({"keywordSearch": kw, "lastModStartDate": _iso(start), "lastModEndDate": _iso(end),
                                                "resultsPerPage": PAGE, "startIndex": idx})
                    r = http.fetch(f"{API}?{q}", headers=headers, timeout=60)
                    if r.status == 0 or r.status >= 500:   # NVD is slow now and then: one more try
                        http.sleep(gap)
                        r = http.fetch(f"{API}?{q}", headers=headers, timeout=60)
                    if not r.ok:
                        why = r.error or f"HTTP {r.status}" + (" (rate limited; an API key raises the limit)" if r.status in (403, 429) else "")
                        raise FetchError(f"NVD ({kw}): {why}")
                    try:
                        doc = r.json()
                    except ValueError:
                        raise FetchError(f"NVD ({kw}): not JSON")
                    vulns = doc.get("vulnerabilities") or []
                    for v in vulns:
                        cve = v.get("cve") or {}
                        cid = str(cve.get("id") or "").upper()
                        if not cid or cid in found or cve.get("vulnStatus") == "Rejected":
                            continue
                        pub = _ts(cve.get("published"))
                        if pub is None or pub < ctx.now - MAX_AGE_DAYS * 86400:
                            continue
                        score, sev = cvss(cve.get("metrics"))
                        desc = _description(cve)
                        kev = {"added": cve.get("cisaExploitAdd"), "due": cve.get("cisaActionDue"), "ransomware": None} \
                            if cve.get("cisaExploitAdd") else None
                        found[cid] = Item(source=self.name, kind=self.kind, label=self.label, id=cid, cves=[cid],
                                          title=desc.split(". ")[0][:180] or cid, url=f"https://nvd.nist.gov/vuln/detail/{cid}",
                                          product=p.name, published=pub, cvss=score, severity=sev, summary=desc[:1000], kev=kev,
                                          high_risk=p.high_risk)
                    idx += len(vulns)
                    if not vulns or idx >= int(doc.get("totalResults") or 0):
                        break
        ctx.store.set_cursor(self.name, end)
        return list(found.values())
