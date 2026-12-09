"""CISA Known Exploited Vulnerabilities. The whole catalogue goes into the store (any source can look a CVE up);
entries for watched products become items, always CRITICAL."""
from datetime import datetime, timezone

from advisories.http import FetchError, get_ok
from advisories.model import Item
from advisories.sources import Source

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _day(s):
    try:
        return datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


class KevSource(Source):
    name, label, kind, interval = "kev", "CISA KEV", "kev", 1800

    def fetch(self, ctx):
        try:
            vulns = get_ok(URL, headers={"Accept": "application/json"}, what="CISA KEV").json().get("vulnerabilities")
        except ValueError:
            raise FetchError("CISA KEV: not JSON")
        if not vulns:
            raise FetchError("CISA KEV: the catalogue is empty")
        rows, items = [], []
        for v in vulns:
            cve = str(v.get("cveID") or "").upper()
            if not cve.startswith("CVE-"):
                continue
            kev = {"added": v.get("dateAdded"), "due": v.get("dueDate"), "ransomware": v.get("knownRansomwareCampaignUse")}
            rows.append((cve, kev["added"], kev["due"], kev["ransomware"], v.get("vendorProject") or "", v.get("product") or ""))
            prods = ctx.watchlist.match(f"{v.get('vendorProject', '')} {v.get('product', '')}", "kev")
            if not prods:
                continue
            items.append(Item(source=self.name, kind=self.kind, label=self.label, id=cve, cves=[cve],
                              title=v.get("vulnerabilityName") or cve,
                              url=f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve}",
                              product=", ".join(p.name for p in prods), published=_day(kev["added"]),
                              summary=(v.get("shortDescription") or "")[:1000], kev=kev,
                              high_risk=any(p.high_risk for p in prods)))
        ctx.store.kev_replace(rows)
        return items
