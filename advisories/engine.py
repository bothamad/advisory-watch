"""One collector cycle: run the due sources, group what they found by CVE, enrich with EPSS and CISA KEV, tier, and save.

First run of a source: what it finds is saved as *baseline* (it was already out there), except KEV entries for
watched products added in the last `backfill_days`. Everything found after that is *new*. An alert that later
qualifies for a higher tier is marked escalated, with the tier it came from.
"""
import time
from dataclasses import dataclass
from datetime import timezone

from advisories import enrich, sources as sources_mod
from advisories.model import SOURCE_RANK
from advisories.sources import Ctx
from advisories.tiering import CRITICAL, HIGH, INFO, decide

KEEP_ALERTS = 365 * 86400


@dataclass
class Settings:
    tz: object = timezone.utc
    epss_promote: float = 0.5
    backfill_days: int = 7
    nvd_api_key: str = ""
    github_token: str = ""
    keep_days: int = 365


def _new_alert(key, item, now):
    return {"key": key, "product": item.product, "title": item.title, "url": item.url, "rank": SOURCE_RANK[item.kind],
            "cves": [], "cvss": None, "severity": None, "epss": None, "kev_added": None, "kev_due": None, "kev_ransomware": None,
            "exploited": False, "version": None, "high_risk": False, "summary": "", "published": item.published, "sources": [],
            "tier": None, "reason": None, "baseline": False, "first_seen": now, "updated": now, "escalated": None, "prev_tier": None}


def merge(a, item, now):
    """Fold one source's item into an alert: the best-ranked source gives the title and link; scores keep the highest."""
    rank = SOURCE_RANK[item.kind]
    if rank < a["rank"] or not a.get("url"):
        a.update(rank=rank, title=item.title, url=item.url or a.get("url"))
        if item.summary:
            a["summary"] = item.summary
    elif not a.get("summary") and item.summary:
        a["summary"] = item.summary
    a["cves"] = a["cves"] + [c for c in item.cves if c not in a["cves"]]
    if item.product and not a.get("product"):
        a["product"] = item.product
    if item.cvss is not None and (a["cvss"] is None or item.cvss > a["cvss"]):
        a["cvss"] = item.cvss
        if item.severity:
            a["severity"] = item.severity
    elif item.severity and not a.get("severity"):
        a["severity"] = item.severity
    if item.kev and item.kev.get("added") and not a.get("kev_added"):
        a.update(kev_added=item.kev["added"], kev_due=item.kev.get("due"), kev_ransomware=item.kev.get("ransomware"))
    a["exploited"] = a["exploited"] or item.exploited
    a["high_risk"] = a["high_risk"] or item.high_risk
    if item.version:
        a["version"] = list(item.version)
    if item.published and (not a.get("published") or item.published < a["published"]):
        a["published"] = item.published
    src = [item.label or item.source, item.url]
    if src not in a["sources"]:
        a["sources"] = a["sources"] + [src]
    a["updated"] = now
    return a



class Engine:
    def __init__(self, store, watchlist, settings, sources=None, all_new=False, log=print):
        self.store, self.watchlist, self.settings = store, watchlist, settings
        self.sources = sources if sources is not None else sources_mod.build(watchlist)
        self.all_new, self.log = all_new, log

    def run_cycle(self, now=None, force=False, prune=True):
        """→ {"ran": [...], "events": [(event, alert)], "new": {tier: n}}; event is "new", "escalated", "baseline"
        (first seen, already out there) or "seen" (known, unchanged tier)."""
        now = now or time.time()
        ran, found = [], []
        ctx = Ctx(watchlist=self.watchlist, store=self.store, now=now, backfill_days=self.settings.backfill_days,
                  nvd_api_key=self.settings.nvd_api_key, github_token=self.settings.github_token, log=self.log)
        for src in self.sources:
            st = self.store.source(src.name)
            if not force and st["last_run"] and now - st["last_run"] < src.interval:
                continue
            try:
                items = src.fetch(ctx)
            except Exception as e:  # one broken source must not stop the others
                err = str(e)[:300] or type(e).__name__
                row = self.store.source_result(src.name, src.label, now, False, error=err)
                ran.append(f"{src.name} failed ({row['fails']}x)")
                self.log(f"[collector] {src.label}: {err}")
                continue
            self.store.source_result(src.name, src.label, now, True, items=len(items))
            ran.append(f"{src.name} {len(items)}")
            primed = bool(st["primed"]) or self.all_new
            cutoff = now - self.settings.backfill_days * 86400
            for it in items:
                fresh = primed or (it.kind == "kev" and (it.published or 0) >= cutoff)
                found.append((it, fresh))
        events = self._process(found, now)
        if prune:
            self.store.prune(now - self.settings.keep_days * 86400)
        new = {CRITICAL: 0, HIGH: 0, INFO: 0}
        for ev, a in events:
            if ev in ("new", "escalated"):
                new[a["tier"]] += 1
        self.log(f"[collector] cycle: {', '.join(ran) or 'nothing due'} · new or escalated "
                 f"{new[CRITICAL]}/{new[HIGH]}/{new[INFO]} (critical/high/info)")
        return {"ran": ran, "events": events, "new": new}

    def _process(self, found, now):
        touched, fresh_keys = {}, set()
        for it, fresh in found:
            key = None
            for c in it.cves:
                key = next((k for k, a in touched.items() if c in a["cves"]), None) or self.store.key_for_cve(c)
                if key:
                    break
            key = key or (it.cves[0] if it.cves else f"{it.source}:{it.id}")
            a = touched.get(key) or self.store.alert(key) or _new_alert(key, it, now)
            touched[key] = merge(a, it, now)
            if fresh:
                fresh_keys.add(key)
        for key in self.store.kev_escalations():  # a CVE seen earlier that CISA has now listed
            if key not in touched:
                touched[key] = self.store.alert(key)
        scores = enrich.epss(self.store, [c for a in touched.values() for c in a["cves"]], now, log=self.log) if touched else {}
        events = []
        for key, a in touched.items():
            k = enrich.kev(self.store, a["cves"])
            if k and not a.get("kev_added"):
                a.update(kev_added=k["added"], kev_due=k["due"], kev_ransomware=k["ransomware"])
            known = [scores[c] for c in a["cves"] if c in scores]
            if known:
                a["epss"] = max(known)
            d = decide(a, self.settings.epss_promote)
            if a["tier"] is None:                      # first time we see it
                a["tier"], a["reason"] = d.tier, d.why
                a["baseline"] = key not in fresh_keys
                events.append(("baseline" if a["baseline"] else "new", a))
            elif d.tier < a["tier"]:                    # escalated
                a["prev_tier"], a["tier"], a["reason"], a["escalated"] = a["tier"], d.tier, d.why, now
                events.append(("escalated", a))
            else:
                events.append(("seen", a))
            self.store.save_alert(a)
        return events
