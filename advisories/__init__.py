"""Advisory Watch: vendor security advisories, CVEs and exploit news for a watchlist of products, in one dashboard.

    sources/    one module per source; each has fetch(ctx) -> list[Item]
    watchlist   the products to watch (watchlist.yaml, or your own file)
    enrich      EPSS scores and the CISA KEV catalogue for any CVE
    tiering     1 critical / 2 high / 3 info, and why
    store       SQLite: alerts and their tiers, versions, source health
    engine      one cycle: run the due sources, group by CVE, enrich, tier, save
    collector   the background loop (one at a time, by a file lock)
    web         the dashboard and its JSON API (Flask)
    config      settings, all from environment variables
"""
__version__ = "1.0.0"
