"""Command line: `python -m advisories <command>`.

    collect            run one cycle now (the dashboard's collector does this on its own)
    collect --dry-run  run one cycle on a throwaway copy of the database and print what it found
    watchlist          check the watchlist file and list what it watches
"""
import argparse
import os
import shutil
import sys
import tempfile
from datetime import datetime, timezone

from advisories import watchlist as wl
from advisories.config import Config
from advisories.engine import Engine
from advisories.store import Store
from advisories.tiering import NAMES


def _line(ev, a):
    when = datetime.fromtimestamp(a["published"], timezone.utc).strftime("%Y-%m-%d") if a.get("published") else "—"
    bits = [", ".join(a["cves"][:3])] if a["cves"] else []
    if a.get("cvss") is not None:
        bits.append(f"CVSS {a['cvss']}")
    if a.get("epss") is not None:
        bits.append(f"EPSS {a['epss']:.2f}")
    if a.get("kev_added"):
        bits.append("KEV")
    return f"{NAMES[a['tier']]:<8} {ev:<9} {when}  {a['product'] or '—'}: {a['title'][:90]}" + (f"  [{' · '.join(bits)}]" if bits else "")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m advisories", description="Vendor advisories, CVEs and exploit news for a watchlist.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect", help="run one collector cycle now")
    c.add_argument("--dry-run", action="store_true", help="work on a throwaway copy of the database and print what was found")
    c.add_argument("--all-new", action="store_true", help="treat everything as new, not baseline (with --dry-run: see how each item is tiered)")
    c.add_argument("--backfill-days", type=int, help="first run: count KEV entries added in the last N days as new (default 7)")
    c.add_argument("--only", help="comma-separated sources (kev, nvd, teamviewer, winget, news:<feed name>)")
    c.add_argument("--all-items", action="store_true", help="with --dry-run, list everything the cycle found, not only new and escalated")
    sub.add_parser("watchlist", help="check the watchlist and list what it watches")
    args = ap.parse_args(argv)
    cfg = Config()
    err = lambda m: print(m, file=sys.stderr)

    try:
        watch, path = wl.load(cfg.watchlist_file)
    except (OSError, wl.WatchlistError) as e:
        err(f"watchlist {cfg.watchlist_file}: {e}")
        return 2
    if args.cmd == "watchlist":
        print(f"{path}: {len(watch.products)} products, {len(watch.feeds)} feeds, {len(watch.exploit_keywords)} exploit keywords")
        for p in watch.products:
            print(f"  {p.name}{' (high risk)' if p.high_risk else ''}: aliases {', '.join(p.aliases) or '—'}"
                  f"; NVD {', '.join(p.nvd_keywords) or '—'}; winget {', '.join(p.winget_ids) or '—'}")
        return 0

    if args.backfill_days is not None:
        cfg.backfill_days = args.backfill_days
    db, tmp = cfg.db, None
    if args.dry_run:
        tmp = tempfile.mkdtemp(prefix="advisories-dry-")
        if os.path.exists(db):
            shutil.copy(db, os.path.join(tmp, "advisories.db"))
        db = os.path.join(tmp, "advisories.db")
    try:
        engine = Engine(Store(db), watch, cfg.settings(), all_new=args.all_new, log=err)
        if args.only:
            names = {n.strip() for n in args.only.split(",")}
            engine.sources = [s for s in engine.sources if s.name in names]
        err(f"watchlist: {path} · {len(watch.products)} products · {len(engine.sources)} sources")
        out = engine.run_cycle(force=True, prune=not args.dry_run)
        if args.dry_run:
            shown = [(ev, a) for ev, a in out["events"] if args.all_items or ev in ("new", "escalated")]
            for ev, a in sorted(shown, key=lambda x: (x[1]["tier"], -(x[1].get("published") or 0))):
                print(_line(ev, a))
            rest = len(out["events"]) - len(shown)
            err(f"{len(shown)} shown" + (f", {rest} baseline or already known not shown (--all-items lists them)" if rest else ""))
        return 0
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
