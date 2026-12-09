"""The dashboard (read-only) and its JSON API.

    /              overview: what's new, sources, watchlist
    /history       every advisory kept, with search and filters
    /api/status    the overview as JSON
    /api/alerts    the history as JSON (same filters as /history)
    /healthz       liveness for Docker (no data)

Set DASHBOARD_USER and DASHBOARD_PASSWORD to require HTTP basic auth on everything but /healthz.
"""
import base64
import hmac
import time
from datetime import datetime, timezone

from flask import Flask, Response, jsonify, render_template, request

from advisories import collector, watchlist as wl
from advisories import __version__
from advisories.config import Config
from advisories.store import Store
from advisories.tiering import CRITICAL, HIGH, INFO, NAMES

PAGE = 50
DAYS = (7, 30, 90, 365)
FAILS_BAD = 5
INTERVALS = {}   # source name → seconds, filled from the built sources


def filters(args):
    """The history filters from a query string, checked: anything unexpected falls back to its default."""
    def num(name, allowed=None):
        try:
            v = int(args.get(name) or 0)
        except ValueError:
            return 0
        return v if (allowed is None and v >= 0) or (allowed and v in allowed) else 0
    return {"q": (args.get("q") or "").strip()[:100], "tier": num("tier", (CRITICAL, HIGH, INFO)),
            "product": (args.get("product") or "").strip()[:100], "days": num("days", DAYS),
            "new": args.get("new") == "1", "page": num("page")}


def history(store, f, now=None):
    now = now or time.time()
    h = store.history(q=f["q"], tier=f["tier"] or None, product=f["product"], since=now - f["days"] * 86400 if f["days"] else None,
                      new_only=f["new"], limit=PAGE, offset=f["page"] * PAGE)
    pages = max(1, (h["total"] + PAGE - 1) // PAGE)
    return {**h, "filters": f, "page_size": PAGE, "pages": pages, "days_options": list(DAYS)}


def status(cfg, store, now=None):
    now = now or time.time()
    problems = []
    try:
        watch, path = wl.load(cfg.watchlist_file)
    except (OSError, wl.WatchlistError) as e:
        watch, path = None, cfg.watchlist_file
        problems.append({"level": "error", "text": f"The watchlist can't be read ({str(e)[:200]}), so nothing is checked until it's fixed."})
    if not INTERVALS and watch:
        from advisories import sources as sources_mod
        INTERVALS.update({s.name: s.interval for s in sources_mod.build(watch)})
    sources = [{"name": s["name"], "label": s["label"] or s["name"], "interval": INTERVALS.get(s["name"]), "last_run": s["last_run"],
                "last_ok": s["last_ok"], "fails": s["fails"] or 0, "items": s["items"], "error": s["error"]}
               for s in store.sources() if s["label"] or s["last_run"]]
    for s in sources:
        if s["fails"]:
            problems.append({"level": "error" if s["fails"] >= FAILS_BAD else "warning",
                             "text": f"{s['label']} failed {s['fails']} time{'s' if s['fails'] > 1 else ''} in a row: {s['error']}"})
    if cfg.collector and not collector.state["running"] and collector.state.get("started"):
        problems.append({"level": "warning", "text": "Another collector holds the lock on the data folder, so this one is waiting."})
    if collector.state["last_error"]:
        problems.append({"level": "error", "text": f"The last collector cycle failed: {collector.state['last_error']}"})
    versions = store.versions()
    products = [{"name": p.name, "high_risk": p.high_risk, "aliases": p.aliases, "nvd": p.nvd_keywords, "sources": list(p.sources),
                 "winget": [{"id": w, "version": (versions.get(w) or {}).get("version")} for w in p.winget_ids]}
                for p in (watch.products if watch else [])]
    counts = store.counts(now - 7 * 86400)
    last = max([s["last_run"] or 0 for s in sources] or [0]) or None
    return {"title": cfg.title, "version": __version__, "now": now, "last_check": last, "collector": cfg.collector,
            "counts": {NAMES[t].lower(): counts["tiers"].get(t, 0) for t in (CRITICAL, HIGH, INFO)}, "total": counts["total"],
            "kev_size": store.kev_count(), "problems": problems, "sources": sources, "products": products,
            "watchlist": {"path": path, "custom": path != wl.DEFAULT_FILE,
                          "keywords": watch.exploit_keywords if watch else [],
                          "feeds": [{"name": f["name"], "enabled": f["enabled"]} for f in watch.feeds] if watch else []},
            "latest": store.history(new_only=True, order="seen", limit=25)["items"]}


def create_app(cfg=None, start_collector=None):
    cfg = cfg or Config()
    app = Flask(__name__)
    app.config["ADVISORIES"] = cfg
    store = Store(cfg.db)

    @app.template_filter("tiername")
    def tiername(t):
        return NAMES.get(t, "INFO")

    @app.template_filter("utc")
    def utc(ts, fmt="%Y-%m-%d %H:%M UTC"):
        return datetime.fromtimestamp(ts, timezone.utc).strftime(fmt) if ts else "—"

    @app.before_request
    def _auth():
        if not cfg.auth or request.path == "/healthz":
            return None
        h = request.headers.get("Authorization", "")
        if h.startswith("Basic "):
            try:
                user, _, pw = base64.b64decode(h[6:]).decode("utf-8").partition(":")
            except (ValueError, UnicodeDecodeError):
                user, pw = "", ""
            if hmac.compare_digest(user.encode(), cfg.user.encode()) & hmac.compare_digest(pw.encode(), cfg.password.encode()):
                return None
        return Response("Sign in required.\n", 401, {"WWW-Authenticate": 'Basic realm="Advisory Watch", charset="UTF-8"'})

    @app.after_request
    def _headers(r):
        r.headers["Content-Security-Policy"] = ("default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; "
                                                "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Referrer-Policy"] = "no-referrer"
        r.headers["X-Frame-Options"] = "DENY"
        if request.path.startswith("/api/") or request.path == "/healthz":
            r.headers["Cache-Control"] = "no-store"
        return r

    @app.get("/")
    def overview():
        return render_template("overview.html", st=status(cfg, store), page="overview")

    @app.get("/history")
    def history_page():
        return render_template("history.html", h=history(store, filters(request.args)), st={"title": cfg.title, "version": __version__},
                               page="history")

    @app.get("/api/status")
    def api_status():
        return jsonify({"ok": True, **status(cfg, store)})

    @app.get("/api/alerts")
    def api_alerts():
        return jsonify({"ok": True, **history(store, filters(request.args))})

    @app.get("/healthz")
    def healthz():
        last = collector.state["last_cycle"]
        stale = cfg.collector and collector.state["running"] and last and time.time() - last > max(600, cfg.tick * 5)
        return jsonify({"ok": not stale, "collector": collector.state["running"], "last_cycle": last}), 503 if stale else 200

    if start_collector if start_collector is not None else cfg.collector:
        collector.state["started"] = True
        collector.start(cfg)
    if not cfg.auth:
        print("[web] no DASHBOARD_USER / DASHBOARD_PASSWORD: the dashboard is open to anyone who can reach it", flush=True)
    return app
