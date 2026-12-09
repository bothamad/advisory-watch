"""The background collector: every CHECK_EVERY seconds, run whichever sources are due.

Only one collector runs per data directory (an exclusive file lock), so several web workers or a second
container on the same volume don't double up. The watchlist is re-read every cycle: edit the file and the
next cycle uses it.
"""
import fcntl
import os
import threading
import time

from advisories import watchlist as wl
from advisories.engine import Engine
from advisories.store import Store

state = {"running": False, "last_cycle": None, "last_error": None, "watchlist_error": None}


def cycle(cfg, store=None, force=False, log=print):
    store = store or Store(cfg.db)
    try:
        watch, _ = wl.load(cfg.watchlist_file)
    except (OSError, wl.WatchlistError) as e:
        state["watchlist_error"] = str(e)[:300]
        log(f"[collector] watchlist {cfg.watchlist_file}: {e} (nothing is checked until it's fixed)")
        return None
    state["watchlist_error"] = None
    return Engine(store, watch, cfg.settings(), log=log).run_cycle(force=force)


def loop(cfg, log=print):
    os.makedirs(cfg.data_dir, exist_ok=True)
    lock = open(os.path.join(cfg.data_dir, "collector.lock"), "w")
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except OSError:
            time.sleep(300)   # another collector has it
    state["running"] = True
    store = Store(cfg.db)
    log(f"[collector] started: watchlist {cfg.watchlist_file if os.path.exists(cfg.watchlist_file) else 'built-in defaults'}, "
        f"data in {cfg.data_dir}")
    while True:
        try:
            cycle(cfg, store, log=log)
            state["last_error"] = None
        except Exception as e:   # never let one bad cycle stop the loop
            state["last_error"] = f"{type(e).__name__}: {str(e)[:200]}"
            log(f"[collector] cycle failed: {state['last_error']}")
        state["last_cycle"] = time.time()
        time.sleep(cfg.tick)


def start(cfg, log=print):
    t = threading.Thread(target=loop, args=(cfg, log), name="collector", daemon=True)
    t.start()
    return t
