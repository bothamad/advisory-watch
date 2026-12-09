"""Settings, all from environment variables (see .env.example). Nothing here is ever written back."""
import os

from advisories.engine import Settings


def _num(env, name, default, cast=int, lo=None, hi=None):
    raw = (env.get(name) or "").strip()
    try:
        v = cast(raw) if raw else default
    except ValueError:
        raise SystemExit(f"{name}: not a number: {raw!r}")
    if (lo is not None and v < lo) or (hi is not None and v > hi):
        raise SystemExit(f"{name}: must be between {lo} and {hi}")
    return v


class Config:
    def __init__(self, env=None):
        e = os.environ if env is None else env
        get = lambda k, d="": (e.get(k) or d).strip()
        self.data_dir = get("DATA_DIR", "/data")
        self.watchlist_file = get("WATCHLIST_FILE", "/config/watchlist.yaml")
        self.db = os.path.join(self.data_dir, "advisories.db")
        self.nvd_api_key = get("NVD_API_KEY")
        self.github_token = get("GITHUB_TOKEN")
        self.user = get("DASHBOARD_USER")
        self.password = get("DASHBOARD_PASSWORD")
        self.collector = get("COLLECTOR", "on").lower() not in ("off", "0", "false", "no")
        self.title = get("DASHBOARD_TITLE", "Advisory Watch")[:60]
        self.epss_promote = _num(e, "EPSS_PROMOTE", 0.5, float, 0.0, 1.0)
        self.backfill_days = _num(e, "BACKFILL_DAYS", 7, int, 0, 119)
        self.keep_days = _num(e, "KEEP_DAYS", 365, int, 7, 3650)
        self.tick = _num(e, "CHECK_EVERY", 60, int, 10, 3600)

    @property
    def auth(self):
        return bool(self.user and self.password)

    def settings(self):
        return Settings(epss_promote=self.epss_promote, backfill_days=self.backfill_days, nvd_api_key=self.nvd_api_key,
                        github_token=self.github_token, keep_days=self.keep_days)
