"""The watchlist: which products to watch, how to recognise them, and the exploit keywords.

The shipped defaults are advisories/watchlist.yaml. Your own file (WATCHLIST_FILE, /config/watchlist.yaml in
Docker) replaces them completely when it exists.
"""
import os
import re
from dataclasses import dataclass, field

import yaml

DEFAULT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "watchlist.yaml")
SOURCES = ("kev", "nvd", "vendor", "news", "winget")
_WINGET_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._-]*\.[A-Za-z0-9+._-]+")


@dataclass
class Product:
    name: str
    aliases: list
    nvd_keywords: list = field(default_factory=list)
    winget_ids: list = field(default_factory=list)
    high_risk: bool = False
    sources: tuple = SOURCES          # which sources may match it ("Microsoft Windows" is KEV only)
    _res: list = field(default_factory=list, repr=False)

    def __post_init__(self):
        # whole-word match that also works for names like "notepad++" and "7-zip"
        self._res = [re.compile(r"(?<![a-z0-9])" + re.escape(a.lower()) + r"(?![a-z0-9])") for a in self.aliases]

    def matches(self, text):
        t = (text or "").lower()
        return any(r.search(t) for r in self._res)


@dataclass
class Watchlist:
    products: list
    exploit_keywords: list
    feeds: list                      # [{"name", "url", "enabled"}]

    def match(self, text, source):
        """Products (in watchlist order) mentioned in text, among those the source may match."""
        return [p for p in self.products if source in p.sources and p.matches(text)]

    def exploit_hit(self, text):
        t = (text or "").lower()
        return next((k for k in self.exploit_keywords if k.lower() in t), None)

    def product(self, name):
        return next((p for p in self.products if p.name == name), None)


class WatchlistError(ValueError):
    pass


def _strs(v, what):
    if v is None:
        return []
    if isinstance(v, str):
        v = [v]
    if not isinstance(v, list) or not all(isinstance(x, (str, int, float)) and str(x).strip() for x in v):
        raise WatchlistError(f"{what}: a list of names")
    return [str(x).strip() for x in v]


def parse(text):
    """YAML text → Watchlist; raises WatchlistError with a plain reason."""
    try:
        doc = yaml.safe_load(text) or {}
    except yaml.YAMLError as e:
        raise WatchlistError(f"not valid YAML ({str(e).splitlines()[0]})")
    if not isinstance(doc, dict) or not isinstance(doc.get("products"), list) or not doc["products"]:
        raise WatchlistError("needs a 'products:' list")
    products, names = [], set()
    for i, p in enumerate(doc["products"], 1):
        if not isinstance(p, dict) or not str(p.get("name") or "").strip():
            raise WatchlistError(f"product {i}: needs a name")
        name = str(p["name"]).strip()
        if name in names:
            raise WatchlistError(f"{name}: listed twice")
        names.add(name)
        aliases = _strs(p.get("aliases"), f"{name}: aliases") or [name]
        wids = _strs(p.get("winget_id"), f"{name}: winget_id")
        bad = [w for w in wids if not _WINGET_RE.fullmatch(w)]
        if bad:
            raise WatchlistError(f"{name}: '{bad[0]}' is not a winget ID like Publisher.App")
        srcs = _strs(p.get("sources"), f"{name}: sources") or list(SOURCES)
        if any(s not in SOURCES for s in srcs):
            raise WatchlistError(f"{name}: sources can be {', '.join(SOURCES)}")
        products.append(Product(name=name, aliases=aliases, nvd_keywords=_strs(p.get("nvd_keywords"), f"{name}: nvd_keywords"),
                                winget_ids=wids, high_risk=bool(p.get("high_risk")), sources=tuple(srcs)))
    feeds = []
    for f in doc.get("feeds") or []:
        if not isinstance(f, dict) or not f.get("name") or not re.match(r"https?://", str(f.get("url") or "")):
            raise WatchlistError("feeds: each needs a name and an http(s) url")
        feeds.append({"name": str(f["name"]).strip(), "url": str(f["url"]).strip(), "enabled": f.get("enabled", True) is not False})
    return Watchlist(products=products, exploit_keywords=_strs(doc.get("exploit_keywords"), "exploit_keywords"), feeds=feeds)


def load(path=None):
    """→ (Watchlist, the file it came from): `path` when that file exists, else the shipped defaults.
    A broken file raises: better than silently watching the defaults."""
    p = path if path and os.path.exists(path) else DEFAULT_FILE
    with open(p, encoding="utf-8") as f:
        return parse(f.read()), p


def default_text():
    with open(DEFAULT_FILE, encoding="utf-8") as f:
        return f.read()
