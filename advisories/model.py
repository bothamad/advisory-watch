"""What a source returns: one Item per advisory, CVE, news article or new version."""
import re
from dataclasses import dataclass, field

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

# Which source's link and title win when several report the same CVE: the vendor's own advisory first.
SOURCE_RANK = {"vendor": 0, "nvd": 1, "kev": 2, "news": 3, "winget": 4}


@dataclass
class Item:
    source: str                     # "kev", "nvd", "teamviewer", "news:BleepingComputer", "winget"
    kind: str                       # vendor | nvd | kev | news | winget (decides SOURCE_RANK)
    id: str                         # unique within the source
    title: str
    url: str
    product: str                    # watchlist product name(s)
    cves: list = field(default_factory=list)
    published: float = None         # epoch seconds
    cvss: float = None
    severity: str = None            # the vendor's priority or severity word
    summary: str = ""
    kev: dict = None                # {"added": "YYYY-MM-DD", "due": "YYYY-MM-DD", "ransomware": "Known"}
    exploited: bool = False         # news says exploited in the wild / zero-day / public exploit
    version: tuple = None           # (old, new) for a new release
    high_risk: bool = False         # the product is flagged high_risk in the watchlist
    label: str = ""                 # source name shown in the alert ("CISA KEV", "NVD", "BleepingComputer")


def find_cves(text):
    """CVE IDs in text, upper-cased, in order, without repeats."""
    seen = []
    for m in CVE_RE.findall(text or ""):
        c = m.upper()
        if c not in seen:
            seen.append(c)
    return seen
