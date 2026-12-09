"""Which tier an alert belongs in, and why. Pure functions: the engine merges what the sources said, this decides.

    1 CRITICAL  in CISA KEV, or news says it's exploited / a zero-day / a public exploit;
                or it would be HIGH and its EPSS is at least the promote threshold
    2 HIGH      CVSS >= 7.0, the vendor's priority is Critical/High/Important,
                or a new version of a product flagged high_risk
    3 INFO      everything else that matches the watchlist
"""
from dataclasses import dataclass

CRITICAL, HIGH, INFO = 1, 2, 3
NAMES = {CRITICAL: "CRITICAL", HIGH: "HIGH", INFO: "INFO"}
HIGH_PRIORITIES = {"critical", "high", "important"}
CVSS_HIGH = 7.0


@dataclass
class Decision:
    tier: int
    code: str      # kev | exploited | epss | cvss | priority | high_risk_version | info
    why: str


def decide(a, epss_promote=0.5):
    """a: an alert dict (kev_added, exploited, cvss, severity, epss, version, high_risk). → Decision."""
    if a.get("kev_added"):
        due = f" (due {a['kev_due']})" if a.get("kev_due") else ""
        return Decision(CRITICAL, "kev", f"in CISA KEV{due}")
    if a.get("exploited"):
        return Decision(CRITICAL, "exploited", "exploitation reported")
    high = None
    if a.get("cvss") is not None and a["cvss"] >= CVSS_HIGH:
        high = Decision(HIGH, "cvss", f"CVSS {a['cvss']:g}")
    elif (a.get("severity") or "").strip().lower() in HIGH_PRIORITIES:
        high = Decision(HIGH, "priority", f"vendor priority {a['severity'].strip()}")
    elif a.get("version") and a.get("high_risk"):
        high = Decision(HIGH, "high_risk_version", "new version of a high-risk product")
    if high:
        if a.get("epss") is not None and epss_promote is not None and a["epss"] >= epss_promote:
            return Decision(CRITICAL, "epss", f"EPSS {a['epss']:.2f} with {high.why}")
        return high
    return Decision(INFO, "info", "matches the watchlist")
