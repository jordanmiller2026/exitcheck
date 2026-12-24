"""Transparent, heuristic quality scoring for an IP exit.

The score is deliberately simple and explainable: every point deducted is
reported with a reason, so users can audit the verdict instead of trusting
a black box. 100 is a clean residential exit; 0 is unusable for anything
that cares about IP reputation.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Report:
    ip: str
    country: str = ""
    city: str = ""
    isp: str = ""
    asn: str = ""
    is_residential: bool | None = None
    is_hosting: bool | None = None
    is_proxy: bool | None = None
    is_mobile: bool | None = None
    reverse_dns: str = ""
    dnsbl_hits: list[str] = field(default_factory=list)
    latency_ms: float | None = None
    sources: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def score(self) -> tuple[int, list[str]]:
        return score_report(self)

    @property
    def verdict(self) -> str:
        value, _ = self.score
        if value >= 85:
            return "clean"
        if value >= 65:
            return "usable"
        if value >= 40:
            return "risky"
        return "poor"

    def to_dict(self) -> dict:
        value, reasons = self.score
        return {
            "ip": self.ip,
            "country": self.country,
            "city": self.city,
            "isp": self.isp,
            "asn": self.asn,
            "residential": self.is_residential,
            "hosting": self.is_hosting,
            "proxy": self.is_proxy,
            "mobile": self.is_mobile,
            "reverse_dns": self.reverse_dns,
            "dnsbl_hits": self.dnsbl_hits,
            "latency_ms": self.latency_ms,
            "score": value,
            "verdict": self.verdict,
            "reasons": reasons,
            "sources": self.sources,
            "errors": self.errors,
        }


def score_report(report: Report) -> tuple[int, list[str]]:
    """Return (score 0-100, human-readable reasons for deductions)."""
    score = 100
    reasons: list[str] = []

    if report.is_proxy:
        score -= 45
        reasons.append("flagged as proxy/VPN exit (-45)")
    if report.is_hosting:
        score -= 35
        reasons.append("hosting/datacenter range, not residential (-35)")
    elif report.is_residential is False and not report.is_mobile:
        score -= 15
        reasons.append("not classified as residential (-15)")
    if report.dnsbl_hits:
        penalty = min(30, 15 * len(report.dnsbl_hits))
        score -= penalty
        reasons.append(
            f"listed on {len(report.dnsbl_hits)} DNS blocklist(s): "
            f"{', '.join(report.dnsbl_hits)} (-{penalty})"
        )
    if report.latency_ms is not None:
        if report.latency_ms > 800:
            score -= 10
            reasons.append(f"high latency {report.latency_ms:.0f} ms (-10)")
        elif report.latency_ms > 400:
            score -= 5
            reasons.append(f"elevated latency {report.latency_ms:.0f} ms (-5)")
    if not report.reverse_dns:
        score -= 5
        reasons.append("no reverse DNS record (-5)")
    if not reasons:
        reasons.append("no negative signals found")
    return max(0, min(100, score)), reasons
