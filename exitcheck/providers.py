"""Data providers. Standard library only; every call has a timeout and
failures are collected into the report instead of aborting the run."""

from __future__ import annotations

import ipaddress
import json
import socket
import time
import urllib.request

from .scoring import Report

USER_AGENT = "exitcheck/0.1.0 (+https://github.com/jordanmiller2026/exitcheck)"

# Well-known DNS blocklists that answer plain DNS queries.
DNSBLS = ("zen.spamhaus.org", "dnsbl.sorbs.net", "bl.spamcop.net")


def _get_json(url: str, timeout: float) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", "replace"))


def validate_ip(value: str) -> str:
    """Return the canonical form of *value* or raise ValueError."""
    return str(ipaddress.ip_address(value.strip()))


def discover_self_ip(timeout: float = 5.0) -> str:
    data = _get_json("https://api.ipify.org?format=json", timeout)
    return validate_ip(data["ip"])


def enrich_ip_api(report: Report, timeout: float = 5.0) -> None:
    """ip-api.com: geo, ISP, and proxy/hosting/mobile flags (free tier)."""
    fields = "status,message,country,city,isp,as,proxy,hosting,mobile,query"
    url = f"http://ip-api.com/json/{report.ip}?fields={fields}"
    try:
        data = _get_json(url, timeout)
    except Exception as exc:  # network errors are data, not crashes
        report.errors.append(f"ip-api: {exc}")
        return
    if data.get("status") != "success":
        report.errors.append(f"ip-api: {data.get('message', 'lookup failed')}")
        return
    report.country = data.get("country", "") or report.country
    report.city = data.get("city", "") or report.city
    report.isp = data.get("isp", "") or report.isp
    report.asn = data.get("as", "") or report.asn
    report.is_proxy = bool(data.get("proxy"))
    report.is_hosting = bool(data.get("hosting"))
    report.is_mobile = bool(data.get("mobile"))
    # ip-api has no explicit residential flag: a non-hosting, non-proxy
    # consumer ISP range is the practical residential signal.
    report.is_residential = not report.is_hosting and not report.is_proxy
    report.sources.append("ip-api.com")


def enrich_ipwhois(report: Report, timeout: float = 5.0) -> None:
    """ipwho.is: second opinion for geo/ISP when ip-api is unavailable."""
    if report.isp and report.country:
        return
    try:
        data = _get_json(f"https://ipwho.is/{report.ip}", timeout)
    except Exception as exc:
        report.errors.append(f"ipwho.is: {exc}")
        return
    if not data.get("success", True):
        report.errors.append("ipwho.is: lookup failed")
        return
    report.country = report.country or data.get("country", "")
    report.city = report.city or data.get("city", "")
    connection = data.get("connection") or {}
    report.isp = report.isp or connection.get("isp", "")
    if connection.get("asn"):
        report.asn = report.asn or f"AS{connection['asn']}"
    report.sources.append("ipwho.is")


def check_reverse_dns(report: Report) -> None:
    try:
        report.reverse_dns = socket.gethostbyaddr(report.ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        report.reverse_dns = ""


def check_dnsbl(report: Report) -> None:
    """Query DNS blocklists (IPv4 only; lists are keyed on reversed quads)."""
    try:
        address = ipaddress.ip_address(report.ip)
    except ValueError:
        return
    if address.version != 4:
        return
    reversed_ip = ".".join(reversed(report.ip.split(".")))
    for zone in DNSBLS:
        try:
            answer = socket.gethostbyname(f"{reversed_ip}.{zone}")
        except (socket.gaierror, OSError):
            continue  # NXDOMAIN == not listed
        # Real listings answer in 127.0.0.0/24. Answers like 127.255.255.x
        # are query-error codes (e.g. Spamhaus refusing public resolvers),
        # not listings, and must not count as hits.
        if answer.startswith("127.0.0."):
            report.dnsbl_hits.append(zone)


def measure_latency(report: Report, timeout: float = 3.0) -> None:
    """TCP connect time to port 443 (falls back to 80), median of 3."""
    samples: list[float] = []
    for port in (443, 80):
        for _ in range(3):
            start = time.perf_counter()
            try:
                with socket.create_connection((report.ip, port), timeout=timeout):
                    samples.append((time.perf_counter() - start) * 1000)
            except OSError:
                break
        if samples:
            break
    if samples:
        samples.sort()
        report.latency_ms = round(samples[len(samples) // 2], 1)


def check_ip(ip: str, timeout: float = 5.0, latency: bool = True) -> Report:
    report = Report(ip=validate_ip(ip))
    enrich_ip_api(report, timeout)
    enrich_ipwhois(report, timeout)
    check_reverse_dns(report)
    check_dnsbl(report)
    if latency:
        measure_latency(report)
    return report
