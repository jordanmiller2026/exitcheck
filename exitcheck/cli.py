"""Command line interface.

Examples:
    exitcheck                  # check your own public exit IP
    exitcheck 203.0.113.7      # check a specific address
    exitcheck --file ips.txt --json
    exitcheck 203.0.113.7 --min-score 70   # exit 1 below the bar (CI gate)
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .providers import check_ip, discover_self_ip, validate_ip
from .scoring import Report


def _flag(value: bool | None) -> str:
    return {True: "yes", False: "no", None: "unknown"}[value]


def format_report(report: Report) -> str:
    score, reasons = report.score
    lines = [
        f"IP            {report.ip}",
        f"Location      {report.city or '?'}, {report.country or '?'}",
        f"ISP           {report.isp or '?'} ({report.asn or '?'})",
        f"Residential   {_flag(report.is_residential)}",
        f"Hosting       {_flag(report.is_hosting)}",
        f"Proxy/VPN     {_flag(report.is_proxy)}",
        f"Mobile        {_flag(report.is_mobile)}",
        f"Reverse DNS   {report.reverse_dns or '(none)'}",
        f"DNSBL hits    {', '.join(report.dnsbl_hits) or '(none)'}",
        "Latency       "
        + (f"{report.latency_ms:.0f} ms" if report.latency_ms is not None else "(unmeasured)"),
        f"Score         {score}/100  ({report.verdict})",
    ]
    lines += [f"  - {reason}" for reason in reasons]
    if report.errors:
        lines += [f"  ! {error}" for error in report.errors]
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="exitcheck",
        description="Check whether an IP exit looks residential and clean, "
        "or like a flagged proxy/datacenter address.",
    )
    parser.add_argument("ips", nargs="*", help="IP addresses to check (default: your own)")
    parser.add_argument("--file", help="read IP addresses from a file, one per line")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    parser.add_argument("--no-latency", action="store_true", help="skip the latency probe")
    parser.add_argument("--timeout", type=float, default=5.0, help="per-request timeout, seconds")
    parser.add_argument(
        "--min-score",
        type=int,
        default=None,
        metavar="N",
        help="exit with status 1 if any checked IP scores below N",
    )
    parser.add_argument("--version", action="version", version=f"exitcheck {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    targets = list(args.ips)
    if args.file:
        with open(args.file, encoding="utf-8") as handle:
            targets += [
                line.strip()
                for line in handle
                if line.strip() and not line.lstrip().startswith("#")
            ]
    if not targets:
        try:
            targets = [discover_self_ip(args.timeout)]
        except Exception as exc:
            print(f"error: could not discover public IP: {exc}", file=sys.stderr)
            return 2

    reports: list[Report] = []
    for target in targets:
        try:
            validate_ip(target)
        except ValueError:
            print(f"error: not a valid IP address: {target!r}", file=sys.stderr)
            return 2
        reports.append(check_ip(target, timeout=args.timeout, latency=not args.no_latency))

    if args.json:
        print(json.dumps([r.to_dict() for r in reports], indent=2, ensure_ascii=False))
    else:
        print("\n\n".join(format_report(r) for r in reports))

    if args.min_score is not None and any(r.score[0] < args.min_score for r in reports):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
