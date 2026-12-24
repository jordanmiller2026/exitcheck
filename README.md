# exitcheck

[![CI](https://github.com/jordanmiller2026/exitcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/jordanmiller2026/exitcheck/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](pyproject.toml)

Check whether an IP exit address looks like a clean residential connection,
or like a flagged proxy / datacenter address — from your terminal, with
**zero dependencies** (Python standard library only).

Most "IP purity" websites give you a number and no explanation. `exitcheck`
shows every signal it used and every point it deducted, so the verdict is
auditable:

- **Residential vs hosting vs proxy/VPN vs mobile** classification
- **DNS blocklist** listings (Spamhaus ZEN, SORBS, SpamCop)
- **Reverse DNS** presence
- **TCP latency** probe (median of 3 connects)
- A transparent **0–100 score** with human-readable reasons
- **JSON output** and a `--min-score` gate for scripts and CI

## Install

```bash
pip install git+https://github.com/jordanmiller2026/exitcheck
```

Or run it without installing:

```bash
git clone https://github.com/jordanmiller2026/exitcheck
cd exitcheck
python -m exitcheck
```

Requires Python 3.10+.

## Usage

Check your own public exit IP:

```bash
exitcheck
```

Check specific addresses, or a list from a file:

```bash
exitcheck 203.0.113.7 198.51.100.23
exitcheck --file ips.txt
```

Machine-readable output and a CI quality gate (exit status 1 below the bar):

```bash
exitcheck --json
exitcheck 203.0.113.7 --min-score 70
```

Example output:

```text
IP            203.0.113.7
Location      Osaka, Japan
ISP           Example Broadband (AS64500 Example)
Residential   yes
Hosting       no
Proxy/VPN     no
Mobile        no
Reverse DNS   host.example.jp
DNSBL hits    (none)
Latency       42 ms
Score         100/100  (clean)
  - no negative signals found
```

## How the score works

Start at 100, deduct for each negative signal, floor at 0:

| Signal                              | Deduction |
| ----------------------------------- | --------: |
| Flagged as proxy/VPN exit           |       −45 |
| Hosting/datacenter range            |       −35 |
| Not classified residential          |       −15 |
| Per DNS blocklist listing (max −30) |       −15 |
| Latency > 800 ms / > 400 ms         |   −10 / −5 |
| No reverse DNS                      |        −5 |

Verdicts: `clean` ≥ 85, `usable` ≥ 65, `risky` ≥ 40, otherwise `poor`.
The weights are heuristics, not ground truth — that is exactly why every
deduction is printed. Treat a low score as "investigate", not "guilty".

## Data sources

- [ip-api.com](https://ip-api.com) — geo, ISP, proxy/hosting/mobile flags
- [ipwho.is](https://ipwho.is) — fallback geo/ISP
- Public DNS blocklists and reverse DNS, queried directly
- [ipify](https://www.ipify.org) — discovering your own public IP

Only the IP address being checked is sent to these services. No account,
no API key, no telemetry.

## Development

```bash
python -m unittest discover -s tests -v
```

Tests mock all network access, so they run offline.

## License

[MIT](LICENSE)
