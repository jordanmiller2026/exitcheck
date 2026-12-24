# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] - 2026-12-24

### Added

- Initial release.
- Residential / hosting / proxy / mobile classification via ip-api.com,
  with ipwho.is as a geo/ISP fallback.
- DNS blocklist checks (Spamhaus ZEN, SORBS, SpamCop) and reverse DNS.
- TCP latency probe (median of 3 connects).
- Transparent 0–100 quality score with per-deduction reasons.
- Text and JSON output, `--file` batch mode, `--min-score` CI gate.
- Zero runtime dependencies; Python 3.10+.
