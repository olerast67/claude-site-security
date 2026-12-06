# Changelog

## 1.0.0

First public release.

Scanners:
- `scan_code.py`: 214 code rules, secrets in files and git history, server secrets in the client bundle. Git runs with settings that block commands from the scanned repository's `.git/config`.
- `scan_deps.py`: OSV, a built-in list of 129 advisories, hallucinated, typosquatted and malicious packages, packages younger than 90 days, versions younger than 7 days. In `--offline` mode warns when the built-in list is older than 30 days.
- `scan_live.py`: headers, CSP, cookies, CORS, 45 sensitive paths, source maps, ports, DNS, subdomain takeover. Requests stay on the confirmed site and its subdomains, each hostname is resolved once and pinned, internal addresses stop the scan unless `--allow-internal`. Compressed responses are capped after decompression. The Next.js middleware bypass (CVE-2025-29927) is P0 only when the response differs from the login page and from a missing page, otherwise P1. `Cache-Control: no-cache` no longer counts as protection for private pages.
- `server_audit.sh`: read-only VPS audit, secrets masked on the server.
- `audit.py`: combined report, journal and diff between audits. Exit code 4 when there is no P0 but there are P1 findings or P2 findings that need manual review of access checks. `--subdomains` is passed to the live scanner. Reports and the journal get 600/700 permissions on Linux and macOS.

References: 12 checklists with 508 items, 295 threat entries, first-hour incident plan, secure brief for `CLAUDE.md`.

Tests: 286 tests, CI on Linux, macOS and Windows with Python 3.10 and 3.13, including a privacy check of the repository itself.
