# site-security for Claude Code

[![tests](https://github.com/olerast67/claude-site-security/actions/workflows/tests.yml/badge.svg)](https://github.com/olerast67/claude-site-security/actions/workflows/tests.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](#install)
[![dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](#install)

[Русская версия](README.ru.md)

A Claude Code skill that audits the security of websites, Telegram bots and VPS servers built with AI coding assistants. It looks for leaked API keys, missing authorization checks, XSS and injections, vulnerable or hallucinated packages, exposed files and ports, unsigned payment webhooks and personal data handling. Every finding in the P0-P2 report comes with evidence: a file and line, or a request and response.

![audit.py output on a deliberately vulnerable test site: 13 P0, 22 P1 and 15 P2 findings](docs/report.png)

## Contents

- [What it finds](#what-it-finds)
- [Install](#install)
- [Usage](#usage)
- [What it never does without your consent](#what-it-never-does-without-your-consent)
- [What's inside](#whats-inside)
- [Running the scanners directly](#running-the-scanners-directly)
- [Language, network and limits](#language)
- [Roadmap](#roadmap)
- [Contributing](#contributing)

## What it finds

Examples from the deliberately vulnerable test project in `tests/e2e_fixtures.py`, with the rule that catches each one:

| Mistake | Rule | Level |
|---|---|---|
| `.env` with an Anthropic key committed to git | `env-file-tracked`, `secret-in-code` | P0 |
| A key removed from code but still in git history | `secret-in-git-history` | P0 |
| `SESSION_SECRET` from `.env` inlined into the client JS bundle | `server-secret-in-client-bundle` | P0 |
| `.env.bak` and an SQLite database in `public/` | `env-in-public-dir`, `db-in-public-dir` | P0 |
| `pull_request_target` workflow that checks out the PR code | `gha-prt-checkout-head` | P0 |
| `next 16.0.6` with React2Shell (CVE-2025-55182) in the lock file | `vulnerable-dependency` | P0 |
| Admin token in a `NEXT_PUBLIC_` variable | `public-env-secret-name` | P1 |
| Markdown from `marked` rendered through `dangerouslySetInnerHTML` | `xss-marked-no-sanitize` | P1 |
| SQL built with a template string | `sql-template-injection` | P1 |
| `ffmpeg` called with `shell=True` on a file name from Telegram | `cmd-python-shell-true` | P1 |
| Telegram Mini App trusting `initDataUnsafe` for admin rights | `telegram-init-data-unsafe` | P1 |
| Server Action or `route.ts` that changes data with no auth check | `server-action-no-auth`, `route-handler-no-auth` | P2, manual review required |
| Payment webhook that marks an order paid twice | `payment-update-not-idempotent` | P2, manual review required |

Access logic that a pattern cannot prove, such as `/api/orders/[id]` returning another user's order, is checked by Claude against the stack checklists.

## Install

```
npx skills add olerast67/claude-site-security -g -a claude-code
```

Or clone it into the Claude Code skills folder:

```
git clone https://github.com/olerast67/claude-site-security ~/.claude/skills/site-security
```

To update a cloned copy: `git -C ~/.claude/skills/site-security pull`.

The scanners need Python 3.10 or newer and use only the standard library. The server check needs SSH access to the server and a Unix shell on your machine (macOS, Linux, Git Bash or WSL on Windows).

## Usage

Open Claude Code in your project folder and ask in plain words, in English or Russian:

> Check this site before I deploy.

> Claude rewrote the login flow. Is it safe to ship?

> Check example.com for vulnerabilities, it's my site.

> Audit my VPS: SSH, open ports, firewall, Docker.

> I think I leaked my bot token in a screen recording. What now?

Claude picks a mode from the request, detects the stack, runs the scanners, walks through the checklist for that stack and writes a report in the language you use. Before each run it names the folder, domain or server and the scripts, says whether any requests will leave your machine, and waits for your answer.

| Mode | When | What happens |
|---|---|---|
| Deploy gate | "is it safe to ship?", before a commit or deploy | scans only files changed since the deployed commit, offline; answers "no" on any P0 or an unchecked new package |
| Project audit | "check my site" with a project folder | all scanners, the stack checklists, `report.md` and a diff against the previous audit |
| Live site | a URL without a folder | passive checks of the live site you confirmed as yours |
| Server | "check my server" | `server_audit.sh` over SSH after you see the command, then the VPS checklist |
| All sites | "check all my sites" | `audit.py all` over the domains in `sites.json` |
| AI code review | a diff or PR written by an assistant | `scan_code.py --changed-only` plus the checklist items for the touched area |
| Incident | "we got hacked", "a key leaked" | a first-hour plan from `references/incident-response.md`, audit afterwards |
| Design | a new login, payment, bot or LLM feature | the stack checklist as requirements before code is written |

Reports go to `~/.claude/site-security-data/audits/<project>/<date>/report.md`. The journal next to them lets the next audit show what was fixed and what regressed.

## What it never does without your consent

These rules come first in `SKILL.md`, before the rest of the instructions.

- A live site is scanned only after you confirm the domain is yours. Your domains are stored in `~/.claude/site-security-data/sites.json`, and a `blog.example.com` entry does not cover `example.com`.
- The live scanner sends requests only to the confirmed site and its subdomains. A redirect, script, source map or `--subdomains` entry pointing elsewhere is skipped with a note. Each hostname is resolved once and the scanner connects to that checked address; if it is a private, loopback or link-local address, the scan stops unless you pass `--allow-internal` for your own server on a local network.
- The audit is read-only. Code, servers and accounts change only after you approve a specific fix.
- Secrets are shown masked (`sk-a…(108 chars)`). Claude does not open `.env` values, it reads variable names only.
- A vulnerability is confirmed by reading code and by safe GET requests. Forms, payments, password guessing and load tests are not run against production.
- `server_audit.sh` only reads configs and system state. If your project has a `SERVER.md` with a "Запретная зона" (no-go zone) section, Claude does not touch the services listed there.
- When scanning a cloned repository, git runs with settings that block commands from its `.git/config` (textconv, fsmonitor, external diff, signature programs).
- On Linux and macOS reports and the journal are created with 600 permissions in a 700 folder.

## What's inside

| Part | What it does |
|---|---|
| `scripts/scan_code.py` | Finds secrets in files and git history, dangerous files in public folders and server secrets in the client bundle. 214 code rules: XSS, SQL and command injection, CORS, JWT, open redirects, Next.js Server Actions and route handlers, `next.config`, Docker, GitHub Actions, systemd, Caddy. Works offline. |
| `scripts/scan_deps.py` | Checks npm and PyPI dependencies against OSV and a built-in list of 129 advisories. Flags malicious, hallucinated and typosquatted packages, packages younger than 90 days, versions younger than 7 days, install scripts and Actions not pinned to a SHA. `--offline` keeps it off the network. |
| `scripts/scan_live.py` | Checks the live site: TLS, security headers and CSP, cookies and caching of private pages, CORS, 45 sensitive paths (`.env`, `.git`, dumps), source maps, the Next.js middleware bypass (CVE-2025-29927), open ports, SPF, DMARC, CAA, subdomain takeover. At most 120 requests with a 0.4 s pause. |
| `scripts/server_audit.sh` | Reads VPS state: updates, users and keys, sshd, fail2ban, listening ports, firewall and Docker, permissions on `.env` and databases, Caddy, backups, cron. Secrets in its output are masked before they leave the server. |
| `scripts/audit.py` | Runs everything, writes `report.md`, keeps an audit log and shows what was fixed and what regressed since the last audit. |
| `references/checklists/` | 12 manual checklists with 508 items: Next.js, Astro and static sites, Python backends, Telegram bots, VPS, Docker, payments, LLM features, GitHub, file uploads, Web Serial. Scanners cannot see access logic, so Claude checks it against these lists. |
| `references/threats/` | 295 threat entries: how an AI assistant introduces the bug, how to find it in code and on the live site, how to fix it. |
| `references/incident-response.md` | A first-hour plan after a breach or a leaked key, with a key rotation table for common services. |
| `references/secure-brief.md` | A block for your project's `CLAUDE.md` so the assistant writes code by these rules from the start. |

## Running the scanners directly

Each script has `--help` and works without Claude:

```
python scripts/audit.py run path/to/project --offline
python scripts/audit.py run path/to/project --url https://your-domain --subdomains api.your-domain,old.your-domain
python scripts/scan_live.py https://your-domain --owner-confirmed
python scripts/audit.py sites add your-domain --project path/to/project
```

Exit codes, usable as a CI gate:

| Code | Meaning |
|---|---|
| 0 | no blocking findings (this is not a guarantee of security) |
| 1 | P0 found: do not deploy |
| 3 | the check could not run: nothing was verified |
| 4 | `audit.py` only: no P0, but P1 findings or P2 findings that need manual review of access checks. Deploy after a fix or a recorded decision (`security-ok: <rule-id>: <reason>` next to the line) |

## Language

The skill talks to you and writes the report in your language. The checklists, threat entries and raw scanner messages are in Russian, and Claude translates their meaning in the report. Rule ids, file paths and commands stay as they are. English versions are tracked in [#8](https://github.com/olerast67/claude-site-security/issues/8).

## Network

Without `--offline` the scripts contact only `api.osv.dev`, `registry.npmjs.org`, `api.npmjs.org` and `pypi.org` (package checks), DNS-over-HTTPS at `dns.google` and `cloudflare-dns.com` (your domain's records) and your own site. Project code and reports are not sent anywhere.

## Limits

Scanners find patterns in code and configs. Business logic bugs are found by reading code against the checklists, and Claude does that part. The skill does not run a penetration test and does not log in to your site. In `--offline` mode new vulnerabilities are known only up to the date of `data/known_vulns.json`, and the report warns when the list is older than 30 days. The 152-FZ section describes the requirements of Russian personal data law; decisions on it are made with a lawyer.

## Roadmap

Planned work is in [issues with the roadmap label](https://github.com/olerast67/claude-site-security/issues?q=is%3Aissue+label%3Aroadmap): masking personal data in reports, a `--deep` mode with Semgrep and taint tracking, authenticated checks for staging, a privacy scanner for projects, evals for the quality of Claude's report, automatic updates of the offline advisory list, Docker images and SBOM, English references.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). A missed vulnerability or a false positive: open an issue with the matching template, a minimal code sample and no real keys. A bug in the skill itself that could leak a secret, change files without consent or scan someone else's site: see [SECURITY.md](SECURITY.md).

```
python tests/run_tests.py
```

286 tests on synthetic projects in `tests/fixtures` and `tests/e2e_fixtures.py`, no network needed. Tests that query registries and OSV run with `--network`. CI runs the suite on Linux, macOS and Windows with Python 3.10 and 3.13. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

MIT, see [LICENSE](LICENSE). The built-in advisory list `data/known_vulns.json` is checked against the GitHub Advisory Database (CC BY 4.0) and OSV.
