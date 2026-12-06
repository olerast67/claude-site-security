# Contributing

Bug reports, missed vulnerabilities, false positives and new rules are welcome. Discussion in English or Russian.

## Reporting

- **Missed vulnerability**: use the "Missed vulnerability" issue template. Include a minimal code sample that should trigger a finding, the stack, and what an attacker gets.
- **False positive**: use the "False positive" template with the rule id, the line that triggered it and why it is safe.
- **Security bug in the skill itself** (a leaked secret, a file changed without consent, a request to a site that is not yours): do not open a public issue, see [SECURITY.md](SECURITY.md).

Never paste real keys, tokens, customer data or production URLs you do not own. Replace them with `example.com` and obviously fake values.

## Development

Python 3.10+, standard library only. No packages to install.

```
python tests/run_tests.py            # all tests, offline
python tests/run_tests.py --network  # plus OSV and registry tests
python scripts/gen_rules_md.py --check
```

CI runs the same commands on Linux, macOS and Windows with Python 3.10 and 3.13.

## Adding a code rule

1. Add the rule to `data/code_rules.json`: `id`, `level` (P0, P1 or P2, see "Уровни" in `SKILL.md`), `title`, `refs` to threat entries in `references/threats/`, `globs`, `regex`, `fix`.
2. Add a positive and a negative example to `CASES` in `tests/test_scan_code.py`. A test fails if any rule has no example, if the positive case is not found or if the negative case is.
3. Regenerate the catalogue: `python scripts/gen_rules_md.py`.
4. If the rule belongs to a checklist item, name it in the item's "Сканер" field.

Rules for the live scanner live in `scripts/scan_live.py` and `data/live_probes.json`; every new request must go through `Fetcher`, which keeps the scan on the confirmed site.

## Pull requests

- One topic per pull request, with tests.
- Keep the scanners read-only and offline by default. Anything that sends a request names the host in the README "Network" section.
- Test fixtures use `example.com`, `.test` or `.invalid` for emails and domains and `+70000000000` for phones: `tests/test_repo_privacy.py` checks this.
