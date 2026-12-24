# Security policy

## This tool

Ondelan Scan is a **local** scanner. Run it only against projects and databases you own. It is not a pentest framework, not a hosted scanner, and not a guarantee of security.

If a scan finds nothing, the correct wording is: **no issues found by these checks**.

Default mode makes **no network calls** and sends **no telemetry**. Network happens only with `--db` (read-only Postgres), proven-owned `--active`, or `--online` npm registry GETs.

## Reporting a vulnerability in Ondelan Scan

Email **security@ondelan.com**.

Do **not** open a public GitHub issue, discussion, or pull request that describes a vulnerability.

Include:

- Ondelan Scan version (`npx ondelan-scan --version`)
- What you expected vs what happened
- A minimal reproduction with **fake** keys only (`sk_test_FAKE...`)
- Whether the issue is in static analysis, `--db`, `--active`, report redaction, or the GitHub Action / MCP package

We acknowledge reports as soon as we can and aim to ship a fix before any public disclosure (target: 90 days from a complete report, faster for actively exploited issues).

Good-faith research against **this repository and the published CLI**, that does not scan third-party systems or retain real secrets, is welcome.

## Secrets in this repository

Fixture keys are fake and marked `FAKE` (for example `sk_test_FAKE0000000000000000000000000000`). Real secrets must never enter git history. CI runs Gitleaks. Reports redact matched keys to a vendor prefix plus the last 4 characters.

If you accidentally commit a real secret, rotate it immediately and email security@ondelan.com.

## Scope that is out of bounds

- Scanning or probing any system you do not own
- Using `--active` without a matching `--db` proof or a `/.well-known/ondelan-scan.txt` token you control
- Asking maintainers to attack a third-party app
- Social engineering of Ondelan Conseil staff
