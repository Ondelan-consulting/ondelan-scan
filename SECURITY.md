# Security policy

## This tool

Ondelan Scan is a **local** scanner. Run it only against projects and databases you own. It is not a pentest framework, not a hosted scanner, and not a guarantee of security.

If a scan finds nothing, the correct wording is: **no issues found by these checks**.

## Reporting a vulnerability in Ondelan Scan

Email **security@ondelan.com**.

Do **not** open a public GitHub issue, discussion, or pull request that describes a vulnerability.

Include:

- Ondelan Scan version (`npx ondelan-scan --version`)
- What you expected vs what happened
- A minimal reproduction with **fake** keys only (`sk_test_FAKE...`)
- Whether the issue is in static analysis, `--db`, `--active`, or report redaction

We will acknowledge the report and work on a fix before any public disclosure.

## Secrets in this repository

Fixture keys are fake and marked `FAKE` (for example `sk_test_FAKE0000000000000000000000000000`). Real secrets must never enter git history. CI runs Gitleaks.

If you accidentally commit a real secret, rotate it immediately and email security@ondelan.com.

## Scope that is out of bounds

- Scanning or probing any system you do not own
- Using `--active` without a matching `--db` proof or a `/.well-known/ondelan-scan.txt` token you control
- Asking maintainers to attack a third-party app
