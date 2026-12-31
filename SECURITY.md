# Security policy

## This tool

Ondelan Scan is a **local** scanner. Run it only against projects and databases you own. It is not a pentest framework, not a hosted scanner, and not a guarantee of security.

If a scan finds nothing, the correct wording is: **no issues found by these checks**.

## Security & Network Model

Default `npx ondelan-scan` is **100% offline**. Zero network requests, zero telemetry, zero data leaves your machine.

Network access (`fetch`) runs only when you opt in:

- `--online`: npm/PyPI package existence checks for slopsquatting
- `--active`: read-only ownership proof and anon probe of an origin you own
- `--jwks` / `--supabase-url`: HTTPS GET of a public JWKS you name. No credentials. No telemetry. Off by default.

Live Postgres inspection (`--db` / `--db-env`) is also opt-in. It requires the optional `pg` package (`npm install pg`). Default offline scans never import or load `pg`.

`git` is invoked only with `shell: false`, a stripped environment (no inherited tokens such as `GITHUB_TOKEN` or `STRIPE_SECRET_KEY`), explicit timeouts, and `-c core.fsmonitor=false -c core.hooksPath=/dev/null` so scanning an untrusted repository cannot run fsmonitor or git hooks. That is how the scanner inspects `.git` history and tracked secret files.

## Reporting a vulnerability in Ondelan Scan

Email **security@ondelan.com**.

Do **not** open a public GitHub issue, discussion, or pull request that describes a vulnerability.

Include:

- Ondelan Scan version (`npx ondelan-scan --version`)
- What you expected vs what happened
- A minimal reproduction with **fake** keys only (`sk_test_FAKE...`)
- Whether the issue is in static analysis, `--db`, `--active`, `--jwks`, report redaction, or the GitHub Action / MCP package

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
