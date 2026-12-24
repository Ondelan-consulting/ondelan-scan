// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

export interface CliOptions {
  help: boolean;
  version: boolean;
  listChecks: boolean;
  path: string;
  out: string;
  db?: string;
  json: boolean;
  fix: boolean;
  /** Write patches on a new local git branch. Requires --fix. Prints a notice first. */
  fixCommit: boolean;
  active: boolean;
  url?: string;
  anonKey?: string;
  iOwnThis: boolean;
  proveOwnership: boolean;
  online: boolean;
  verbose: boolean;
}

function takeValue(argv: string[], i: number, flag: string): { value: string; next: number } {
  const cur = argv[i] ?? "";
  const eq = cur.indexOf("=");
  if (eq >= 0) return { value: cur.slice(eq + 1), next: i };
  const next = argv[i + 1];
  if (!next || next.startsWith("-")) {
    throw new Error(`${flag} requires a value`);
  }
  return { value: next, next: i + 1 };
}

export function parseArgs(argv: string[], env: NodeJS.ProcessEnv = process.env): CliOptions {
  const opts: CliOptions = {
    help: false,
    version: false,
    listChecks: false,
    path: process.cwd(),
    out: process.cwd(),
    json: false,
    fix: false,
    fixCommit: false,
    active: false,
    iOwnThis: false,
    proveOwnership: false,
    online: false,
    verbose: false,
  };

  let dbEnvName: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] ?? "";
    const flag = a.split("=")[0];
    switch (flag) {
      case "-h":
      case "--help":
        opts.help = true;
        break;
      case "-v":
      case "--version":
        opts.version = true;
        break;
      case "--list-checks":
        opts.listChecks = true;
        break;
      case "--path": {
        const r = takeValue(argv, i, "--path");
        opts.path = r.value;
        i = r.next;
        break;
      }
      case "--out": {
        const r = takeValue(argv, i, "--out");
        opts.out = r.value;
        i = r.next;
        break;
      }
      case "--db": {
        const r = takeValue(argv, i, "--db");
        opts.db = r.value;
        i = r.next;
        break;
      }
      case "--db-env":
      case "--db-from-env": {
        const r = takeValue(argv, i, flag);
        dbEnvName = r.value;
        i = r.next;
        break;
      }
      case "--json":
        opts.json = true;
        break;
      case "--fix":
        opts.fix = true;
        break;
      case "--fix-commit":
        opts.fix = true;
        opts.fixCommit = true;
        break;
      case "--active":
        opts.active = true;
        break;
      case "--url": {
        const r = takeValue(argv, i, "--url");
        opts.url = r.value;
        i = r.next;
        break;
      }
      case "--anon-key": {
        const r = takeValue(argv, i, "--anon-key");
        opts.anonKey = r.value;
        i = r.next;
        break;
      }
      case "--i-own-this":
        opts.iOwnThis = true;
        break;
      case "--prove-ownership":
        opts.proveOwnership = true;
        break;
      case "--online":
        opts.online = true;
        break;
      case "--verbose":
        opts.verbose = true;
        break;
      default:
        if (a.startsWith("-")) {
          throw new Error(`Unknown flag: ${a}`);
        }
        opts.path = a;
    }
  }

  if (!opts.db && dbEnvName) {
    const fromEnv = env[dbEnvName];
    if (!fromEnv) {
      throw new Error(`${dbEnvName} is not set (passed via --db-env)`);
    }
    opts.db = fromEnv;
  }

  if (!opts.anonKey && opts.active && env.SUPABASE_ANON_KEY) {
    opts.anonKey = env.SUPABASE_ANON_KEY;
  }
  return opts;
}

export function helpText(): string {
  return `Usage: ondelan-scan [options] [path]

  Scan a project YOU OWN for common vibe-coded-app failures
  (secret keys in the client, Stripe webhooks, LLM spend, Supabase RLS).

Options:
  --path <dir>          Project to scan (default: cwd)
  --out <dir>           Where to write reports (default: cwd)
  --db <postgres-url>   Read-only live DB scan (never read from DATABASE_URL unless you pass --db-env)
  --db-env <NAME>       Use the named env var as --db (e.g. --db-env DATABASE_URL)
  --json                Also write ondelan-scan-report.json
  --fix                 Print suggested, unreviewed patches (git is not changed)
  --fix-commit          Write those patches on a NEW local git branch (prints a notice;
                        never pushes, never applies SQL)
  --list-checks         Print check ids and exit
  --active              Opt-in read-only probes against --url (ownership required)
  --url <origin>        Target origin for --active / --prove-ownership
  --anon-key <key>      Public anon key for --active (never the service_role)
  --i-own-this          Consent: you own the --url / --db project
  --prove-ownership     Generate a well-known token for --url
  --online              Allow read-only npm registry lookups (slopsquat existence)
  --verbose             List skipped paths (unreadable files, escaped/cyclic symlinks)
  -h, --help            Show this help
  -v, --version         Print version

Hard rules:
  Only scan projects you own.
  No telemetry. No network except explicit --db / --db-env, proven-owned --active, and --online registry GETs.
  Secrets and connection strings are redacted to a prefix plus the last 4 characters.
`;
}
