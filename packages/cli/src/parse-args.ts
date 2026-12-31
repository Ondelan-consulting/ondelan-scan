// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { join } from "node:path";
import { parsePublicHttpsUrl, parseSupabaseProjectUrl } from "./checks/quantum-vulnerable-crypto/jwks.js";
import { DEFAULT_FAIL_ON, parseFailOn, type FailOn } from "./exit-code.js";
import { AGENT_KINDS, parseAgentKind, type AgentKind } from "./init-agent.js";
import { DEFAULT_MAX_BYTES, DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_FILES } from "./walk.js";

function parseJwksUrl(raw: string): { ok: true; href: string } | { ok: false; reason: string } {
  const parsed = parsePublicHttpsUrl(raw);
  if (!parsed.ok) return parsed;
  return { ok: true, href: parsed.url.href };
}

function parseSupabaseFlag(raw: string): { ok: true; origin: string } | { ok: false; reason: string } {
  const parsed = parseSupabaseProjectUrl(raw);
  if (!parsed.ok) return parsed;
  return { ok: true, origin: parsed.origin };
}

export type OutputFormat = "terminal" | "text" | "json" | "sarif" | "md" | "html" | "prompt";

export interface CliOptions {
  help: boolean;
  version: boolean;
  listChecks: boolean;
  /** Subcommand: write MCP + agent instruction files. */
  init: boolean;
  agent?: AgentKind;
  dryRun: boolean;
  path: string;
  out: string;
  /** True when the user passed --out. Default out is <path>/.ondelan/. */
  outExplicit: boolean;
  /** --html <path> overrides the HTML report destination. */
  htmlFile?: string;
  /** --md <path> overrides the Markdown report destination. */
  mdFile?: string;
  db?: string;
  json: boolean;
  /** True when the user passed --json (not merely --format json). */
  jsonExplicit: boolean;
  fix: boolean;
  /** Write patches on a new local git branch. Requires --fix. Prints a notice first. */
  fixCommit: boolean;
  active: boolean;
  url?: string;
  anonKey?: string;
  iOwnThis: boolean;
  proveOwnership: boolean;
  online: boolean;
  /** Opt-in public JWKS URLs (repeatable `--jwks`). HTTPS GET only. */
  jwks: string[];
  /** Opt-in Supabase project URL. Derives `/auth/v1/.well-known/jwks.json`. */
  supabaseUrl?: string;
  verbose: boolean;
  /** Suppress the banner, progress bar, and extra footer. Stay quiet on 0 findings. */
  quiet: boolean;
  format: OutputFormat;
  failOn: FailOn;
  /** Do not write report files (stdout only). */
  noWrite: boolean;
  /** Run only these check ids (comma-separated). */
  only: string[];
  /** Skip these check ids (comma-separated). */
  skip: string[];
  /** Extra ignore globs (same as .ondelan-scanignore, reason = CLI --exclude). */
  exclude: string[];
  /** Stop indexing after this many files (default 8000). */
  maxFiles: number;
  /** Stop indexing after this many total bytes (default 50MiB). */
  maxBytes: number;
  /** Skip a single file larger than this (default 2MiB). */
  maxFileBytes: number;
}

const FORMATS = new Set<OutputFormat>(["terminal", "text", "json", "sarif", "md", "html", "prompt"]);

function parseFormat(value: string): OutputFormat {
  const v = value.trim().toLowerCase() as OutputFormat;
  if (!FORMATS.has(v)) {
    throw new Error(`--format must be terminal|text|json|sarif|md|html|prompt (got ${value})`);
  }
  return v;
}

function csv(value: string): string[] {
  return value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function parsePositiveInt(value: string, flag: string): number {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1) {
    throw new Error(`${flag} must be a positive integer (got ${value})`);
  }
  return n;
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
    init: false,
    dryRun: false,
    path: process.cwd(),
    out: process.cwd(),
    outExplicit: false,
    json: false,
    jsonExplicit: false,
    fix: false,
    fixCommit: false,
    active: false,
    iOwnThis: false,
    proveOwnership: false,
    online: false,
    jwks: [],
    verbose: false,
    quiet: false,
    format: "terminal",
    failOn: DEFAULT_FAIL_ON,
    noWrite: false,
    only: [],
    skip: [],
    exclude: [],
    maxFiles: DEFAULT_MAX_FILES,
    maxBytes: DEFAULT_MAX_BYTES,
    maxFileBytes: DEFAULT_MAX_FILE_BYTES,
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
      case "--dry-run":
        opts.dryRun = true;
        break;
      case "--agent": {
        const r = takeValue(argv, i, "--agent");
        opts.agent = parseAgentKind(r.value);
        i = r.next;
        break;
      }
      case "--path": {
        const r = takeValue(argv, i, "--path");
        opts.path = r.value;
        i = r.next;
        break;
      }
      case "--out": {
        const r = takeValue(argv, i, "--out");
        opts.out = r.value;
        opts.outExplicit = true;
        i = r.next;
        break;
      }
      case "--html": {
        const r = takeValue(argv, i, "--html");
        opts.htmlFile = r.value;
        i = r.next;
        break;
      }
      case "--md": {
        const r = takeValue(argv, i, "--md");
        opts.mdFile = r.value;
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
        opts.jsonExplicit = true;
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
      case "--jwks": {
        const r = takeValue(argv, i, "--jwks");
        const parsed = parseJwksUrl(r.value);
        if (!parsed.ok) throw new Error(`--jwks ${parsed.reason}`);
        opts.jwks.push(parsed.href);
        i = r.next;
        break;
      }
      case "--supabase-url": {
        const r = takeValue(argv, i, "--supabase-url");
        const parsed = parseSupabaseFlag(r.value);
        if (!parsed.ok) throw new Error(`--supabase-url ${parsed.reason}`);
        opts.supabaseUrl = parsed.origin;
        i = r.next;
        break;
      }
      case "--verbose":
        opts.verbose = true;
        break;
      case "-q":
      case "--quiet":
        opts.quiet = true;
        break;
      case "--format": {
        const r = takeValue(argv, i, "--format");
        opts.format = parseFormat(r.value);
        if (opts.format === "json") opts.json = true;
        i = r.next;
        break;
      }
      case "--fail-on": {
        const r = takeValue(argv, i, "--fail-on");
        opts.failOn = parseFailOn(r.value);
        i = r.next;
        break;
      }
      case "--no-write":
      case "--no-report":
        opts.noWrite = true;
        break;
      case "--only": {
        const r = takeValue(argv, i, "--only");
        opts.only = csv(r.value);
        i = r.next;
        break;
      }
      case "--skip": {
        const r = takeValue(argv, i, "--skip");
        opts.skip = csv(r.value);
        i = r.next;
        break;
      }
      case "--exclude": {
        const r = takeValue(argv, i, "--exclude");
        opts.exclude.push(...csv(r.value));
        i = r.next;
        break;
      }
      case "--max-files": {
        const r = takeValue(argv, i, "--max-files");
        opts.maxFiles = parsePositiveInt(r.value, "--max-files");
        i = r.next;
        break;
      }
      case "--max-bytes": {
        const r = takeValue(argv, i, "--max-bytes");
        opts.maxBytes = parsePositiveInt(r.value, "--max-bytes");
        i = r.next;
        break;
      }
      case "--max-file-bytes": {
        const r = takeValue(argv, i, "--max-file-bytes");
        opts.maxFileBytes = parsePositiveInt(r.value, "--max-file-bytes");
        i = r.next;
        break;
      }
      default:
        if (a.startsWith("-")) {
          throw new Error(`Unknown flag: ${a}`);
        }
        if (a === "init") {
          opts.init = true;
          break;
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
  if (!opts.outExplicit) {
    opts.out = join(opts.path, ".ondelan");
  }
  return opts;
}

export function helpText(): string {
  return `Usage: ondelan-scan [options] [path]

  Scan a project YOU OWN for common vibe-coded-app failures
  (secret keys in the client, Stripe webhooks, LLM spend, Supabase RLS).

Options:
  --path <dir>          Project to scan (default: cwd)
  --out <dir>           Where to write reports (default: <path>/.ondelan/)
  --html <file>         Write the HTML report to this path (overrides --out)
  --md <file>           Write the Markdown report to this path (overrides --out)
  --db <postgres-url>   Read-only live DB scan (never read from DATABASE_URL unless you pass --db-env)
  --db-env <NAME>       Use the named env var as --db (e.g. --db-env DATABASE_URL)
  --json                Also write .ondelan/ondelan-scan-report.json (unless --no-write)
  --format <fmt>        stdout format: terminal|text|json|sarif|md|html|prompt (default: terminal)
  --fail-on <sev>       Exit 1 at this severity or worse: critical|high|medium|low|none
                        (default: high). none always exits 0 for findings.
  --no-write            Do not write report files (stdout / CI only)
  --no-report           Alias for --no-write
  init --agent <name>   Write MCP config, agent instruction files, and canonical
                        Cursor/Claude skills (missing files only; never overwrite)
  --agent <name>        cursor|claude|copilot|codex|gemini|all (required with init)
  --dry-run             With init: print paths that would be written; do not create files
  --only <ids>          Run only these check ids (comma-separated)
  --skip <ids>          Skip these check ids (comma-separated)
  --exclude <globs>     Extra ignore globs (comma-separated; reason = CLI --exclude)
  --max-files <n>       Stop after N indexed files (default: 8000)
  --max-bytes <n>       Stop after N total bytes indexed (default: 50MiB)
  --max-file-bytes <n>  Skip a file larger than N bytes (default: 2MiB)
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
  --jwks <url>          Opt-in GET of a public JWKS (https only, repeatable). Classifies
                        signing keys under quantum-vulnerable-crypto. No credentials sent.
  --supabase-url <url>  Opt-in. https://<ref>.supabase.co → GET /auth/v1/.well-known/jwks.json
  --verbose             Expand all findings (default: group by rule, top 5) and list skipped paths
  -q, --quiet           Suppress banner and progress; print findings only (silent on 0 findings)
  -h, --help            Show this help
  -v, --version         Print version

Suppression (accepted findings; listed as suppressed, never dropped silently):
  .ondelan-scanignore   Gitignore-style globs. Each glob needs a reason
                        (# reason: ... on the previous line, or glob # reason: ...).
                        A matching path is skipped for every check.
  ondelan-ignore        Inline, same line or previous line:
                        ondelan-ignore <check-id> -- reason: ...
                        (reason required, at least 3 characters).
                        Prefer this for one historical DROP TABLE or one
                        public Edge handler. SQL example:
                        -- ondelan-ignore destructive-prod -- reason: already-applied cleanup
                        There is no sidecar file that suppresses one check
                        on one path; .ondelan-scanignore skips every check.
                        Inline ignore is not applied to skill-binaries,
                        s17-malicious-skill-text, or skill-untrusted-code
                        (a skill must not hide those findings). Use
                        .ondelan-scanignore at the project root instead.

  ondelan-scan init --agent ${AGENT_KINDS.join("|")} [--path <dir>] [--dry-run]
                        Create missing agent/MCP files. cursor|claude|all also install the
                        unified SKILL.md library under .cursor/skills and/or .claude/skills.
                        Existing files are never overwritten; the snippet to add by hand is printed instead.

Hard rules:
  Only scan projects you own.
  No telemetry. No network except explicit --db / --db-env, proven-owned --active, --online registry GETs,
  and opt-in public JWKS GETs (--jwks / --supabase-url).
  Secrets and connection strings are redacted to a prefix plus the last 4 characters.
`;
}
