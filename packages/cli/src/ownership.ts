// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { net } from "./net.js";
import { redactConnectionString, redactSecret } from "./redact.js";

const TOKEN_FILE = ".ondelan-scan-ownership";
const TOKEN_RE = /^ondelan-scan:([^:\s]+):([0-9a-f]{32})$/i;

export interface OwnershipInput {
  url: string;
  iOwnThis: boolean;
  db?: string;
  root: string;
}

export type OwnershipResult =
  | { ok: true; target: URL; method: "db" | "well-known" }
  | { ok: false; reason: string; exitCode: number };

export function parseHttpUrl(raw: string): { ok: true; url: URL } | { ok: false; reason: string } {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, reason: `Invalid --url: ${raw}` };
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    return { ok: false, reason: "--url must be http or https" };
  }
  return { ok: true, url };
}

function sslDisabled(connectionString: string): boolean {
  return /(?:^|[?&])sslmode=disable(?:&|$)/i.test(connectionString) || /(?:^|[?&])ssl=false(?:&|$)/i.test(connectionString);
}

export function isVerifiedSupabaseDbHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return /^db\.[a-z0-9]+\.supabase\.co$/.test(h) || h.endsWith(".pooler.supabase.com");
}

export function supabaseRefFromDb(connectionString: string): string | undefined {
  try {
    const withProto = connectionString.includes("://") ? connectionString : `postgres://${connectionString}`;
    const u = new URL(withProto);
    if (!isVerifiedSupabaseDbHost(u.hostname)) return undefined;
    const fromHost = /^db\.([a-z0-9]+)\.supabase\.co$/i.exec(u.hostname);
    if (fromHost?.[1]) return fromHost[1].toLowerCase();
    const user = u.username || "";
    const fromUser = /^postgres\.([a-z0-9]+)$/i.exec(user) || /\.([a-z0-9]+)$/i.exec(user);
    if (fromUser?.[1] && u.hostname.toLowerCase().endsWith(".pooler.supabase.com")) {
      return fromUser[1].toLowerCase();
    }
  } catch {
    return undefined;
  }
  return undefined;
}

export function supabaseRefFromUrl(url: URL): string | undefined {
  const m = /^([a-z0-9]+)\.supabase\.co$/i.exec(url.hostname);
  return m?.[1]?.toLowerCase();
}

/** `--db` proves ownership only for a matching Supabase host over TLS. Never substring-match. */
export function dbOwnershipProof(
  connectionString: string,
  target: URL,
): { ok: true; ref: string } | { ok: false; reason: string } {
  if (sslDisabled(connectionString)) {
    return { ok: false, reason: "--db ownership proof requires TLS (do not pass sslmode=disable)" };
  }
  let dbUrl: URL;
  try {
    dbUrl = new URL(connectionString.includes("://") ? connectionString : `postgres://${connectionString}`);
  } catch {
    return { ok: false, reason: "Invalid --db connection string" };
  }
  if (!isVerifiedSupabaseDbHost(dbUrl.hostname)) {
    return {
      ok: false,
      reason: "--db ownership proof only accepts db.<ref>.supabase.co or *.pooler.supabase.com hosts",
    };
  }
  const dbRef = supabaseRefFromDb(connectionString);
  const urlRef = supabaseRefFromUrl(target);
  if (!dbRef || !urlRef || dbRef !== urlRef) {
    return { ok: false, reason: "--db project ref does not match --url" };
  }
  return { ok: true, ref: dbRef };
}

export function tokenPath(root: string): string {
  return join(root, TOKEN_FILE);
}

export function generateOwnershipToken(root: string, url: URL): string {
  const token = `ondelan-scan:${url.hostname}:${randomBytes(16).toString("hex")}`;
  writeFileSync(tokenPath(root), `${token}\n`, { encoding: "utf8", mode: 0o600 });
  return token;
}

export function readOwnershipToken(root: string): string | undefined {
  const p = tokenPath(root);
  if (!existsSync(p)) return undefined;
  return readFileSync(p, "utf8").trim();
}

export function parseOwnershipToken(token: string): { hostname: string; nonce: string } | undefined {
  const m = TOKEN_RE.exec(token.trim());
  if (!m?.[1] || !m[2]) return undefined;
  return { hostname: m[1], nonce: m[2] };
}

export function proveOwnershipInstructions(url: URL, token: string): string {
  return [
    "OWNERSHIP PROOF",
    "",
    `Place a file at:  ${url.origin}/.well-known/ondelan-scan.txt`,
    "with these exact contents (one line):",
    "",
    token,
    "",
    "Then run:",
    `  npx ondelan-scan --active --url ${url.origin} --i-own-this`,
    "",
    "Or pass --db with a TLS connection to db.<ref>.supabase.co / *.pooler.supabase.com for the same project.",
    "Active mode only targets this origin. Scan only projects you own.",
  ].join("\n");
}

export async function proveOwnership(input: OwnershipInput): Promise<OwnershipResult> {
  const parsed = parseHttpUrl(input.url);
  if (!parsed.ok) return { ok: false, reason: parsed.reason, exitCode: 2 };
  const target = parsed.url;

  if (!input.iOwnThis) {
    return {
      ok: false,
      reason:
        "Active mode requires --i-own-this. You must own this project. Probing systems you do not own is unauthorized.",
      exitCode: 2,
    };
  }

  if (input.db) {
    const proof = dbOwnershipProof(input.db, target);
    if (proof.ok) return { ok: true, target, method: "db" };
  }

  const token = readOwnershipToken(input.root);
  if (!token) {
    return {
      ok: false,
      reason:
        "No ownership proof. Run `npx ondelan-scan --prove-ownership --url <origin>` and publish the token, or pass --db for the same Supabase project (TLS, supabase host).",
      exitCode: 2,
    };
  }
  const fields = parseOwnershipToken(token);
  if (!fields || fields.hostname.toLowerCase() !== target.hostname.toLowerCase()) {
    return {
      ok: false,
      reason: `Ownership token is bound to a different host than ${target.hostname}. Generate a new token for this URL.`,
      exitCode: 2,
    };
  }

  const wellKnown = new URL("/.well-known/ondelan-scan.txt", target.origin);
  let res: Response;
  try {
    res = await net.fetch(wellKnown, {
      method: "GET",
      redirect: "manual",
      headers: { "user-agent": "ondelan-scan/0.1 (ownership-check)" },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "fetch failed";
    return {
      ok: false,
      reason: `Could not fetch ${wellKnown.origin}/.well-known/ondelan-scan.txt: ${msg}`,
      exitCode: 2,
    };
  }

  if (res.status >= 300 && res.status < 400) {
    const loc = res.headers.get("location") ?? "";
    try {
      const next = new URL(loc, wellKnown);
      if (next.origin !== target.origin) {
        return {
          ok: false,
          reason: `Refusing to follow cross-origin redirect from well-known file to ${next.origin}`,
          exitCode: 2,
        };
      }
      res = await net.fetch(next, {
        method: "GET",
        redirect: "error",
        headers: { "user-agent": "ondelan-scan/0.1 (ownership-check)" },
      });
    } catch {
      return { ok: false, reason: "Well-known ownership file redirected in a way we will not follow.", exitCode: 2 };
    }
  }

  if (!res.ok) {
    return {
      ok: false,
      reason: `Well-known ownership file returned HTTP ${res.status}. Publish the token at ${wellKnown.pathname} on ${target.origin}.`,
      exitCode: 2,
    };
  }
  const body = (await res.text()).trim();
  if (body !== token) {
    return {
      ok: false,
      reason: `Ownership token mismatch (expected ${redactSecret(token)}).`,
      exitCode: 2,
    };
  }
  return { ok: true, target, method: "well-known" };
}

export function activeConsentBanner(origin: string): string {
  return [
    "ACTIVE MODE (opt-in, read-only)",
    `Target origin: ${origin}`,
    "Ondelan Scan will send rate-limited GET/HEAD requests only to this origin.",
    "No writes, no deletes, no brute force.",
    "You confirmed with --i-own-this that you own this project.",
    `Database argument, if any, is treated as ${redactConnectionString("postgres://user:pass@host/db")} (redacted in logs).`,
  ].join("\n");
}
