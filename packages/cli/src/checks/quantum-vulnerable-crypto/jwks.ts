// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { ScanFetch } from "../../net.js";
import { net } from "../../net.js";
import { finding, type CheckMeta, type Finding, type ScanContext, type Severity } from "../types.js";

export const JWKS_SKIP_ID = "quantum-vulnerable-crypto:jwks";
export const JWKS_MAX_BYTES = 64 * 1024;
export const JWKS_TIMEOUT_MS = 5_000;
export const JWKS_HINT =
  "Pass --jwks <url> (repeatable) or --supabase-url https://<ref>.supabase.co to fetch the public JWKS (HTTPS GET only, no credentials, no telemetry). Never auto-fetched.";

const USER_AGENT = "ondelan-scan (public-jwks; no credentials)";
const PRIVATE_JWK_FIELDS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] as const;

const FIX_SIG =
  "Replace signatures with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). Suggested, unreviewed.";
const FIX_KEM =
  "Replace key establishment with ML-KEM (FIPS 203) or hybrid X25519MLKEM768. Suggested, unreviewed.";
const FIX_JWT =
  "For JWTs, migrate to ML-DSA/SLH-DSA when the stack allows it. Interim: RS256 or PS256 with RSA-3072+, or ES384. Suggested, unreviewed.";

const MSG_ECC =
  "NIST deprecated elliptic curves smaller than 384 bits (P-256, Ed25519, secp256k1, P-224) on 30 Dec 2026. They are disallowed for new signatures and new key establishment after 2027-12-31. Verifying existing signatures remains legacy use. Standalone X25519 is reported separately.";
const FIX_ECC = `${FIX_KEM} ${FIX_SIG} ${FIX_JWT} Deadline for new use: 2027-12-31.`;

const MSG_X25519 =
  "Standalone X25519 is a curve under 384 bits. NIST deprecated it on 30 Dec 2026 and disallows it for new key establishment after 2027-12-31. Hybrid X25519MLKEM768 / X25519Kyber768 is not flagged.";
const FIX_X25519 = `${FIX_KEM} Prefer hybrid X25519MLKEM768 rather than X25519 alone. Deadline for new use: 2027-12-31.`;

const MSG_P384 =
  "P-384 and P-521 stay acceptable through 2028, become deprecated after 2028-12-31, and are disallowed for new signatures and key establishment from 2033. Prefer PQC for new signing.";
const FIX_P384 = `${FIX_SIG} ES384 is an interim JWT algorithm until ML-DSA/SLH-DSA is available. Deprecated after 2028-12-31; disallowed 2033.`;

const HMAC_ALGS = new Set(["HS256", "HS384", "HS512", "HS1"]);

const SUPABASE_HOST = /^[a-z0-9]+\.supabase\.co$/i;
const SUPABASE_URL_RE = /https:\/\/[a-z0-9]+\.supabase\.co\b/gi;

export type JwksFetchFailure =
  | "non-https"
  | "credentials-in-url"
  | "timeout"
  | "oversize"
  | "cross-host-redirect"
  | "invalid-json"
  | "http-error"
  | "network";

export interface JwksFetchError {
  ok: false;
  reason: JwksFetchFailure;
  message: string;
  url: string;
}

export interface JwksFetchOk {
  ok: true;
  url: string;
  document: unknown;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function redactUrl(raw: string): string {
  try {
    const u = new URL(raw);
    u.username = "";
    u.password = "";
    u.search = "";
    u.hash = "";
    return u.href;
  } catch {
    return "https://(invalid-url)";
  }
}

export function parsePublicHttpsUrl(raw: string): { ok: true; url: URL } | { ok: false; reason: string } {
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    return { ok: false, reason: "must be an absolute HTTPS URL" };
  }
  if (url.protocol !== "https:") {
    return { ok: false, reason: "must be https (refusing non-https JWKS)" };
  }
  if (url.username || url.password) {
    return { ok: false, reason: "must not include credentials" };
  }
  if (!url.hostname) {
    return { ok: false, reason: "must include a hostname" };
  }
  return { ok: true, url };
}

export function parseSupabaseProjectUrl(
  raw: string,
): { ok: true; origin: string; jwks: string } | { ok: false; reason: string } {
  const parsed = parsePublicHttpsUrl(raw);
  if (!parsed.ok) return parsed;
  if (!SUPABASE_HOST.test(parsed.url.hostname)) {
    return {
      ok: false,
      reason: "must be https://<ref>.supabase.co (project API host, not db.* or a custom domain)",
    };
  }
  const origin = parsed.url.origin.toLowerCase();
  return { ok: true, origin, jwks: `${origin}/auth/v1/.well-known/jwks.json` };
}

export function deriveSupabaseJwksUrl(raw: string): string | undefined {
  const parsed = parseSupabaseProjectUrl(raw);
  return parsed.ok ? parsed.jwks : undefined;
}

export function findSupabaseProjectUrls(files: { content: string }[]): string[] {
  const found = new Set<string>();
  for (const file of files) {
    const re = new RegExp(SUPABASE_URL_RE.source, SUPABASE_URL_RE.flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(file.content)) !== null) {
      const parsed = parseSupabaseProjectUrl(m[0] ?? "");
      if (parsed.ok) found.add(parsed.origin);
      if (m[0]?.length === 0) re.lastIndex += 1;
    }
  }
  return [...found].sort();
}

function b64urlToBytes(s: string): Buffer | undefined {
  if (!s || typeof s !== "string") return undefined;
  try {
    const pad = "=".repeat((4 - (s.length % 4)) % 4);
    const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + pad;
    const buf = Buffer.from(b64, "base64");
    return buf.length ? buf : undefined;
  } catch {
    return undefined;
  }
}

/** Bit length of an RSA modulus JWK `n` (base64url). Leading zero bytes are skipped. */
export function rsaModulusBits(n: string): number | undefined {
  const buf = b64urlToBytes(n);
  if (!buf) return undefined;
  let i = 0;
  while (i < buf.length && buf[i] === 0) i += 1;
  if (i >= buf.length) return undefined;
  const first = buf[i]!;
  let bits = (buf.length - i) * 8;
  for (let mask = 0x80; mask !== 0 && (first & mask) === 0; mask >>= 1) bits -= 1;
  return bits > 0 ? bits : undefined;
}

export function hasPrivateJwkParams(key: Record<string, unknown>): boolean {
  return PRIVATE_JWK_FIELDS.some((field) => field in key && key[field] != null && key[field] !== "");
}

function strField(key: Record<string, unknown>, name: string): string | undefined {
  const v = key[name];
  return typeof v === "string" && v.trim() ? v.trim() : undefined;
}

function evidenceFor(sourceUrl: string, kid: string | undefined, alg: string | undefined, extra?: string): string {
  const parts = [`GET ${redactUrl(sourceUrl)}`];
  if (kid) parts.push(`kid=${kid}`);
  if (alg) parts.push(`alg=${alg}`);
  if (extra) parts.push(extra);
  return parts.join(" ");
}

type ClassifiedKey =
  | { kind: "private-leak"; kid?: string; alg?: string }
  | { kind: "hmac"; kid?: string; alg?: string }
  | {
      kind: "finding";
      ruleId: string;
      severity: Severity;
      title: string;
      message: string;
      fix: string;
      kid?: string;
      alg?: string;
    }
  | { kind: "ok"; kid?: string; alg?: string }
  | { kind: "skip"; kid?: string; alg?: string };

function classifyByCurve(crv: string, alg: string | undefined): ClassifiedKey | undefined {
  const c = crv.trim();
  const a = (alg ?? "").toUpperCase();
  if (/^(P-256|prime256v1|secp256r1|NIST256p)$/i.test(c) || a === "ES256") {
    return {
      kind: "finding",
      ruleId: "ecc-under-384",
      severity: "medium",
      title: "ECC under 384 bits for new signatures or key establishment",
      message: MSG_ECC,
      fix: FIX_ECC,
      alg: alg,
    };
  }
  if (/^(secp256k1)$/i.test(c) || a === "ES256K") {
    return {
      kind: "finding",
      ruleId: "ecc-under-384",
      severity: "medium",
      title: "ECC under 384 bits for new signatures or key establishment",
      message: MSG_ECC,
      fix: FIX_ECC,
      alg: alg,
    };
  }
  if (/^(P-224|secp224r1|NIST224p)$/i.test(c)) {
    return {
      kind: "finding",
      ruleId: "ecc-under-384",
      severity: "medium",
      title: "ECC under 384 bits for new signatures or key establishment",
      message: MSG_ECC,
      fix: FIX_ECC,
      alg: alg,
    };
  }
  if (/^Ed25519$/i.test(c) || (a === "EDDSA" && (!c || /^Ed25519$/i.test(c)))) {
    return {
      kind: "finding",
      ruleId: "ecc-under-384",
      severity: "medium",
      title: "ECC under 384 bits for new signatures or key establishment",
      message: MSG_ECC,
      fix: FIX_ECC,
      alg: alg,
    };
  }
  if (/^X25519$/i.test(c)) {
    return {
      kind: "finding",
      ruleId: "x25519-alone",
      severity: "medium",
      title: "Standalone X25519 key establishment",
      message: MSG_X25519,
      fix: FIX_X25519,
      alg: alg,
    };
  }
  if (/^(P-384|secp384r1|prime384v1)$/i.test(c) || a === "ES384") {
    return {
      kind: "finding",
      ruleId: "p384-p521-signing",
      severity: "low",
      title: "P-384 or P-521 used for new signing (deprecated after 2028)",
      message: MSG_P384,
      fix: FIX_P384,
      alg: alg,
    };
  }
  if (/^(P-521|secp521r1)$/i.test(c) || a === "ES512") {
    return {
      kind: "finding",
      ruleId: "p384-p521-signing",
      severity: "low",
      title: "P-384 or P-521 used for new signing (deprecated after 2028)",
      message: MSG_P384,
      fix: FIX_P384,
      alg: alg,
    };
  }
  return undefined;
}

function classifyRsa(size: number, alg: string | undefined): ClassifiedKey {
  if (size < 2048) {
    return {
      kind: "finding",
      ruleId: "rsa-under-2048",
      severity: "high",
      title: "RSA under 2048 bits (already disallowed)",
      message: `RSA-${size} is already disallowed for new signatures and key establishment (NIST SP 800-131A Rev. 2).`,
      fix: `${FIX_SIG} ${FIX_KEM} Do not generate RSA keys under 2048 bits. Interim: RSA-3072+ or RS256/PS256.`,
      alg,
    };
  }
  if (size < 3072) {
    return {
      kind: "finding",
      ruleId: "rsa-under-3072",
      severity: "low",
      title: "RSA under 3072 bits for new signing or key establishment",
      message: `RSA-${size} is deprecated after 2028-12-31 and planned disallowed after 2032-12-31 under the NIST 30 Dec 2026 schedule.`,
      fix: `${FIX_SIG} ${FIX_KEM} Interim: RSA-3072+ or RS256/PS256 with a 3072-bit key. Deprecated after 2028-12-31; disallowed 2033.`,
      alg,
    };
  }
  return { kind: "ok" };
}

function classifyByAlg(alg: string): ClassifiedKey | undefined {
  const a = alg.toUpperCase();
  if (HMAC_ALGS.has(a) || a.startsWith("HS")) return { kind: "hmac", alg };
  if (a === "ES256" || a === "ES256K" || a === "EDDSA") {
    return {
      kind: "finding",
      ruleId: "ecc-under-384",
      severity: "medium",
      title: "ECC under 384 bits for new signatures or key establishment",
      message: MSG_ECC,
      fix: FIX_ECC,
      alg,
    };
  }
  if (a === "ES384" || a === "ES512") {
    return {
      kind: "finding",
      ruleId: "p384-p521-signing",
      severity: "low",
      title: "P-384 or P-521 used for new signing (deprecated after 2028)",
      message: MSG_P384,
      fix: FIX_P384,
      alg,
    };
  }
  return undefined;
}

export function classifyJwk(key: unknown): ClassifiedKey {
  if (!isRecord(key)) return { kind: "skip" };
  const kid = strField(key, "kid");
  const alg = strField(key, "alg");
  const kty = strField(key, "kty");
  const crv = strField(key, "crv");
  if (hasPrivateJwkParams(key)) {
    return { kind: "private-leak", kid, alg };
  }
  if (kty && /^oct$/i.test(kty)) {
    return { kind: "hmac", kid, alg: alg ?? "HS256" };
  }
  if (alg && HMAC_ALGS.has(alg.toUpperCase())) {
    return { kind: "hmac", kid, alg };
  }
  if (kty && /^EC$/i.test(kty) && crv) {
    const byCurve = classifyByCurve(crv, alg);
    if (byCurve && byCurve.kind === "finding") return { ...byCurve, kid, alg: byCurve.alg ?? alg };
    if (byCurve) return { ...byCurve, kid };
  }
  if (kty && /^OKP$/i.test(kty) && crv) {
    const byCurve = classifyByCurve(crv, alg);
    if (byCurve && byCurve.kind === "finding") return { ...byCurve, kid, alg: byCurve.alg ?? alg };
    if (byCurve) return { ...byCurve, kid };
  }
  if (kty && /^RSA$/i.test(kty)) {
    const n = strField(key, "n");
    if (!n) return { kind: "skip" };
    const bits = rsaModulusBits(n);
    if (bits === undefined) return { kind: "skip" };
    const rsa = classifyRsa(bits, alg);
    if (rsa.kind === "finding") return { ...rsa, kid };
    return rsa;
  }
  if (crv) {
    const byCurve = classifyByCurve(crv, alg);
    if (byCurve && byCurve.kind === "finding") return { ...byCurve, kid, alg: byCurve.alg ?? alg };
  }
  if (alg) {
    const byAlg = classifyByAlg(alg);
    if (byAlg && byAlg.kind === "finding") return { ...byAlg, kid };
    if (byAlg) return { ...byAlg, kid };
  }
  return { kind: "ok" };
}

export function findingsFromJwks(meta: CheckMeta, sourceUrl: string, document: unknown): Finding[] {
  if (!isRecord(document)) return [];
  const keysRaw = document.keys;
  const keys = Array.isArray(keysRaw) ? keysRaw : [];
  const out: Finding[] = [];
  let hmacCount = 0;
  let otherCount = 0;

  for (const key of keys) {
    const classified = classifyJwk(key);
    const kid = classified.kind === "skip" || classified.kind === "ok" ? undefined : classified.kid;
    const alg = classified.kind === "skip" || classified.kind === "ok" ? undefined : classified.alg;
    if (classified.kind === "private-leak") {
      otherCount += 1;
      out.push(
        finding(meta, {
          ruleId: "jwks-private-params",
          severity: "critical",
          title: "Public JWKS exposes private key parameters",
          evidence: evidenceFor(sourceUrl, kid, alg, "(private JWK parameters present)"),
          message: `${redactUrl(sourceUrl)}: A JWK in this JWKS includes private parameters (d, p, q, or equivalent). Public JWKS documents must contain public keys only. Rotate the key immediately. Private fields are not printed.`,
          fix: "Remove private key material from the JWKS endpoint, rotate the leaked key, and publish only public parameters (kty, crv, x, y, n, e, kid, alg, use). Suggested, unreviewed.",
        }),
      );
      continue;
    }
    if (classified.kind === "hmac") {
      hmacCount += 1;
      continue;
    }
    if (classified.kind === "finding") {
      otherCount += 1;
      out.push(
        finding(meta, {
          ruleId: classified.ruleId,
          severity: classified.severity,
          title: classified.title,
          evidence: evidenceFor(sourceUrl, classified.kid, classified.alg),
          message: `${redactUrl(sourceUrl)}: kid=${classified.kid ?? "(none)"} alg=${classified.alg ?? "(none)"}. ${classified.message}`,
          fix: classified.fix,
        }),
      );
      continue;
    }
    if (classified.kind === "ok") otherCount += 1;
  }

  if (keys.length === 0 || (hmacCount > 0 && otherCount === 0 && out.length === 0)) {
    out.push(
      finding(meta, {
        ruleId: "jwks-hmac-or-empty",
        severity: "info",
        title: "JWKS has no public keys (legacy shared-secret signing)",
        evidence: evidenceFor(sourceUrl, undefined, keys.length === 0 ? undefined : "HS256"),
        message: `${redactUrl(sourceUrl)}: This JWKS has ${keys.length === 0 ? "no keys" : "only HMAC/HS256 keys"}. Tokens are likely signed with a shared secret (legacy HS256). HMAC is not a public-key algorithm on the NIST PQC schedule for signatures; migrate to asymmetric keys.`,
        fix: `${FIX_JWT} Then move to ML-DSA or SLH-DSA. Suggested, unreviewed.`,
      }),
    );
  }
  return out;
}

function timeoutSignal(): AbortSignal {
  return AbortSignal.timeout(JWKS_TIMEOUT_MS);
}

function isTimeoutError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const name = "name" in err ? String(err.name) : "";
  const code = "code" in err ? String(err.code) : "";
  return name === "TimeoutError" || name === "AbortError" || code === "ABORT_ERR" || /timeout|aborted/i.test(String(err));
}

async function readCappedBody(res: Response): Promise<{ ok: true; text: string } | { ok: false; reason: "oversize" }> {
  const cl = res.headers.get("content-length");
  if (cl) {
    const n = Number(cl);
    if (Number.isFinite(n) && n > JWKS_MAX_BYTES) return { ok: false, reason: "oversize" };
  }
  const body = res.body;
  if (body && typeof body.getReader === "function") {
    const reader = body.getReader();
    const chunks: Uint8Array[] = [];
    let received = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        received += value.byteLength;
        if (received > JWKS_MAX_BYTES) {
          await reader.cancel().catch(() => undefined);
          return { ok: false, reason: "oversize" };
        }
        chunks.push(value);
      }
    }
    return { ok: true, text: Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8") };
  }
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.byteLength > JWKS_MAX_BYTES) return { ok: false, reason: "oversize" };
  return { ok: true, text: buf.toString("utf8") };
}

function sameHost(a: URL, b: URL): boolean {
  return a.hostname.toLowerCase() === b.hostname.toLowerCase();
}

const GET_INIT = (signal?: AbortSignal): RequestInit => ({
  method: "GET",
  redirect: "manual",
  credentials: "omit",
  signal,
  headers: {
    accept: "application/json",
    "user-agent": USER_AGENT,
  },
});

export async function fetchPublicJwks(rawUrl: string, fetchFn: ScanFetch = net.fetch): Promise<JwksFetchOk | JwksFetchError> {
  const parsed = parsePublicHttpsUrl(rawUrl);
  if (!parsed.ok) {
    const reason: JwksFetchFailure = /credentials/.test(parsed.reason) ? "credentials-in-url" : "non-https";
    return { ok: false, reason, message: parsed.reason, url: redactUrl(rawUrl) };
  }
  const start = parsed.url;
  const signal = timeoutSignal();
  let res: Response;
  try {
    res = await fetchFn(start, GET_INIT(signal));
  } catch (err) {
    if (isTimeoutError(err)) {
      return { ok: false, reason: "timeout", message: "JWKS fetch timed out", url: start.href };
    }
    return {
      ok: false,
      reason: "network",
      message: err instanceof Error ? err.message : "JWKS fetch failed",
      url: start.href,
    };
  }

  if (res.status >= 300 && res.status < 400) {
    const loc = res.headers.get("location") ?? "";
    if (!loc) {
      return { ok: false, reason: "http-error", message: `HTTP ${res.status} redirect without Location`, url: start.href };
    }
    let next: URL;
    try {
      next = new URL(loc, start);
    } catch {
      return { ok: false, reason: "http-error", message: "JWKS redirect Location is not a valid URL", url: start.href };
    }
    if (next.protocol !== "https:") {
      return { ok: false, reason: "non-https", message: "Refusing non-https JWKS redirect", url: start.href };
    }
    if (!sameHost(start, next)) {
      return {
        ok: false,
        reason: "cross-host-redirect",
        message: `Refusing to follow cross-host redirect from ${start.hostname} to ${next.hostname}`,
        url: start.href,
      };
    }
    try {
      res = await fetchFn(next, { ...GET_INIT(signal), redirect: "error" });
    } catch (err) {
      if (isTimeoutError(err)) {
        return { ok: false, reason: "timeout", message: "JWKS fetch timed out", url: next.href };
      }
      return {
        ok: false,
        reason: "cross-host-redirect",
        message: "JWKS redirected in a way we will not follow",
        url: start.href,
      };
    }
  }

  if (!res.ok) {
    return {
      ok: false,
      reason: "http-error",
      message: `JWKS HTTP ${res.status}`,
      url: start.href,
    };
  }

  const body = await readCappedBody(res);
  if (!body.ok) {
    return { ok: false, reason: "oversize", message: `JWKS response exceeded ${JWKS_MAX_BYTES} bytes`, url: start.href };
  }

  let document: unknown;
  try {
    document = JSON.parse(body.text) as unknown;
  } catch {
    return { ok: false, reason: "invalid-json", message: "JWKS response was not valid JSON", url: start.href };
  }
  if (!isRecord(document)) {
    return { ok: false, reason: "invalid-json", message: "JWKS response was not a JSON object", url: start.href };
  }
  return { ok: true, url: start.href, document };
}

function skipMessage(err: JwksFetchError): string {
  switch (err.reason) {
    case "non-https":
      return `Refused non-https JWKS URL. ${JWKS_HINT}`;
    case "credentials-in-url":
      return "Refused JWKS URL because it included credentials. Pass a public https URL with no userinfo.";
    case "timeout":
      return `JWKS fetch timed out (${err.url}).`;
    case "oversize":
      return `JWKS response exceeded the ${JWKS_MAX_BYTES}-byte cap (${err.url}).`;
    case "cross-host-redirect":
      return `${err.message}.`;
    case "invalid-json":
      return `JWKS response was not valid JSON (${err.url}). Treated as untrusted input.`;
    case "http-error":
      return `${err.message} (${err.url}).`;
    default:
      return `JWKS fetch failed (${err.url}): ${err.message}`;
  }
}

export function collectJwksTargets(jwksUrls: string[] | undefined, supabaseUrl: string | undefined): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (href: string) => {
    if (seen.has(href)) return;
    seen.add(href);
    out.push(href);
  };
  for (const raw of jwksUrls ?? []) {
    const parsed = parsePublicHttpsUrl(raw);
    if (parsed.ok) add(parsed.url.href);
    else add(raw.trim());
  }
  if (supabaseUrl) {
    const derived = parseSupabaseProjectUrl(supabaseUrl);
    if (derived.ok) add(derived.jwks);
    else add(supabaseUrl.trim());
  }
  return out;
}

export async function scanLiveJwks(ctx: ScanContext, meta: CheckMeta): Promise<Finding[]> {
  const targets = collectJwksTargets(ctx.jwksUrls, ctx.supabaseUrl);
  if (targets.length === 0) {
    const found = findSupabaseProjectUrls(ctx.files);
    if (found.length) {
      ctx.recordSkip?.(
        JWKS_SKIP_ID,
        `Found a Supabase project URL in the source. ${JWKS_HINT}`,
      );
    }
    return [];
  }

  const findings: Finding[] = [];
  const fetchFn = ctx.fetch ?? net.fetch;
  for (const url of targets) {
    const result = await fetchPublicJwks(url, fetchFn);
    if (!result.ok) {
      ctx.recordSkip?.(JWKS_SKIP_ID, skipMessage(result));
      continue;
    }
    findings.push(...findingsFromJwks(meta, result.url, result.document));
  }
  return findings;
}
