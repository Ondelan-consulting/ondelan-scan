// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { isNonProductionPath } from "../_shared/skip-paths.js";
import {
  AUTH_CHECK,
  NON_JWT_AUTH,
  blankCodeComments,
  handlerSpan,
  isHttpEndpointFile,
  isTestPath,
  matchingPair,
} from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";

const SERVICE_KEY =
  /SERVICE_ROLE|service_role_key|serviceRoleKey|SUPABASE_SERVICE_ROLE/i;

const AUTHZ_CALL =
  /getUser\s*\(|requireAuth|getClaims\s*\(|authorize\s*\(|\brpc\s*\(\s*['"][^'"]*auth/i;

function collectKeyVars(src: string): Set<string> {
  const out = new Set<string>();
  const re =
    /(?:const|let|var)\s+(\w+)\s*=\s*(?:Deno\.env\.get|process\.env)[\s\S]{0,80}SERVICE_ROLE/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src)) !== null) out.add(m[1]!);
  return out;
}

function collectServiceClients(src: string, keyVars: Set<string>): Set<string> {
  const out = new Set<string>();
  const re =
    /(?:const|let|var)\s+(\w+)\s*=\s*(?:await\s+)?(create(?:ServiceRole)?Client|createServiceClient)\s*\(/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src)) !== null) {
    const open = src.indexOf("(", m.index + m[0].length - 1);
    const close = matchingPair(src, open);
    const args = close > open ? src.slice(open, close + 1) : src.slice(open, open + 240);
    const ctor = m[2] ?? "";
    if (/createService(Role)?Client/i.test(ctor) || SERVICE_KEY.test(args)) {
      out.add(m[1]!);
      continue;
    }
    for (const v of keyVars) {
      if (new RegExp(`\\b${v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`).test(args)) {
        out.add(m[1]!);
        break;
      }
    }
  }
  return out;
}

function storageCallIndexes(src: string, clients: Set<string>): number[] {
  const hits: number[] = [];
  for (const name of clients) {
    const ident = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp(
      `\\b${ident}\\s*\\.\\s*storage\\s*\\.\\s*from\\s*\\([\\s\\S]{0,120}\\)\\s*\\.\\s*(?:download|createSignedUrl|createSignedUrls)\\s*\\(`,
    );
    const idx = src.search(re);
    if (idx >= 0) hits.push(idx);
  }
  return hits;
}

function namedFunctions(src: string): { name: string; start: number; end: number }[] {
  const out: { name: string; start: number; end: number }[] = [];
  const re =
    /(?:async\s+function\s+|function\s+)([A-Za-z_][\w]*)\s*\(|(?:const|let|var)\s+([A-Za-z_][\w]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_][\w]*)\s*=>/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src)) !== null) {
    const name = m[1] ?? m[2];
    if (!name) continue;
    const brace = src.indexOf("{", m.index);
    if (brace < 0 || brace > m.index + 120) continue;
    const end = matchingPair(src, brace);
    if (end < 0) continue;
    out.push({ name, start: brace, end });
  }
  return out;
}

function firstAuthIndex(src: string, start: number, end: number): number {
  const slice = src.slice(start, end);
  const patterns = [AUTH_CHECK, NON_JWT_AUTH, AUTHZ_CALL];
  let best = -1;
  for (const re of patterns) {
    const idx = slice.search(re);
    if (idx >= 0 && (best < 0 || idx < best)) best = idx;
  }
  return best < 0 ? -1 : start + best;
}

const check: Check = {
  meta: {
    id: "service-role-storage-authz",
    skill: "service-role-storage-authz",
    title: "Service-role Storage access before user authorization",
    severity: "high",
    category: "unauthenticated-routes",
    description:
      "HTTP handlers that download or sign Storage objects with a service-role client before authenticating the caller (JWT, cron secret, or webhook signature).",
    modes: ["static"],
    references: [
      {
        title: "CWE-862: Missing Authorization",
        url: "https://cwe.mitre.org/data/definitions/862.html",
      },
      {
        title: "Supabase Storage: securing uploads and downloads",
        url: "https://supabase.com/docs/guides/storage/security/access-control",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      const rel = file.relPath.replace(/\\/g, "/");
      if (isNonProductionPath(rel) || isTestPath(rel)) continue;
      if (!/(^|\/)supabase\/functions\//i.test(rel) && !isHttpEndpointFile(rel, file.content)) {
        continue;
      }
      if (/(^|\/)_shared\//i.test(rel)) continue;
      if (!isHttpEndpointFile(rel, file.content)) continue;
      const src = blankCodeComments(file.content);
      const clients = collectServiceClients(src, collectKeyVars(src));
      if (!clients.size) continue;
      const span = handlerSpan(src);
      if (!span) continue;
      const handler = src.slice(span.start, span.end);
      const direct = storageCallIndexes(handler, clients).map((i) => span.start + i);
      const helpers = namedFunctions(src).filter((fn) => {
        const body = src.slice(fn.start, fn.end);
        return storageCallIndexes(body, clients).length > 0;
      });
      const helperCalls: number[] = [];
      for (const fn of helpers) {
        const ident = fn.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const call = new RegExp(`\\b${ident}\\s*\\(`);
        const idx = handler.search(call);
        if (idx >= 0) helperCalls.push(span.start + idx);
      }
      const storageHits = [...direct, ...helperCalls];
      if (!storageHits.length) continue;
      const storageIdx = Math.min(...storageHits);
      const authIdx = firstAuthIndex(src, span.start, span.end);
      if (authIdx >= 0 && authIdx < storageIdx) continue;
      findings.push(
        finding(check.meta, {
          title: `Service-role Storage used before caller authz in ${rel.split("/").slice(-2).join("/")}`,
          evidence: evidence(file, storageIdx),
          message: `${rel} reads Storage with a client constructed from the service role key before getUser / requireAuth / a cron or webhook check. Service role bypasses Storage RLS.`,
          fix: "Authenticate the caller first (JWT, cron secret, or webhook signature), then download with the service-role client. Suggested, unreviewed.",
        }),
      );
    }
    return findings;
  },
};

export default check;
