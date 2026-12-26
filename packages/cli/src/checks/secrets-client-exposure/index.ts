// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { redactSecret } from "../../redact.js";
import { isSupabaseSecretJwt, matchSecrets } from "../../secrets.js";
import { evidence, leadingUseDirective, type IndexedFile } from "../../walk.js";
import { finding, type Check, type Finding } from "../types.js";

const PUBLIC_ENV_SECRET = /\b(?:NEXT_PUBLIC|VITE|PUBLIC)_[A-Z0-9_]*(?:SERVICE_ROLE|SECRET|SECRET_KEY|PRIVATE)[A-Z0-9_]*\b/g;

function isClientExposure(file: IndexedFile): boolean {
  return file.kind === "client" || file.kind === "bundle" || leadingUseDirective(file.content) === "client";
}

function isProvablyServerOnly(file: IndexedFile): boolean {
  if (file.kind === "server") return true;
  if (leadingUseDirective(file.content) === "server") return true;
  if (/\b(?:from|import)\s+["']server-only["']/.test(file.content)) return true;
  const n = file.relPath.replace(/\\/g, "/");
  return (
    /(^|\/)(app|pages)\/api\//i.test(n) ||
    /(^|\/)supabase\/functions\//i.test(n) ||
    /\.server\.(t|j)sx?$/i.test(n) ||
    /(^|\/)actions?\.(t|j)sx?$/i.test(n)
  );
}

function envLineIsPublic(line: string): boolean {
  return /^(NEXT_PUBLIC_|VITE_|PUBLIC_)/.test(line.trim());
}

function posixJoin(...parts: string[]): string {
  const out: string[] = [];
  for (const part of parts) {
    for (const p of part.replace(/\\/g, "/").split("/")) {
      if (!p || p === ".") continue;
      if (p === "..") {
        out.pop();
        continue;
      }
      out.push(p);
    }
  }
  return out.join("/");
}

function importerDir(rel: string): string {
  const n = rel.replace(/\\/g, "/");
  const i = n.lastIndexOf("/");
  return i === -1 ? "" : n.slice(0, i);
}

const IMPORT_SPEC =
  /\bfrom\s*["']([^"']+)["']|\bimport\s*\(\s*["']([^"']+)["']\s*\)|\brequire\s*\(\s*["']([^"']+)["']\s*\)|\bimport\s+["']([^"']+)["']/g;

function importSpecs(content: string): string[] {
  const out: string[] = [];
  for (const m of content.matchAll(IMPORT_SPEC)) {
    const spec = m[1] ?? m[2] ?? m[3] ?? m[4];
    if (spec) out.push(spec);
  }
  return out;
}

function candidateRels(fromRel: string, spec: string): string[] {
  const n = spec.replace(/\\/g, "/");
  const bases: string[] = [];
  if (n.startsWith("./") || n.startsWith("../")) {
    bases.push(posixJoin(importerDir(fromRel), n));
  } else if (n.startsWith("@/")) {
    const rest = n.slice(2);
    bases.push(posixJoin("src", rest), rest);
  } else {
    return [];
  }
  const exts = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"];
  const out: string[] = [];
  for (const base of bases) {
    const stripped = base.replace(/\.(tsx?|jsx?|mjs|cjs)$/i, "");
    out.push(base, stripped);
    for (const ext of exts) {
      out.push(`${stripped}${ext}`, `${stripped}/index${ext}`);
    }
  }
  return out;
}

/** Files imported (transitively) by `"use client"` / client components. */
function filesImportedByClient(files: IndexedFile[]): Set<string> {
  const byRel = new Map(files.map((f) => [f.relPath.replace(/\\/g, "/"), f]));
  const imported = new Set<string>();
  const queue: IndexedFile[] = files.filter(isClientExposure);
  const seen = new Set(queue.map((f) => f.relPath.replace(/\\/g, "/")));
  while (queue.length) {
    const file = queue.pop()!;
    for (const spec of importSpecs(file.content)) {
      for (const cand of candidateRels(file.relPath, spec)) {
        const hit = byRel.get(cand);
        if (!hit) continue;
        const key = hit.relPath.replace(/\\/g, "/");
        imported.add(key);
        if (!seen.has(key)) {
          seen.add(key);
          queue.push(hit);
        }
      }
    }
  }
  return imported;
}

function lineContaining(content: string, index: number): string {
  const start = content.lastIndexOf("\n", index - 1) + 1;
  const end = content.indexOf("\n", index);
  return content.slice(start, end === -1 ? undefined : end);
}

const check: Check = {
  meta: {
    id: "secrets-client-exposure",
    title: "Secret keys in client code or browser bundles",
    severity: "critical",
    category: "exposed-keys",
    description:
      "Flags Stripe/Supabase/LLM secret keys, Google AIza keys, and postgres:// URLs with passwords that would ship to the browser. Server-only files are not flagged as client exposure. A service_role JWT in any file that is not provably server-only is at least high.",
    modes: ["static"],
    references: [
      {
        title: "Supabase service role is a secret",
        url: "https://supabase.com/docs/guides/api/api-keys",
      },
      {
        title: "Stripe secret keys",
        url: "https://docs.stripe.com/keys-best-practices",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    const importedByClient = filesImportedByClient(ctx.files);

    for (const file of ctx.files) {
      const publicEnv = file.kind === "env";
      const rel = file.relPath.replace(/\\/g, "/");
      const clienty = isClientExposure(file) || importedByClient.has(rel);
      const serverOnly = isProvablyServerOnly(file);

      if (publicEnv) {
        for (const m of file.content.matchAll(PUBLIC_ENV_SECRET)) {
          if (m.index === undefined) continue;
          findings.push(
            finding(check.meta, {
              ruleId: "public-env-secret-name",
              title: "Public env var name looks like a secret",
              evidence: evidence(file, m.index),
              message: `${m[0]} would be inlined into the client bundle. Anon/publishable keys are fine; service_role and Stripe secret keys are not.`,
              fix: "Rename the variable so it is not NEXT_PUBLIC_/VITE_/PUBLIC_, keep it server-only, rotate the key, and stop committing it.",
            }),
          );
        }
      }

      for (const hit of matchSecrets(file.content)) {
        if (file.kind === "env" && !envLineIsPublic(lineContaining(file.content, hit.index))) {
          continue;
        }

        const serviceJwt = hit.id === "jwt" && isSupabaseSecretJwt(hit.value);
        if (serverOnly && !clienty) {
          continue;
        }
        if (!clienty && !publicEnv && !serviceJwt) {
          continue;
        }
        if (!clienty && !publicEnv && serviceJwt && serverOnly) {
          continue;
        }

        const severity = clienty || publicEnv ? "critical" : "high";
        findings.push(
          finding(check.meta, {
            ruleId: hit.id,
            severity,
            title: `${hit.title} exposed to the client`,
            evidence: evidence(file, hit.index),
            message: `${hit.title} ${redactSecret(hit.value)} appears in ${file.kind} file ${file.relPath}. Anyone can extract it from the browser or a built bundle.`,
            fix: "Move the secret to a server-only env var (no NEXT_PUBLIC_/VITE_ prefix), rotate the leaked key, and keep service_role / Stripe sk_ keys off the client. Anon and pk_ keys are expected in the browser.",
          }),
        );
      }
    }

    return findings;
  },
};

export default check;
