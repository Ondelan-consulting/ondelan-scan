// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { isNonProductionPath } from "../_shared/skip-paths.js";
import { blankCodeComments, isTestPath } from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";

const SECRET_RPC =
  /\.rpc\s*\(\s*['"]([^'"]*(?:secret|vault)[^'"]*)['"]/gi;

const EMPTY_FALLBACK =
  /\?\?\s*['"]['"]|\|\|\s*['"]['"]/;

function destructureErrorAlias(before: string): string | undefined {
  const brace = before.lastIndexOf("{");
  if (brace < 0) return undefined;
  const inner = before.slice(brace);
  const aliased = /\berror\s*:\s*([A-Za-z_][\w]*)/.exec(inner);
  if (aliased?.[1]) return aliased[1];
  if (/\berror\b/.test(inner)) return "error";
  return undefined;
}

function errorChecked(after: string, alias: string | undefined, window: string): boolean {
  if (/\.error\b/.test(after) && /\bif\s*\(|throw\b|return\b|status:\s*5\d\d/.test(after)) {
    return true;
  }
  if (alias) {
    const ident = alias.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (new RegExp(`\\bif\\s*\\(\\s*${ident}\\b`).test(after)) return true;
    if (new RegExp(`\\b${ident}\\s*&&`).test(after)) return true;
    if (new RegExp(`throw[\\s\\S]{0,80}\\b${ident}\\b`).test(after)) return true;
  }
  if (/\.error\b/.test(window) && /\bif\s*\(/.test(window)) return true;
  return false;
}

const check: Check = {
  meta: {
    id: "silent-secret-read",
    skill: "silent-secret-read",
    title: "Secret RPC error ignored and execution continues",
    severity: "medium",
    category: "checklist",
    description:
      "Edge/server code that calls a vault or *secret* RPC, ignores error, and continues with an empty-string fallback (`data ?? ''`).",
    modes: ["static"],
    references: [
      {
        title: "CWE-390: Detection of Error Condition Without Action",
        url: "https://cwe.mitre.org/data/definitions/390.html",
      },
      {
        title: "OWASP: Error Handling",
        url: "https://owasp.org/www-community/Improper_Error_Handling",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      const rel = file.relPath.replace(/\\/g, "/");
      if (isNonProductionPath(rel) || isTestPath(rel)) continue;
      if (file.kind === "bundle" || file.kind === "client" || file.kind === "migration") continue;
      if (!/\.(t|j)sx?$/.test(rel)) continue;
      const src = blankCodeComments(file.content);
      SECRET_RPC.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = SECRET_RPC.exec(src)) !== null) {
        const windowStart = Math.max(0, m.index - 160);
        const window = src.slice(windowStart, m.index + 480);
        const before = src.slice(windowStart, m.index);
        const after = src.slice(m.index, m.index + 480);
        if (!EMPTY_FALLBACK.test(window)) continue;
        const alias = destructureErrorAlias(before);
        if (errorChecked(after, alias, window)) continue;
        findings.push(
          finding(check.meta, {
            title: `Secret RPC ${m[1]} continues after an ignored error`,
            evidence: evidence(file, m.index),
            message: `${rel} calls ${m[1]} and continues with an empty-string fallback without checking the RPC error. A failed secret read should fail closed (throw or 5xx), not proceed as if the secret were blank.`,
            fix: "Destructure error (or an alias) from the secret RPC and return 5xx or throw on failure. Do not continue with data ?? ''. Suggested, unreviewed.",
          }),
        );
        break;
      }
    }
    return findings;
  },
};

export default check;
