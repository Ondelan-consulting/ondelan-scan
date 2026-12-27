// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { isNonProductionPath } from "../_shared/skip-paths.js";
import { blankCodeComments, isTestPath } from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";

const SECRET_RPC =
  /\.rpc\s*\(\s*['"]([^'"]*(?:secret|vault)[^'"]*)['"]/gi;

const EMPTY_FALLBACK =
  /\?\?\s*['"]['"]|\|\|\s*['"]['"]|typeof\s+\w+\s*===\s*['"]string['"]\s*\?\s*\w+\s*:\s*['"]['"]/;

const HANDLED =
  /\.error\b|secretError|secret_read_failed|secret_read|resolve\w*Secret|status:\s*503|['"]request_failed['"]/;

const check: Check = {
  meta: {
    id: "silent-secret-read",
    skill: "silent-secret-read",
    title: "Secret RPC error ignored and execution continues",
    severity: "medium",
    category: "unauthenticated-routes",
    description:
      "Edge/server code that calls a vault or *secret* RPC, ignores error, and continues with data ?? '' or an empty-string fallback.",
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
        const windowStart = Math.max(0, m.index - 120);
        const window = src.slice(windowStart, m.index + 420);
        const rpcSlice = src.slice(m.index, m.index + 420);
        if (HANDLED.test(rpcSlice)) continue;
        const destructure = /\{\s*data\b/.test(src.slice(windowStart, m.index));
        const empty = EMPTY_FALLBACK.test(window);
        if (!destructure && !empty) continue;
        if (!empty && /,\s*error\b/.test(src.slice(windowStart, m.index))) continue;
        findings.push(
          finding(check.meta, {
            title: `Secret RPC ${m[1]} continues after an ignored error`,
            evidence: evidence(file, m.index),
            message: `${rel} calls ${m[1]} and continues with an empty fallback without checking error. A failed secret read should 503 (or throw) and must not proceed as if the secret were blank.`,
            fix: "Check error from the secret RPC. On failure log a status-only metric and return 503. Do not continue with data ?? ''. Suggested, unreviewed.",
          }),
        );
        break;
      }
    }
    return findings;
  },
};

export default check;
