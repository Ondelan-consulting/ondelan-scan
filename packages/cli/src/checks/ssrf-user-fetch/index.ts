// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { has, isTestPath } from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";

const USER_URL_ASSIGN =
  /(?:const|let|var)\s+(url|uri|target|endpoint|webhookUrl|imageUrl|fetchUrl)\s*=\s*(?:await\s+)?[\s\S]{0,80}(?:searchParams|req(?:uest)?\.(?:json|body|query)|body\.(?:url|uri|endpoint))/i;

const USER_URL_DESTRUCTURE =
  /(?:const|let|var)\s*\{[\s\S]{0,80}\b(url|uri|endpoint|webhook|href|target)\b[\s\S]{0,80}\}\s*=\s*(?:await\s+)?(?:req(?:uest)?\.json\s*\(|body|req(?:uest)?\.body)/i;

const FETCH_USER_VAR =
  /fetch\s*\(\s*(?:await\s+)?(url|uri|target|endpoint|webhookUrl|imageUrl|fetchUrl|href)\s*[,)]/;

const FETCH_DIRECT =
  /fetch\s*\(\s*(?:await\s+)?(?:searchParams\.get\(\s*['"](?:url|uri|src|href|image)['"]|body\.(?:url|uri|endpoint|webhook|href)|req(?:uest)?\.(?:query|body)\.(?:url|uri))/i;

const GUARD =
  /ALLOWED_HOSTS|allow(?:ed)?Hosts|isPrivateIp|isPrivateIP|blockedHosts|ssrfGuard|isSafeUrl|validateUrl|UNSAFE_HOST|private.?range|169\.254\.169\.254|url\.hostname|parsed\.hostname/i;

const check: Check = {
  meta: {
    id: "ssrf-user-fetch",
    skill: "ssrf-user-fetch",
    title: "Server fetch of a user-controlled URL without a host allowlist",
    severity: "high",
    category: "unauthenticated-routes",
    description:
      "Request body, searchParams, or tool input passed straight into server-side fetch without an allowlist or private-IP guard (SSRF).",
    modes: ["static"],
    references: [
      {
        title: "CWE-918: Server-Side Request Forgery",
        url: "https://cwe.mitre.org/data/definitions/918.html",
      },
      {
        title: "OWASP Server-Side Request Forgery",
        url: "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (file.kind === "bundle" || file.kind === "migration" || file.kind === "client") continue;
      if (isTestPath(file.relPath)) continue;
      if (!/\.(t|j)sx?$/.test(file.relPath)) continue;
      if (has(file.content, GUARD)) continue;
      const assigned = has(file.content, USER_URL_ASSIGN) || has(file.content, USER_URL_DESTRUCTURE);
      const fetched = has(file.content, FETCH_USER_VAR) || has(file.content, FETCH_DIRECT);
      if (!assigned && !has(file.content, FETCH_DIRECT)) continue;
      if (!fetched) continue;
      const idx = file.content.search(FETCH_DIRECT);
      const idx2 = file.content.search(FETCH_USER_VAR);
      findings.push(
        finding(check.meta, {
          title: "User-controlled URL passed to server-side fetch",
          evidence: evidence(file, idx >= 0 ? idx : idx2 >= 0 ? idx2 : 0),
          message: `${file.relPath} takes a URL from the request or tool input and passes it to fetch with no host allowlist or private-IP block. Callers can hit cloud metadata or internal services.`,
          fix: "Parse the URL, allowlist hostnames, reject private/link-local/metadata IPs, then request only the parsed href. Suggested, unreviewed.",
        }),
      );
    }
    return findings;
  },
};

export default check;
