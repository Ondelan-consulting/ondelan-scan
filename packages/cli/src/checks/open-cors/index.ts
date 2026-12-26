// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { isNonProductionPath } from "../_shared/skip-paths.js";
import { stripCodeComments } from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";

const check: Check = {
  meta: {
    id: "open-cors",
    title: "Open CORS with credentials or wildcard origin",
    severity: "high",
    category: "cors",
    description:
      "Access-Control-Allow-Origin: * combined with credentials, or cors({ origin: '*' }), lets any website call your API as the user.",
    modes: ["static"],
    references: [
      {
        title: "CWE-942: Overly Permissive Cross-domain Whitelist",
        url: "https://cwe.mitre.org/data/definitions/942.html",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (file.kind === "bundle" || file.kind === "migration") continue;
      const rel = file.relPath.replace(/\\/g, "/");
      if (isNonProductionPath(rel) || /\.(md|mdx)$/i.test(rel)) continue;
      const body = stripCodeComments(file.content);
      const star =
        /Access-Control-Allow-Origin['":\s]*\*|origin:\s*['"]\*['"]|cors\(\s*\{[^}]*origin:\s*['"]\*['"]/i;
      const creds =
        /Access-Control-Allow-Credentials['":\s]*true|credentials:\s*true/i;
      const defaultCors = /app\.use\(\s*cors\(\s*\)\s*\)/.test(body);
      if (!star.test(body) && !defaultCors) continue;
      const idx = body.search(star) >= 0 ? file.content.search(star) : file.content.search(/cors\(\s*\)/);
      const withCreds = creds.test(file.content);
      findings.push(
        finding(check.meta, {
          title: withCreds
            ? "Wildcard CORS together with credentials"
            : "Wildcard or default-open CORS",
          severity: withCreds ? "critical" : "high",
          evidence: evidence(file, idx >= 0 ? idx : 0),
          message: withCreds
            ? `${file.relPath} reflects a wildcard origin and allows credentials. Any site can make authenticated browser calls to this API.`
            : `${file.relPath} sets a wildcard CORS origin (or app.use(cors()) with defaults). Lock this to your app origin.`,
          fix: "Set Access-Control-Allow-Origin to an explicit https origin you own. If you need cookies, never use *.",
        }),
      );
    }
    return findings;
  },
};

export default check;
