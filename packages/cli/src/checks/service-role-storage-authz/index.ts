// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { isNonProductionPath } from "../_shared/skip-paths.js";
import { AUTH_CHECK, blankCodeComments, isHttpEndpointFile, isTestPath } from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";

const SERVICE_STORAGE =
  /\b(?:admin|service|serviceClient|serviceRoleClient|svc)\s*\.\s*storage\s*\.\s*from\s*\(/;

const STORAGE_READ =
  /\.storage\s*\.\s*from\s*\([\s\S]{0,120}\)\s*\.\s*(?:download|createSignedUrl|createSignedUrls)\s*\(/;

const AUTHZ_CALL =
  /getUser\s*\(|requireAuth|auth_can_access|rpc\s*\(\s*['"]auth_can_|getClaims\s*\(|authorize\s*\(/i;

const check: Check = {
  meta: {
    id: "service-role-storage-authz",
    skill: "service-role-storage-authz",
    title: "Service-role Storage access before user authorization",
    severity: "high",
    category: "unauthenticated-routes",
    description:
      "Edge Function handlers that download or sign Storage objects with a service-role client before getUser / requireAuth / an auth_can_* RPC.",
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
      if (!/(^|\/)supabase\/functions\//i.test(rel)) continue;
      if (/(^|\/)_shared\//i.test(rel)) continue;
      if (!isHttpEndpointFile(rel, file.content)) continue;
      const src = blankCodeComments(file.content);
      if (!SERVICE_STORAGE.test(src) && !STORAGE_READ.test(src)) continue;
      if (!SERVICE_STORAGE.test(src) && !/SERVICE_ROLE|createServiceClient/.test(src)) continue;
      const storageIdx = indexOf(src, [SERVICE_STORAGE, STORAGE_READ]);
      if (storageIdx < 0) continue;
      const authIdx = indexOf(src, [AUTHZ_CALL, AUTH_CHECK]);
      if (authIdx >= 0 && authIdx < storageIdx) continue;
      findings.push(
        finding(check.meta, {
          title: `Service-role Storage used before user authz in ${rel.split("/").slice(-2).join("/")}`,
          evidence: evidence(file, storageIdx),
          message: `${rel} reads Storage with a service-role client before getUser / requireAuth / auth_can_*. Service role bypasses Storage RLS.`,
          fix: "Authorize the caller JWT first (getUser plus an ownership/module check), then download with the service client. Suggested, unreviewed.",
        }),
      );
    }
    return findings;
  },
};

function indexOf(src: string, patterns: RegExp[]): number {
  let best = -1;
  for (const re of patterns) {
    const idx = src.search(re);
    if (idx >= 0 && (best < 0 || idx < best)) best = idx;
  }
  return best;
}

export default check;
