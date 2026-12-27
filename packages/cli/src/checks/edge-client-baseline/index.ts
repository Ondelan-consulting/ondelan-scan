// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { blankCodeComments, isHttpEndpointFile, isTestPath } from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";

const EDGE = /(^|\/)supabase\/functions\//;

const BODY_TRUTH =
  /\b(?:body|reqBody|jsonBody|payload)\s*\.\s*(weddingDate|eventDate|guestTarget|guestCount|expectedGuestCount|headcount|curfew|event_date|expected_guest_count)\b/;

const BODY_DESTRUCTURE =
  /(?:const|let|var)\s*\{[\s\S]{0,200}\b(weddingDate|eventDate|guestTarget|guestCount|expectedGuestCount|headcount|curfew|event_date|expected_guest_count)\b[\s\S]{0,200}\}\s*=\s*(?:await\s+)?(?:req(?:uest)?\.json\s*\(|body|jsonBody|payload)/;

const COMPARE =
  /\bmismatch\b|\bbaseline\b|\bextract\w*\s*\(|!==|!=|localeCompare|\bcompar(?:e|ison)\b/i;

const DB_LOAD =
  /\.from\s*\(\s*['"][^'"]+['"]\s*\)[\s\S]{0,200}\.select\s*\(|\brpc\s*\(\s*['"][^'"]*(?:event|baseline|context)[^'"]*['"]/i;

const check: Check = {
  meta: {
    id: "edge-client-baseline",
    skill: "edge-client-baseline",
    title: "Edge function compares extracted output to a client-supplied baseline",
    severity: "high",
    category: "unauthenticated-routes",
    description:
      "Edge handlers that treat request-body event facts (date, guest count, curfew) as ground truth when comparing model or document output, instead of loading those values under the caller JWT.",
    modes: ["static"],
    references: [
      {
        title: "CWE-807: Reliance on Untrusted Inputs in a Security Decision",
        url: "https://cwe.mitre.org/data/definitions/807.html",
      },
      {
        title: "CWE-639: Authorization Bypass Through User-Controlled Key",
        url: "https://cwe.mitre.org/data/definitions/639.html",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      const rel = file.relPath.replace(/\\/g, "/");
      if (!EDGE.test(rel)) continue;
      if (isTestPath(rel)) continue;
      if (file.kind === "bundle" || file.kind === "client") continue;
      const src = blankCodeComments(file.content);
      if (!COMPARE.test(src)) continue;
      const fromBody = BODY_TRUTH.test(src) || BODY_DESTRUCTURE.test(src);
      if (!fromBody) continue;
      if (DB_LOAD.test(src)) continue;
      if (!isHttpEndpointFile(rel, file.content) && !/(^|\/)_shared\//i.test(rel)) continue;
      const idx = src.search(BODY_TRUTH);
      const idx2 = src.search(BODY_DESTRUCTURE);
      findings.push(
        finding(check.meta, {
          title: "Client-supplied event facts used as a comparison baseline",
          evidence: evidence(file, idx >= 0 ? idx : idx2 >= 0 ? idx2 : 0),
          message: `${rel} compares extracted or model output against date/count fields taken from the request body, without loading those values from the database under the caller JWT.`,
          fix: "Load authoritative event facts with the user-JWT client (RLS) after authz, and compare against that baseline. Do not trust body.eventDate / body.guestCount. Suggested, unreviewed.",
        }),
      );
    }
    return findings;
  },
};

export default check;
