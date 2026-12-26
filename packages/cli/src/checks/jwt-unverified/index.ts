// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { has, isTestPath } from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";

const DECODE = /\bjwt\.decode\s*\(|\bdecodeJwt\s*\(/;
const VERIFY = /\bjwt\.verify\s*\(|\bjwtVerify\s*\(|\bjwt\.verifyAsync\s*\(/;
const ALG_NONE = /algorithms\s*:\s*\[\s*['"]none['"]/i;
const AUTH_USE =
  /(payload|decoded|claims)\s*\??\.\s*(role|admin|isAdmin|userId|sub|email)|if\s*\(\s*(payload|decoded|claims)\s*\??\./i;

const check: Check = {
  meta: {
    id: "jwt-unverified",
    skill: "jwt-unverified",
    title: "JWT decode without verify, or algorithms: none",
    severity: "critical",
    category: "unauthenticated-routes",
    description:
      "jwt.decode() / decodeJwt() used for authorization without jwt.verify()/jwtVerify(), or JWT algorithms including none.",
    modes: ["static"],
    references: [
      {
        title: "CWE-347: Improper Verification of Cryptographic Signature",
        url: "https://cwe.mitre.org/data/definitions/347.html",
      },
      {
        title: "Auth0: jwt.decode vs jwt.verify",
        url: "https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (file.kind === "bundle" || file.kind === "migration") continue;
      if (isTestPath(file.relPath)) continue;
      if (!/\.(t|j)sx?$/.test(file.relPath)) continue;

      if (has(file.content, ALG_NONE)) {
        const idx = file.content.search(ALG_NONE);
        findings.push(
          finding(check.meta, {
            ruleId: "alg-none",
            title: "JWT algorithms includes none",
            evidence: evidence(file, idx >= 0 ? idx : 0),
            message: `${file.relPath} accepts the none JWT algorithm, which skips signature verification.`,
            fix: "Pass an explicit allowlist such as algorithms: ['RS256'] or ['HS256']. Never include none. Suggested, unreviewed.",
          }),
        );
      }

      if (!has(file.content, DECODE)) continue;
      if (has(file.content, VERIFY)) continue;
      if (!has(file.content, AUTH_USE) && !/authorize|requireAuth|isAdmin|session/i.test(file.content)) {
        continue;
      }
      const idx = file.content.search(DECODE);
      findings.push(
        finding(check.meta, {
          ruleId: "decode-only",
          title: "JWT decoded without signature verification",
          evidence: evidence(file, idx >= 0 ? idx : 0),
          message: `${file.relPath} reads jwt.decode()/decodeJwt() for authorization and never calls jwt.verify()/jwtVerify(). Anyone can forge the payload.`,
          fix: "Use jwt.verify() (jsonwebtoken) or jwtVerify() (jose) with an explicit algorithm allowlist. Suggested, unreviewed.",
        }),
      );
    }
    return findings;
  },
};

export default check;
