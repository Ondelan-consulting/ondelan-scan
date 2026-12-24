// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { finding, type Check, type Finding } from "../types.js";

const MARKERS: { re: RegExp; platform: string; note: string }[] = [
  {
    re: /lovable\.(dev|app)|gptengineer/i,
    platform: "Lovable",
    note: "CVE-2025-48757 class RLS issues were common in generated Supabase apps. Re-check RLS.",
  },
  {
    re: /bolt\.new|stackblitz/i,
    platform: "Bolt",
    note: "Treat generated Supabase keys and RLS the same as any other client-heavy app.",
  },
  {
    re: /base44/i,
    platform: "possible Base44-style app id",
    note: "Wiz Jul 2025: auth bypass into private apps with only a public app_id. Review sign-up logs for the advisory window.",
  },
];

const check: Check = {
  meta: {
    id: "platform-advisory",
    skill: "S19",
    title: "Platform / builder fingerprint (informational)",
    severity: "low",
    category: "checklist",
    description: "Records which vibe-coding platform the repo resembles and points at vendor advisories. Informational only.",
    modes: ["static"],
    references: [
      {
        title: "Wiz: Base44 auth bypass",
        url: "https://www.wiz.io/blog/critical-vulnerability-base44",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (file.kind === "bundle") continue;
      for (const m of MARKERS) {
        const idx = file.content.search(m.re);
        if (idx < 0 && !m.re.test(file.relPath)) continue;
        findings.push(
          finding(check.meta, {
            title: `Looks like a ${m.platform} project`,
            evidence: evidence(file, Math.max(0, idx)),
            message: m.note,
            fix: "Read the vendor advisory and review sign-up / auth logs for that window. This is a checklist, not a verdict.",
          }),
        );
        return findings;
      }
    }
    return findings;
  },
};

export default check;
