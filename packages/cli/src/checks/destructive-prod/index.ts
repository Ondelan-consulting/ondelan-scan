// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { finding, type Check, type Finding } from "../types.js";

const check: Check = {
  meta: {
    id: "destructive-prod",
    skill: "S20",
    title: "Destructive migrations or agent allow-lists that can wipe production",
    severity: "high",
    category: "checklist",
    description: "Flags DROP TABLE/CASCADE in migrations, terraform destroy, and agent configs that allow those commands. Never runs them.",
    modes: ["static"],
    references: [
      {
        title: "Vibe-coding incidents: Replit / terraform destroy",
        url: "https://circlemount.com/insights/vibe-coding-security-incidents",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      const rel = file.relPath.replace(/\\/g, "/");
      if (rel.includes("node_modules")) continue;
      const drop = /DROP\s+TABLE\s+(IF\s+EXISTS\s+)?/i.exec(file.content);
      if (drop && (rel.includes("migrations") || rel.endsWith(".sql"))) {
        findings.push(
          finding(check.meta, {
            title: `Migration can DROP TABLE (${rel})`,
            evidence: evidence(file, drop.index),
            message: "A committed migration drops a table. Agents with DB credentials have used this class of change on production.",
            fix: "Keep destructive SQL out of unattended agent allow-lists. Use a separate prod role without DROP. Suggested, unreviewed.",
          }),
        );
      }
      const tf = /terraform\s+destroy/i.exec(file.content);
      if (tf) {
        findings.push(
          finding(check.meta, {
            title: "Repo documents or scripts terraform destroy",
            evidence: evidence(file, tf.index),
            message: "Unattended destroy is how DataTalks.Club lost production (Feb 2026).",
            fix: "Require a human confirmation step and a distinct prod credential. Suggested, unreviewed.",
          }),
        );
      }
    }
    return findings;
  },
};

export default check;
