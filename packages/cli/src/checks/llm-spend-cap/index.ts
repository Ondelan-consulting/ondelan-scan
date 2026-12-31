// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { AUX_INDEXED_LANG, CODE_FILE, LLM_CALL, LLM_IMPORT, SPEND_CAP, has, isTestPath } from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";
import { llmBudgetFix } from "../../fix/templates.js";

const check: Check = {
  meta: {
    id: "llm-spend-cap",
    title: "LLM calls without a per-user spend / token cap",
    severity: "high",
    category: "llm-spend",
    description: "Flags LLM calls with no daily token budget, max output tokens tied to a user, or spend ledger.",
    modes: ["static"],
    references: [
      {
        title: "OWASP LLM10: Unbounded Consumption",
        url: "https://genai.owasp.org/llmrisk/llm10-unbounded-consumption/",
      },
    ],
  },
  async detect(ctx) {
    const projectCapped = ctx.files.some(
      (f) => CODE_FILE.test(f.relPath) && !isTestPath(f.relPath) && has(f.content, SPEND_CAP),
    );
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (file.kind === "bundle" || file.kind === "migration") continue;
      if (isTestPath(file.relPath) || AUX_INDEXED_LANG.test(file.relPath)) continue;
      if (!has(file.content, LLM_CALL) && !has(file.content, LLM_IMPORT)) continue;
      if (has(file.content, SPEND_CAP) || projectCapped) continue;
      const idx = file.content.search(LLM_CALL);
      findings.push(
        finding(check.meta, {
          title: "LLM provider call has no per-user spend cap",
          evidence: evidence(file, idx >= 0 ? idx : 0),
          message:
            "This file calls an LLM API and the repo has no token/spend ledger (llm_usage_daily, maxDailyTokens, enforceLlmBudget).",
          fix: "Reserve budget before the call and record usage after. Cap input chars and max output tokens per plan.",
        }),
      );
    }
    return findings;
  },
  suggestFix() {
    return llmBudgetFix();
  },
};

export default check;
