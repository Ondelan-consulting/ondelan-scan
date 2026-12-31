// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { AUX_INDEXED_LANG, CODE_FILE, LLM_CALL, LLM_IMPORT, RATE_LIMIT, has, isTestPath } from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";
import { llmBudgetFix } from "../../fix/templates.js";

const check: Check = {
  meta: {
    id: "llm-rate-limit",
    title: "LLM calls without a per-user rate limit",
    severity: "high",
    category: "llm-spend",
    description: "Flags provider calls (OpenAI, Anthropic, AI SDK, Groq) with no per-user request throttle.",
    modes: ["static"],
    references: [
      {
        title: "OWASP LLM10: Unbounded Consumption",
        url: "https://genai.owasp.org/llmrisk/llm10-unbounded-consumption/",
      },
    ],
  },
  async detect(ctx) {
    const projectLimited = ctx.files.some(
      (f) => CODE_FILE.test(f.relPath) && !isTestPath(f.relPath) && has(f.content, RATE_LIMIT),
    );
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (file.kind === "bundle" || file.kind === "migration") continue;
      if (isTestPath(file.relPath) || AUX_INDEXED_LANG.test(file.relPath)) continue;
      if (!has(file.content, LLM_CALL) && !has(file.content, LLM_IMPORT)) continue;
      if (has(file.content, RATE_LIMIT) || projectLimited) continue;
      const idx = file.content.search(LLM_CALL);
      findings.push(
        finding(check.meta, {
          title: "LLM provider call has no per-user rate limit",
          evidence: evidence(file, idx >= 0 ? idx : 0),
          message:
            "This file calls an LLM API and the repo has no rate-limit helper (maxRequestsPerMinute, Upstash, etc.). A looped client can run up the bill.",
          fix: "Enforce a per-user request cap before the provider call (see suggested llm-budget-guard.ts from --fix).",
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
