// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { isNonProductionPath } from "../_shared/skip-paths.js";
import { LLM_CALL, LLM_IMPORT, has } from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";

const USER_INPUT =
  /\b(?:req|request)\.(?:json|text|body|query)|searchParams|userInput|user_message|userMessage|promptFromUser|formData/i;

const SYSTEM_CONCAT =
  /(?:system(?:Prompt)?|developer(?:Prompt)?|instructions)\s*[:=].*[`+][\s\S]{0,200}(?:userInput|user_message|userMessage|req\.body|prompt)|role:\s*['"]system['"][\s\S]{0,400}\$\{/;

const check: Check = {
  meta: {
    id: "prompt-injection-concat",
    title: "User input concatenated into a system prompt",
    severity: "high",
    category: "prompt-injection",
    description:
      "Untrusted request text interpolated into a system/developer prompt lets an attacker override instructions.",
    modes: ["static"],
    references: [
      {
        title: "OWASP LLM01: Prompt Injection",
        url: "https://genai.owasp.org/llmrisk/llm-prompt-injection/",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (file.kind === "bundle" || file.kind === "migration") continue;
      const rel = file.relPath.replace(/\\/g, "/");
      if (isNonProductionPath(rel)) continue;
      if (/\bexpect\s*\(/.test(file.content) && /\.toEqual\s*\(/.test(file.content) && !has(file.content, LLM_CALL)) {
        continue;
      }
      const llmish = has(file.content, LLM_CALL) || has(file.content, LLM_IMPORT) || has(file.content, /systemPrompt|role:\s*['"]system['"]/i);
      if (!llmish) continue;
      if (!has(file.content, USER_INPUT)) continue;
      if (!has(file.content, SYSTEM_CONCAT) && !has(file.content, /`[^`]*\$\{[^}]*(?:userInput|userMessage|user_message|prompt)[^}]*\}/i)) {
        continue;
      }
      if (has(file.content, /untrusted_user_input/i)) continue;
      const idx = file.content.search(SYSTEM_CONCAT);
      findings.push(
        finding(check.meta, {
          title: "User input is mixed into a system prompt",
          evidence: evidence(file, idx >= 0 ? idx : file.content.search(USER_INPUT)),
          message:
            "This LLM path concatenates or interpolates request/user text into a system prompt. That is a classic prompt-injection gadget.",
          fix: "Keep system instructions static. Wrap untrusted text in delimiters (for example <untrusted_user_input>) as user-role content only. Never let the user rewrite the system prompt.",
        }),
      );
    }
    return findings;
  },
};

export default check;
