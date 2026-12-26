// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { CODE_FILE, LLM_CALL, LLM_IMPORT, has } from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";

const SINK =
  /\.query\s*\(\s*(?:sql|text|completion|generated|assistant)|eval\s*\(|new\s+Function\s*\(|dangerouslySetInnerHTML|innerHTML\s*=|document\.write\s*\(|child_process|\.exec\s*\(\s*(?:sql|cmd|completion)|execSync\s*\(|spawnSync\s*\(/;

const LLM_RESULT =
  /completion|assistantMessage|llm(Output|Response)|generated(Text)?|choices\[0\]|content\.text|text:\s*result/i;

const check: Check = {
  meta: {
    id: "prompt-injection-output-sink",
    skill: "S14",
    title: "LLM output passed to SQL, eval, shell, or HTML without validation",
    severity: "high",
    category: "prompt-injection",
    description:
      "Model output is untrusted. Piping it into SQL, eval, a shell, a tool, or innerHTML is insecure output handling.",
    modes: ["static"],
    references: [
      {
        title: "OWASP LLM02: Insecure Output Handling",
        url: "https://genai.owasp.org/llmrisk/llm02-insecure-output-handling/",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (file.kind === "bundle" || file.kind === "migration") continue;
      if (!CODE_FILE.test(file.relPath)) continue;
      if (!has(file.content, LLM_CALL) && !has(file.content, LLM_IMPORT) && !has(file.content, LLM_RESULT)) continue;
      if (!has(file.content, SINK)) continue;
      if (!has(file.content, LLM_RESULT) && !has(file.content, LLM_CALL)) continue;
      const idx = file.content.search(SINK);
      findings.push(
        finding(check.meta, {
          title: "LLM output reaches a dangerous sink",
          evidence: evidence(file, idx >= 0 ? idx : 0),
          message:
            "This file both talks to an LLM and feeds results (or adjacent strings) into SQL, eval, a process, or HTML. Prompt injection then becomes RCE, data theft, or XSS.",
          fix: "Treat model output as untrusted. Use parameterized SQL, an allowlisted tool router, and a sanitizer before HTML. Do not eval.",
        }),
      );
    }
    return findings;
  },
};

export default check;
