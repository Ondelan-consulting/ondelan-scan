---
name: ondelan-s14-llm-output-sink
description: Find LLM/AI output passed into dangerouslySetInnerHTML, innerHTML, eval, new Function, or child_process.exec in a project the user owns.
---

# S14. Dangerous sinks on AI/LLM output

Scan **only a project the user owns**. Model output is untrusted.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `prompt-injection-output-sink`.
3. Flag completion/assistant text reaching SQL, `eval()`, `new Function()`, `dangerouslySetInnerHTML`, `innerHTML`, or `child_process.exec`.

## Remediation

- Treat model output as untrusted.
- Parameterized SQL, an allowlisted tool router, and a sanitizer before HTML. Do not eval.

## Examples

Vulnerable:

```ts
const llmOutput = completion.choices[0].message.content;
return <div dangerouslySetInnerHTML={{ __html: llmOutput }} />;
```

Does not match: render the text as a child (`<p>{llmOutput}</p>`) or bind it as a SQL parameter.

CTA: https://ondelan.com/security-review/
