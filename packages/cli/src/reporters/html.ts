// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { CTA } from "../cta.js";
import type { Reporter, ScanReport } from "./types.js";
import { CATEGORY_LABEL, truncatedNotes } from "./types.js";

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export const htmlReporter: Reporter = {
  id: "html",
  filename: "ondelan-scan-report.html",
  render(report: ScanReport): string {
    const findings = report.findings
      .map((f) => {
        const refs = (f.references ?? [])
          .map((r) => `<li><a href="${esc(r.url)}">${esc(r.title)}</a></li>`)
          .join("");
        return `<article class="finding sev-${esc(f.severity)}">
  <p class="meta"><span class="sev">${esc(f.severity)}</span> · ${esc(CATEGORY_LABEL[f.category] ?? f.category)} · <code>${esc(f.checkId)}</code></p>
  <h3>${esc(f.title)}</h3>
  <p class="evidence">Evidence: <code>${esc(f.evidence)}</code></p>
  <p><strong>Why it matters.</strong> ${esc(f.message)}</p>
  <p><strong>Copy-paste fix (suggested, unreviewed).</strong></p>
  <pre>${esc(f.fix)}</pre>
  ${refs ? `<ul class="refs">${refs}</ul>` : ""}
</article>`;
      })
      .join("\n");

    const suppressedList = (report.suppressed ?? [])
      .map(
        (s) => `<article class="finding">
  <p class="meta"><code>${esc(s.checkId)}</code> · <code>${esc(s.source)}</code></p>
  <p class="evidence">Evidence: <code>${esc(s.evidence)}</code></p>
  <p><strong>Reason.</strong> ${esc(s.reason)}</p>
</article>`,
      )
      .join("\n");
    const suppressedSection = suppressedList
      ? `<h2>Suppressed</h2>\n${suppressedList}`
      : "";

    const notChecked = report.notChecked
      .map((n) => `<li><code>${esc(n.checkId)}</code>: ${esc(n.reason)}</li>`)
      .join("\n");

    const empty = report.findings.length
      ? ""
      : `<p class="empty">No issues found by these checks. That is not a statement that the app is secure.</p>`;

    const truncated = truncatedNotes(report)
      .map((n) => `<p class="empty">${esc(n)}</p>`)
      .join("\n");

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Ondelan Scan report</title>
  <style>
    :root { --ink:#233e36; --muted:#58665e; --line:#d6dad0; --bg:#f6f5ef; --gold:#d9b875; --paper:#fff; }
    body { margin:0; background:var(--bg); color:var(--ink); font:16px/1.5 "Source Sans 3", Segoe UI, system-ui, sans-serif; }
    header, main, footer { max-width: 52rem; margin: 0 auto; padding: 1.25rem 1.5rem; }
    header { border-bottom: 1px solid var(--line); }
    .wordmark { font-family: Georgia, serif; font-size: 1.15rem; letter-spacing: -0.03em; }
    .wordmark span { color: #8a692e; }
    h1, h2, h3 { font-family: Georgia, Palatino, serif; font-weight: 400; letter-spacing: -0.03em; }
    .banner { background: var(--ink); color: #f6f5ef; padding: .75rem 1.5rem; font-size: .9rem; }
    .banner strong { color: var(--gold); }
    .counts { display:flex; gap:1rem; flex-wrap:wrap; margin: 1rem 0 2rem; }
    .counts div { border:1px solid var(--line); border-radius:3px; padding:.6rem .9rem; min-width:4.5rem; background:var(--paper); }
    .counts strong { display:block; font-size:1.3rem; }
    .finding { background:var(--paper); border:1px solid var(--line); border-radius:3px; padding:1rem 1.15rem; margin: 0 0 1rem; }
    .finding.sev-critical { border-left: 4px solid #8b2e2e; }
    .finding.sev-high { border-left: 4px solid #b35c1e; }
    .finding.sev-medium { border-left: 4px solid #c4a35a; }
    .finding.sev-low { border-left: 4px solid #67816a; }
    .sev { text-transform:uppercase; font-size:.72rem; letter-spacing:.04em; }
    .evidence code, code { font-size: .85em; }
    .cta { background:var(--ink); color:#f6f5ef; padding:1.5rem; border-radius:3px; margin-top:2rem; }
    .cta a { color: var(--gold); }
    .button { display:inline-block; background:var(--gold); color:var(--ink); text-decoration:none; padding:.7rem 1rem; border-radius:3px; margin: .5rem .5rem 0 0; }
    .muted { color: var(--muted); font-size: .9rem; }
    pre { background:#eef1ea; padding:.75rem 1rem; overflow:auto; font-size:.85rem; }
    footer { border-top:1px solid var(--line); color:var(--muted); font-size:.8rem; }
  </style>
</head>
<body>
  <div class="banner"><strong>ONLY SCAN PROJECTS YOU OWN.</strong> Local report. No telemetry. Not a guarantee of security.</div>
  <header>
    <p class="wordmark">ondelan<span>.</span> scan</p>
    <h1>Scan report</h1>
    <p class="muted">${esc(report.tool.name)} ${esc(report.tool.version)} · ${esc(report.generatedAt)} · path ${esc(report.target.path)}</p>
  </header>
  <main>
    <div class="counts">
      <div><strong>${report.summary.total}</strong>total</div>
      <div><strong>${report.summary.critical}</strong>critical</div>
      <div><strong>${report.summary.high}</strong>high</div>
      <div><strong>${report.summary.medium}</strong>medium</div>
      <div><strong>${report.summary.low}</strong>low</div>
      <div><strong>${report.suppressed?.length ?? 0}</strong>suppressed</div>
    </div>
    ${truncated}
    ${empty}
    ${findings}
    ${suppressedSection}
    <h2>What was not checked</h2>
    ${
      notChecked
        ? `<ul>${notChecked}</ul>`
        : `<p class="muted">Every loaded free check ran. That is still not a guarantee of security.</p>`
    }
    <h2>Not checked / available in the paid review</h2>
    <p class="muted">Findings above are never paywalled. The items below are human work, not CLI flags.</p>
    <ul>
      ${report.paidReview.map((p) => `<li><strong>${esc(p.title)}</strong> (<code>${esc(p.id)}</code>): ${esc(p.reason)}</li>`).join("\n")}
    </ul>
    <section class="cta">
      <h2>Get a human-signed review</h2>
      <p>${esc(CTA.primary.title)}</p>
      <p><a class="button" href="${esc(CTA.primary.url)}">Start the $149 review</a></p>
      <p class="muted"><a href="${esc(CTA.kit.url)}">${esc(CTA.kit.title)}</a><br />
      <a href="${esc(CTA.audit.url)}">${esc(CTA.audit.title)}</a></p>
    </section>
  </main>
  <footer>
    <p>Ondelan Conseil, Quebec. These checks are not a guarantee of security. A quiet report means: no issues found by these checks.</p>
  </footer>
</body>
</html>
`;
  },
};
