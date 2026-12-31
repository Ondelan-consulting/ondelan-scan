// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { formatDuration } from "../color.js";
import { CTA } from "../cta.js";
import { OUT_OF_SCOPE_HEADING } from "../paid.js";
import type { Severity } from "../checks/types.js";
import type { Reporter, ScanReport } from "./types.js";
import { CATEGORY_LABEL, truncatedNotes } from "./types.js";

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

function summaryCard(label: string, n: number, extraClass = ""): string {
  const cls = extraClass ? `card ${extraClass}` : "card";
  return `<div class="${cls}"><strong>${n}</strong><span>${esc(label)}</span></div>`;
}

export const htmlReporter: Reporter = {
  id: "html",
  filename: "ondelan-scan-report.html",
  render(report: ScanReport): string {
    const findings = report.findings
      .map((f, i) => {
        const refs = (f.references ?? [])
          .map((r) => `<li><a href="${esc(r.url)}">${esc(r.title)}</a></li>`)
          .join("");
        const open = f.severity === "critical" || f.severity === "high" ? " open" : "";
        return `<details class="finding sev-${esc(f.severity)}" data-sev="${esc(f.severity)}"${open}>
  <summary>
    <span class="badge sev">${esc(f.severity)}</span>
    <code class="rule">${esc(f.checkId)}</code>
    <span class="title">${esc(f.title)}</span>
  </summary>
  <div class="body">
    <p class="meta">${esc(CATEGORY_LABEL[f.category] ?? f.category)}${f.ruleId ? ` · <code>${esc(f.ruleId)}</code>` : ""} · finding ${i + 1}</p>
    <p class="evidence">Location: <code>${esc(f.evidence)}</code></p>
    <p><strong>Why it matters.</strong> ${esc(f.message)}</p>
    <p><strong>Fix (suggested, unreviewed).</strong></p>
    <pre>${esc(f.fix)}</pre>
    ${refs ? `<ul class="refs">${refs}</ul>` : ""}
  </div>
</details>`;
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
    const jwksNotes = (report.notes ?? [])
      .filter((n) => /--jwks|--supabase-url|Live JWKS/i.test(n))
      .map((n) => `<p class="empty">${esc(n)}</p>`)
      .join("\n");

    const files = report.stats?.files;
    const duration = report.stats?.durationMs;
    const scannedBits = [
      files === undefined ? undefined : `${files} file${files === 1 ? "" : "s"}`,
      duration === undefined ? undefined : formatDuration(duration),
    ].filter(Boolean);
    const scanned = scannedBits.length ? ` · ${esc(scannedBits.join(" · "))}` : "";

    const filterInputs = [
      `<input class="flt" type="radio" name="sev" id="sev-all" checked />`,
      ...SEV_ORDER.map((s) => `<input class="flt" type="radio" name="sev" id="sev-${s}" />`),
    ].join("\n  ");

    const filterLabels = [
      `<label class="chip" for="sev-all">All <em>${report.summary.total}</em></label>`,
      ...SEV_ORDER.map(
        (s) =>
          `<label class="chip chip-${s}" for="sev-${s}">${s} <em>${report.summary[s]}</em></label>`,
      ),
    ].join("\n      ");

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Ondelan Scan report</title>
  <style>
    :root {
      --ink: #233e36;
      --muted: #58665e;
      --line: #d6dad0;
      --bg: #f6f5ef;
      --gold: #d9b875;
      --paper: #fff;
      --crit: #b42318;
      --high: #b54708;
      --med: #175cd3;
      --low: #667085;
      --info: #4c6b8a;
      --ok: #067647;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --ink: #e8eee9;
        --muted: #9aa89f;
        --line: #3a4740;
        --bg: #1b221f;
        --gold: #d9b875;
        --paper: #24302b;
        --crit: #f97066;
        --high: #fdb022;
        --med: #84caff;
        --low: #98a2b3;
        --info: #9cb4c9;
        --ok: #75e0a7;
      }
    }
    body { margin: 0; background: var(--bg); color: var(--ink); font: 16px/1.5 Segoe UI, system-ui, sans-serif; }
    header, main, footer { max-width: 52rem; margin: 0 auto; padding: 1.25rem 1.5rem; }
    header { border-bottom: 1px solid var(--line); }
    .wordmark { font-family: Georgia, serif; font-size: 1.15rem; letter-spacing: -0.03em; }
    .wordmark span { color: #8a692e; }
    h1, h2, h3 { font-family: Georgia, Palatino, serif; font-weight: 400; letter-spacing: -0.03em; }
    .banner { background: var(--ink); color: var(--bg); padding: .75rem 1.5rem; font-size: .9rem; }
    .banner strong { color: var(--gold); }
    .counts { display: flex; gap: .75rem; flex-wrap: wrap; margin: 1rem 0 1.25rem; }
    .card { border: 1px solid var(--line); border-radius: 6px; padding: .65rem .9rem; min-width: 4.5rem; background: var(--paper); }
    .card strong { display: block; font-size: 1.35rem; }
    .card span { font-size: .75rem; letter-spacing: .04em; text-transform: uppercase; color: var(--muted); }
    .card.crit strong { color: var(--crit); }
    .card.high strong { color: var(--high); }
    .card.med strong { color: var(--med); }
    .card.low strong { color: var(--low); }
    .card.info strong { color: var(--info); }
    .card.ok strong { color: var(--ok); }
    .filters { display: flex; gap: .4rem; flex-wrap: wrap; margin: 0 0 1.25rem; }
    .chip { border: 1px solid var(--line); border-radius: 999px; padding: .25rem .7rem; font-size: .8rem; text-transform: uppercase; letter-spacing: .03em; cursor: pointer; background: var(--paper); }
    .chip em { font-style: normal; font-weight: 700; }
    .flt { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }
    #sev-all:checked ~ main .chip[for="sev-all"],
    #sev-critical:checked ~ main .chip[for="sev-critical"],
    #sev-high:checked ~ main .chip[for="sev-high"],
    #sev-medium:checked ~ main .chip[for="sev-medium"],
    #sev-low:checked ~ main .chip[for="sev-low"],
    #sev-info:checked ~ main .chip[for="sev-info"] { outline: 2px solid var(--ink); }
    #sev-critical:checked ~ main details.finding:not(.sev-critical),
    #sev-high:checked ~ main details.finding:not(.sev-high),
    #sev-medium:checked ~ main details.finding:not(.sev-medium),
    #sev-low:checked ~ main details.finding:not(.sev-low),
    #sev-info:checked ~ main details.finding:not(.sev-info) { display: none; }
    .finding { background: var(--paper); border: 1px solid var(--line); border-radius: 6px; padding: .85rem 1.1rem; margin: 0 0 .85rem; }
    .finding.sev-critical { border-left: 4px solid var(--crit); }
    .finding.sev-high { border-left: 4px solid var(--high); }
    .finding.sev-medium { border-left: 4px solid var(--med); }
    .finding.sev-low { border-left: 4px solid var(--low); }
    .finding.sev-info { border-left: 4px solid var(--info); }
    details.finding > summary { cursor: pointer; list-style: none; display: flex; gap: .6rem; align-items: baseline; flex-wrap: wrap; }
    details.finding > summary::-webkit-details-marker { display: none; }
    .badge { text-transform: uppercase; font-size: .72rem; letter-spacing: .04em; font-weight: 700; }
    .sev-critical > summary .badge, .card.crit span { color: var(--crit); }
    .sev-high > summary .badge { color: var(--high); }
    .sev-medium > summary .badge { color: var(--med); }
    .sev-low > summary .badge { color: var(--low); }
    .sev-info > summary .badge { color: var(--info); }
    .rule { font-size: .85em; }
    .title { flex: 1 1 12rem; }
    .body { margin-top: .75rem; padding-left: .15rem; }
    .evidence code, code { font-size: .85em; }
    .evidence code { font-weight: 700; }
    .cta { background: var(--ink); color: var(--bg); padding: 1.5rem; border-radius: 6px; margin-top: 2rem; }
    .cta a { color: var(--gold); }
    .button { display: inline-block; background: var(--gold); color: #233e36; text-decoration: none; padding: .7rem 1rem; border-radius: 3px; margin: .5rem .5rem 0 0; }
    .muted { color: var(--muted); font-size: .9rem; }
    pre { background: var(--bg); border: 1px solid var(--line); padding: .75rem 1rem; overflow: auto; font-size: .85rem; margin-left: .5rem; }
    .empty { color: var(--muted); }
    footer { border-top: 1px solid var(--line); color: var(--muted); font-size: .8rem; }
  </style>
</head>
<body>
  ${filterInputs}
  <div class="banner"><strong>ONLY SCAN PROJECTS YOU OWN.</strong> Local report. No telemetry. Not a guarantee of security.</div>
  <header>
    <p class="wordmark">ondelan<span>.</span> scan</p>
    <h1>Scan report</h1>
    <p class="muted">${esc(report.tool.name)} ${esc(report.tool.version)} · ${esc(report.generatedAt)} · path ${esc(report.target.path)}${scanned}</p>
  </header>
  <main>
    <div class="counts">
      ${summaryCard("total", report.summary.total, report.summary.total === 0 ? "ok" : "")}
      ${summaryCard("critical", report.summary.critical, "crit")}
      ${summaryCard("high", report.summary.high, "high")}
      ${summaryCard("medium", report.summary.medium, "med")}
      ${summaryCard("low", report.summary.low, "low")}
      ${summaryCard("info", report.summary.info, "info")}
      ${summaryCard("suppressed", report.suppressed?.length ?? 0)}
    </div>
    ${
      report.findings.length
        ? `<div class="filters" role="tablist" aria-label="Filter by severity">
      ${filterLabels}
    </div>`
        : ""
    }
    ${truncated}
    ${jwksNotes}
    ${empty}
    ${findings}
    ${suppressedSection}
    <h2>What was not checked</h2>
    ${
      notChecked
        ? `<ul>${notChecked}</ul>`
        : `<p class="muted">Every loaded free check ran. That is still not a guarantee of security.</p>`
    }
    <h2>${esc(OUT_OF_SCOPE_HEADING)}</h2>
    <p class="muted">These items need a live app, two accounts, or human review. They are not CLI flags.</p>
    <ul>
      ${report.paidReview.map((p) => `<li><strong>${esc(p.title)}</strong> (<code>${esc(p.id)}</code>): ${esc(p.reason)}</li>`).join("\n")}
    </ul>
    <section class="cta">
      <h2>${esc(CTA.heading)}</h2>
      <p>${esc(CTA.blurb)}</p>
      <p class="muted"><a href="${esc(CTA.site)}">ondelan.com</a> · <a href="mailto:${esc(CTA.email)}">${esc(CTA.email)}</a></p>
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
