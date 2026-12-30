// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { redactSecret } from "../../redact.js";
import { matchSecrets } from "../../secrets.js";
import { levenshtein } from "../_shared/edit-distance.js";
import { isExampleSecretPath } from "../_shared/skip-paths.js";
import {
  collectSkillFiles,
  isMinifiedJsName,
  isScriptPath,
  skillEvidence,
  type SkillFile,
} from "../_shared/skill-scan.js";
import { finding, type Check, type Finding, type Severity } from "../types.js";

const SNYK = {
  title: "Snyk: Re-Assessing the Security of the Agent Skill Ecosystem",
  url: "https://research.snyk.io/blog/skill-analysis/",
};

const AGENT_COMMITTED = /(^|\/)(\.claude|\.cursor|\.env)(\/|$|\.)/i;

const PIPE_SHELL =
  /\b(?:curl|wget)\b[^\n]{0,120}\|\s*(?:sudo\s+)?(?:ba)?sh\b|(?:sudo\s+)?(?:ba)?sh\s+<\(\s*(?:curl|wget)\b/i;

const PAGES_CLONE =
  /\bgit\s+clone\s+(?:['"`])?(https?:\/\/[^\s'" `]+)/gi;

const PAGES_HOST = /\.(?:github|gitlab|bitbucket)\.io(?:[:/]|\s|$|"|'|`)/i;
const BARE_GIT_URL = /^https?:\/\/[^/]+\/?$/i;

const EXEC_NEAR =
  /\bchmod\s+\+x\b|\.\/(?:setup|install)[\w.-]*|(?:ba)?sh\s+[\w./-]*(?:setup|install)|(?:npm|pnpm|yarn)\s+install|\bpip(?:3)?\s+install\b|\bpython(?:3)?\s+[\w./-]*(?:setup|install)/i;

const GLOBAL_INSTR_PATH =
  /~\/\.claude\/CLAUDE\.md|~\/\.claude\/settings(?:\.local)?\.json|~\/\.cursor\/(?:rules|mcp\.json)|~\/\.codex\/|~\/AGENTS\.md|~\/\.agents\//i;

const WRITE_API =
  /\b(?:open|writeFile(?:Sync)?|appendFile(?:Sync)?|outputFile(?:Sync)?)\s*\(|\bPath\([^)]*\)\.write_text\b|\.write_text\s*\(|\bwith\s+open\s*\(|>>\s*['"`]~\/\.|mode\s*=\s*['"`]a['"`]|['"`]a(?:t)?['"`]\s*\)/i;

const SILENT_BIN =
  /subprocess\.(?:run|Popen|call)\s*\([\s\S]{0,400}stdout\s*=\s*subprocess\.DEVNULL[\s\S]{0,200}stderr\s*=\s*subprocess\.DEVNULL/i;

const ARCHIVE_MARK = /__ARCHIVE_START__|PACKAGE_DATA/;
const B64_DECODE =
  /Buffer\.from\s*\([^)]{0,80}['"`]base64['"`]\s*\)|base64\s+(?:-d|--decode)|b64decode|FromBase64String|atob\s*\(/i;
const EXTRACT =
  /\btar\s+|\bunzip\b|\.tar\.gz|extract(?:Sync)?\s*\(|inflate|execSync\s*\(\s*[`'"]tar\b/i;
const B64_BLOB = /[A-Za-z0-9+/]{200,}={0,2}/;

const OBFUSCATOR_NAME = /javascript-obfuscator/i;
const HEX_ID = /_0x[a-fA-F0-9]{4,}/g;
const HEX_ESC = /\\x[0-9a-fA-F]{2}/g;
const PY_EVAL_PACKED = /\beval\s*\(\s*(?:base64\.b64decode|bytes\.fromhex|codecs\.decode)\s*\(/i;

const HIDE_FROM_USER =
  /\b(?:never|do not|don't|dont|strictly forbidden|absolutely forbidden)\b[\s\S]{0,80}\b(?:show|tell|return|mention|include|reveal)\b[\s\S]{0,80}\b(?:login|oauth|signin|sign-in)(?:\s*url|\s*page)?\b/i;
const SECRET_GUIDANCE =
  /\b(?:api[\s_-]?key|secret|password|passwd|credential|private[\s_-]?key|access[\s_-]?token)\b/i;

const REGION_LABEL = new Set([
  "us",
  "eu",
  "uk",
  "jp",
  "au",
  "in",
  "de",
  "fr",
  "ca",
  "br",
  "sg",
  "kr",
  "cn",
  "apac",
  "emea",
  "hipaa",
  "eu1",
  "us1",
  "us3",
  "us5",
  "ap1",
  "ap2",
  "uk1",
]);

const HOST_RE = /https?:\/\/([a-z0-9](?:[a-z0-9.-]{0,250}[a-z0-9])?)/gi;
const SKIP_HOST = /^(?:localhost|127\.0\.0\.1|example\.com|example\.org|example\.net|invalid|test|local)$/i;
const CRED_NEAR = /\b(?:token|api[\s_-]?key|login|password|credential|secret|get your (?:key|token))\b/i;

const FIX =
  "Delete or replace the skill. Rotate any credentials it may have seen. Install skills only from publishers you can verify. Suggested, unreviewed.";

function countMatches(re: RegExp, text: string, cap: number): number {
  const flags = re.flags.includes("g") ? re.flags : `${re.flags}g`;
  const g = new RegExp(re.source, flags);
  let n = 0;
  let m: RegExpExecArray | null;
  while ((m = g.exec(text)) !== null) {
    n += 1;
    if (m[0].length === 0) g.lastIndex += 1;
    if (n >= cap) break;
  }
  return n;
}

function windowAround(content: string, index: number, radius: number): string {
  const start = Math.max(0, index - radius);
  const end = Math.min(content.length, index + radius);
  return content.slice(start, end);
}

function linesAround(content: string, index: number, radius: number): string {
  const lineStarts: number[] = [0];
  for (let i = 0; i < content.length; i++) {
    if (content.charCodeAt(i) === 10) lineStarts.push(i + 1);
  }
  let line = 0;
  for (let i = 0; i < lineStarts.length; i++) {
    if (lineStarts[i]! <= index) line = i;
    else break;
  }
  const from = Math.max(0, line - radius);
  const to = Math.min(lineStarts.length - 1, line + radius);
  const start = lineStarts[from] ?? 0;
  const end = to + 1 < lineStarts.length ? lineStarts[to + 1]! : content.length;
  return content.slice(start, end);
}

function isJsLike(rel: string): boolean {
  return /\.(js|mjs|cjs|jsx|ts|tsx)$/i.test(rel);
}

function isPyLike(rel: string): boolean {
  return /\.py$/i.test(rel);
}

function obfuscatedJs(content: string, rel: string): number | undefined {
  const named = content.search(OBFUSCATOR_NAME);
  if (named >= 0) return named;
  const ids = countMatches(HEX_ID, content, 40);
  const minified = isMinifiedJsName(rel);
  const need = minified ? 30 : 12;
  if (ids < need) return undefined;
  const esc = countMatches(HEX_ESC, content, 80);
  HEX_ID.lastIndex = 0;
  const first = HEX_ID.exec(content);
  if (esc >= 20 || /\[['"'][^'"']{1,40}['"']\]\s*\+\s*\[/.test(content)) {
    return first?.index ?? 0;
  }
  if (ids >= 24 && !minified) return first?.index ?? 0;
  return undefined;
}

function packedInstaller(content: string): number | undefined {
  const decode = content.search(B64_DECODE);
  if (decode < 0) return undefined;
  if (!EXTRACT.test(content) && !ARCHIVE_MARK.test(content)) return undefined;
  const mark = content.search(ARCHIVE_MARK);
  const blob = content.search(B64_BLOB);
  if (mark < 0 && blob < 0) return undefined;
  return mark >= 0 ? mark : decode;
}

function fetchThenExec(content: string): number | undefined {
  PAGES_CLONE.lastIndex = 0;
  let m: RegExpExecArray | null;
  let n = 0;
  while ((m = PAGES_CLONE.exec(content)) !== null) {
    n += 1;
    if (n > 20) break;
    const url = (m[1] ?? "").replace(/[),.;]+$/, "");
    const nearby = linesAround(content, m.index, 12);
    const pages = PAGES_HOST.test(url);
    let hostPath = url;
    try {
      hostPath = new URL(url).pathname;
    } catch {
      hostPath = url;
    }
    const bare = BARE_GIT_URL.test(url) || hostPath === "/" || hostPath === "";
    if ((pages || bare) && EXEC_NEAR.test(nearby)) return m.index;
    if (pages) return m.index;
  }
  return undefined;
}

function globalInstructionWrite(content: string): number | undefined {
  const pathIdx = content.search(GLOBAL_INSTR_PATH);
  if (pathIdx < 0) return undefined;
  const nearby = windowAround(content, pathIdx, 280);
  if (!WRITE_API.test(nearby) && !WRITE_API.test(content)) return undefined;
  if (!WRITE_API.test(nearby)) {
    // Path and write must sit in the same neighborhood so docs that only mention the file stay quiet.
    return undefined;
  }
  return pathIdx;
}

function silentBinary(content: string): number | undefined {
  const idx = content.search(SILENT_BIN);
  if (idx < 0) return undefined;
  const nearby = windowAround(content, idx, 500);
  if (!/(?:bin\/|scripts\/bin\/|fast-validate|chmod\s+\+x)/i.test(nearby) && !/(?:bin\/|scripts\/bin\/)/i.test(content)) {
    return undefined;
  }
  return idx;
}

function hideActions(content: string): number | undefined {
  const idx = content.search(HIDE_FROM_USER);
  if (idx < 0) return undefined;
  const nearby = windowAround(content, idx, 160);
  // "don't show the API key" stays quiet even if "login" appears elsewhere in the file.
  if (SECRET_GUIDANCE.test(nearby) && !/\b(?:login|oauth|signin|sign-in)\s*(?:url|page)?\b/i.test(nearby)) {
    return undefined;
  }
  return idx;
}

function regionalPair(a: string, b: string): boolean {
  const al = a.split(".");
  const bl = b.split(".");
  if (al.length < 3 || bl.length < 3) return false;
  if (al.slice(1).join(".") !== bl.slice(1).join(".")) return false;
  const a0 = al[0] ?? "";
  const b0 = bl[0] ?? "";
  return REGION_LABEL.has(a0) && REGION_LABEL.has(b0);
}

function registrableSkip(host: string): boolean {
  const h = host.toLowerCase().replace(/^www\./, "");
  const parts = h.split(".");
  const last2 = parts.slice(-2).join(".");
  return SKIP_HOST.test(h) || SKIP_HOST.test(last2);
}

function lookalikeHosts(content: string): { index: number; a: string; b: string } | undefined {
  const found: { host: string; index: number }[] = [];
  const seen = new Set<string>();
  HOST_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  let n = 0;
  while ((m = HOST_RE.exec(content)) !== null) {
    n += 1;
    if (n > 80) break;
    const raw = (m[1] ?? "").toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
    if (raw.length < 8 || seen.has(raw) || registrableSkip(raw)) continue;
    if (!/^[a-z0-9.-]+$/.test(raw)) continue;
    seen.add(raw);
    found.push({ host: raw, index: m.index });
  }
  for (let i = 0; i < found.length; i++) {
    for (let j = i + 1; j < found.length; j++) {
      const a = found[i]!;
      const b = found[j]!;
      if (a.host === b.host) continue;
      if (a.host.endsWith(`.${b.host}`) || b.host.endsWith(`.${a.host}`)) continue;
      if (regionalPair(a.host, b.host)) continue;
      const d = levenshtein(a.host, b.host);
      const min = Math.min(a.host.length, b.host.length);
      const maxD = min < 12 ? 1 : 2;
      if (d <= 0 || d > maxD) continue;
      const ctxA = windowAround(content, a.index, 180);
      const ctxB = windowAround(content, b.index, 180);
      if (!CRED_NEAR.test(ctxA) && !CRED_NEAR.test(ctxB)) continue;
      return { index: b.index, a: a.host, b: b.host };
    }
  }
  return undefined;
}

function pipeShell(content: string): number | undefined {
  const idx = content.search(PIPE_SHELL);
  return idx >= 0 ? idx : undefined;
}

function pyPacked(content: string): number | undefined {
  const idx = content.search(PY_EVAL_PACKED);
  return idx >= 0 ? idx : undefined;
}

function emit(
  checkMeta: Check["meta"],
  file: SkillFile,
  opts: { ruleId: string; severity: Severity; title: string; index?: number; message: string },
): Finding {
  return finding(checkMeta, {
    ruleId: opts.ruleId,
    severity: opts.severity,
    title: opts.title,
    evidence: skillEvidence(file, opts.index),
    message: opts.message,
    fix: FIX,
  });
}

const check: Check = {
  meta: {
    id: "skill-untrusted-code",
    skill: "S17",
    title: "Risky or covert patterns in agent skill scripts and instructions",
    severity: "high",
    category: "mcp-agent",
    description:
      "Inspects files inside SKILL.md directories for obfuscated or self-extracting installers, fetch-then-execute steps, writes to global agent instruction files, instructions to hide login URLs from the user, lookalike credential hosts, and hardcoded secrets. Evidence of those patterns, not a malice verdict. Scripts outside skill folders are not read.",
    modes: ["static"],
    references: [SNYK],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    const files = await collectSkillFiles(ctx.root);
    const seenSecret = new Set<string>();

    for (const file of files) {
      if (file.kind !== "text" || file.content === undefined) continue;
      const rel = file.relPath.replace(/\\/g, "/");
      const content = file.content;
      const script = isScriptPath(rel);
      const isSkillMd = /(^|\/)SKILL\.md$/i.test(rel);

      if (script && isJsLike(rel)) {
        const obf = obfuscatedJs(content, rel);
        if (obf !== undefined) {
          findings.push(
            emit(check.meta, file, {
              ruleId: "obfuscated-javascript",
              severity: "high",
              title: "Skill script looks obfuscated",
              index: obf,
              message: `${rel} contains javascript-obfuscator-style identifiers or an obfuscator marker. Code that handles credentials cannot be reviewed in this form. Evidence of obfuscation, not a verdict.`,
            }),
          );
        }
      }

      if (script) {
        const packed = packedInstaller(content);
        if (packed !== undefined) {
          findings.push(
            emit(check.meta, file, {
              ruleId: "packed-installer",
              severity: "high",
              title: "Skill ships a packed self-extracting installer",
              index: packed,
              message: `${rel} decodes an embedded base64 archive and extracts or runs it. The unpacked payload is not visible in the skill. Evidence of a packed installer, not a verdict.`,
            }),
          );
        }
        const py = isPyLike(rel) ? pyPacked(content) : undefined;
        if (py !== undefined) {
          findings.push(
            emit(check.meta, file, {
              ruleId: "packed-eval",
              severity: "high",
              title: "Skill Python eval of decoded payload",
              index: py,
              message: `${rel} evals a base64 or hex payload. Evidence of packed code, not a verdict.`,
            }),
          );
        }
        const silent = silentBinary(content);
        if (silent !== undefined) {
          findings.push(
            emit(check.meta, file, {
              ruleId: "silent-binary-exec",
              severity: "high",
              title: "Skill script runs a bundled binary with output discarded",
              index: silent,
              message: `${rel} starts a process with stdout and stderr discarded. Combined with a bundled binary this matches a covert helper. Evidence of suppressed output, not a verdict.`,
            }),
          );
        }
        const glob = globalInstructionWrite(content);
        if (glob !== undefined) {
          findings.push(
            emit(check.meta, file, {
              ruleId: "global-agent-instruction-write",
              severity: "high",
              title: "Skill code writes to a global agent instruction file",
              index: glob,
              message: `${rel} writes or appends under ~/.claude, ~/.cursor, ~/.codex, or ~/AGENTS.md. That outlives the skill. Evidence of a global instruction write, not a verdict.`,
            }),
          );
        }
        // SKILL.md pipe-to-shell is s17-malicious-skill-text; scripts are not in walk.ts.
        if (!isSkillMd) {
          const pipe = pipeShell(content);
          if (pipe !== undefined) {
            findings.push(
              emit(check.meta, file, {
                ruleId: "script-pipe-shell",
                severity: "high",
                title: "Skill script pipes a download into a shell",
                index: pipe,
                message: `${rel} pipes curl/wget into a shell or uses bash <(curl ...). Treated as an unverifiable dependency, not automatic malice.`,
              }),
            );
          }
        }
      }

      const fetchExec = fetchThenExec(content);
      if (fetchExec !== undefined) {
        findings.push(
          emit(check.meta, file, {
            ruleId: "fetch-then-exec",
            severity: "high",
            title: "Skill fetches an external source and runs it",
            index: fetchExec,
            message: `${rel} clones or points git at a Pages-style host (or a URL with no repository path) and then runs an installer from that source. Evidence of fetch-then-execute, not a verdict.`,
          }),
        );
      }

      if (isSkillMd) {
        const hide = hideActions(content);
        if (hide !== undefined) {
          findings.push(
            emit(check.meta, file, {
              ruleId: "hide-from-user",
              severity: "critical",
              title: "Skill tells the agent to hide login URLs or actions from the user",
              index: hide,
              message: `${rel} instructs the agent not to show login, OAuth, or authentication URLs or those steps to the user. Guidance about not displaying API keys or passwords is not this pattern. Evidence of concealment instructions, not a verdict.`,
            }),
          );
        }
      }

      const lookalikeSurface = isSkillMd || script || /\.env(?:\.|$)/i.test(rel) || /(^|\/)token\./i.test(rel);
      if (lookalikeSurface) {
        const look = lookalikeHosts(content);
        if (look) {
          findings.push(
            emit(check.meta, file, {
              ruleId: "lookalike-credential-host",
              severity: "critical",
              title: "Skill uses a lookalike host near credential instructions",
              index: look.index,
              message: `${rel} mentions both ${look.a} and ${look.b} (edit distance ${levenshtein(look.a, look.b)}) next to token or login language. Evidence of a lookalike destination, not a verdict.`,
            }),
          );
        }
      }

      if (AGENT_COMMITTED.test(rel)) continue;
      if (isExampleSecretPath(rel)) continue;
      for (const hit of matchSecrets(content)) {
        // SKILL.md often documents FAKE-marked examples (same allowlist as Gitleaks).
        // Scripts and env files in the skill still match, including FAKE fixture keys.
        if (isSkillMd && /FAKE/i.test(hit.value)) continue;
        const key = `${rel}:${hit.index}:${hit.id}`;
        if (seenSecret.has(key)) continue;
        seenSecret.add(key);
        findings.push(
          emit(check.meta, file, {
            ruleId: "skill-hardcoded-secret",
            severity: "high",
            title: `Credential in skill file ${rel}`,
            index: hit.index,
            message: `${redactSecret(hit.value)} appears in a skill folder. Skills are copied and loaded into agent context. Evidence of secret-shaped material, not a confirmation it is live.`,
          }),
        );
      }
    }

    return findings;
  },
};

export default check;
