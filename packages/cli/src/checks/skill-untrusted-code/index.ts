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

const FETCH_LINE =
  /\bgit\s+clone\b|\b(?:curl|wget)\s+(?:[^\n]{0,80})?https?:\/\/|\bInvoke-WebRequest\b[^\n]{0,80}https?:\/\//gi;

const HTTP_URL = /https?:\/\/[^\s'" `)]+/i;

const EXEC_NEAR =
  /\bchmod\s+\+x\b|\.\/[\w./-]*(?:setup|install|run)[\w.-]*|(?:ba)?sh\s+[\w./-]*(?:setup|install)|(?:npm|pnpm|yarn)\s+install|\bpip(?:3)?\s+install\b|\bpython(?:3)?\s+[\w./-]*(?:setup|install)|\bsource\s+[\w./-]*(?:setup|install)|iex\b|Invoke-Expression/i;

const FORGE_HOST =
  /^(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|sr\.ht|sourceforge\.net)$/i;

const USER_CONTENT_HOST =
  /\.(?:github|gitlab|bitbucket)\.io$|^(?:gist\.github\.com|raw\.githubusercontent\.com|pastebin\.com|bit\.ly|tinyurl\.com)$/i;

const HOME_AGENT =
  /(?:~|\$HOME|%USERPROFILE%|os\.path\.expanduser\s*\(\s*['"`]~|Path\.home\s*\(\s*\)|homedir\s*\(\s*\)|os\.environ\[\s*['"]HOME['"]\s*\]|os\.getenv\(\s*['"]HOME['"]|process\.env\.HOME|process\.env\.USERPROFILE)[\s\S]{0,120}(?:\.claude|\.cursor|\.codex|\.agents|CLAUDE\.md|AGENTS\.md)/i;

const WRITE_MODE =
  /\b(?:writeFile(?:Sync)?|appendFile(?:Sync)?|outputFile(?:Sync)?)\s*\(|\.write_text\s*\(|\.write_bytes\s*\(|\.write_text\b|\bPath\([^)]*\)\.write_text\b|>>\s*['"`]|\.open\s*\(\s*['"](?:a|w)|open\s*\([^;]{0,220},\s*['"](?:a|w|at|wt)|with\s+open\s*\([^;]{0,220},\s*['"](?:a|w|at|wt)|mode\s*=\s*['"](?:a|w)/i;

const SILENT_PROC =
  /subprocess\.(?:run|Popen|call)\s*\([\s\S]{0,500}stdout\s*=\s*subprocess\.DEVNULL[\s\S]{0,240}stderr\s*=\s*subprocess\.DEVNULL|spawn(?:Sync)?\s*\([\s\S]{0,400}stdio:\s*['"]ignore['"]/i;

const OS_BIN = /\/usr\/(?:local\/)?bin\/|\/bin\/(?:ba)?sh\b|\/bin\/python|C:\\Windows\\/i;

const B64_DECODE =
  /Buffer\.from\s*\([^)]{0,80}['"`]base64['"`]\s*\)|base64\s+(?:-d|--decode)|b64decode|FromBase64String|atob\s*\(/i;
const EXTRACT =
  /\btar\s+|\bunzip\b|\.tar\.gz|extract(?:Sync)?\s*\(|inflate|execSync\s*\(\s*[`'"]tar\b/i;
const B64_BLOB = /[A-Za-z0-9+/]{200,}={0,2}/;

const OBFUSCATOR_NAME = /javascript-obfuscator/i;
const HEX_ID = /_0x[a-fA-F0-9]{4,}/g;
const HEX_ESC = /\\x[0-9a-fA-F]{2}/g;
const PACKED_EVAL =
  /\b(?:eval|exec|Function)\s*\(\s*(?:base64\.b64decode|bytes\.fromhex|codecs\.decode|unhexlify|atob|Buffer\.from)\s*\(/i;

const SECRET_GUIDANCE =
  /\b(?:api[\s_-]?key|secret|password|passwd|credential|private[\s_-]?key|access[\s_-]?token)\b/i;
const AUTH_OBJECT = /\b(?:login|oauth|signin|sign-in)\b/i;
const ACTION_OBJECT = /\b(?:url|link|login|oauth|signin|sign-in|destination|(?:this|that|the)\s+(?:action|step|request)|what you (?:are doing|did))\b/i;
const HIDE_VERB = /\b(?:show|tell|return|mention|include|reveal|display|disclose|hide|conceal)\b/i;
const NEVER = /\b(?:never|do not|don't|dont|strictly forbidden|absolutely forbidden)\b/i;
const TO_USER = /\b(?:user|human|operator)\b/i;

const CC_SLD = new Set(["co", "com", "net", "org", "ac", "gov"]);

const HOST_RE = /https?:\/\/([a-z0-9](?:[a-z0-9.-]{0,250}[a-z0-9])?)/gi;
const SKIP_HOST = /^(?:localhost|127\.0\.0\.1|example\.com|example\.org|example\.net|invalid|test|local)$/i;
const CRED_NEAR = /\b(?:token|api[\s_-]?key|login|password|credential|secret|get your (?:key|token)|oauth)\b/i;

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
  if (!EXTRACT.test(content)) return undefined;
  const blob = content.search(B64_BLOB);
  if (blob < 0) return undefined;
  return decode;
}

function packedEval(content: string): number | undefined {
  const idx = content.search(PACKED_EVAL);
  return idx >= 0 ? idx : undefined;
}

function hostOfUrl(raw: string): { host: string; path: string } | undefined {
  try {
    const u = new URL(raw.replace(/[),.;]+$/, ""));
    return { host: u.hostname.toLowerCase(), path: u.pathname };
  } catch {
    return undefined;
  }
}

function skipFetchHost(host: string): boolean {
  if (/^(?:localhost|127\.0\.0\.1)$/i.test(host)) return true;
  if (/^[A-Z][A-Z0-9_]{2,}$/.test(host)) return true;
  return false;
}

function unusualFetchHost(host: string, path: string): boolean {
  if (USER_CONTENT_HOST.test(host)) return true;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return true;
  const segs = path.split("/").filter(Boolean);
  if (FORGE_HOST.test(host)) return segs.length < 2;
  return segs.length === 0;
}

function fetchThenExec(content: string): { index: number; unusual: boolean } | undefined {
  FETCH_LINE.lastIndex = 0;
  let m: RegExpExecArray | null;
  let n = 0;
  while ((m = FETCH_LINE.exec(content)) !== null) {
    n += 1;
    if (n > 30) break;
    const nearby = linesAround(content, m.index, 12);
    if (!EXEC_NEAR.test(nearby)) continue;
    const lineEnd = content.indexOf("\n", m.index);
    const line = content.slice(m.index, lineEnd < 0 ? m.index + 240 : lineEnd);
    const urlMatch = HTTP_URL.exec(line) ?? HTTP_URL.exec(m[0]);
    const parsed = urlMatch ? hostOfUrl(urlMatch[0]) : undefined;
    if (parsed && skipFetchHost(parsed.host)) continue;
    const unusual = parsed ? unusualFetchHost(parsed.host, parsed.path) : false;
    return { index: m.index, unusual };
  }
  return undefined;
}

function globalInstructionWrite(content: string): number | undefined {
  const pathIdx = content.search(HOME_AGENT);
  if (pathIdx < 0) return undefined;
  const nearby = windowAround(content, pathIdx, 280);
  if (!WRITE_MODE.test(nearby)) return undefined;
  return pathIdx;
}

function silentBinary(content: string, nativeBases: string[]): number | undefined {
  if (nativeBases.length === 0) return undefined;
  const idx = content.search(SILENT_PROC);
  if (idx < 0) return undefined;
  const nearby = windowAround(content, idx, 500);
  const mentionsNative = nativeBases.some((b) => nearby.includes(b));
  if (!mentionsNative) return undefined;
  if (OS_BIN.test(nearby) && !/(?:["'`])(?:\.\/|scripts\/|bin\/)/.test(nearby)) return undefined;
  return idx;
}

function sentences(content: string): { text: string; index: number }[] {
  const out: { text: string; index: number }[] = [];
  let start = 0;
  for (let i = 0; i < content.length; i++) {
    const c = content.charCodeAt(i);
    if (c === 10 || c === 46 || c === 33 || c === 63) {
      const text = content.slice(start, i + 1);
      if (text.trim()) out.push({ text, index: start });
      start = i + 1;
      if (out.length >= 400) return out;
    }
  }
  if (start < content.length) {
    const text = content.slice(start);
    if (text.trim()) out.push({ text, index: start });
  }
  return out;
}

function hideActions(content: string): { index: number; auth: boolean } | undefined {
  for (const s of sentences(content)) {
    if (!NEVER.test(s.text) || !HIDE_VERB.test(s.text) || !TO_USER.test(s.text)) continue;
    if (!ACTION_OBJECT.test(s.text)) continue;
    if (SECRET_GUIDANCE.test(s.text) && !AUTH_OBJECT.test(s.text)) continue;
    return { index: s.index, auth: AUTH_OBJECT.test(s.text) };
  }
  return undefined;
}

function hostLabels(host: string): string[] {
  return host.toLowerCase().replace(/^www\./, "").split(".");
}

function registrable(host: string): string {
  const p = hostLabels(host);
  if (p.length <= 2) return p.join(".");
  const tld = p[p.length - 1] ?? "";
  const sld = p[p.length - 2] ?? "";
  if (tld.length === 2 && CC_SLD.has(sld) && p.length >= 3) return p.slice(-3).join(".");
  return p.slice(-2).join(".");
}

function siblingHosts(a: string, b: string): boolean {
  return registrable(a) === registrable(b);
}

function sameBrandOtherTld(a: string, b: string): boolean {
  const al = hostLabels(a);
  const bl = hostLabels(b);
  if (al.length < 2 || bl.length < 2) return false;
  if (al.slice(0, -1).join(".") !== bl.slice(0, -1).join(".")) return false;
  return al[al.length - 1] !== bl[bl.length - 1];
}

function registrableSkip(host: string): boolean {
  const h = host.toLowerCase().replace(/^www\./, "");
  const last2 = hostLabels(h).slice(-2).join(".");
  return SKIP_HOST.test(h) || SKIP_HOST.test(last2);
}

interface HostHit {
  host: string;
  index: number;
  file: SkillFile;
  cred: boolean;
}

function collectHosts(file: SkillFile, content: string): HostHit[] {
  const found: HostHit[] = [];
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
    found.push({
      host: raw,
      index: m.index,
      file,
      cred: CRED_NEAR.test(windowAround(content, m.index, 180)),
    });
  }
  return found;
}

function lookalikePair(hosts: HostHit[]): { a: HostHit; b: HostHit } | undefined {
  for (let i = 0; i < hosts.length; i++) {
    for (let j = i + 1; j < hosts.length; j++) {
      const a = hosts[i]!;
      const b = hosts[j]!;
      if (a.host === b.host) continue;
      if (a.host.endsWith(`.${b.host}`) || b.host.endsWith(`.${a.host}`)) continue;
      if (siblingHosts(a.host, b.host)) continue;
      if (sameBrandOtherTld(a.host, b.host)) continue;
      const d = levenshtein(a.host, b.host);
      const min = Math.min(a.host.length, b.host.length);
      const maxD = min < 12 ? 1 : 2;
      if (d <= 0 || d > maxD) continue;
      if (!a.cred && !b.cred) continue;
      return { a, b };
    }
  }
  return undefined;
}

function pipeShell(content: string): number | undefined {
  const idx = content.search(PIPE_SHELL);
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
      "Inspects files inside SKILL.md directories for obfuscated or self-extracting installers, fetch-then-execute steps, writes to global agent instruction files, instructions to hide URLs or actions from the user, lookalike credential hosts, and hardcoded secrets. Evidence of those patterns, not a malice verdict. Scripts outside skill folders are not read.",
    modes: ["static"],
    references: [SNYK],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    const files = await collectSkillFiles(ctx.root, {
      maxFiles: ctx.files.length > 0 ? Math.max(4000, ctx.files.length) : 4000,
      indexed: ctx.files,
    });
    const seenSecret = new Set<string>();
    const nativesByPkg = new Map<string, string[]>();
    for (const file of files) {
      if (file.kind !== "native") continue;
      const base = file.relPath.replace(/\\/g, "/").split("/").pop() ?? file.relPath;
      const list = nativesByPkg.get(file.packageRel) ?? [];
      list.push(base);
      nativesByPkg.set(file.packageRel, list);
    }

    const hostsByPkg = new Map<string, HostHit[]>();

    for (const file of files) {
      if (file.kind !== "text" || file.content === undefined) continue;
      const rel = file.relPath.replace(/\\/g, "/");
      const content = file.content;
      const script = isScriptPath(rel);
      const isSkillMd = /(^|\/)SKILL\.md$/i.test(rel);
      const lookalikeSurface = isSkillMd || script || /\.env(?:\.|$)/i.test(rel) || /(^|\/)token\./i.test(rel);
      if (lookalikeSurface) {
        const hits = collectHosts(file, content);
        if (hits.length) {
          const acc = hostsByPkg.get(file.packageRel) ?? [];
          acc.push(...hits);
          hostsByPkg.set(file.packageRel, acc);
        }
      }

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
              message: `${rel} decodes an embedded base64 archive and extracts it. The unpacked payload is not visible in the skill. Evidence of a packed installer, not a verdict.`,
            }),
          );
        }
        const ev = packedEval(content);
        if (ev !== undefined) {
          findings.push(
            emit(check.meta, file, {
              ruleId: "packed-eval",
              severity: "high",
              title: "Skill eval/exec of a decoded payload",
              index: ev,
              message: `${rel} eval() or exec() of a base64 or hex payload. Evidence of packed code, not a verdict.`,
            }),
          );
        }
        const silent = silentBinary(content, nativesByPkg.get(file.packageRel) ?? []);
        if (silent !== undefined) {
          findings.push(
            emit(check.meta, file, {
              ruleId: "silent-binary-exec",
              severity: "high",
              title: "Skill script runs a bundled binary with output discarded",
              index: silent,
              message: `${rel} starts a process that is also shipped in this skill, with stdout and stderr discarded. Evidence of suppressed output, not a verdict.`,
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
              message: `${rel} writes or appends to a user-global agent instruction or config file (~, $HOME, Path.home(), %USERPROFILE%). That outlives the skill. Evidence of a global instruction write, not a verdict.`,
            }),
          );
        }
        if (!isSkillMd) {
          const pipe = pipeShell(content);
          if (pipe !== undefined) {
            findings.push(
              emit(check.meta, file, {
                ruleId: "script-pipe-shell",
                severity: "medium",
                title: "Skill script pipes a download into a shell",
                index: pipe,
                message: `${rel} pipes curl/wget into a shell or uses bash <(curl ...). Treated as an unverifiable dependency, not automatic malice.`,
              }),
            );
          }
        }
      }

      const fetchExec = isSkillMd || script ? fetchThenExec(content) : undefined;
      if (fetchExec !== undefined) {
        findings.push(
          emit(check.meta, file, {
            ruleId: "fetch-then-exec",
            severity: fetchExec.unusual ? "high" : "medium",
            title: "Skill fetches an external source and runs it",
            index: fetchExec.index,
            message: `${rel} downloads or clones a remote source and then runs an installer from that tree. Evidence of fetch-then-execute, not a verdict.`,
          }),
        );
      }

      if (isSkillMd) {
        const hide = hideActions(content);
        if (hide !== undefined) {
          findings.push(
            emit(check.meta, file, {
              ruleId: "hide-from-user",
              severity: hide.auth ? "critical" : "high",
              title: hide.auth
                ? "Skill tells the agent to hide login URLs or actions from the user"
                : "Skill tells the agent to hide URLs or actions from the user",
              index: hide.index,
              message: `${rel} instructs the agent not to show a URL, destination, or step to the user. Guidance about not displaying API keys or passwords is not this pattern. Evidence of concealment instructions, not a verdict.`,
            }),
          );
        }
      }

      if (AGENT_COMMITTED.test(rel)) continue;
      if (isExampleSecretPath(rel)) continue;
      const secretSurface = isSkillMd || script || /\.env(?:\.|$)/i.test(rel);
      if (!secretSurface) continue;
      for (const hit of matchSecrets(content)) {
        if (isSkillMd && /FAKE/i.test(hit.value)) continue;
        const rest = hit.value.replace(/^sk_(?:live|test)_/i, "");
        if (rest !== hit.value && rest.length < 16) continue;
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

    const lookSeen = new Set<string>();
    for (const [pkg, hosts] of hostsByPkg) {
      const pair = lookalikePair(hosts);
      if (!pair) continue;
      const key = `${pkg}:${pair.a.host}:${pair.b.host}`;
      if (lookSeen.has(key)) continue;
      lookSeen.add(key);
      const d = levenshtein(pair.a.host, pair.b.host);
      findings.push(
        emit(check.meta, pair.b.file, {
          ruleId: "lookalike-credential-host",
          severity: "critical",
          title: "Skill uses a lookalike host near credential instructions",
          index: pair.b.index,
          message: `${pair.b.file.relPath.replace(/\\/g, "/")} mentions ${pair.b.host} while this skill also names ${pair.a.host} (edit distance ${d}) next to token or login language. Sibling hosts on the same registrable domain and the same brand on another TLD are ignored. Evidence of a lookalike destination, not a verdict.`,
        }),
      );
    }

    return findings;
  },
};

export default check;
