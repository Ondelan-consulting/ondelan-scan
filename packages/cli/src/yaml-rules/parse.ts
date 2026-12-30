// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

/** Tiny YAML subset for skill rules (maps, lists, quoted strings). */

export type YamlSeverity = "critical" | "high" | "medium" | "low";

export interface YamlPattern {
  glob: string;
  regex: string;
  flags?: string;
  message: string;
  severity?: YamlSeverity;
}

export interface YamlRule {
  id: string;
  skill: string;
  title: string;
  severity: YamlSeverity;
  category: string;
  mode: string;
  source_title: string;
  source_url: string;
  fix: string;
  not_checked: string;
  description?: string;
  patterns: YamlPattern[];
}

export function parseSimpleYaml(text: string): Record<string, unknown> {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const root: Record<string, unknown> = {};
  const stack: { indent: number; obj: Record<string, unknown> | unknown[] }[] = [{ indent: -1, obj: root }];

  const current = () => stack[stack.length - 1]!;

  for (const raw of lines) {
    if (!raw.trim() || raw.trim().startsWith("#")) continue;
    const indent = raw.length - raw.trimStart().length;
    const line = raw.trim();
    while (stack.length > 1 && indent <= current().indent) stack.pop();

    if (line.startsWith("- ")) {
      const parent = current().obj;
      if (!Array.isArray(parent)) continue;
      const rest = line.slice(2);
      if (!rest.includes(":")) {
        parent.push(unquote(rest));
        continue;
      }
      const item: Record<string, unknown> = {};
      parent.push(item);
      const { key, value } = splitKv(rest);
      if (value === "" || value === "|" || value === ">") {
        stack.push({ indent, obj: item });
      } else {
        item[key] = coerce(value);
        stack.push({ indent, obj: item });
      }
      continue;
    }

    const { key, value } = splitKv(line);
    const holder = current().obj;
    if (Array.isArray(holder)) continue;
    if (value === "" || value === "|" || value === ">") {
      const child: Record<string, unknown> | unknown[] = key === "patterns" ? [] : {};
      holder[key] = child;
      stack.push({ indent, obj: child as Record<string, unknown> });
    } else {
      holder[key] = coerce(value);
    }
  }
  return root;
}

function splitKv(line: string): { key: string; value: string } {
  const i = line.indexOf(":");
  if (i < 0) return { key: line, value: "" };
  return { key: line.slice(0, i).trim(), value: line.slice(i + 1).trim() };
}

function unescapeDoubleQuoted(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "\\" && i + 1 < s.length) {
      const next = s[i + 1]!;
      const map: Record<string, string> = { n: "\n", t: "\t", r: "\r", '"': '"', "'": "'", "\\": "\\" };
      out += map[next] ?? next;
      i += 1;
      continue;
    }
    out += s[i];
  }
  return out;
}

function unquote(v: string): string {
  if (v.startsWith('"') && v.endsWith('"') && v.length >= 2) {
    return unescapeDoubleQuoted(v.slice(1, -1));
  }
  if (v.startsWith("'") && v.endsWith("'") && v.length >= 2) {
    return v.slice(1, -1).replace(/''/g, "'");
  }
  return v;
}

function coerce(v: string): unknown {
  const s = unquote(v);
  if (s === "true") return true;
  if (s === "false") return false;
  if (/^-?\d+$/.test(s)) return Number(s);
  return s;
}

export function asRule(obj: Record<string, unknown>): YamlRule {
  const patternsRaw = Array.isArray(obj.patterns) ? obj.patterns : [];
  const patterns: YamlPattern[] = patternsRaw.map((p) => {
    const rec = (p ?? {}) as Record<string, unknown>;
    const sev = rec.severity;
    const severity =
      sev === "critical" || sev === "high" || sev === "medium" || sev === "low" ? sev : undefined;
    return {
      glob: String(rec.glob ?? "**/*"),
      regex: String(rec.regex ?? ""),
      flags: rec.flags ? String(rec.flags) : "g",
      message: String(rec.message ?? ""),
      severity,
    };
  });
  return {
    id: String(obj.id),
    skill: String(obj.skill ?? ""),
    title: String(obj.title ?? obj.id),
    severity: (obj.severity as YamlRule["severity"]) ?? "medium",
    category: String(obj.category ?? "exposed-keys"),
    mode: String(obj.mode ?? "static"),
    source_title: String(obj.source_title ?? ""),
    source_url: String(obj.source_url ?? ""),
    fix: String(obj.fix ?? ""),
    not_checked: String(obj.not_checked ?? ""),
    description: obj.description ? String(obj.description) : undefined,
    patterns,
  };
}
