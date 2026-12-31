// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { IndexedFile } from "../walk.js";
import type { ScanFetch } from "../net.js";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type Category =
  | "exposed-keys"
  | "rls-leaks"
  | "stripe"
  | "llm-spend"
  | "prompt-injection"
  | "mcp-agent"
  | "unauthenticated-routes"
  | "cors"
  | "live-db"
  | "active"
  | "firebase"
  | "supply-chain"
  | "checklist"
  | "crypto";

export type CheckMode = "static" | "live-db" | "active";

export interface Reference {
  title: string;
  url: string;
}

export interface CheckMeta {
  id: string;
  title: string;
  severity: Severity;
  category: Category;
  description: string;
  modes: CheckMode[];
  skill?: string;
  references: Reference[];
}

export interface Finding {
  checkId: string;
  ruleId?: string;
  title: string;
  severity: Severity;
  category: Category;
  evidence: string;
  message: string;
  fix: string;
  references?: Reference[];
}

export interface PatchFile {
  relativePath: string;
  contents: string;
  description: string;
}

export interface DbQuery {
  rows<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
}

export interface ActiveTarget {
  origin: string;
  url: URL;
  anonKey?: string;
  fetch: ScanFetch;
}

export interface ScanContext {
  root: string;
  files: IndexedFile[];
  db?: DbQuery;
  active?: ActiveTarget;
  online?: boolean;
  /** Opt-in public JWKS URLs (`--jwks`, repeatable). Never fetched unless set. */
  jwksUrls?: string[];
  /** Opt-in Supabase project URL (`--supabase-url`). Derives `/auth/v1/.well-known/jwks.json`. */
  supabaseUrl?: string;
  /** Test seam; production uses net.fetch. */
  fetch?: ScanFetch;
  recordSkip?(checkId: string, reason: string): void;
}

export interface Check {
  meta: CheckMeta;
  detect(ctx: ScanContext): Promise<Finding[]>;
  suggestFix?(findings: Finding[], ctx: ScanContext): PatchFile[];
}

export function finding(
  check: CheckMeta,
  partial: Omit<Finding, "checkId" | "severity" | "category" | "references"> &
    Partial<Pick<Finding, "severity" | "category" | "references">>,
): Finding {
  return {
    checkId: check.id,
    severity: partial.severity ?? check.severity,
    category: partial.category ?? check.category,
    references: partial.references ?? check.references,
    title: partial.title,
    evidence: partial.evidence,
    message: partial.message,
    fix: partial.fix,
    ruleId: partial.ruleId,
  };
}
