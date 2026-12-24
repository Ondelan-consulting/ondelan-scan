// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { CheckMeta } from "./types.js";

const metas = new Map<string, CheckMeta>();

export function rememberCheckMeta(meta: CheckMeta): void {
  metas.set(meta.id, meta);
}

export function checkMeta(id: string): CheckMeta | undefined {
  return metas.get(id);
}

export function allCheckMetas(): CheckMeta[] {
  return [...metas.values()];
}
