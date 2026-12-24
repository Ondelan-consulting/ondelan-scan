// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { ScanReport } from "../reporters/types.js";

/**
 * Open-core seam for a future paid hosted product.
 * The free CLI ships zero integrations and no license key.
 */
export interface Integration {
  id: string;
  publish?(report: ScanReport, config: Record<string, unknown>): Promise<void>;
}

const extras: Integration[] = [];

export function registerIntegration(integration: Integration): void {
  extras.push(integration);
}

export function loadIntegrations(): Integration[] {
  return [...extras];
}
