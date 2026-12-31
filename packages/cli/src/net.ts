// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

/**
 * Network seam. Static scans never call this.
 * `--db` uses pg instead.
 * `--active` uses this fetch after ownership proof.
 * `--jwks` / `--supabase-url` use this fetch for public JWKS GETs (https only, no credentials).
 */
export type ScanFetch = (input: string | URL, init?: RequestInit) => Promise<Response>;

const FETCH_MS = 10_000;

function withTimeout(init?: RequestInit): RequestInit {
  const timeout = AbortSignal.timeout(FETCH_MS);
  const signal =
    init?.signal && typeof AbortSignal.any === "function"
      ? AbortSignal.any([init.signal, timeout])
      : timeout;
  return { ...init, signal };
}

export const net = {
  fetch: ((input, init) => globalThis.fetch(input, withTimeout(init))) as ScanFetch,
};
