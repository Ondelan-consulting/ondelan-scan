/**
 * Network seam. Static scans never call this.
 * `--db` uses pg instead.
 * `--active` uses this fetch after ownership proof.
 */
export type ScanFetch = (input: string | URL, init?: RequestInit) => Promise<Response>;

export const net = {
  fetch: ((input, init) => globalThis.fetch(input, init)) as ScanFetch,
};
