// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

/**
 * Pure ANSI helpers. No dependencies. Colors are foreground-only so they stay
 * readable on both dark and light terminals (never paint a black/white background).
 */

export function colorEnabled(env: NodeJS.ProcessEnv, isTTY: boolean): boolean {
  if (env.NO_COLOR !== undefined && env.NO_COLOR !== "") return false;
  if (env.FORCE_COLOR === "0") return false;
  if (env.FORCE_COLOR !== undefined && env.FORCE_COLOR !== "") return true;
  if (env.TERM === "dumb") return false;
  return isTTY;
}

export function isWritableTty(stream: NodeJS.WritableStream): boolean {
  return Boolean((stream as NodeJS.WriteStream).isTTY);
}

/** Apply an SGR code when color is on. Always reset after the span. */
export function ansi(enabled: boolean, code: string, text: string): string {
  if (!enabled) return text;
  return `\x1b[${code}m${text}\x1b[0m`;
}

const ESC = "\u001b";
export const ANSI_CSI = new RegExp(`${ESC}\\[[0-9;]*[A-Za-z]`, "g");

export function hasAnsi(text: string): boolean {
  ANSI_CSI.lastIndex = 0;
  return ANSI_CSI.test(text);
}

export function stripAnsi(text: string): string {
  return text.replace(ANSI_CSI, "");
}

export function formatDuration(ms: number): string {
  const n = Math.max(0, Math.round(ms));
  if (n < 1000) return `${n}ms`;
  const s = n / 1000;
  if (s < 10) return `${s.toFixed(1)}s`;
  if (s < 60) return `${Math.round(s)}s`;
  const m = Math.floor(s / 60);
  const rem = Math.round(s - m * 60);
  return `${m}m ${rem}s`;
}
