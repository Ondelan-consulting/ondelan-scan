// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { getVersion } from "./version.js";

export function bannerLines(): string[] {
  const v = getVersion();
  return [
    `Ondelan Scan v${v}  ·  ondelan.com`,
    "Free local scanner for vibe-coded apps (Supabase, Stripe, LLM APIs).",
    "",
    "ONLY SCAN PROJECTS YOU OWN.",
    "This tool does not upload your code. There is no telemetry.",
    "A clean report means: no issues found by these checks.",
    "It does not mean the app is secure.",
  ];
}

export function printBanner(stream: NodeJS.WritableStream = process.stderr): void {
  for (const line of bannerLines()) {
    stream.write(`${line}\n`);
  }
  stream.write("\n");
}
