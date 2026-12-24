// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { Reporter } from "./types.js";
import { htmlReporter } from "./html.js";
import { jsonReporter } from "./json.js";
import { markdownReporter } from "./markdown.js";
import { promptReporter } from "./prompt.js";
import { sarifReporter } from "./sarif.js";
import { terminalReporter } from "./terminal.js";

/**
 * Built-in reporters. A future hosted product can register extra reporters
 * here without changing check code (open-core seam).
 */
const extras: Reporter[] = [];

export function registerReporter(reporter: Reporter): void {
  extras.push(reporter);
}

export function loadReporters(): Reporter[] {
  return [terminalReporter, markdownReporter, htmlReporter, jsonReporter, sarifReporter, promptReporter, ...extras];
}
