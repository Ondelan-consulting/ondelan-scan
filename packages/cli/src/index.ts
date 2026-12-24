// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

export { runScan } from "./engine.js";
export { loadChecks, formatCheckList } from "./checks/loader.js";
export { parseArgs } from "./parse-args.js";
export { runCli } from "./run-cli.js";
export { exitCodeFor, parseFailOn, DEFAULT_FAIL_ON } from "./exit-code.js";
export { REPORT_SCHEMA_ID } from "./reporters/json.js";
export { renderSarif } from "./reporters/sarif.js";
export { redactSecret, redactConnectionString, redactText, redactDeep } from "./redact.js";
export { registerReporter } from "./reporters/load.js";
export { registerIntegration, loadIntegrations } from "./integrations/load.js";
export type { ScanReport } from "./reporters/types.js";
export type { Check, Finding } from "./checks/types.js";
export type { Integration } from "./integrations/types.js";
export { assertReadOnlySelect } from "./db.js";
export { ScanPathError, assertProjectRoot } from "./walk.js";
export type { Reporter } from "./reporters/types.js";
