// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

export { runScan } from "./engine.js";
export { loadChecks, formatCheckList } from "./checks/loader.js";
export { checkMeta, allCheckMetas } from "./checks/registry.js";
export { parseArgs } from "./parse-args.js";
export type { CliOptions, OutputFormat } from "./parse-args.js";
export { runCli } from "./run-cli.js";
export { exitCodeFor, parseFailOn, DEFAULT_FAIL_ON } from "./exit-code.js";
export { REPORT_SCHEMA_ID } from "./reporters/json.js";
export { renderSarif } from "./reporters/sarif.js";
export { renderFixPrompt } from "./reporters/prompt.js";
export { findingIdFor, parseFindingId, isFindingId } from "./finding-id.js";
export { redactSecret, redactConnectionString, redactText, redactDeep } from "./redact.js";
export { registerReporter } from "./reporters/load.js";
export { registerIntegration, loadIntegrations } from "./integrations/load.js";
export { initAgentFiles, parseAgentKind, filesForAgent, skillFilesFor, AGENT_KINDS, InitJailError } from "./init-agent.js";
export type { AgentKind, InitFile, InitResult } from "./init-agent.js";
export { findSkillsDir, listCanonicalSkills, listYamlRuleFiles } from "./skills-dir.js";
export type { CanonicalSkill } from "./skills-dir.js";
export type { ScanReport } from "./reporters/types.js";
export type { Check, CheckMeta, Finding } from "./checks/types.js";
export type { Integration } from "./integrations/types.js";
export { assertReadOnlySelect } from "./db.js";
export { ScanPathError, assertProjectRoot, DEFAULT_MAX_FILES, DEFAULT_MAX_BYTES, DEFAULT_MAX_FILE_BYTES } from "./walk.js";
export type { Reporter } from "./reporters/types.js";
export { getVersion } from "./version.js";
