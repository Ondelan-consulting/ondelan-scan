#!/usr/bin/env node
// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const dist = join(dirname(fileURLToPath(import.meta.url)), "../packages/mcp/dist/index.js");
if (!existsSync(dist)) {
  process.stderr.write(
    "ondelan-scan-mcp: packages/mcp/dist/index.js is missing. Run npm install (the prepare script builds it).\n",
  );
  process.exit(1);
}
await import(dist);
