#!/usr/bin/env node
// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { assertMcpArgv } from "./guard.js";
import { startServer } from "./server.js";

function fail(err: unknown): never {
  const text = err instanceof Error ? err.message : String(err);
  process.stderr.write(`${text}\n`);
  process.exit(1);
}

try {
  assertMcpArgv(process.argv);
} catch (err) {
  fail(err);
}

startServer().catch(fail);
