import { defineConfig } from "vitest/config";

// fast-check 5 requires Node >=22.12. Skip parser-fuzz on the engines floor
// (Node 20) so CI can still cover npx users. Fuzzing runs on Node 24 and 26.
const nodeMajor = Number(process.versions.node.split(".")[0] ?? 0);

export default defineConfig({
  test: {
    include: ["tests/**/*.test.ts"],
    exclude: [
      "**/node_modules/**",
      "**/dist/**",
      "tests/fixtures/**",
      ...(nodeMajor < 22 ? ["tests/parser-fuzz.test.ts"] : []),
    ],
    testTimeout: 20_000,
    hookTimeout: 20_000,
  },
});

