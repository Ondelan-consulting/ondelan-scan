#!/usr/bin/env bash
# Capture a local demo transcript. Does not publish anything.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
npm run build -w ondelan-scan >/dev/null
FIXTURE="$ROOT/packages/cli/tests/fixtures/supabase-policy-too-broad/vulnerable"
{
  echo "# Asciinema-style transcript (regenerate with scripts/record-demo.sh)"
  echo
  echo "\$ npx ondelan-scan --path ./packages/cli/tests/fixtures/supabase-policy-too-broad/vulnerable --no-write --fail-on none"
  node "$ROOT/packages/cli/dist/cli.js" --path "$FIXTURE" --no-write --fail-on none || true
} > "$ROOT/docs/demo-transcript.txt" 2>&1
echo "wrote docs/demo-transcript.txt"
