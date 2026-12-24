#!/usr/bin/env bash
# Pin gitleaks by version + sha256. Used by CI and release.
set -euo pipefail
VER=8.24.3
SHA=9991e0b2903da4c8f6122b5c3186448b927a5da4deef1fe45271c3793f4ee29c
URL="https://github.com/gitleaks/gitleaks/releases/download/v${VER}/gitleaks_${VER}_linux_x64.tar.gz"
curl -sSfL "$URL" -o /tmp/gitleaks.tgz
echo "${SHA}  /tmp/gitleaks.tgz" | sha256sum -c -
tar -xzf /tmp/gitleaks.tgz -C /tmp gitleaks
/tmp/gitleaks detect --source . --verbose --redact --exit-code 1 --config .gitleaks.toml
