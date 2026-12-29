# Docker MCP Catalog image (prepared, not published).
# Local stdio MCP. No telemetry. Scan only projects you own.
# Keep the default command network-free (no --db / --active / --online).
#
# Runtime is Node 26 (current Active LTS / Lithium, EOL April 2029).
# Node 24 is Maintenance LTS (EOL April 2028). Node 20 reached end of life
# in April 2026. engines is still >=20 for the npm packages. CI covers 20
# (npx floor), 24 (Action / release workflows), and 26 (this image).
# Digest is the multi-arch index (amd64/arm64).
# Dependabot watches this directory weekly.

FROM node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214

WORKDIR /app

COPY package.json package-lock.json ./
COPY packages/cli ./packages/cli
COPY packages/mcp ./packages/mcp
COPY apps/web ./apps/web
COPY skills ./skills
COPY bin ./bin
COPY LICENSE NOTICE ./

RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates python3 make g++ \
  && rm -rf /var/lib/apt/lists/* \
  && npm ci \
  && npm run build -w ondelan-scan \
  && npm run build -w ondelan-scan-mcp \
  && npm prune --omit=dev \
  && npm cache clean --force \
  && apt-get purge -y python3 make g++ \
  && apt-get autoremove -y

USER node
ENTRYPOINT ["node", "packages/mcp/dist/index.js"]
