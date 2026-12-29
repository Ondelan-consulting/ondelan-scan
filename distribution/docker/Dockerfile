# Docker MCP Catalog image (prepared, not published).
# Local stdio MCP. No telemetry. Scan only projects you own.
# Keep the default command network-free (no --db / --active / --online).
#
# Runtime is Node 24 (current Active LTS, EOL April 2028). Node 20 reached
# end of life in April 2026. engines is still >=20 for the npm packages and
# CI keeps covering that floor; this image is a published artifact and should
# not ship an EOL runtime. Digest is the multi-arch index (amd64/arm64).
# Dependabot watches this directory weekly.

FROM node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202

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
