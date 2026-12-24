# Docker MCP Catalog image (prepared, not published).
# Local stdio MCP. No telemetry. Scan only projects you own.
# Keep the default command network-free (no --db / --active / --online).

FROM node:20-bookworm-slim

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
