# SPDX-License-Identifier: Apache-2.0
FROM node:24-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f
WORKDIR /app
ENV CI=true NODE_OPTIONS=--max-old-space-size=768
RUN npm install --global pnpm@11.29.0
COPY . .
RUN pnpm install --frozen-lockfile --ignore-scripts
RUN pnpm --filter @pgmailcryp/server build
RUN PGMAILCRYP_BUILD_TARGET=node NODE_OPTIONS=--max-old-space-size=3072 ORIGINS=http://localhost:18787 SETUP_TOKEN=local-build-placeholder pnpm --filter doota build
# Public fingerprint of the browser code (see apps/web/scripts/client-manifest.mjs).
RUN node apps/web/scripts/client-manifest.mjs build apps/web/build-node/client
CMD ["node", "apps/server/src/index.mjs"]
