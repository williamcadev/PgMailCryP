# SPDX-License-Identifier: Apache-2.0
FROM node:24-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f
WORKDIR /app
ENV CI=true WRANGLER_SEND_METRICS=false NODE_OPTIONS=--max-old-space-size=768
RUN npm install --global pnpm@11.29.0
COPY . .
RUN pnpm install --frozen-lockfile --ignore-scripts
RUN NODE_OPTIONS=--max-old-space-size=3072 ORIGINS=http://localhost:18787 SETUP_TOKEN=local-build-placeholder pnpm --filter doota build
CMD ["node", "infra/local/run.mjs"]
