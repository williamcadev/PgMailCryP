# SPDX-License-Identifier: Apache-2.0
FROM node:24-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 nftables wireguard-tools && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY apps/server/src/web-access.mjs apps/server/src/web-access.mjs
COPY infra/server/smtp-tunnel.mjs infra/server/smtp-tunnel-daemon.mjs infra/server/
CMD ["node", "infra/server/smtp-tunnel-daemon.mjs", "serve", "--profile", "/private/smtp-tunnel.json", "--key-file", "/private/smtp.key"]
