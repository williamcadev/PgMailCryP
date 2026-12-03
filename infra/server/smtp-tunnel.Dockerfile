# SPDX-License-Identifier: Apache-2.0
FROM node:24-bookworm-slim@sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 nftables wireguard-tools && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY apps/server/src/web-access.mjs apps/server/src/web-access.mjs
COPY infra/server/smtp-tunnel.mjs infra/server/smtp-tunnel-daemon.mjs infra/server/
CMD ["node", "infra/server/smtp-tunnel-daemon.mjs", "serve", "--profile", "/private/smtp-tunnel.json", "--key-file", "/private/smtp.key"]
