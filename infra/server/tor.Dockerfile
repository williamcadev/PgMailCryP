# SPDX-License-Identifier: Apache-2.0
FROM node:24-bookworm-slim@sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530
RUN apt-get update && apt-get install -y --no-install-recommends tor && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY infra/server/torrc /etc/pgmailcryp/torrc
COPY infra/server/tor-start.mjs infra/server/tor-check.mjs infra/server/
CMD ["node", "infra/server/tor-start.mjs"]
