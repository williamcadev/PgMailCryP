# SPDX-License-Identifier: Apache-2.0
FROM node:24-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f
RUN apt-get update && apt-get install -y --no-install-recommends tor && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY infra/server/torrc /etc/pgmailcryp/torrc
COPY infra/server/tor-start.mjs infra/server/tor-check.mjs infra/server/
CMD ["node", "infra/server/tor-start.mjs"]
