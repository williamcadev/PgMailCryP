# SPDX-License-Identifier: Apache-2.0
# Disposable integration tests only; never an application or edge deployment.
FROM node:24-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 nftables wireguard-tools && rm -rf /var/lib/apt/lists/*
