// SPDX-License-Identifier: Apache-2.0
import { createServer as httpServer } from 'node:http';
import { createServer as httpsServer } from 'node:https';
import { setClientAddress } from './client-address.mjs';

export function createListeners(handler, { tls, hsts = false, trustLoopbackProxy = false } = {}) {
  function serve(req, res) {
    setClientAddress(req, trustLoopbackProxy);
    if (req.socket.encrypted && hsts) res.setHeader('strict-transport-security', 'max-age=31536000');
    if (req.url === '/healthz' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end('{"status":"ready","runtime":"node-sqlite"}'); return;
    }
    // The unexposed HTTP port is only for the authenticated SMTP ingress and
    // health probes. Forwarded headers can never turn HTTP into a web session.
    if (tls && !req.socket.encrypted && !(req.url === '/ingress/stalwart' && req.method === 'POST')) {
      res.writeHead(426, { 'content-type': 'text/plain', 'cache-control': 'no-store', connection: 'close' }); res.end('HTTPS required'); return;
    }
    handler(req, res);
  }
  const http = httpServer(serve);
  const https = tls ? httpsServer(tls.options, serve) : undefined;
  return { http, https, all: [http, ...(https ? [https] : [])] };
}
