// SPDX-License-Identifier: Apache-2.0
import { createServer as httpServer } from 'node:http';
import { createServer as httpsServer } from 'node:https';
import { setClientAddress } from './client-address.mjs';
import { webAccessPolicy } from './web-access.mjs';

export function createListeners(handler, { tls, hsts = false, trustLoopbackProxy = false, webAccess } = {}) {
  const allowed = webAccessPolicy(webAccess, tls);
  function serve(req, res) {
    setClientAddress(req, allowed ? false : trustLoopbackProxy);
    if (req.socket.encrypted && hsts) res.setHeader('strict-transport-security', 'max-age=31536000');
    if (req.url === '/healthz' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end('{"status":"ready","runtime":"node-sqlite"}'); return;
    }
    // The unexposed HTTP port is only for the authenticated SMTP ingress and
    // health probes. Forwarded headers can never turn HTTP into a web session.
    const privateIngress = req.method === 'POST' && ['/ingress/stalwart', '/ingress/stalwart/recipient'].includes(req.url);
    if (tls && !req.socket.encrypted && !privateIngress) {
      res.writeHead(426, { 'content-type': 'text/plain', 'cache-control': 'no-store', connection: 'close' }); res.end('HTTPS required'); return;
    }
    const localIngress = privateIngress && !req.socket.encrypted && ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress);
    if (allowed && !localIngress && !allowed(req.socket.remoteAddress)) {
      res.writeHead(403, { 'content-type': 'text/plain', 'cache-control': 'no-store', connection: 'close' }); res.end('VPN access required'); return;
    }
    handler(req, res);
  }
  const http = httpServer(serve);
  const https = tls ? httpsServer(tls.options, serve) : undefined;
  return { http, https, all: [http, ...(https ? [https] : [])] };
}
