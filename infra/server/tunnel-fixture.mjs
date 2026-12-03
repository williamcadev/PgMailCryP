// SPDX-License-Identifier: Apache-2.0
// Disposable SMTP STARTTLS fixture. Never used by an installation.
import net from 'node:net';
import tls from 'node:tls';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
const cert = readFileSync('/fixture/server.crt');
const timeout = 2500;
function line(socket) {
  return new Promise((accept, reject) => {
    let data = '';
    const clean = () => { socket.off('data', read); socket.off('error', error); socket.off('close', close); clearTimeout(timer); };
    const error = (err) => { clean(); reject(err); };
    const close = () => error(new Error('Unexpected SMTP disconnect'));
    const read = (chunk) => { data += chunk; if (data.includes('\n')) { clean(); accept(data.trim()); } };
    const timer = setTimeout(() => error(new Error('SMTP response timeout')), timeout);
    socket.on('data', read); socket.once('error', error); socket.once('close', close);
  });
}
if (process.argv[2] === 'serve') {
  const context = tls.createSecureContext({ cert, key: readFileSync('/fixture/server.key'), minVersion: 'TLSv1.2' });
  net.createServer(async (socket) => {
    socket.on('error', () => {});
    try {
      socket.write('220 smtp.example.test test only\r\n');
      if (!(await line(socket)).startsWith('EHLO ')) throw new Error('Missing EHLO');
      socket.write('250 STARTTLS\r\n');
      if (await line(socket) !== 'STARTTLS') throw new Error('Missing STARTTLS');
      socket.write('220 Ready for TLS\r\n', async () => {
        const secure = new tls.TLSSocket(socket, { isServer: true, secureContext: context });
        secure.on('error', () => {});
        try {
          if (await line(secure) !== 'QUIT') throw new Error('Missing encrypted QUIT');
          const result = { source: socket.remoteAddress, protocol: secure.getProtocol() };
          console.log(JSON.stringify(result));
          secure.end(`221 ${JSON.stringify(result)}\r\n`);
        } catch { secure.destroy(); }
      });
    } catch { socket.destroy(); }
  }).listen(25, '0.0.0.0', () => console.log('SMTP fixture ready'));
  net.createServer((socket) => socket.end('private web fixture')).listen(8443, '0.0.0.0');
} else if (process.argv[2] === 'probe') {
  const socket = net.connect({ host: process.argv[3], port: 25 });
  socket.on('error', () => {});
  try {
    if (!(await line(socket)).startsWith('220 ')) throw new Error('Missing banner');
    socket.write('EHLO test.example.test\r\n');
    if (await line(socket) !== '250 STARTTLS') throw new Error('STARTTLS unavailable');
    socket.write('STARTTLS\r\n');
    if (!(await line(socket)).startsWith('220 ')) throw new Error('STARTTLS denied');
    const secure = tls.connect({ socket, servername: 'smtp.example.test', ca: cert, minVersion: 'TLSv1.2' });
    secure.on('error', () => {});
    await new Promise((accept, reject) => { secure.once('secureConnect', accept); secure.once('error', reject); });
    if (secure.getPeerCertificate().fingerprint256 !== new X509Certificate(cert).fingerprint256) throw new Error('SMTP certificate was replaced');
    secure.write('QUIT\r\n');
    const result = await line(secure); secure.end();
    if (!result.startsWith('221 ')) throw new Error('Missing encrypted reply');
    console.log(result.slice(4));
  } finally { socket.destroy(); }
} else throw new Error('Choose serve or probe');
