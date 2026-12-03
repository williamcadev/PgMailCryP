// SPDX-License-Identifier: Apache-2.0
// Explicit real-Stalwart test. Requires private deployment TLS fixtures and
// existing immutable images. Never connects the fixture to a real tunnel peer.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, readFile, rm } from 'node:fs/promises';
import { randomBytes, generateKeyPairSync } from 'node:crypto';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { renderLocalInstall } from '../local/render.mjs';
import { configureStalwartInbound } from './stalwart-inbound.mjs';
import { validateInternetProfile } from './internet-profile.mjs';
import { stalwartClient } from '../local/stalwart-config.mjs';

const env = process.env;
for (const name of ['PGMAILCRYP_SMTP_TEST_PROFILE', 'PGMAILCRYP_SMTP_TEST_CERT', 'PGMAILCRYP_SMTP_TEST_KEY', 'PGMAILCRYP_SMTP_TEST_APP_IMAGE', 'PGMAILCRYP_SMTP_TEST_TUNNEL_IMAGE']) if (!env[name]) throw new Error(`Missing ${name}`);
for (const image of [env.PGMAILCRYP_SMTP_TEST_APP_IMAGE, env.PGMAILCRYP_SMTP_TEST_TUNNEL_IMAGE]) if (!/^sha256:[a-f0-9]{64}$/.test(image)) throw new Error('Integration images must be immutable local SHA-256 IDs');
process.umask(0o077);
const root = await mkdtemp(join(tmpdir(), 'pgmailcryp-inbound-fixture-'));
const state = join(root, 'state');
const profile = validateInternetProfile({ ...JSON.parse(await readFile(env.PGMAILCRYP_SMTP_TEST_PROFILE, 'utf8')), publicIPv4: '203.0.113.10', publicIPv6: null });
const tunnel = { version: 1, role: 'origin', publicIPv4: profile.publicIPv4, port: 51820, edgeAddress: '10.253.27.1', originAddress: '10.253.27.2', peerPublicKey: randomBytes(32).toString('base64') };
const compose = ['compose', '-f', join(state, 'compose.json')];
function run(command, args, input, capture = false) {
  return new Promise((accept, reject) => {
    const child = spawn(command, args, { stdio: [input === undefined ? 'ignore' : 'pipe', capture ? 'pipe' : 'inherit', 'inherit'] });
    let output = ''; child.stdout?.on('data', (chunk) => { output += chunk; });
    child.once('error', reject); child.once('close', (code) => code === 0 ? accept(output.trim()) : reject(new Error(`${command} failed (${code})`)));
    if (input !== undefined) { child.stdin.on('error', () => {}); child.stdin.end(input); }
  });
}
const docker = (args, input, capture) => run('docker', [...compose, ...args], input, capture);
const execNode = (service, source) => docker(['exec', '-T', service, 'node', '--input-type=module'], source, true);
// This script is passed through stdin, never command interpolation. Only the
// public fixture hostname/address is included; no passwords or keys in argv.
const smtpProbe = (address, secure = true) => execNode('tunnel', `
import net from 'node:net'; import tls from 'node:tls'; import {createInterface} from 'node:readline';
const socket=net.connect(25,${JSON.stringify(tunnel.originAddress)}); let active=socket,input,lines=[],pending=[];
const failure=new Promise((_,reject)=>{socket.on('error',reject);socket.setTimeout(15000,()=>socket.destroy(Error('SMTP timeout')))});
function attach(s){input=createInterface({input:s});input.on('line',line=>{const next=pending.shift();if(next)next(line);else lines.push(line)})}
const line=()=>lines.length?Promise.resolve(lines.shift()):new Promise(resolve=>pending.push(resolve));
async function response(){const all=[];for(;;){const value=await line();all.push(value);if(/^\\d{3} /.test(value))return {code:Number(value.slice(0,3)),lines:all}}}
async function command(s){active.write(s+'\\r\\n');return response()}
attach(socket);
try {const result=await Promise.race([(async()=>{
 if((await response()).code!==220)throw Error('Missing banner');
 const ehlo=await command('EHLO fixture.invalid');
 if(ehlo.lines.some(line=>/AUTH[ =]/.test(line)))throw Error('AUTH must not be advertised on public SMTP');
 if(${JSON.stringify(secure)}){if((await command('STARTTLS')).code!==220)throw Error('STARTTLS unavailable');input.close();lines=[];
 active=await new Promise((accept,reject)=>{const secured=tls.connect({socket,servername:${JSON.stringify(profile.smtpHostname)},rejectUnauthorized:true,minVersion:'TLSv1.2'},()=>accept(secured));secured.once('error',reject)});attach(active);await command('EHLO fixture.invalid')}
 const mail=await command('MAIL FROM:<probe@external.invalid>');
 const result=mail.code===250?await command('RCPT TO:<'+${JSON.stringify(address)}+'>'):mail;
 return {code:result.code,tls:active!==socket};})(),failure]);console.log(JSON.stringify(result));}
finally{input?.close();active.destroy();socket.destroy()}
`);
let created = false;
try {
  await mkdir(join(state, 'network'), { recursive: true, mode: 0o700 });
  const { privateKey } = generateKeyPairSync('x25519');
  await writeFile(join(state, 'network/smtp.key'), Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url').toString('base64') + '\n', { mode: 0o600 });
  const installation = await renderLocalInstall({ domain: profile.domain, output: state, port: Number(env.PGMAILCRYP_SMTP_TEST_PORT ?? 30787), runtime: 'node', origin: profile.webOrigin, certFile: env.PGMAILCRYP_SMTP_TEST_CERT, keyFile: env.PGMAILCRYP_SMTP_TEST_KEY, smtpTunnel: tunnel, webAccess: { mode: 'vpn-only', cidrs: [] } });
  await run('docker', ['tag', env.PGMAILCRYP_SMTP_TEST_APP_IMAGE, `${installation.project}:local`]);
  await run('docker', ['tag', env.PGMAILCRYP_SMTP_TEST_TUNNEL_IMAGE, `${installation.project}:smtp-tunnel`]);
  created = true;
  await run('node', [fileURLToPath(new URL('../local/install.mjs', import.meta.url)), '--domain', profile.domain, '--state', state, '--port', String(installation.port), '--skip-build', '--test-accounts']);
  // A disposable test public key only. No real user or private OpenPGP key is
  // installed, exported, logged or persisted by this server-side fixture.
  await execNode('app', `
import {readFile} from 'node:fs/promises';import {createRequire} from 'node:module';import {DatabaseSync} from 'node:sqlite';
const require=createRequire('/app/apps/web/package.json'),pgp=await import(require.resolve('openpgp'));
const i=JSON.parse(await readFile('/runtime/installation.json','utf8'));if(i.mode!=='isolated-local-test')throw Error('Fixture only');
const db=new DatabaseSync('/runtime/native/mail.sqlite');if(db.prepare('SELECT count(*) n FROM user').get().n!==2)throw Error('Fixture users only');
const {publicKey}=await pgp.generateKey({type:'curve25519',userIDs:[{email:'alice@'+i.domain}]});const fingerprint=(await pgp.readKey({armoredKey:publicKey})).getFingerprint().toUpperCase();
db.prepare('INSERT INTO mailbox_pgp_key (mailbox_id,public_key_armored,fingerprint) VALUES (?,?,?)').run('pgmailcryp-test-alice',publicKey,fingerprint);db.close();`);
  const alice = JSON.parse(await readFile(join(state, 'test-accounts.json'), 'utf8')).find((account) => account.name === 'alice').email;
  const secrets = JSON.parse(await readFile(join(state, 'secrets.json'), 'utf8'));
  const credentials = JSON.parse(await readFile(join(state, 'stalwart-admin.json'), 'utf8'));
  const url = `http://127.0.0.1:${installation.adminPort}`;
  const api = stalwartClient(url, credentials.username, credentials.password);
  const options = { url, credentialFile: join(state, 'stalwart-admin.json'), profile, tunnel, certFile: join(state, 'tls/server.crt'), keyFile: join(state, 'tls/server.key'), ingressToken: secrets.STALWART_INGRESS_TOKEN, managedFile: join(state, 'stalwart-inbound.json'), probeHook: async () => JSON.parse(await execNode('app', `
import {readFile} from 'node:fs/promises';const s=JSON.parse(await readFile('/runtime/secrets.json','utf8'));
const r=await fetch('http://127.0.0.1:8787/ingress/stalwart/recipient',{method:'POST',headers:{authorization:'Bearer '+s.STALWART_INGRESS_TOKEN,'content-type':'application/json'},body:JSON.stringify({context:{stage:'rcpt',protocol:{version:1}},envelope:{to:[{address:'foreign@external.invalid'}]}})});const c=await fetch('http://127.0.0.1:8787/ingress/stalwart/content',{method:'POST',headers:{authorization:'Bearer '+s.STALWART_INGRESS_TOKEN,'content-type':'application/json'},body:JSON.stringify({context:{stage:'data',protocol:{version:1}},message:{headers:[['Content-Type',' text/plain']],contents:'probe',size:5}})});console.log(JSON.stringify({status:r.status,body:await r.json(),content:{status:c.status,body:await c.json()}}));`)) };
  await configureStalwartInbound(options);
  const owned = JSON.parse(await readFile(options.managedFile, 'utf8'));
  await configureStalwartInbound(options);
  assert.equal(JSON.parse(await readFile(options.managedFile, 'utf8')).certificateId, owned.certificateId, 'renewal retains certificate ownership');
  assert.equal((await api('MtaHook', 'get')).list.filter((item) => item.url.endsWith('/ingress/stalwart/recipient')).length, 1);
  assert.equal((await api('MtaHook', 'get')).list.filter((item) => item.url.endsWith('/ingress/stalwart/content') && item.stages?.data).length, 1);
  await docker(['restart', 'stalwart']);
  for (let i = 0; i < 60; i++) { try { await api('Domain', 'get'); break; } catch { if (i === 59) throw Error('Stalwart restart failed'); await delay(1000); } }
  const plain = JSON.parse(await smtpProbe(alice, false));
  assert.notEqual(plain.code, 250, 'MAIL without TLS cannot proceed');
  assert.equal(JSON.parse(await smtpProbe(alice)).code, 250, 'activated recipient accepted with verified STARTTLS');
  assert.equal(JSON.parse(await smtpProbe(`unknown@${profile.domain}`)).code, 550, 'unknown recipient rejected before DATA');
  assert.equal(JSON.parse(await smtpProbe('foreign@external.invalid')).code, 550, 'foreign relay denied');
  assert.equal(JSON.parse(await smtpProbe(`bob@${profile.domain}`)).code, 451, 'missing device key defers receipt');
  await docker(['stop', 'app']);
  assert.equal(JSON.parse(await smtpProbe(alice)).code, 451, 'unavailable recipient gate defers receipt');
  await docker(['start', 'app']);
  console.log('PASS: real Stalwart, verified public STARTTLS, plaintext denial, known/unknown/keyless recipients, relay denial, hook outage and idempotent certificate ownership; no DATA submitted');
} finally {
  try { if (created) await docker(['down', '-v']); }
  finally {
    // The bridge creates private root-owned fixture directories. Remove only
    // this newly allocated fixture state through an isolated root container.
    await run('docker', ['run', '--rm', '--network', 'none', '--user', '0', '--mount', `type=bind,source=${root},target=/fixture`, env.PGMAILCRYP_SMTP_TEST_APP_IMAGE, 'node', '-e', "require('node:fs').rmSync('/fixture/state',{recursive:true,force:true})"]);
    await rm(root, { recursive: true, force: true });
  }
}
