// SPDX-License-Identifier: Apache-2.0
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { spawn } from 'node:child_process';
import { chmod, lstat, mkdir, mkdtemp, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32(bytes) {
  let bits = 0, value = 0, output = '';
  for (const byte of bytes) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { bits -= 5; output += alphabet[(value >>> bits) & 31]; }
    value &= (1 << bits) - 1;
  }
  return bits ? output + alphabet[(value << (5 - bits)) & 31] : output;
}
function unbase32(text) {
  let bits = 0, value = 0; const output = [];
  for (const character of text) {
    value = (value << 5) | alphabet.indexOf(character); bits += 5;
    if (bits >= 8) { bits -= 8; output.push((value >>> bits) & 255); }
    value &= (1 << bits) - 1;
  }
  return Buffer.from(output);
}

/** rend-spec-v3: base32(public key | checksum | version) + ".onion". */
export function onionAddress(publicKey) {
  if (publicKey.length !== 32) throw new Error('Invalid onion public key');
  const version = Buffer.from([3]);
  const checksum = createHash('sha3-256').update('.onion checksum').update(publicKey).update(version).digest().subarray(0, 2);
  return `${base32(Buffer.concat([publicKey, checksum, version])).toLowerCase()}.onion`;
}

const secretHeader = Buffer.from('== ed25519v1-secret: type0 ==\0\0\0');
const publicHeader = Buffer.from('== ed25519v1-public: type0 ==\0\0\0');
const raw = (key, type) => key.export({ format: 'der', type }).subarray(-32);
const x25519Private = Buffer.from('302e020100300506032b656e04220420', 'hex');

function clientPublic(secret) {
  if (!/^[A-Z2-7]{52}$/.test(secret)) throw new Error('Invalid Tor access key');
  const key = createPrivateKey({ key: Buffer.concat([x25519Private, unbase32(secret)]), format: 'der', type: 'pkcs8' });
  return base32(raw(createPublicKey(key), 'spki'));
}

async function createOnion(directory) {
  // One rename publishes the complete identity: never a key without its client.
  const stage = await mkdtemp(join(directory, '.tor-'));
  try {
    const write = (name, data) => writeFile(join(stage, name), data, { flag: 'wx', mode: 0o600 });
    for (const name of ['service', 'service/authorized_clients', 'data', 'client']) await mkdir(join(stage, name), { mode: 0o700 });
    const service = generateKeyPairSync('ed25519');
    const publicKey = raw(service.publicKey, 'spki');
    const expanded = createHash('sha512').update(raw(service.privateKey, 'pkcs8')).digest();
    expanded[0] &= 248; expanded[31] &= 63; expanded[31] |= 64;
    await write('service/hs_ed25519_secret_key', Buffer.concat([secretHeader, expanded]));
    await write('service/hs_ed25519_public_key', Buffer.concat([publicHeader, publicKey]));
    await write('service/hostname', `${onionAddress(publicKey)}\n`);
    const client = generateKeyPairSync('x25519');
    await write('service/authorized_clients/owner.auth', `descriptor:x25519:${base32(raw(client.publicKey, 'spki'))}\n`);
    // Mounted in no Tor container. The user enters it once in Tor Browser.
    await write('client/access-key.txt', `${base32(raw(client.privateKey, 'pkcs8'))}\n`);
    await rename(stage, join(directory, 'tor'));
  } catch (error) { await rm(stage, { recursive: true, force: true }); throw error; }
}

/** Create the onion identity once, then refuse any incomplete or altered one. */
export async function ensureOnion(directory) {
  const root = join(directory, 'tor');
  const exists = await lstat(root).then(() => true, (error) => { if (error.code === 'ENOENT') return false; throw error; });
  if (!exists) await createOnion(directory);
  async function privateFile(name) {
    const info = await lstat(join(root, name)).catch(() => undefined);
    if (!info?.isFile() || info.mode & 0o077) throw new Error('Incomplete or non-private Tor identity; restore STATE/tor from a backup');
    return readFile(join(root, name));
  }
  // Encrypted archives contain no empty directory: Tor's cache may be absent.
  await mkdir(join(root, 'data'), { recursive: true, mode: 0o700 });
  for (const name of ['', 'service', 'service/authorized_clients', 'data', 'client']) {
    const info = await lstat(join(root, name)).catch(() => undefined);
    if (!info?.isDirectory()) throw new Error('Incomplete or non-private Tor identity; restore STATE/tor from a backup');
    if (info.mode & 0o077) await chmod(join(root, name), 0o700);
  }
  const secret = await privateFile('service/hs_ed25519_secret_key');
  const stored = await privateFile('service/hs_ed25519_public_key');
  if (secret.length !== 96 || !secret.subarray(0, 32).equals(secretHeader) || stored.length !== 64 || !stored.subarray(0, 32).equals(publicHeader)) throw new Error('Invalid onion service key');
  const address = onionAddress(stored.subarray(32));
  if ((await privateFile('service/hostname')).toString().trim() !== address) throw new Error('Onion address does not match its key');
  const accessKey = (await privateFile('client/access-key.txt')).toString().trim();
  // Owner first, then one revocable key per person. Each authorization must
  // match a key the administrator can hand out, and nothing else may exist.
  const names = await clientNames(root);
  const keys = (await readdir(join(root, 'client'))).sort();
  if (keys.join() !== ['access-key.txt', ...names.filter((name) => name !== 'owner').map((name) => `${name}.key`)].sort().join()) throw new Error('Tor client authorization does not match the access key; web access refused');
  for (const name of names) {
    const key = name === 'owner' ? accessKey : (await privateFile(`client/${name}.key`)).toString().trim();
    if ((await privateFile(`service/authorized_clients/${name}.auth`)).toString().trim() !== `descriptor:x25519:${clientPublic(key)}`) throw new Error('Tor client authorization does not match the access key; web access refused');
  }
  return { address, accessKey, accessKeyFile: join(root, 'client', 'access-key.txt') };
}

export const CLIENT_NAME = /^[a-z0-9][a-z0-9-]{0,31}$/;
async function clientNames(root) {
  const files = (await readdir(join(root, 'service', 'authorized_clients'))).sort();
  const names = files.map((file) => file.endsWith('.auth') ? file.slice(0, -5) : '');
  if (!names.includes('owner') || !names.every((name) => CLIENT_NAME.test(name))) throw new Error('Tor client authorization does not match the access key; web access refused');
  return names;
}

/** People other than the owner, each with a key revocable on its own. */
export async function listClients(directory) {
  await ensureOnion(directory);
  return (await clientNames(join(directory, 'tor'))).filter((name) => name !== 'owner');
}

export async function addClient(directory, name) {
  if (!CLIENT_NAME.test(name) || name === 'owner') throw new Error('Choose a name of 1 to 32 lowercase letters, digits or hyphens, other than owner');
  await ensureOnion(directory);
  const root = join(directory, 'tor');
  if ((await clientNames(root)).includes(name)) throw new Error('This name already has a Tor access key');
  const client = generateKeyPairSync('x25519');
  const keyFile = join(root, 'client', `${name}.key`), authFile = join(root, 'service', 'authorized_clients', `${name}.auth`);
  await writeFile(keyFile, `${base32(raw(client.privateKey, 'pkcs8'))}\n`, { flag: 'wx', mode: 0o600 });
  try { await writeFile(authFile, `descriptor:x25519:${base32(raw(client.publicKey, 'spki'))}\n`, { flag: 'wx', mode: 0o600 }); }
  catch (error) { await rm(keyFile, { force: true }); throw error; }
  return { name, accessKey: (await readFile(keyFile, 'utf8')).trim(), accessKeyFile: keyFile };
}

/** Removing the authorization first: the key alone grants nothing. */
export async function revokeClient(directory, name) {
  if (name === 'owner') throw new Error('The owner key cannot be revoked; it keeps the onion service protected');
  if (!CLIENT_NAME.test(name)) throw new Error('Unknown Tor access name');
  const root = join(directory, 'tor');
  if (!(await clientNames(root)).includes(name)) throw new Error('Unknown Tor access name');
  const key = (await readFile(join(root, 'client', `${name}.key`), 'utf8')).trim();
  await rm(join(root, 'service', 'authorized_clients', `${name}.auth`));
  await rm(join(root, 'client', `${name}.key`));
  await ensureOnion(directory);
  return { name, revokedKey: key };
}

/** Use two fresh Tor clients: the authorized one must reach this application,
 * the other must be refused specifically for its missing authorization. */
export async function verifyOnion({ state, image, run = runCheck, accessKey: key, refusedKey }) {
  const { address, accessKey } = await ensureOnion(state);
  const result = JSON.parse(await run(image, JSON.stringify({ address, accessKey: key ?? accessKey, ...(refusedKey ? { refusedKey } : {}) })));
  if (result.status !== 'verified') {
    const error = new Error(result.status === 'not-protected' ? refusedKey ? 'The revoked Tor key still reaches the onion service' : 'The onion service did not require client authorization' : 'The onion service could not be reached through Tor');
    error.unprotected = result.status === 'not-protected';
    throw error;
  }
  return result;
}

// The access key crosses stdin only, never the argument list or a log.
function runCheck(image, input) {
  return new Promise((accept, reject) => {
    const child = spawn('docker', ['run', '--rm', '-i', '--init', '--user', '65534:65534', '--env', 'HOME=/tmp', '--read-only', '--tmpfs', '/tmp:rw,noexec,nosuid,size=64m,mode=1777', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', image, 'node', 'infra/server/tor-check.mjs'], { stdio: ['pipe', 'pipe', 'inherit'] });
    let output = ''; child.stdout.on('data', (chunk) => { output += chunk; });
    child.once('error', reject);
    child.once('close', (code) => (code === 0 ? accept(output.trim()) : reject(new Error(`Tor verification failed (${code})`))));
    child.stdin.on('error', () => {}); child.stdin.end(input);
  });
}
