// SPDX-License-Identifier: Apache-2.0
// Explicit disposable test fixtures. No HTTP endpoint or authentication bypass.
import { readFile, writeFile, unlink, stat, chown } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
const workspace = fileURLToPath(new URL('../../', import.meta.url));
const require = createRequire(join(workspace, 'apps/web/package.json'));
// No password exists: each account gets an OpenPGP key, published like a
// browser-created one; the private key stays in the private fixture file.
const openpgp = await import(require.resolve('openpgp'));
const state = process.env.PGMAILCRYP_STATE ?? '/runtime';
const installation = JSON.parse(await readFile(`${state}/installation.json`, 'utf8'));
if (installation.mode !== 'isolated-local-test') throw new Error('Test accounts require an isolated local installation');
const credentialFile = `${state}/test-accounts.json`;
try { await readFile(credentialFile); console.log('Test credentials already exist; no account changed.'); process.exit(0); }
catch (error) { if (error.code !== 'ENOENT') throw error; }
const command = ['--filter', 'doota', 'exec', 'wrangler', 'd1', 'execute', 'pgmailcryp-local', '--local', '--config', `${state}/web.json`, '--persist-to', `${state}/data`];
const native = installation.runtime === 'node' ? new DatabaseSync(`${state}/native/mail.sqlite`) : null;
if (native) native.exec('PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000');
const count = native ? native.prepare('SELECT COUNT(*) AS count FROM user').get().count : JSON.parse(execFileSync('pnpm', [...command, '--command', 'SELECT COUNT(*) AS count FROM user', '--json'], { cwd: workspace, encoding: 'utf8' }))[0]?.results[0]?.count;
if (count !== 0) throw new Error('Refusing to seed a nonempty installation. Existing accounts retained.');
const quote = (value) => `'${String(value).replaceAll("'", "''")}'`;
const now = Date.now(), org = 'pgmailcryp-local-test';
const accounts = await Promise.all(['alice', 'bob'].map(async (name) => {
  const passphrase = randomBytes(24).toString('base64url');
  // Same identity shape as real accounts: a random ID is the login and the address.
  const alphabet = 'abcdefghijkmnpqrstuvwxyz23456789';
  const local = Array.from(randomBytes(10), (byte) => alphabet[byte & 31]).join('');
  const email = `${local}@${installation.domain}`;
  const { privateKey, publicKey } = await openpgp.generateKey({ type: 'curve25519', userIDs: [{ email }], passphrase });
  const fingerprint = (await openpgp.readKey({ armoredKey: publicKey })).getFingerprint().toUpperCase();
  return { name, email, local, passphrase, privateKeyArmored: privateKey, publicKeyArmored: publicKey, fingerprint, mailboxId: `pgmailcryp-test-${name}` };
}));
const statements = [`INSERT INTO organization (id,name,slug,domain,status,created_at) VALUES (${quote(org)},'PgMailCryP local test',${quote(org)},${quote(installation.domain)},'active',${now})`];
for (const account of accounts) {
  const id = account.mailboxId;
  statements.push(
    `INSERT INTO user (id,name,email,email_verified,role,onboarded_at,created_at,updated_at) VALUES (${quote(id)},${quote(account.name)},${quote(account.email)},1,'member',${now},${now},${now})`,
    `INSERT INTO member (id,organization_id,user_id,role,created_at) VALUES (${quote(id)},${quote(org)},${quote(id)},'member',${now})`,
    `INSERT INTO mailbox (id,org_id,local_part,address,is_personal,search_indexed) VALUES (${quote(id)},${quote(org)},${quote(account.local)},${quote(account.email)},1,0)`,
    `INSERT INTO mailbox_access (id,user_id,mailbox_id,can_send,can_manage) VALUES (${quote(id)},${quote(id)},${quote(id)},1,1)`,
    `INSERT INTO mailbox_pgp_key (mailbox_id,public_key_armored,fingerprint) VALUES (${quote(id)},${quote(account.publicKeyArmored)},${quote(account.fingerprint)})`,
  );
}
const seedFile = `${state}/test-seed.sql`;
await writeFile(seedFile, statements.join(';\n') + ';\n', { mode: 0o600 });
try {
  if (native) { try { native.exec(`BEGIN IMMEDIATE;\n${statements.join(';\n')};\nCOMMIT;`); } catch (error) { native.exec('ROLLBACK'); throw error; } finally { native.close(); } }
  else execFileSync('pnpm', [...command, '--file', seedFile, '--json'], { cwd: workspace, stdio: ['ignore', 'ignore', 'pipe'] });
  await writeFile(credentialFile, JSON.stringify(accounts.map(({ publicKeyArmored, ...account }) => account), null, 2), { mode: 0o600 });
  const owner = await stat(state);
  await chown(credentialFile, owner.uid, owner.gid);
} finally { await unlink(seedFile); }
console.log('Alice and Bob test accounts created with published OpenPGP keys. Their protected private keys and passphrases are in test-accounts.json (private).');
