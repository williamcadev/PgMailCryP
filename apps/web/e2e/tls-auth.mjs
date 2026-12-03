// SPDX-License-Identifier: Apache-2.0
// Explicit destructive authentication test: disposable seeded accounts only.
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { createHmac } from 'node:crypto';
import puppeteer from 'puppeteer-core';
const base = process.env.PGP_TEST_URL;
if (!base || new URL(base).protocol !== 'https:' || new URL(base).hostname !== 'localhost') throw new Error('Use HTTPS through a localhost tunnel');
if (process.env.PGP_TEST_AUTH_ENROLL !== '1' || !process.env.PGP_TEST_ACCOUNTS || !process.env.PGP_TEST_BROWSER) throw new Error('Set explicit test enrollment, private seeded credentials and Chromium executable');
const [account] = JSON.parse(await readFile(process.env.PGP_TEST_ACCOUNTS, 'utf8'));
if (!account?.mailboxId?.startsWith('pgmailcryp-test-')) throw new Error('Only disposable seeded test accounts are supported');
function totp(uri) {
  const url = new URL(uri), alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = ''; for (const character of url.searchParams.get('secret').toUpperCase().replace(/=+$/, '')) { const index = alphabet.indexOf(character); if (index < 0) throw new Error('Invalid TOTP encoding'); bits += index.toString(2).padStart(5, '0'); }
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)));
  const counter = Buffer.alloc(8); counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / Number(url.searchParams.get('period') ?? 30))));
  const hash = createHmac((url.searchParams.get('algorithm') ?? 'sha1').toLowerCase(), key).update(counter).digest();
  return String((hash.readUInt32BE(hash.at(-1) & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}
const browser = await puppeteer.launch({ browser: 'chrome', executablePath: process.env.PGP_TEST_BROWSER, headless: true, acceptInsecureCerts: process.env.PGP_TEST_LOCAL_TLS === '1' });
try {
  const context = await browser.createBrowserContext(), page = await context.newPage();
  const cdp = await page.createCDPSession(); await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  const loginPage = await page.goto(`${base}/login`);
  if (process.env.PGP_TEST_LOCAL_TLS === '1') assert.equal(loginPage.headers()['strict-transport-security'], undefined, 'local TLS must not set HSTS on localhost');
  assert.equal(await page.evaluate(() => window.isSecureContext && !!navigator.credentials), true);
  async function api(path, body) {
    const result = await page.evaluate(async ({ path, body }) => {
      const response = await fetch(`/api/auth/${path}`, body === undefined ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
      return { status: response.status, data: await response.json() };
    }, { path, body });
    assert.equal(result.status, 200, `auth endpoint ${path} returned ${result.status}`); return result.data;
  }
  const password = { email: account.email, password: account.password, callbackURL: `${base}/pgmailcryp` };
  await api('sign-in/email', password);
  const enrollment = await api('two-factor/enable', { password: account.password, issuer: 'PgMailCryP HTTPS test' });
  // Keep recovery material on the test device if a later assertion fails.
  await writeFile(process.env.PGP_TEST_ACCOUNTS + '.auth.json', JSON.stringify({ totpURI: enrollment.totpURI, backupCodes: enrollment.backupCodes }), { mode: 0o600 });
  await api('two-factor/verify-totp', { code: totp(enrollment.totpURI) });
  await api('sign-out', {});
  const challenge = await api('sign-in/email', password);
  assert.equal(challenge.twoFactorRedirect, true, 'password login requires TOTP after enrollment');
  const denied = await page.evaluate(async () => (await fetch('/api/auth/get-session')).json());
  assert.ok(!denied?.user, 'password alone does not establish a session');
  await api('two-factor/verify-totp', { code: totp(enrollment.totpURI) });
  assert.equal((await api('get-session')).user.email, account.email);
  const cookies = await context.cookies();
  assert.ok(cookies.some((cookie) => cookie.name.includes('session_token') && cookie.secure && cookie.httpOnly), 'session cookies are Secure and HttpOnly');
  const options = await api('passkey/generate-register-options');
  assert.equal(options.rp.id, new URL(base).hostname);
  const registration = await page.evaluate(async (options) => (await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) })).toJSON(), options);
  const passkey = await api('passkey/verify-registration', { response: registration, name: 'PgMailCryP HTTPS virtual test' });
  await api('sign-out', {});
  const loginOptions = await api('passkey/generate-authenticate-options');
  const assertion = await page.evaluate(async (options) => (await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) })).toJSON(), loginOptions);
  await api('passkey/verify-authentication', { response: assertion });
  assert.equal((await api('get-session')).user.email, account.email, 'real WebAuthn assertion establishes a session');
  // Undo enrollment on these disposable fixtures so the mail regression can
  // still run with its original password-only test credentials.
  await api('passkey/delete-passkey', { id: passkey.id });
  await api('two-factor/disable', { password: account.password });
  await api('sign-out', {}); await api('sign-in/email', password);
  assert.equal((await api('get-session')).user.email, account.email);
  console.log('PASS: HTTPS secure context, Secure/HttpOnly session cookie, password+TOTP challenge, enrollment and real WebAuthn passkey login through a virtual authenticator. Test enrollment removed.');
} finally { await browser.close(); }
