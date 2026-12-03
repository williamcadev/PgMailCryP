// SPDX-License-Identifier: Apache-2.0
// First-run test through the real Tor network, on a disposable EMPTY Tor
// installation (domain example.test). Firefox runs with Tor Browser's .onion
// preferences and a temporary profile: it is not Tor Browser itself.
// Stdin: {"url","setupUrl","domain"}; the fixture must be installed with
// --registration open. A Tor client holding the access key must
// listen on 127.0.0.1:PGP_TEST_SOCKS_PORT. Credentials are generated here.
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { text } from 'node:stream/consumers';
import puppeteer from 'puppeteer-core';

const config = JSON.parse(await text(process.stdin));
if (!/^http:\/\/[a-z2-7]{56}\.onion$/.test(config.url) || config.domain !== 'example.test') throw new Error('Disposable example.test Tor fixture only');
const base = config.url, login = { email: '', password: randomBytes(18).toString('base64url') };
const passphrase = randomBytes(18).toString('base64url');
const downloads = await mkdtemp(join(tmpdir(), 'pgmailcryp-tor-e2e-'));

function totp(secret) {
  const bits = [...secret].map((letter) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(letter).toString(2).padStart(5, '0')).join('');
  const counter = Buffer.alloc(8); counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const hash = createHmac('sha1', Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)))).update(counter).digest();
  return String((hash.readUInt32BE(hash.at(-1) & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}
async function open() {
  const browser = await puppeteer.launch({
    browser: 'firefox', executablePath: process.env.PGP_TEST_BROWSER, headless: true, protocolTimeout: 300_000,
    extraPrefsFirefox: {
      'network.proxy.type': 1, 'network.proxy.socks': '127.0.0.1', 'network.proxy.socks_port': Number(process.env.PGP_TEST_SOCKS_PORT ?? 9050),
      'network.proxy.socks_version': 5, 'network.proxy.socks_remote_dns': true, 'network.proxy.socks5_remote_dns': true, 'network.dns.blockDotOnion': false,
      // Set by Tor Browser: trusted onion origins, no WebAuthn, private browsing.
      'dom.securecontext.allowlist_onions': true, 'security.webauth.webauthn': false, 'browser.privatebrowsing.autostart': true,
      'browser.download.folderList': 2, 'browser.download.dir': downloads, 'browser.download.useDownloadDir': true, 'browser.download.always_ask_before_handling_new_types': false,
      'browser.helperApps.neverAsk.saveToDisk': 'application/octet-stream',
    },
  });
  const page = await browser.newPage();
  page.setDefaultTimeout(180_000);
  return { browser, page };
}
let { browser, page } = await open();
const visit = (path) => page.goto(path.startsWith('http') ? path : base + path, { waitUntil: 'load' });
const body = () => page.$eval('body', (element) => element.innerText);
const path = () => new URL(page.url()).pathname;
const waitText = (value) => page.waitForFunction((expected) => document.body.innerText.includes(expected), {}, value);
// Wait for hydration before real input: Svelte owns these fields.
const settle = () => new Promise((accept) => setTimeout(accept, 8000));
async function field(label, value) {
  const handle = await page.evaluateHandle((expected) => [...document.querySelectorAll('label')].find((item) => item.textContent.trim().startsWith(expected))?.querySelector('input,select'), label);
  const element = handle.asElement(); assert.ok(element, `missing field ${label}`);
  await element.click(); await element.type(value);
}
const button = (name) => page.evaluateHandle((expected) => [...document.querySelectorAll('button')].find((item) => item.textContent.trim() === expected), name).then((handle) => handle.asElement());
const click = async (name) => { const element = await button(name); assert.ok(element, `missing button ${name}`); await element.click(); };
const disabled = async (name) => (await button(name)).evaluate((element) => element.disabled);
async function createAccount(name, password, submit, invitation) {
  if (invitation) await field('Code d’invitation', invitation);
  await field('Pseudo affiché', name);
  await field('Mot de passe', password);
  await click(submit);
  await page.waitForSelector('[data-account-id]');
  const id = await page.$eval('[data-account-id]', (element) => element.textContent.trim());
  assert.match(id, /^[a-km-np-z2-9]{10}$/, 'the server drew a random identifier');
  assert.ok((await body()).includes(`${id}@example.test`));
  // The identifier must stay on screen until the person confirms it is noted.
  const shown = new URL(page.url()).pathname;
  await new Promise((resolve) => setTimeout(resolve, 5000));
  assert.equal(new URL(page.url()).pathname, shown, 'no redirect while the identifier is shown');
  assert.equal(await page.$eval('[data-account-id]', (element) => element.textContent.trim()), id);
  return id;
}
/** Through the real login form: identifier without the domain, then TOTP if asked. */
async function formLogin(id, password, secret) {
  await visit('/login'); await settle();
  await (await page.$('input[autocomplete="username"]')).type(id.toUpperCase());
  await (await page.$('input[autocomplete="current-password"]')).type(password);
  await click('Se connecter');
  if (secret) { await waitText('6-digit'); await page.type('form input', totp(secret)); await click('Verify'); }
  await page.waitForFunction(() => location.pathname !== '/login');
}
async function api(name, data) {
  const result = await page.evaluate(async ({ name, data }) => {
    const response = await fetch(`/api/auth/${name}`, data === undefined ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(data) });
    return { status: response.status, data: await response.json() };
  }, { name, data });
  assert.equal(result.status, 200, `auth endpoint ${name} returned ${result.status}`);
  return result.data;
}
async function selectMailbox() {
  await page.waitForFunction((address) => [...document.querySelectorAll('option')].some((item) => item.textContent === address), {}, login.email);
  const value = await page.evaluate((address) => [...document.querySelectorAll('option')].find((item) => item.textContent === address).value, login.email);
  const select = await page.evaluateHandle((id) => [...document.querySelectorAll('select')].find((item) => [...item.options].some((option) => option.value === id)), value);
  await select.asElement().select(value);
  await waitText('Tor Browser efface cette clé');
}
try {
  await visit(config.setupUrl); await settle();
  assert.deepEqual(await page.evaluate(() => [window.isSecureContext, !!crypto.subtle, typeof PublicKeyCredential]), [true, true, 'undefined'], 'secure context and WebCrypto, without passkeys');
  assert.equal(await page.$('input[type=email]'), null, 'no email is requested');
  const ownerId = await createAccount('Tor test', login.password, 'Créer mon compte et ma boîte');
  login.email = `${ownerId}@example.test`;
  assert.ok((await body()).includes('(TOTP)') && !/passkey/i.test(await body()), 'Tor: TOTP without passkey');
  console.log('step: first account created with a server-drawn identifier');

  await api('sign-in/email', login);
  assert.equal((await api('get-session'))?.user?.email, login.email, 'the Secure cookie is sent back to the onion');
  // Puppeteer lists neither private-browsing cookies nor repeated Set-Cookie
  // headers. A working session that scripts cannot read is the real behavior.
  assert.ok(!(await page.evaluate(() => document.cookie)).includes('session_token'), 'the session cookie is HttpOnly');
  console.log('step: session works and its cookie is hidden from scripts');

  await visit('/admin/installation');
  assert.equal(path(), '/onboarding', 'TOTP stays mandatory without a passkey');
  assert.ok((await body()).includes('TOTP') && !/passkey/i.test(await body()));
  const enrollment = await api('two-factor/enable', { password: login.password, issuer: 'Tor test' });
  const secret = new URL(enrollment.totpURI).searchParams.get('secret');
  await api('two-factor/verify-totp', { code: totp(secret) });
  await api('sign-out', {});
  assert.equal((await api('sign-in/email', login)).twoFactorRedirect, true);
  assert.ok(!(await api('get-session'))?.user, 'the password alone opens no session');
  await api('two-factor/verify-totp', { code: totp(secret) });
  await visit('/admin/installation');
  assert.equal(path(), '/admin/installation', 'password and TOTP open the administration');
  console.log('step: password and TOTP required, administration reachable');

  await visit('/pgmailcryp'); await settle(); await selectMailbox();
  await field('Phrase de passe', passphrase);
  await click('Générer ma clé');
  const activate = 'Activer cette boîte avec la clé publique';
  await waitText(activate);
  assert.equal(await disabled(activate), true);
  const confirm = await page.evaluateHandle(() => [...document.querySelectorAll('label')].find((item) => item.textContent.includes('retrouvé le fichier de sauvegarde')).querySelector('input'));
  assert.equal(await confirm.evaluate((element) => element.disabled), true, 'confirmation needs an export first');
  await click('Sauvegarder la clé privée chiffrée');
  // Firefox first creates an empty file, then replaces it with the download.
  let file, exported = '';
  for (let i = 0; i < 60 && !exported.includes('-----END PGP PRIVATE KEY BLOCK-----'); i++) {
    await new Promise((accept) => setTimeout(accept, 500));
    file = (await readdir(downloads)).find((name) => name.endsWith('.asc'));
    if (file) exported = await readFile(join(downloads, file), 'utf8');
  }
  assert.ok(exported.startsWith('-----BEGIN PGP PRIVATE KEY BLOCK-----') && exported.includes('-----END PGP'), 'encrypted key saved outside the browser');
  assert.equal(await disabled(activate), true, 'publication also needs the confirmation');
  await confirm.asElement().click();
  await click(activate);
  await waitText('Empreinte publiée');
  console.log('step: export and confirmation required before publishing the key');

  // A new browser profile has no key, as after closing Tor Browser.
  await browser.close();
  ({ browser, page } = await open());
  // Hold off reusing the TOTP window of the previous sign-in.
  await new Promise((accept) => setTimeout(accept, 31_000));
  await formLogin(ownerId, login.password, secret);
  console.log('step: login form accepts the identifier, then TOTP');
  await visit('/pgmailcryp'); await settle(); await selectMailbox();
  assert.equal(await button('Déverrouiller'), null, 'the key was erased with the session');
  await field('Phrase de passe', passphrase);
  await (await page.$('input[type=file][accept*=".asc"]')).uploadFile(join(downloads, file));
  await waitText('Clé privée protégée enregistrée');
  await field('Phrase de passe', passphrase);
  await click('Déverrouiller');
  await waitText('Clé ouverte uniquement dans cet onglet');

  // Another person registers with a single-use invitation, a pseudo and a password.
  await visit('/admin/installation'); await settle();
  await click('Créer des codes'); await waitText('ne seront plus jamais affichés');
  const invitation = (await body()).match(/[0-9A-HJKMNP-TV-Z]{5}(?:-[0-9A-HJKMNP-TV-Z]{5}){3}/)?.[0];
  assert.ok(invitation, 'the administrator sees a fresh invitation code once');
  await api('sign-out', {});
  await visit('/login'); await settle();
  assert.ok((await body()).includes('Créer un compte'), 'registration is offered on the login page');
  await visit('/inscription'); await settle();
  const memberPassword = randomBytes(18).toString('base64url');
  const memberId = await createAccount('Invité 🌿', memberPassword, 'Créer mon compte et ma boîte', invitation);
  assert.notEqual(memberId, ownerId);
  await formLogin(memberId, memberPassword);
  assert.equal(path(), '/app', 'members land on their mailbox without any email step');
  const session = await api('get-session');
  assert.equal(session.user.email, `${memberId}@example.test`); assert.equal(session.user.name, 'Invité 🌿'); assert.equal(session.user.role, 'member');
  await visit('/admin/installation');
  assert.notEqual(path(), '/admin/installation', 'a member cannot reach the administration');
  console.log('step: self-registration creates a member that signs in with its identifier');
  console.log('PASS: real onion, random identifiers without email, secure cookie, password+TOTP without passkey, guarded key export, re-import, unlock and self-registration');
} catch (error) {
  console.error('Failed at', path(), (await body().catch(() => '')).slice(0, 600)); throw error;
} finally { await browser.close(); await rm(downloads, { recursive: true, force: true }); }
