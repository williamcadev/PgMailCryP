// SPDX-License-Identifier: Apache-2.0
// Explicit browser integration test against a disposable local install.
// PGP_TEST_ACCOUNTS is a private JSON file produced by seed-test.mjs.
import assert from 'node:assert/strict';
import { readFile, writeFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import puppeteer from 'puppeteer-core';
const base = process.env.PGP_TEST_URL ?? 'http://localhost:18787';
if (!['localhost', '127.0.0.1'].includes(new URL(base).hostname)) throw new Error('Use an SSH tunnel to a disposable local test installation');
if (!process.env.PGP_TEST_ACCOUNTS || !process.env.PGP_TEST_BROWSER) throw new Error('Set PGP_TEST_ACCOUNTS (private JSON) and PGP_TEST_BROWSER (executable)');
const accounts = JSON.parse(await readFile(process.env.PGP_TEST_ACCOUNTS, 'utf8'));
const deviceFile = process.env.PGP_TEST_ACCOUNTS + '.browser.json';
let devices = {};
try { devices = JSON.parse(await readFile(deviceFile, 'utf8')); } catch (error) { if (error.code !== 'ENOENT') throw error; }
const directory = await mkdtemp(join(tmpdir(), 'pgmailcryp-browser-'));
const marker = `PGP_BROWSER_${Date.now()}`;
const bytes = new Uint8Array([0, 1, 255, 128, 13, 10, 0, 42]);
const attachment = join(directory, `${marker}.bin`);
await writeFile(attachment, bytes);
const browser = await puppeteer.launch({ browser: process.env.PGP_TEST_ENGINE ?? 'firefox', executablePath: process.env.PGP_TEST_BROWSER, headless: true, acceptInsecureCerts: process.env.PGP_TEST_LOCAL_TLS === '1' });
const pages = [], leaks = [], errors = [];
async function button(page, name) {
  await page.bringToFront();
  await page.waitForFunction((text) => {
    const target = [...document.querySelectorAll('button')].find((button) => button.textContent.trim() === text && !button.disabled);
    if (!target) return false;
    target.click(); return true;
  }, { timeout: 60_000 }, name);
}
async function fill(page, label, value) {
  await page.bringToFront();
  await page.waitForFunction((text) => [...document.querySelectorAll('label')].some((label) => label.textContent.trim().startsWith(text) && label.querySelector('input,textarea')), {}, label);
  await page.evaluate(({ label, value }) => {
    const input = [...document.querySelectorAll('label')].find((item) => item.textContent.trim().startsWith(label)).querySelector('input,textarea');
    input.value = value;
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }, { label, value });
}
async function link(page, text) {
  await page.bringToFront();
  await page.waitForFunction((text) => { const target = [...document.querySelectorAll('a')].find((a) => a.textContent.trim() === text); if (!target) return false; target.click(); return true; }, { timeout: 60_000 }, text);
}
async function visible(page, text) { await page.waitForFunction((text) => document.body.innerText.includes(text), { timeout: 90_000 }, text); }
async function noError(page) { const error = await page.$eval('main', (main) => main.querySelector('[role="alert"]')?.textContent ?? ''); assert.equal(error, ''); }
try {
  for (const account of accounts) {
    const context = await browser.createBrowserContext(), page = await context.newPage();
    pages.push(page);
    page.on('pageerror', (error) => errors.push(error.message));
    await page.evaluateOnNewDocument((marker) => {
      window.pgpTestLeaks = [];
      const original = window.fetch;
      window.fetch = async function (input, init) {
        const request = new Request(input instanceof Request ? input.clone() : input, init);
        const body = await request.clone().text();
        if (body.includes(marker) || body.includes('PGP browser phrase secrète')) window.pgpTestLeaks.push(new URL(request.url).pathname);
        return original.call(this, input, init);
      };
    }, marker);
    await page.goto(`${base}/login`);
    const status = await page.evaluate(async ({ email, password, base }) => {
      const response = await fetch('/api/auth/sign-in/email', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, password, callbackURL: `${base}/pgmailcryp` }) });
      return response.status;
    }, { email: account.email, password: account.password, base });
    assert.equal(status, 200, 'real password login');
    if (devices[account.email]) await page.evaluate((values) => { for (const [name, value] of Object.entries(values)) localStorage.setItem(name, value); }, devices[account.email]);
    await page.goto(`${base}/pgmailcryp?mailbox=${account.mailboxId}`);
    await visible(page, 'Clé de cet appareil');
    if (!devices[account.email]) {
      await fill(page, 'Phrase de passe', 'PGP browser phrase secrète 123!');
      await button(page, 'Générer ma clé');
      await visible(page, 'Clé privée protégée enregistrée');
      devices[account.email] = await page.evaluate(() => Object.fromEntries(Object.entries(localStorage).filter(([name]) => name.startsWith('pgmailcryp:'))));
      await writeFile(deviceFile, JSON.stringify(devices), { mode: 0o600 });
    }
    if (await page.evaluate(() => [...document.querySelectorAll('button')].some((button) => button.textContent.trim() === 'Activer cette boîte avec la clé publique'))) {
      await button(page, 'Activer cette boîte avec la clé publique');
      await visible(page, 'Clé publique publiée');
    }
    await fill(page, 'Phrase de passe', 'PGP browser phrase secrète 123!');
    await button(page, 'Déverrouiller');
    await visible(page, 'Clé ouverte dans cet onglet');
    await noError(page);
    account.fingerprint = await page.evaluate(() => {
      const name = Object.keys(localStorage).find((name) => name.startsWith('pgmailcryp:key:'));
      return JSON.parse(localStorage.getItem(name)).fingerprint;
    });
  }
  async function setInput(page, selector, value) {
    await page.waitForSelector(selector, { timeout: 60_000 });
    await page.evaluate(({ selector, value }) => { const input = document.querySelector(selector); input.value = value; input.dispatchEvent(new Event('input', { bubbles: true })); }, { selector, value });
  }
  // The key opened above stays open only in this tab: move by in-app links.
  for (let i = 0; i < pages.length; i++) {
    const page = pages[i], contact = accounts[1 - i];
    await link(page, 'Contacts');
    await page.waitForSelector('[data-contacts]');
    await visible(page, 'Carnet sauvegardé chiffré sur le serveur');
    await setInput(page, 'input[aria-label="Adresse du contact"]', contact.email);
    await button(page, 'Chercher sa clé');
    await visible(page, 'Empreinte annoncée par ce serveur');
    await fill(page, 'Empreinte complète comparée', contact.fingerprint);
    await button(page, 'Enregistrer le contact');
    await visible(page, 'Contact enregistré et sauvegardé chiffré sur le serveur');
    await page.waitForSelector(`[data-contact="${contact.email}"]`);
  }
  const [alice, bob] = pages;
  for (const page of pages) { await link(page, 'Inbox'); await page.waitForSelector('[data-pgp-mailbox]'); }
  async function openRow(page, subject) {
    return page.evaluate((subject) => { const row = [...document.querySelectorAll('[data-pgp-mailbox] button')].find((b) => b.innerText.includes(subject)); row?.click(); return !!row; }, subject);
  }
  async function receive(page, expectedSubject) {
    await page.bringToFront();
    await link(page, 'Inbox');
    for (let attempt = 0; attempt < 60; attempt++) {
      await page.evaluate(() => document.querySelector('[data-pgp-mailbox] [title="Actualiser"]')?.click());
      await new Promise((resolve) => setTimeout(resolve, 2000));
      if (await openRow(page, expectedSubject) && await page.waitForFunction((subject) => [...document.querySelectorAll('[data-pgp-mailbox] h2')].some((h) => h.textContent.trim() === subject), { timeout: 30_000 }, expectedSubject).then(() => true, () => false)) return;
    }
    throw new Error('Expected decrypted SMTP reception not found within the deadline');
  }
  if (process.env.PGP_TEST_EXISTING_MESSAGES === '1') {
    for (const page of pages) {
      await link(page, 'Inbox');
      await page.waitForFunction(() => /PGP_BROWSER_\d+/.test(document.querySelector('[data-pgp-mailbox]').innerText), { timeout: 90_000 });
      await noError(page);
    }
  }
  async function composeTo(page, to, subject, body) {
    await page.bringToFront();
    await page.evaluate(() => [...document.querySelectorAll('button[title="Compose"]')].find((b) => b.offsetParent)?.click());
    await page.waitForSelector('[data-pgp-compose] textarea', { timeout: 60_000 });
    if (to) await fill(page, 'À', to);
    if (subject) await fill(page, 'Objet (chiffré)', subject);
    if (body) await fill(page, 'Message', body);
  }
  await composeTo(alice, accounts[1].email, `${marker} sujet`, `${marker} contenu confidentiel é`);
  const file = await alice.$('[data-pgp-compose] input[type="file"][multiple]');
  await file.uploadFile(attachment);
  await visible(alice, `${marker}.bin`);
  await visible(alice, 'Brouillon chiffré sauvegardé');
  assert.ok(!(await alice.evaluate(() => JSON.stringify(localStorage))).includes(marker), 'no plaintext content in localStorage');
  await button(alice, 'Chiffrer et envoyer');
  await alice.waitForFunction(() => !document.querySelector('[data-pgp-compose]'), { timeout: 60_000 });
  await receive(bob, `${marker} sujet`);
  await visible(bob, `${marker} contenu confidentiel é`);
  await visible(bob, 'Signature vérifiée avec la clé comparée');
  await bob.evaluate(() => {
    const original = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = function () {
      window.pgpTestDownload = fetch(this.href).then(async (response) => Array.from(new Uint8Array(await response.arrayBuffer())));
      // Keep test downloads in memory, avoiding an OS download prompt.
      if (!this.download) original.call(this);
    };
  });
  await button(bob, `Télécharger ${marker}.bin`);
  assert.deepEqual(await bob.evaluate(() => window.pgpTestDownload), Array.from(bytes), 'exact attachment bytes recovered in browser');
  await link(alice, 'Sent');
  await alice.waitForFunction((subject) => document.querySelector('[data-pgp-mailbox]').innerText.includes(subject), { timeout: 90_000 }, `${marker} sujet`);
  await openRow(alice, `${marker} sujet`);
  await visible(alice, `${marker} contenu confidentiel é`);
  await visible(alice, 'Signature vérifiée avec la clé comparée');
  await button(bob, 'Répondre');
  await bob.waitForSelector('[data-pgp-compose] textarea', { timeout: 60_000 });
  await button(bob, 'Chiffrer et envoyer');
  await bob.waitForFunction(() => !document.querySelector('[data-pgp-compose]'), { timeout: 60_000 });
  await receive(alice, `Re: ${marker} sujet`);
  await visible(alice, 'Signature vérifiée avec la clé comparée');
  await receive(bob, `${marker} sujet`);
  await button(bob, 'Transférer');
  await bob.waitForSelector('[data-pgp-compose] textarea', { timeout: 60_000 });
  await fill(bob, 'À', accounts[0].email);
  await button(bob, 'Chiffrer et envoyer');
  await bob.waitForFunction(() => !document.querySelector('[data-pgp-compose]'), { timeout: 60_000 });
  await receive(alice, `Fwd: ${marker} sujet`);
  await visible(alice, `Télécharger ${marker}.bin`);
  await noError(alice); await noError(bob);
  // Tor Browser erases contacts on exit: the passphrase typed at login opens
  // the key, and the encrypted contact book comes back from the server.
  await alice.evaluate(() => { for (const name of Object.keys(localStorage)) if (name.startsWith('pgmailcryp:contacts')) localStorage.removeItem(name); });
  await alice.evaluate(() => fetch('/api/auth/sign-out', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' }));
  await alice.goto(`${base}/login`);
  await alice.waitForSelector('[data-key-passphrase]', { timeout: 60_000 });
  await alice.waitForNetworkIdle({ idleTime: 1000, timeout: 60_000 }).catch(() => {});
  const login = { 'input[autocomplete="username"]': accounts[0].email.split('@')[0], 'input[autocomplete="current-password"]': accounts[0].password, '[data-key-passphrase]': 'PGP browser phrase secrète 123!' };
  for (const [selector, value] of Object.entries(login)) { await alice.click(selector); await alice.type(selector, value); }
  assert.deepEqual(await alice.evaluate((selectors) => selectors.map((s) => document.querySelector(s).value.length), Object.keys(login)), Object.values(login).map((v) => v.length), 'login fields filled');
  await button(alice, 'Se connecter');
  await alice.waitForSelector('[data-pgp-mailbox]', { timeout: 90_000 });
  await composeTo(alice, accounts[1].email, `${marker} après connexion`, 'clé ouverte à la connexion');
  assert.ok(!(await alice.evaluate(() => document.body.innerText.includes('Déverrouille ta clé'))), 'key already open after login');
  await button(alice, 'Chiffrer et envoyer');
  await alice.waitForFunction(() => !document.querySelector('[data-pgp-compose]'), { timeout: 60_000 });
  await link(alice, 'Contacts');
  await alice.waitForSelector(`[data-contact="${accounts[1].email}"]`, { timeout: 60_000 });
  assert.ok((await alice.evaluate(() => JSON.stringify(localStorage))).includes(accounts[1].email), 'contact book restored on this device');
  await receive(bob, `${marker} après connexion`);
  for (const page of pages) leaks.push(...await page.evaluate(() => window.pgpTestLeaks));
  assert.deepEqual(leaks, [], 'no subject/body/filename/passphrase in outgoing HTTP payloads');
  assert.deepEqual(errors, [], 'no uncaught browser errors');
  console.log('PASS: two real browser logins, on-device keys, publication, pinned contacts, encrypted draft/send, SMTP reception, verified signatures, exact binary attachment, delivered encrypted reply/forward, key opened at login and encrypted contact book restored.');
} catch (cause) {
  for (let i = 0; i < pages.length; i++) {
    await writeFile(join(tmpdir(), `pgmailcryp-browser-failure-${i}.txt`), await pages[i].evaluate(() => document.body.innerText), { mode: 0o600 });
  }
  console.error('Uncaught browser errors:', errors);
  throw cause;
} finally { await browser.close(); await rm(directory, { recursive: true, force: true }); }
