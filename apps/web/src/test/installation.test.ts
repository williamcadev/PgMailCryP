// SPDX-License-Identifier: Apache-2.0
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';
import { eq } from 'drizzle-orm';
import * as schema from '@doota/db/schema';
import { makeDb } from './mail-db';
import { setRequestEvent } from './stubs/app-server';
import { createBundledGenesis, createBundledMember, REGISTRATIONS_PER_HOUR } from '$lib/server/auth/escape-hatches';
import { generateAccountId, isAccountId, loginAddress } from '$lib/shared/account-id';
import { bundledInstallation, installationStatus, setMemberSend, transportHealth } from '$lib/server/installation';
import { getOnboardingStatus } from '$lib/server/onboarding';
import { invalidateDomainCache } from '@doota/db/org-domains';

let db: any, adapter: any;
const env = { PGMAILCRYP_INSTALL_MODE: 'isolated-local-test', PGMAILCRYP_DOMAIN: 'example.test', PGP_SMTP_RELAY_URL: 'http://127.0.0.1:8788/send', PGP_SMTP_RELAY_TOKEN: 'test-bridge-secret' };
const input = () => ({ setupToken: 'test-setup-token', name: 'Admin', password: 'a-strong-test-password' });
function event(environment: unknown = env) { setRequestEvent({ locals: { db, auth: { $context: Promise.resolve({ internalAdapter: adapter, password: { hash: async () => 'test-password-hash' } }) } }, platform: { env: environment } }); }
beforeEach(async () => {
  db = await makeDb(); invalidateDomainCache();
  adapter = {
    createUser: vi.fn(async (value: any) => { const id = crypto.randomUUID(); const role = (await db.$count(schema.user)) ? 'member' : 'superadmin'; await db.insert(schema.user).values({ ...value, id, role }); return { id }; }),
    linkAccount: vi.fn(async (value: any) => { await db.insert(schema.account).values({ ...value, id: crypto.randomUUID(), updatedAt: new Date() }); }),
    deleteUser: vi.fn(async (id: string) => { await db.delete(schema.user).where(eq(schema.user.id, id)); }),
  };
  event();
});
afterEach(() => { vi.restoreAllMocks(); invalidateDomainCache(); setRequestEvent(undefined); });

describe('bundled first-run configuration', () => {
  it('creates the administrator, domain, owner membership and personal mailbox without private keys or DNS calls', async () => {
    const fetch = vi.spyOn(globalThis, 'fetch');
    const result = await createBundledGenesis(input());
    expect((await db.query.organization.findMany())[0]).toMatchObject({ domain: 'example.test', status: 'active', zoneId: null });
    expect((await db.query.member.findMany())[0]).toMatchObject({ userId: result.id, role: 'owner' });
    expect(isAccountId(result.accountId)).toBe(true);
    expect(result.address).toBe(`${result.accountId}@example.test`);
    expect((await db.query.user.findMany())[0]).toMatchObject({ id: result.id, email: result.address, name: 'Admin', role: 'superadmin' });
    expect((await db.query.mailbox.findMany())[0]).toMatchObject({ id: result.mailboxId, localPart: result.accountId, address: result.address, displayName: 'Admin', isPersonal: true, searchIndexed: false });
    expect((await db.query.mailboxAccess.findMany())[0]).toMatchObject({ userId: result.id, mailboxId: result.mailboxId, canSend: true, assignedOnly: false });
    expect(await db.query.mailboxPgpKey.findMany()).toEqual([]);
    expect(fetch).not.toHaveBeenCalled();
    const status = await getOnboardingStatus(db, { id: result.id, role: 'superadmin' });
    expect(status.steps.find((step) => step.id === 'onboard-domain')?.done).toBe(true);
    expect(status.steps.find((step) => step.id === 'secure-account')?.done).toBe(false);
    expect(status.complete).toBe(false);
  });
  it('rejects incorrect tokens, weak passwords, unsafe pseudos and requests outside the explicit bundled mode', async () => {
    await expect(createBundledGenesis({ ...input(), setupToken: 'wrong' })).rejects.toMatchObject({ status: 403 });
    await expect(createBundledGenesis({ ...input(), password: 'short-pass' })).rejects.toBeDefined();
    for (const name of ['', 'a'.repeat(41), 'Évil <x@y.test>', 'line\r\nBcc: x@y.test', 'quote"name', 'rtl\u202ename']) {
      await expect(createBundledGenesis({ ...input(), name })).rejects.toBeDefined();
    }
    event({ ...env, PGMAILCRYP_DOMAIN: [63, 63, 63, 60].map((size) => 'a'.repeat(size)).join('.') });
    await expect(createBundledGenesis(input())).rejects.toMatchObject({ status: 400 });
    event({}); await expect(createBundledGenesis(input())).rejects.toMatchObject({ status: 400 });
    expect(await db.$count(schema.user)).toBe(0); expect(await db.$count(schema.organization)).toBe(0);
    expect(adapter.createUser).not.toHaveBeenCalled();
  });
  it('fences concurrent setup and locks permanently after the first account exists', async () => {
    const results = await Promise.allSettled([createBundledGenesis(input()), createBundledGenesis({ ...input(), name: 'Other' })]);
    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
    expect(adapter.createUser).toHaveBeenCalledTimes(1);
    expect(await db.$count(schema.organization)).toBe(1); expect(await db.$count(schema.mailbox)).toBe(1);
    await expect(createBundledGenesis(input())).rejects.toMatchObject({ status: 409 });
  });
  it('rolls back failed password linkage and leaves setup retryable', async () => {
    adapter.linkAccount.mockRejectedValueOnce(new Error('password-store unavailable'));
    await expect(createBundledGenesis(input())).rejects.toThrow('password-store unavailable');
    expect(await db.$count(schema.user)).toBe(0); expect(await db.$count(schema.organization)).toBe(0);
    expect(await db.$count(schema.mailbox)).toBe(0);
    await expect(createBundledGenesis(input())).resolves.toHaveProperty('mailboxId');
  });
  it('rolls back account and domain if the mailbox batch fails', async () => {
    vi.spyOn(db, 'batch').mockRejectedValueOnce(new Error('storage unavailable'));
    await expect(createBundledGenesis(input())).rejects.toThrow('storage unavailable');
    expect(await db.$count(schema.user)).toBe(0); expect(await db.$count(schema.organization)).toBe(0);
    expect(await db.$count(schema.mailboxAccess)).toBe(0);
  });
  it('retains an interrupted reservation for operator recovery instead of overwriting it', async () => {
    await db.insert(schema.organization).values({ id: 'pgmailcryp-bundled', name: 'Existing', slug: 'pgmailcryp-bundled', domain: 'example.test', status: 'active', createdAt: new Date() });
    await expect(createBundledGenesis(input())).rejects.toMatchObject({ status: 409 });
    expect(adapter.createUser).not.toHaveBeenCalled(); expect(await db.$count(schema.organization)).toBe(1);
  });
});

describe('bundled self-registration', () => {
  const open = { ...env, PGMAILCRYP_REGISTRATION: 'open' };
  const member = () => ({ name: 'Camille 🌿', password: 'another-strong-password' });
  it('stays closed unless the installer opened it, and needs a configured server', async () => {
    await expect(createBundledMember(member())).rejects.toMatchObject({ status: 403 });
    event({ ...env, PGMAILCRYP_REGISTRATION: 'yes' }); await expect(createBundledMember(member())).rejects.toMatchObject({ status: 403 });
    event(open); await expect(createBundledMember(member())).rejects.toMatchObject({ status: 409 });
    expect(adapter.createUser).not.toHaveBeenCalled();
  });
  it('creates a plain member with a random identifier, its own mailbox and the pseudo as display name only', async () => {
    const admin = await createBundledGenesis(input());
    event(open);
    const result = await createBundledMember(member());
    expect(result.accountId).not.toBe(admin.accountId);
    expect(await db.query.user.findFirst({ where: eq(schema.user.id, result.id) })).toMatchObject({ email: `${result.accountId}@example.test`, name: 'Camille 🌿', role: 'member' });
    expect(await db.query.member.findFirst({ where: eq(schema.member.userId, result.id) })).toMatchObject({ organizationId: 'pgmailcryp-bundled', role: 'member' });
    expect(await db.query.mailbox.findFirst({ where: eq(schema.mailbox.id, result.mailboxId) })).toMatchObject({ localPart: result.accountId, displayName: 'Camille 🌿', isPersonal: true });
    expect(await db.query.mailboxAccess.findFirst({ where: eq(schema.mailboxAccess.mailboxId, result.mailboxId) })).toMatchObject({ userId: result.id, canSend: true });
    const status = await getOnboardingStatus(db, { id: result.id, role: 'member' }, false, false, false);
    expect(status).toMatchObject({ complete: true, steps: [] });
  });
  it('limits account creation for all Tor visitors together and removes a half-created account', async () => {
    await createBundledGenesis(input());
    event(open);
    vi.spyOn(db, 'batch').mockRejectedValueOnce(new Error('storage unavailable'));
    await expect(createBundledMember(member())).rejects.toThrow('storage unavailable');
    expect(await db.$count(schema.user)).toBe(1); expect(await db.$count(schema.mailbox)).toBe(1);
    for (let i = 1; i < REGISTRATIONS_PER_HOUR; i++) await createBundledMember(member());
    await expect(createBundledMember(member())).rejects.toMatchObject({ status: 429 });
    expect(await db.$count(schema.user)).toBe(REGISTRATIONS_PER_HOUR);
  });
  it('draws unbiased identifiers without look-alike characters and normalizes login input', () => {
    const ids = new Set(Array.from({ length: 500 }, () => generateAccountId()));
    expect(ids.size).toBe(500);
    for (const id of ids) expect(id).toMatch(/^[a-km-np-z2-9]{10}$/);
    expect(generateAccountId((bytes) => bytes.fill(255))).toBe('9'.repeat(10));
    expect(loginAddress(' K7Q2M9XD4P ', 'example.test')).toBe('k7q2m9xd4p@example.test');
    expect(loginAddress('k7q2m9xd4p@example.test', 'example.test')).toBe('k7q2m9xd4p@example.test');
    for (const bad of ['k7q2m9xd4p@other.test', 'admin', 'k7q2m9xd4l', 'k7q2m9xd4p@example.test@example.test']) expect(loginAddress(bad, 'example.test')).toBeNull();
  });
});

describe('installation status boundaries', () => {
  it('requires a fresh superadmin role, TOTP and a passkey before probing transport', async () => {
    const { id } = await createBundledGenesis(input());
    const fetch = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => Response.json({ code: 'READY' }));
    await expect(installationStatus(db, undefined, env)).rejects.toMatchObject({ status: 401 });
    await expect(installationStatus(db, id, env)).rejects.toMatchObject({ status: 403 });
    await db.update(schema.user).set({ twoFactorEnabled: true });
    await expect(installationStatus(db, id, env)).rejects.toMatchObject({ status: 403 });
    expect(fetch).not.toHaveBeenCalled();
    const torEnv = { ...env, PGMAILCRYP_WEB_ACCESS: 'tor-only' };
    expect((await installationStatus(db, id, torEnv)).transport.state).toBe('ready');
    await db.update(schema.user).set({ twoFactorEnabled: false });
    await expect(installationStatus(db, id, torEnv)).rejects.toMatchObject({ status: 403 });
    await db.update(schema.user).set({ twoFactorEnabled: true });
    await db.insert(schema.passkey).values({ id: 'pk', publicKey: 'public-test', userId: id, credentialID: 'credential-test', counter: 0, deviceType: 'multiDevice', backedUp: true });
    const status = await installationStatus(db, id, env);
    expect(status.transport.state).toBe('ready'); expect(status.mailboxes[0].address).toMatch(/^[a-z2-9]{10}@example\.test$/);
    expect(JSON.stringify(status)).not.toContain(env.PGP_SMTP_RELAY_TOKEN);
    await db.update(schema.user).set({ role: 'member' });
    await expect(installationStatus(db, id, env)).rejects.toMatchObject({ status: 403 });
  });
  it('lets only the installation administrator open external sending for members', async () => {
    const torEnv = { ...env, PGMAILCRYP_WEB_ACCESS: 'tor-only' };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () => Response.json({ code: 'READY' }));
    const { id } = await createBundledGenesis(input());
    await expect(setMemberSend(db, id, torEnv, 'external')).rejects.toMatchObject({ status: 403 });
    await db.update(schema.user).set({ twoFactorEnabled: true });
    expect((await installationStatus(db, id, torEnv)).memberSend).toBe('internal');
    await setMemberSend(db, id, torEnv, 'external');
    expect((await installationStatus(db, id, torEnv)).memberSend).toBe('external');
    const org = await db.query.organization.findFirst();
    expect(JSON.parse(org!.metadata!)).toEqual({ mode: 'isolated-local-test', memberSend: 'external' });
    await db.update(schema.user).set({ role: 'member' });
    await expect(setMemberSend(db, id, torEnv, 'internal')).rejects.toMatchObject({ status: 403 });
  });
  it('fails closed for invalid installer configuration and remote insecure transport', async () => {
    expect(bundledInstallation({})).toBeNull();
    expect(() => bundledInstallation({ ...env, PGMAILCRYP_DOMAIN: 'a..test' })).toThrow();
    expect(() => bundledInstallation({ ...env, PGMAILCRYP_INSTALL_MODE: 'production' })).toThrow();
    const fetch = vi.spyOn(globalThis, 'fetch');
    expect((await transportHealth({ ...env, PGP_SMTP_RELAY_URL: 'http://remote.test/send' })).state).toBe('unconfigured');
    expect(fetch).not.toHaveBeenCalled();
  });
  it('authenticates a fixed health path, refuses redirects and returns no transport secrets', async () => {
    const fetch = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('', { status: 302, headers: { location: 'https://remote.test' } }));
    expect(await transportHealth(env)).toEqual({ state: 'unavailable' });
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch.mock.calls[0][0]?.toString()).toBe('http://127.0.0.1:8788/health');
    expect(fetch.mock.calls[0][1]).toMatchObject({ redirect: 'manual', headers: { authorization: `Bearer ${env.PGP_SMTP_RELAY_TOKEN}` } });
  });
});
