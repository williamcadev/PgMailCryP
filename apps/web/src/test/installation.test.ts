// SPDX-License-Identifier: Apache-2.0
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';
import { eq } from 'drizzle-orm';
import * as schema from '@doota/db/schema';
import { makeDb } from './mail-db';
import { setRequestEvent } from './stubs/app-server';
import * as openpgp from 'openpgp';
import { completeBundledAccount, REGISTRATIONS_PER_HOUR, reserveBundledAccount } from '$lib/server/auth/escape-hatches';
import { accountStatement } from '$lib/shared/pgp-proof';
import { generateAccountId, isAccountId, loginAddress } from '$lib/shared/account-id';
import { bundledInstallation, createInvitations, installationStatus, revokeInvitation, setMemberSend, transportHealth } from '$lib/server/installation';
import { issueInvites, listInvites, MAX_ACTIVE_INVITES, normalizeInvite } from '$lib/server/auth/invitations';
import { getOnboardingStatus } from '$lib/server/onboarding';
import { invalidateDomainCache } from '@doota/db/org-domains';

let db: any, adapter: any;
const env = { PGMAILCRYP_INSTALL_MODE: 'isolated-local-test', PGMAILCRYP_DOMAIN: 'example.test', PGP_SMTP_RELAY_URL: 'http://127.0.0.1:8788/send', PGP_SMTP_RELAY_TOKEN: 'test-bridge-secret' };
const ORIGIN = 'http://pgmailcryp.test';
const input = () => ({ setupToken: 'test-setup-token', name: 'Admin' });
function event(environment: unknown = env) { setRequestEvent({ locals: { db, auth: { $context: Promise.resolve({ internalAdapter: adapter }) } }, platform: { env: environment }, request: new Request(`${ORIGIN}/`, { headers: { origin: ORIGIN } }) }); }

/** The browser side: reserve, generate the key for the drawn address, sign, finish. */
async function signedKey(reserved: { address: string; challenge: string }, address = reserved.address) {
  const { privateKey } = await openpgp.generateKey({ type: 'curve25519', userIDs: [{ email: address }], format: 'object' });
  const fingerprint = privateKey.getFingerprint().toUpperCase();
  const text = accountStatement({ origin: ORIGIN, account: reserved.address, fingerprint, challenge: reserved.challenge });
  const signature = await openpgp.sign({ message: await openpgp.createMessage({ text }), signingKeys: privateKey, detached: true }) as string;
  return { privateKey, fingerprint, publicKeyArmored: privateKey.toPublic().armor(), signature };
}
async function create(value: { name: string; setupToken?: string; invitation?: string }) {
  const reserved = await reserveBundledAccount(value as never);
  const key = await signedKey(reserved);
  const result = await completeBundledAccount({ reservation: reserved.reservation, publicKeyArmored: key.publicKeyArmored, signature: key.signature });
  return { ...result, fingerprint: key.fingerprint };
}
const createBundledGenesis = create;
const createBundledMember = create;
beforeEach(async () => {
  db = await makeDb(); invalidateDomainCache();
  const values = new Map<string, { value: string; expiresAt: Date }>();
  adapter = {
    createVerificationValue: vi.fn(async (value: any) => { values.set(value.identifier, value); return value; }),
    consumeVerificationValue: vi.fn(async (identifier: string) => { const found = values.get(identifier); values.delete(identifier); return found ?? null; }),
    createUser: vi.fn(async (value: any) => { const id = crypto.randomUUID(); const role = (await db.$count(schema.user)) ? 'member' : 'superadmin'; await db.insert(schema.user).values({ ...value, id, role }); return { id }; }),
    deleteUser: vi.fn(async (id: string) => { await db.delete(schema.user).where(eq(schema.user.id, id)); }),
  };
  event();
});
afterEach(() => { vi.restoreAllMocks(); invalidateDomainCache(); setRequestEvent(undefined); });

describe('bundled first-run configuration', () => {
  it('creates the administrator, domain, owner membership, personal mailbox and published key without any password or DNS call', async () => {
    const fetch = vi.spyOn(globalThis, 'fetch');
    const result = await createBundledGenesis(input());
    expect((await db.query.organization.findMany())[0]).toMatchObject({ domain: 'example.test', status: 'active', zoneId: null });
    expect((await db.query.member.findMany())[0]).toMatchObject({ userId: result.id, role: 'owner' });
    expect(isAccountId(result.accountId)).toBe(true);
    expect(result.address).toBe(`${result.accountId}@example.test`);
    expect((await db.query.user.findMany())[0]).toMatchObject({ id: result.id, email: result.address, name: 'Admin', role: 'superadmin' });
    expect((await db.query.mailbox.findMany())[0]).toMatchObject({ id: result.mailboxId, localPart: result.accountId, address: result.address, displayName: 'Admin', isPersonal: true, searchIndexed: false });
    expect((await db.query.mailboxAccess.findMany())[0]).toMatchObject({ userId: result.id, mailboxId: result.mailboxId, canSend: true, assignedOnly: false });
    expect(await db.query.mailboxPgpKey.findMany()).toMatchObject([{ mailboxId: result.mailboxId, fingerprint: result.fingerprint }]);
    expect(await db.$count(schema.account)).toBe(0);
    expect(fetch).not.toHaveBeenCalled();
    const status = await getOnboardingStatus(db, { id: result.id, role: 'superadmin' });
    expect(status.steps.find((step) => step.id === 'onboard-domain')?.done).toBe(true);
    expect(status.steps.find((step) => step.id === 'secure-account')?.done).toBe(false);
    expect(status.complete).toBe(false);
  });
  it('rejects incorrect tokens, unsafe pseudos and requests outside the explicit bundled mode', async () => {
    await expect(createBundledGenesis({ ...input(), setupToken: 'wrong' })).rejects.toMatchObject({ status: 403 });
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
  it('accepts only a key for the reserved address, signed for this origin and challenge, once', async () => {
    const reserved = await reserveBundledAccount(input());
    const other = await signedKey(reserved, 'someone@example.test');
    await expect(completeBundledAccount({ reservation: reserved.reservation, publicKeyArmored: other.publicKeyArmored, signature: other.signature })).rejects.toMatchObject({ status: 400 });
    const again = await reserveBundledAccount(input());
    const good = await signedKey(again);
    const forged = await signedKey({ ...again, challenge: 'another-challenge' });
    await expect(completeBundledAccount({ reservation: again.reservation, publicKeyArmored: good.publicKeyArmored, signature: forged.signature })).rejects.toMatchObject({ status: 400 });
    // A failed attempt consumes the reservation: no replay.
    await expect(completeBundledAccount({ reservation: again.reservation, publicKeyArmored: good.publicKeyArmored, signature: good.signature })).rejects.toMatchObject({ status: 410 });
    setRequestEvent({ ...(await import('./stubs/app-server')).getRequestEvent(), request: new Request(`${ORIGIN}/`, { headers: { origin: 'http://evil.test' } }) });
    const third = await reserveBundledAccount(input());
    const signed = await signedKey(third);
    await expect(completeBundledAccount({ reservation: third.reservation, publicKeyArmored: signed.publicKeyArmored, signature: signed.signature })).rejects.toMatchObject({ status: 400 });
    expect(await db.$count(schema.user)).toBe(0); expect(await db.$count(schema.organization)).toBe(0);
    event();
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
  let codes: string[] = [];
  const member = () => ({ name: 'Camille 🌿', invitation: codes.pop() ?? 'AAAAA-AAAAA-AAAAA-AAAAA' });
  async function admin() { const result = await createBundledGenesis(input()); codes = await issueInvites(db, result.id, 20); event(open); return result; }
  it('stays closed unless the installer opened it, and needs a configured server', async () => {
    await expect(createBundledMember(member())).rejects.toMatchObject({ status: 403 });
    event({ ...env, PGMAILCRYP_REGISTRATION: 'yes' }); await expect(createBundledMember(member())).rejects.toMatchObject({ status: 403 });
    event(open); await expect(createBundledMember(member())).rejects.toMatchObject({ status: 409 });
    expect(adapter.createUser).not.toHaveBeenCalled();
  });
  it('creates a plain member with a random identifier, its own mailbox and the pseudo as display name only', async () => {
    const first = await admin();
    const result = await createBundledMember(member());
    expect(result.accountId).not.toBe(first.accountId);
    expect(await db.query.user.findFirst({ where: eq(schema.user.id, result.id) })).toMatchObject({ email: `${result.accountId}@example.test`, name: 'Camille 🌿', role: 'member' });
    expect(await db.query.member.findFirst({ where: eq(schema.member.userId, result.id) })).toMatchObject({ organizationId: 'pgmailcryp-bundled', role: 'member' });
    expect(await db.query.mailbox.findFirst({ where: eq(schema.mailbox.id, result.mailboxId) })).toMatchObject({ localPart: result.accountId, displayName: 'Camille 🌿', isPersonal: true });
    expect(await db.query.mailboxAccess.findFirst({ where: eq(schema.mailboxAccess.mailboxId, result.mailboxId) })).toMatchObject({ userId: result.id, canSend: true });
    const status = await getOnboardingStatus(db, { id: result.id, role: 'member' }, false, false, false);
    expect(status).toMatchObject({ complete: true, steps: [] });
  });
  it('limits account creation for all Tor visitors together and removes a half-created account', async () => {
    await admin();
    vi.spyOn(db, 'batch').mockRejectedValueOnce(new Error('storage unavailable'));
    const kept = codes.at(-1)!;
    await expect(createBundledMember(member())).rejects.toThrow('storage unavailable');
    codes.push(kept); // a failed creation gives its code back
    expect(await db.$count(schema.user)).toBe(1); expect(await db.$count(schema.mailbox)).toBe(1);
    for (let i = 1; i < REGISTRATIONS_PER_HOUR; i++) await createBundledMember(member());
    expect(codes.length).toBeGreaterThan(0);
    await expect(createBundledMember(member())).rejects.toMatchObject({ status: 429 });
    expect(await db.$count(schema.user)).toBe(REGISTRATIONS_PER_HOUR);
  });
  it('needs one valid, unexpired invitation per account, used once even under concurrency', async () => {
    await admin();
    const code = codes.pop()!;
    await expect(createBundledMember({ ...member(), invitation: 'ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ' })).rejects.toMatchObject({ status: 403 });
    await expect(createBundledMember({ ...member(), invitation: 'not a code' })).rejects.toMatchObject({ status: 403 });
    const results = await Promise.allSettled([createBundledMember({ ...member(), invitation: code.toLowerCase() }), createBundledMember({ ...member(), invitation: code.replace(/-/g, ' ') })]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    await expect(createBundledMember({ ...member(), invitation: code })).rejects.toMatchObject({ status: 403 });
    await db.update(schema.verification).set({ expiresAt: new Date(Date.now() - 1) });
    await expect(createBundledMember(member())).rejects.toMatchObject({ status: 403 });
    expect(await db.$count(schema.user)).toBe(2);
    const stored = await db.query.verification.findMany();
    for (const row of stored) for (const c of codes) expect(JSON.stringify(row)).not.toContain(normalizeInvite(c));
  });
  it('lets only the installation administrator draw, list and revoke invitations', async () => {
    const { id } = await createBundledGenesis(input());
    const torEnv = { ...env, PGMAILCRYP_WEB_ACCESS: 'tor-only', PGMAILCRYP_REGISTRATION: 'open' };
    await expect(createInvitations(db, id, torEnv, 1)).rejects.toMatchObject({ status: 403 });
    await db.update(schema.user).set({ twoFactorEnabled: true });
    const { codes: drawn } = await createInvitations(db, id, torEnv, 3);
    expect(drawn).toHaveLength(3);
    for (const c of drawn) expect(c).toMatch(/^[0-9A-HJKMNP-TV-Z]{5}(-[0-9A-HJKMNP-TV-Z]{5}){3}$/);
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () => Response.json({ code: 'READY' }));
    const status = await installationStatus(db, id, torEnv);
    expect(status.invitations).toHaveLength(3);
    expect(JSON.stringify(status)).not.toContain(drawn[0]);
    await revokeInvitation(db, id, torEnv, status.invitations[0].id);
    await expect(revokeInvitation(db, id, torEnv, status.invitations[0].id)).rejects.toMatchObject({ status: 404 });
    expect(await listInvites(db)).toHaveLength(2);
    await expect(createInvitations(db, id, torEnv, MAX_ACTIVE_INVITES)).rejects.toMatchObject({ status: 409 });
    expect(normalizeInvite('abcde-fghio-1l234-56789')).toBe('ABCDEFGH101123456789');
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
