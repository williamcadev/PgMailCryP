// SPDX-License-Identifier: Apache-2.0
import { command, getRequestEvent, query } from '$app/server';
import { error } from '@sveltejs/kit';
import { and, desc, eq, inArray, isNull, notInArray, sql } from 'drizzle-orm';
import { z } from 'zod';
import * as mail from '@doota/db/mail.schema';
import { readRecipientKey } from '@doota/mail-core/pgp';
import { resolveRecipient } from '@doota/mail-core/resolver';
import { MAX_PGP_CIPHERTEXT_CHARS, validatePgpCiphertext } from '@doota/mail-core/pgp-wire';
import { enqueuePgpSend } from '@doota/mail-core/pgp-outbound';
import { deletePgpInboxMessages, PGP_FOLDERS, type PgpFolder } from '@doota/mail-core/pgp-folders';
import { diskRefusal, quotaBytes, type Storage } from '@doota/mail-core/storage-policy';
import { requirePersonalPgpMailbox } from '$lib/server/pgp';
import { blockedRecipients, internalOnly } from '@doota/mail-core/send-scope';
import { applyKeyChange, keyChangeChallenge, keyHistory } from '$lib/server/pgp-keys';
import { hasFreshStepUp, STEP_UP_REQUIRED } from '$lib/server/auth/pgp-sign-in';

function MailboxIdSchema() { return z.string().min(1); }

async function requireMailboxAccess(mailboxId: string, send = false) {
	const { locals } = getRequestEvent();
	await requirePersonalPgpMailbox(locals.db, locals.user?.id, mailboxId, send);
	return locals.db;
}

/** Refuse the whole message: a partial send would surprise the writer. */
async function refuseBlocked(db: Parameters<typeof blockedRecipients>[0], userId: string, orgId: string, addresses: string[]) {
	const blocked = await blockedRecipients(db, userId, orgId, addresses);
	if (blocked.length) error(403, `L’administrateur de ce serveur limite l’envoi aux adresses internes. Refusé : ${blocked.slice(0, 5).join(', ')}${blocked.length > 5 ? '…' : ''}`);
}

/** Shown before writing, so members know which addresses they can reach. */
export const pgpSendScope = query(z.string().min(1), async (mailboxId) => {
	const { locals } = getRequestEvent();
	const box = await requirePersonalPgpMailbox(locals.db, locals.user?.id, mailboxId);
	return { internalOnly: await internalOnly(locals.db, locals.user!.id, box.orgId), domain: box.address.split('@')[1] };
});

export const mailboxPgpPublicKey = query(z.string().min(1), async (mailboxId) => {
	const db = await requireMailboxAccess(mailboxId);
	const row = await db.query.mailboxPgpKey.findFirst({
		where: eq(mail.mailboxPgpKey.mailboxId, mailboxId),
		columns: { publicKeyArmored: true, fingerprint: true, updatedAt: true, revokedAt: true },
	});
	return row ?? null;
});

/** Keys this mailbox published before: fingerprints and dates only. */
export const mailboxPgpKeyHistory = query(z.string().min(1), async (mailboxId) => keyHistory(await requireMailboxAccess(mailboxId), mailboxId));

/** Changing the published key needs a fresh confirmation with the key. */
async function requireKeyOwner(mailboxId: string) {
	const { locals, request } = getRequestEvent();
	const db = await requireMailboxAccess(mailboxId, true);
	if (!locals.session || !await hasFreshStepUp(db, locals.session.id)) error(403, { message: 'Confirme avec ta clé OpenPGP pour faire ce changement.', code: STEP_UP_REQUIRED });
	const box = await db.query.mailbox.findFirst({ where: eq(mail.mailbox.id, mailboxId), columns: { address: true } });
	const origin = request.headers.get('origin');
	if (!box || !origin) error(400, 'Requête incomplète.');
	return { db, userId: locals.user!.id, address: box.address.toLowerCase(), origin };
}

export const pgpKeyChangeChallenge = command(MailboxIdSchema(), async (mailboxId) => {
	const { userId } = await requireKeyOwner(mailboxId);
	return keyChangeChallenge(userId, mailboxId);
});

export const changeMailboxPgpKey = command(z.object({
	mailboxId: z.string().min(1), kind: z.enum(['rotate', 'replace']),
	publicKeyArmored: z.string().min(1).max(100_000), revokedKeyArmored: z.string().max(100_000).optional(),
	currentSignature: z.string().min(1).max(10_000), newSignature: z.string().max(10_000).optional(),
}), async (input) => {
	const { db, userId, address, origin } = await requireKeyOwner(input.mailboxId);
	const result = await applyKeyChange(db, { ...input, userId, address, origin });
	await mailboxPgpPublicKey(input.mailboxId).refresh();
	return result;
});

export const publishMailboxPgpKey = command(
	z.object({ mailboxId: z.string().min(1), publicKeyArmored: z.string().min(1).max(100_000) }),
	async ({ mailboxId, publicKeyArmored }) => {
		const db = await requireMailboxAccess(mailboxId, true);
		let key;
		try { key = await readRecipientKey(publicKeyArmored); }
		catch { error(400, 'A single valid public encryption key is required'); }
		const fingerprint = key.getFingerprint().toUpperCase();
		// First publication is atomic. A concurrent different publication cannot
		// replace this key: changes go through changeMailboxPgpKey (signed by the
		// current key, after a fresh confirmation).
		await db.insert(mail.mailboxPgpKey).values({ mailboxId, publicKeyArmored: key.armor(), fingerprint }).onConflictDoNothing();
		const stored = await db.query.mailboxPgpKey.findFirst({ where: eq(mail.mailboxPgpKey.mailboxId, mailboxId) });
		if (stored?.fingerprint !== fingerprint) error(409, 'Key replacement is not supported; retain the original private key');
		await mailboxPgpPublicKey(mailboxId).refresh();
		return { fingerprint };
	},
);

const PAGE = 50;
const PageLimit = z.number().int().min(1).max(2000).default(PAGE);
const Folder = z.enum(PGP_FOLDERS);

/** Opaque message list. No sender, subject, snippet or attachment names on server.
 * The page grows by `limit` ("load more"), so a refresh keeps what is shown. */
export const pgpInbox = query(z.union([z.string().min(1), z.object({ mailboxId: z.string().min(1), folder: Folder.default('inbox'), limit: PageLimit })]), async (input) => {
	const { mailboxId, folder, limit } = typeof input === 'string' ? { mailboxId: input, folder: 'inbox' as const, limit: PAGE } : input;
	const db = await requireMailboxAccess(mailboxId);
	return db.query.pgpInboxMessage.findMany({
		where: and(eq(mail.pgpInboxMessage.mailboxId, mailboxId), eq(mail.pgpInboxMessage.folder, folder)),
		columns: { id: true, fingerprint: true, receivedAt: true, readAt: true, folder: true },
		orderBy: [desc(mail.pgpInboxMessage.receivedAt), desc(mail.pgpInboxMessage.id)],
		limit,
	});
});

/** Unread received messages per folder: the only count the server can give. */
export const pgpUnread = query(z.string().min(1), async (mailboxId) => {
	const db = await requireMailboxAccess(mailboxId);
	const rows = await db.select({ folder: mail.pgpInboxMessage.folder, count: sql<number>`count(*)` }).from(mail.pgpInboxMessage)
		.where(and(eq(mail.pgpInboxMessage.mailboxId, mailboxId), isNull(mail.pgpInboxMessage.readAt))).groupBy(mail.pgpInboxMessage.folder);
	return Object.fromEntries(PGP_FOLDERS.map((folder) => [folder, Number(rows.find((row) => row.folder === folder)?.count ?? 0)])) as Record<PgpFolder, number>;
});

const MessageIds = z.array(z.string().regex(/^[0-9a-f]{64}$/)).min(1).max(500);

export const markPgpRead = command(z.object({ mailboxId: z.string().min(1), ids: MessageIds, read: z.boolean() }), async (input) => {
	const db = await requireMailboxAccess(input.mailboxId);
	await db.update(mail.pgpInboxMessage).set({ readAt: input.read ? new Date() : null })
		.where(and(eq(mail.pgpInboxMessage.mailboxId, input.mailboxId), inArray(mail.pgpInboxMessage.id, input.ids)));
	return { updated: true };
});

export const movePgpMessages = command(z.object({ mailboxId: z.string().min(1), ids: MessageIds, folder: Folder }), async (input) => {
	const db = await requireMailboxAccess(input.mailboxId, true);
	await db.update(mail.pgpInboxMessage).set({ folder: input.folder, movedAt: new Date() })
		.where(and(eq(mail.pgpInboxMessage.mailboxId, input.mailboxId), inArray(mail.pgpInboxMessage.id, input.ids)));
	return { moved: true };
});

/** Permanent: only from the trash, ciphertext blob included. */
export const deletePgpMessages = command(z.object({ mailboxId: z.string().min(1), ids: MessageIds.optional(), emptyTrash: z.boolean().default(false) }), async (input) => {
	const db = await requireMailboxAccess(input.mailboxId, true);
	let ids = input.ids ?? [];
	if (input.emptyTrash) ids = (await db.query.pgpInboxMessage.findMany({ where: and(eq(mail.pgpInboxMessage.mailboxId, input.mailboxId), eq(mail.pgpInboxMessage.folder, 'trash')), columns: { id: true } })).map((row) => row.id);
	let deleted = 0;
	for (let i = 0; i < ids.length; i += 500) deleted += await deletePgpInboxMessages(db, pgpStorage(), input.mailboxId, ids.slice(i, i + 500));
	return { deleted };
});

const MailboxId = MailboxIdSchema();
const Armor = z.string().min(1).max(MAX_PGP_CIPHERTEXT_CHARS);
const ObjectId = z.uuid();

/** Directory is discovery only: the client must independently pin the fingerprint. */
export const lookupPgpRecipient = query(z.email(), async (address) => {
	const { locals } = getRequestEvent();
	if (!locals.user) error(401, 'Not authenticated');
	const recipient = await resolveRecipient(locals.db, address);
	if (!recipient) return null;
	const box = await locals.db.query.mailbox.findFirst({ where: eq(mail.mailbox.id, recipient.mailboxId) });
	if (!box?.isPersonal || box.isService) return null;
	const key = await locals.db.query.mailboxPgpKey.findFirst({
		where: eq(mail.mailboxPgpKey.mailboxId, recipient.mailboxId),
		columns: { publicKeyArmored: true, fingerprint: true, revokedAt: true },
	});
	// A revoked key must never be offered for encryption.
	return key && !key.revokedAt ? { publicKeyArmored: key.publicKeyArmored, fingerprint: key.fingerprint } : null;
});

function nativeStorage() {
	const env = getRequestEvent().platform?.env as { STORAGE?: Storage; PGMAILCRYP_MAILBOX_QUOTA_MB?: string } | undefined;
	return { storage: env?.STORAGE, quota: quotaBytes(env?.PGMAILCRYP_MAILBOX_QUOTA_MB) };
}
/** A write that could fill the disk is refused before it starts. */
function refuseFullDisk(bytes: number) {
	if (diskRefusal(nativeStorage().storage, bytes)) error(507, 'Espace disque du serveur presque plein : l’administrateur doit libérer de la place.');
}

/** Received mail stored for this mailbox, against its quota (0: unlimited). */
export const pgpMailboxUsage = query(z.string().min(1), async (mailboxId) => {
	await requireMailboxAccess(mailboxId);
	const { storage, quota } = nativeStorage();
	return storage ? { used: storage.mailboxBytes(mailboxId), quota } : null;
});

function pgpStorage() {
	const env = getRequestEvent().platform?.env;
	if (!env?.MAIL_RAW) error(503, 'Encrypted storage unavailable');
	return env;
}

export const savePgpDraft = command(z.object({ mailboxId: MailboxId, id: ObjectId, revision: z.number().int().min(0), ciphertext: Armor }), async (input) => {
	const db = await requireMailboxAccess(input.mailboxId, true);
	refuseFullDisk(input.ciphertext.length);
	const userId = getRequestEvent().locals.user!.id;
	const key = await db.query.mailboxPgpKey.findFirst({ where: eq(mail.mailboxPgpKey.mailboxId, input.mailboxId) });
	if (!key) error(409, 'Activate the OpenPGP mailbox first');
	try { await validatePgpCiphertext(input.ciphertext); } catch { error(400, 'Only encrypted drafts are accepted'); }
	const row = await db.query.pgpDraft.findFirst({ where: eq(mail.pgpDraft.id, input.id) });
	if (row && (row.userId !== userId || row.mailboxId !== input.mailboxId || row.revision !== input.revision)) error(409, 'Draft revision conflict');
	if (!row && input.revision !== 0) error(409, 'Draft no longer exists');
	const env = pgpStorage();
	const r2Key = `pgp-draft/${input.mailboxId}/${input.id}/${crypto.randomUUID()}`;
	await env.MAIL_RAW.put(r2Key, input.ciphertext, { httpMetadata: { contentType: 'application/pgp-encrypted' } });
	const updatedAt = new Date();
	const written = row
		? await db.update(mail.pgpDraft).set({ r2Key, updatedAt, revision: input.revision + 1 }).where(and(eq(mail.pgpDraft.id, input.id), eq(mail.pgpDraft.userId, userId), eq(mail.pgpDraft.revision, input.revision))).returning()
		: await db.insert(mail.pgpDraft).values({ id: input.id, mailboxId: input.mailboxId, userId, r2Key, updatedAt, revision: 1 }).onConflictDoNothing().returning();
	if (!written.length) { await env.MAIL_RAW.delete(r2Key); error(409, 'Draft revision conflict'); }
	if (row) await env.MAIL_RAW.delete(row.r2Key).catch(() => {}); // ciphertext-only GC; the new revision is already durable
	return { id: input.id, revision: input.revision + 1, updatedAt };
});

export const pgpDrafts = query(MailboxId, async (mailboxId) => {
	const db = await requireMailboxAccess(mailboxId);
	return db.query.pgpDraft.findMany({ where: and(eq(mail.pgpDraft.mailboxId, mailboxId), eq(mail.pgpDraft.userId, getRequestEvent().locals.user!.id)), columns: { id: true, revision: true, updatedAt: true }, orderBy: desc(mail.pgpDraft.updatedAt) });
});

export const deletePgpDraft = command(z.object({ mailboxId: MailboxId, id: ObjectId, revision: z.number().int().positive() }), async (input) => {
	const db = await requireMailboxAccess(input.mailboxId, true);
	const removed = await db.delete(mail.pgpDraft).where(and(eq(mail.pgpDraft.id, input.id), eq(mail.pgpDraft.mailboxId, input.mailboxId), eq(mail.pgpDraft.userId, getRequestEvent().locals.user!.id), eq(mail.pgpDraft.revision, input.revision))).returning();
	if (!removed.length) error(409, 'Draft revision conflict');
	await pgpStorage().MAIL_RAW.delete(removed[0].r2Key).catch(() => {});
	return { deleted: true };
});

export const sendPgpMessage = command(z.object({
	mailboxId: MailboxId, id: ObjectId, to: z.array(z.email()).max(50), cc: z.array(z.email()).max(50), bcc: z.array(z.email()).max(50), ciphertext: Armor,
}), async (input) => {
	const { locals } = getRequestEvent();
	const box = await requirePersonalPgpMailbox(locals.db, locals.user?.id, input.mailboxId, true);
	refuseFullDisk(input.ciphertext.length);
	const key = await locals.db.query.mailboxPgpKey.findFirst({ where: eq(mail.mailboxPgpKey.mailboxId, input.mailboxId) });
	if (!key) error(409, 'Activate the OpenPGP mailbox first');
	const env = pgpStorage();
	if (!env.MAIL_OUT_QUEUE) error(503, 'Outbound queue unavailable');
	if (!input.to.length && !input.cc.length && !input.bcc.length) error(400, 'A recipient is required');
	try { await validatePgpCiphertext(input.ciphertext); } catch { error(400, 'Only encrypted mail is accepted'); }
	await refuseBlocked(locals.db, locals.user!.id, box.orgId, [...input.to, ...input.cc, ...input.bcc]);
	try {
		return await enqueuePgpSend(locals.db, env, { ...input, userId: locals.user!.id, from: box.address });
	} catch (cause) {
		if (cause instanceof Error && cause.message === 'SUBMISSION_CONFLICT') error(409, 'Submission ID already used for different content');
		throw cause;
	}
});

export const pgpSent = query(z.union([MailboxId, z.object({ mailboxId: MailboxId, limit: PageLimit })]), async (input) => {
	const { mailboxId, limit } = typeof input === 'string' ? { mailboxId: input, limit: PAGE } : input;
	const db = await requireMailboxAccess(mailboxId);
	const rows = await db.query.pgpOutboxMessage.findMany({ where: eq(mail.pgpOutboxMessage.mailboxId, mailboxId), columns: { id: true, createdAt: true }, orderBy: [desc(mail.pgpOutboxMessage.createdAt), desc(mail.pgpOutboxMessage.id)], limit });
	return Promise.all(rows.map(async (row) => ({ ...row, recipients: await db.query.pgpOutboxRecipient.findMany({ where: eq(mail.pgpOutboxRecipient.submissionId, row.id), columns: { address: true, status: true, errorCode: true, remoteStatus: true, attempts: true } }) })));
});

/** Deletes a sent copy once no recipient is still queued or sending. */
export const deletePgpSent = command(z.object({ mailboxId: MailboxId, ids: z.array(ObjectId).min(1).max(500) }), async (input) => {
	const db = await requireMailboxAccess(input.mailboxId, true);
	const userId = getRequestEvent().locals.user!.id;
	const active = await db.selectDistinct({ id: mail.pgpOutboxRecipient.submissionId }).from(mail.pgpOutboxRecipient)
		.where(and(inArray(mail.pgpOutboxRecipient.submissionId, input.ids), inArray(mail.pgpOutboxRecipient.status, ['queued', 'sending'])));
	if (active.length) error(409, 'Envoi encore en cours : attends la fin de la livraison avant de supprimer la copie.');
	const removed = await db.delete(mail.pgpOutboxMessage)
		.where(and(eq(mail.pgpOutboxMessage.mailboxId, input.mailboxId), eq(mail.pgpOutboxMessage.userId, userId), inArray(mail.pgpOutboxMessage.id, input.ids), notInArray(mail.pgpOutboxMessage.id, active.map((row) => row.id).concat(''))))
		.returning({ r2Key: mail.pgpOutboxMessage.r2Key });
	const env = pgpStorage();
	for (const row of removed) await env.MAIL_RAW.delete(row.r2Key).catch(() => {});
	return { deleted: removed.length };
});

export const retryPgpSend = command(z.object({ mailboxId: MailboxId, id: ObjectId, confirmPossibleDuplicate: z.boolean().default(false) }), async (input) => {
	const db = await requireMailboxAccess(input.mailboxId, true);
	const row = await db.query.pgpOutboxMessage.findFirst({ where: and(eq(mail.pgpOutboxMessage.mailboxId, input.mailboxId), eq(mail.pgpOutboxMessage.id, input.id), eq(mail.pgpOutboxMessage.userId, getRequestEvent().locals.user!.id)) });
	if (!row) error(404, 'Submission not found');
	const states = await db.query.pgpOutboxRecipient.findMany({ where: eq(mail.pgpOutboxRecipient.submissionId, row.id) });
	if (states.some((state) => state.status === 'uncertain') && !input.confirmPossibleDuplicate) error(409, 'SMTP acceptance is uncertain; a retry can duplicate delivery');
	const box = await requirePersonalPgpMailbox(db, getRequestEvent().locals.user!.id, input.mailboxId, true);
	await refuseBlocked(db, getRequestEvent().locals.user!.id, box.orgId, states.filter((state) => state.status === 'failed' || (input.confirmPossibleDuplicate && state.status === 'uncertain')).map((state) => state.address));
	const env = pgpStorage();
	await db.update(mail.pgpOutboxRecipient).set({ status: 'queued', attempts: 0, nextAttemptAt: null, errorCode: null, generation: sql`${mail.pgpOutboxRecipient.generation} + 1` }).where(and(eq(mail.pgpOutboxRecipient.submissionId, row.id), inArray(mail.pgpOutboxRecipient.status, input.confirmPossibleDuplicate ? ['failed', 'uncertain'] : ['failed'])));
	// A generation is an explicit new attempt; previous accepted receipts remain immutable.
	await env.MAIL_OUT_QUEUE.send({ kind: 'pgp', submissionId: row.id });
	return { queued: true };
});

/** The encrypted, signed contact book: the server stores bytes it cannot read. */
export const readPgpContactBook = command(MailboxId, async (mailboxId) => {
	const db = await requireMailboxAccess(mailboxId);
	return await db.query.pgpContactBook.findFirst({
		where: and(eq(mail.pgpContactBook.mailboxId, mailboxId), eq(mail.pgpContactBook.userId, getRequestEvent().locals.user!.id)),
		columns: { ciphertext: true, revision: true, updatedAt: true },
	}) ?? null;
});

export const savePgpContactBook = command(z.object({ mailboxId: MailboxId, revision: z.number().int().min(0), ciphertext: Armor }), async (input) => {
	const db = await requireMailboxAccess(input.mailboxId);
	const userId = getRequestEvent().locals.user!.id;
	try { await validatePgpCiphertext(input.ciphertext); } catch { error(400, 'Only an encrypted contact book is accepted'); }
	const updatedAt = new Date();
	const owner = and(eq(mail.pgpContactBook.mailboxId, input.mailboxId), eq(mail.pgpContactBook.userId, userId));
	const written = input.revision === 0
		? await db.insert(mail.pgpContactBook).values({ mailboxId: input.mailboxId, userId, ciphertext: input.ciphertext, revision: 1, updatedAt }).onConflictDoNothing().returning({ revision: mail.pgpContactBook.revision })
		: await db.update(mail.pgpContactBook).set({ ciphertext: input.ciphertext, revision: input.revision + 1, updatedAt }).where(and(owner, eq(mail.pgpContactBook.revision, input.revision))).returning({ revision: mail.pgpContactBook.revision });
	if (!written.length) error(409, 'Contact book revision conflict');
	return { revision: written[0].revision };
});

/** Addresses of this server this mailbox already wrote to, with whether the
 * directory has a key for them. Discovery only: fingerprints are compared on
 * the device before a contact is trusted. */
export const pgpCorrespondents = query(MailboxId, async (mailboxId) => {
	const db = await requireMailboxAccess(mailboxId);
	const box = await db.query.mailbox.findFirst({ where: eq(mail.mailbox.id, mailboxId), columns: { address: true } });
	const domain = box?.address.split('@')[1];
	const rows = await db.select({ address: mail.pgpOutboxRecipient.address, last: sql<number>`max(${mail.pgpOutboxMessage.createdAt})` })
		.from(mail.pgpOutboxRecipient).innerJoin(mail.pgpOutboxMessage, eq(mail.pgpOutboxMessage.id, mail.pgpOutboxRecipient.submissionId))
		.where(and(eq(mail.pgpOutboxMessage.mailboxId, mailboxId), eq(mail.pgpOutboxMessage.userId, getRequestEvent().locals.user!.id)))
		.groupBy(mail.pgpOutboxRecipient.address).orderBy(desc(sql`2`)).limit(500);
	const internal = rows.filter((row) => row.address.toLowerCase().split('@')[1] === domain && row.address.toLowerCase() !== box?.address.toLowerCase());
	return Promise.all(internal.map(async (row) => {
		const recipient = await resolveRecipient(db, row.address);
		const key = recipient ? await db.query.mailboxPgpKey.findFirst({ where: eq(mail.mailboxPgpKey.mailboxId, recipient.mailboxId), columns: { fingerprint: true } }) : undefined;
		return { address: row.address.toLowerCase(), lastSentAt: row.last ? new Date(row.last) : null, fingerprint: key?.fingerprint ?? null };
	}));
});
