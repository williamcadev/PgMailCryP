// SPDX-License-Identifier: Apache-2.0
import { error, json } from '@sveltejs/kit';
import { z } from 'zod';
import { publishRevocation } from '$lib/server/pgp-keys';
import { throttleAllows } from '$lib/server/auth/escape-hatches';
import type { RequestHandler } from './$types';

const Body = z.object({ address: z.email().max(254), revocationCertificate: z.string().min(1).max(20_000) });

/**
 * Publish a revocation certificate for a lost or stolen key. No session: the
 * certificate is a signature only the key could make, verified against the
 * published key. One attempt per address per minute.
 */
export const POST: RequestHandler = async ({ request, locals }) => {
	let body: z.infer<typeof Body>;
	try { body = Body.parse(await request.json()); } catch { error(400, 'Requête invalide.'); }
	const address = body.address.toLowerCase();
	if (!await throttleAllows(`pgp-revoke:${address}`, 60_000)) error(429, 'Une tentative par minute pour cette adresse.');
	return json(await publishRevocation(locals.db, address, body.revocationCertificate), { headers: { 'cache-control': 'no-store' } });
};
