// SPDX-License-Identifier: Apache-2.0
import { handleStalwartRecipient } from '$lib/server/stalwart-recipient';
import type { RequestHandler } from './$types';

export const POST: RequestHandler = async ({ request, platform, locals }) => handleStalwartRecipient(request, {
  db: locals.db, domain: platform?.env.PGMAILCRYP_DOMAIN, token: platform?.env.STALWART_INGRESS_TOKEN,
});
