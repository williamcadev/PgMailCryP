// SPDX-License-Identifier: Apache-2.0
import { handleStalwartContent } from '$lib/server/stalwart-content';
import type { RequestHandler } from './$types';

export const POST: RequestHandler = async ({ request, platform, locals }) => handleStalwartContent(request, {
  db: locals.db, domain: platform?.env.PGMAILCRYP_DOMAIN, token: platform?.env.STALWART_INGRESS_TOKEN,
});
