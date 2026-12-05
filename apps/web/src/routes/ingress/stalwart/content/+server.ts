// SPDX-License-Identifier: Apache-2.0
import { handleStalwartContent } from '$lib/server/stalwart-content';
import { quotaBytes } from '@doota/mail-core/storage-policy';
import type { RequestHandler } from './$types';

export const POST: RequestHandler = async ({ request, platform, locals }) => handleStalwartContent(request, {
  db: locals.db, domain: platform?.env.PGMAILCRYP_DOMAIN, token: platform?.env.STALWART_INGRESS_TOKEN,
  storage: (platform?.env as { STORAGE?: import('@doota/mail-core/storage-policy').Storage } | undefined)?.STORAGE,
  quota: quotaBytes((platform?.env as { PGMAILCRYP_MAILBOX_QUOTA_MB?: string } | undefined)?.PGMAILCRYP_MAILBOX_QUOTA_MB),
});
