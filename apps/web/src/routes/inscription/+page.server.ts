// SPDX-License-Identifier: Apache-2.0
import { error, redirect } from '@sveltejs/kit';
import { user as userTable } from '@doota/db/schema';
import { bundledInstallation, registrationOpen, torAccess } from '$lib/server/installation';

/** Self-registration exists only on a configured bundled installation whose
 * installer opened it. The page reveals nothing else about the server. */
export const load = async ({ locals, platform, setHeaders }) => {
  setHeaders({ 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' });
  if (locals.user) redirect(302, '/');
  const installation = bundledInstallation(platform?.env);
  if (!installation || !registrationOpen(platform?.env)) error(404, 'Not found');
  if (!(await locals.db.$count(userTable))) redirect(302, '/setup');
  return { domain: installation.domain, torAccess: torAccess(platform?.env) };
};
