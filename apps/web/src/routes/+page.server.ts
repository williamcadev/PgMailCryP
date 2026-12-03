// SPDX-License-Identifier: Apache-2.0
import { redirect } from "@sveltejs/kit";
import { user as userTable } from "@doota/db/schema";
import { onboardingHome } from "$lib/server/onboarding.js";
import { bundledInstallation } from "$lib/server/installation";

export const load = async ({ locals, platform }) => {
  if (locals.user) {
    // superadmin starts in /admin; members in /app, or /pgmailcryp when bundled.
    redirect(302, onboardingHome(locals.user.role, !!bundledInstallation(platform?.env)));
  }
  // Fresh deployment with no accounts → bootstrap the super-admin.
  const count = await locals.db.$count(userTable);
  redirect(302, count === 0 ? "/setup" : "/login");
};
