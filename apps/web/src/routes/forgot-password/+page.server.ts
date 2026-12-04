// SPDX-License-Identifier: Apache-2.0
import { redirect } from "@sveltejs/kit";
import { onboardingHome } from "$lib/server/onboarding.js";
import { bundledInstallation } from "$lib/server/installation.js";

// Unauthenticated recovery page. Signed-in users reset via the in-app dialog
// (emailed code + current password), not this forgot-then-email-link flow.
export const load = async ({ locals, platform }) => {
  if (locals.user) {
    redirect(302, locals.onboarding ? "/onboarding" : onboardingHome(locals.user.role, !!bundledInstallation(platform?.env)));
  }
  return {};
};
