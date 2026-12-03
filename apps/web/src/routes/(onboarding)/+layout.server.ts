// SPDX-License-Identifier: Apache-2.0
import { redirect } from "@sveltejs/kit";
import { onboardingHome } from "$lib/server/onboarding.js";
import { bundledInstallation, torAccess } from '$lib/server/installation';

export const load = async ({ locals, platform }) => {
  const user = locals.user;
  if (!user) redirect(302, "/login");
  // hooks set locals.onboarding only while steps remain. Absent means finished,
  // so there's nothing to do here; send them to their home surface.
  if (!locals.onboarding) redirect(302, onboardingHome(user.role, !!bundledInstallation(platform?.env)));
  return {
    user: { name: user.name, email: user.email, role: user.role ?? "member" },
    onboarding: locals.onboarding,
    bundledInstallation: !!bundledInstallation(platform?.env),
    torAccess: torAccess(platform?.env),
  };
};
