// SPDX-License-Identifier: Apache-2.0
import { redirect } from "@sveltejs/kit";
import { onboardingHome } from "$lib/server/onboarding.js";
import { MAX_DEVICE_SESSIONS } from "$lib/auth-limits.js";
import { bundledInstallation, registrationOpen, torAccess } from "$lib/server/installation";

export const load = async ({ locals, url, request, platform }) => {
  const env = platform?.env;
  const installation = bundledInstallation(env);
  // Bundled accounts sign in with their server-drawn identifier, not an email.
  const account = installation ? { domain: installation.domain, registration: registrationOpen(env), tor: torAccess(env) } : null;
  // Signed-in users have no business on an unauthenticated page. (Incomplete
  // onboarding is already bounced to /onboarding by hooks; this covers the
  // fully-onboarded case, which hooks lets through.) Exception: ?add, the
  // multiSession "Add account" flow signs a second account in from a live
  // session, so the form must render.
  if (locals.user && !url.searchParams.has("add")) {
    redirect(302, locals.onboarding ? "/onboarding" : onboardingHome(locals.user.role, !!installation));
  }
  // At the device-session cap, another sign-in would not be tracked by
  // multiSession (a silent, data-loss-shaped failure). Block the form and say why.
  if (locals.user) {
    const sessions = await locals.auth.api.listDeviceSessions({ headers: request.headers });
    if (sessions.length >= MAX_DEVICE_SESSIONS) {
      return { notice: null, addLimit: true as const, account };
    }
  }
  return { notice: url.searchParams.get("notice"), addLimit: false as const, account };
};
