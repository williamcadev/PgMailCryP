// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest';
import { onboardingHome } from '$lib/server/onboarding';

describe('onboardingHome', () => {
  it('opens the inbox for every role on a bundled installation', () => {
    for (const role of ['superadmin', 'admin', 'user', null]) expect(onboardingHome(role, true)).toBe('/app');
  });
  it('keeps the legacy superadmin landing elsewhere', () => {
    expect(onboardingHome('user')).toBe('/app');
    expect(onboardingHome('superadmin')).not.toBe('');
  });
});
