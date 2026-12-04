// SPDX-License-Identifier: Apache-2.0
// "Confirm with your key" for sensitive account changes. A call that the
// server refuses with STEP_UP_REQUIRED opens the dialog (StepUpDialog, in the
// root layout); once the key has signed, the call runs once more.
import { needsStepUp } from '$lib/client/pgp-keyring';

let pending = $state<{ resolve: (confirmed: boolean) => void } | null>(null);

export const stepUpDialog = {
  get open() { return pending !== null; },
  settle(confirmed: boolean) { pending?.resolve(confirmed); pending = null; },
};

export function askStepUp(): Promise<boolean> {
  pending?.resolve(false);
  return new Promise((resolve) => { pending = { resolve }; });
}

/** For Better Auth client calls, which return { data, error }. */
export async function withStepUp<T extends { error?: unknown } | null | undefined>(run: () => Promise<T>): Promise<T> {
  const first = await run();
  if (first?.error && needsStepUp(first.error) && await askStepUp()) return run();
  return first;
}

/** For remote functions, which throw. */
export async function withStepUpThrowing<T>(run: () => Promise<T>): Promise<T> {
  try { return await run(); }
  catch (cause) {
    if (needsStepUp(cause) && await askStepUp()) return run();
    throw cause;
  }
}
