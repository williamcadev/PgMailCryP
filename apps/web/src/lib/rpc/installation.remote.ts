// SPDX-License-Identifier: Apache-2.0
import { command, getRequestEvent } from '$app/server';
import { z } from 'zod';
import { setMemberSend } from '$lib/server/installation';

/** The installation administrator decides whether members may write outside this server. */
export const setMemberSendRemote = command(z.enum(['internal', 'external']), async (memberSend) => {
  const { locals, platform } = getRequestEvent();
  return setMemberSend(locals.db, locals.user?.id, platform?.env, memberSend);
});
