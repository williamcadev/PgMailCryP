// SPDX-License-Identifier: Apache-2.0
import { command, getRequestEvent } from '$app/server';
import { z } from 'zod';
import { createInvitations, revokeInvitation, setInboundPlaintext, setMemberSend } from '$lib/server/installation';

/** The installation administrator decides whether members may write outside this server. */
export const setMemberSendRemote = command(z.enum(['internal', 'external']), async (memberSend) => {
  const { locals, platform } = getRequestEvent();
  return setMemberSend(locals.db, locals.user?.id, platform?.env, memberSend);
});

/** The installation administrator decides whether unencrypted Internet mail is refused at arrival. */
export const setInboundPlaintextRemote = command(z.enum(['reject', 'accept']), async (inboundPlaintext) => {
  const { locals, platform } = getRequestEvent();
  return setInboundPlaintext(locals.db, locals.user?.id, platform?.env, inboundPlaintext);
});

export const createInvitationsRemote = command(z.number().int().min(1).max(10), async (count) => {
  const { locals, platform } = getRequestEvent();
  return createInvitations(locals.db, locals.user?.id, platform?.env, count);
});

export const revokeInvitationRemote = command(z.string().min(1).max(64), async (id) => {
  const { locals, platform } = getRequestEvent();
  return revokeInvitation(locals.db, locals.user?.id, platform?.env, id);
});
