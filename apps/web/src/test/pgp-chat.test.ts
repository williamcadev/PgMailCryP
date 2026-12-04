// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest';
import { baseSubject, conversationsOf, firstLineSubject, participantsOf, replySubject, splitQuoted, subjectAdds } from '$lib/components/mail/pgp-chat';

const ME = 'me@example.test';
const read = (from: string, to: string[], subject = 'Sujet', text = 'Salut', extra: { cc?: string[]; name?: string } = {}) => ({
  email: { from: { address: from, name: extra.name ?? null }, to: to.map((address) => ({ address })), cc: (extra.cc ?? []).map((address) => ({ address })), subject, text },
});

describe('chat view grouping', () => {
  it('groups received and sent mail by the other people, whoever wrote', () => {
    const conversations = conversationsOf([
      { id: '1', from: 'inbox', at: 1, read: read('Alice@Example.test', [ME], 'Projet', 'Bonjour', { name: 'Alice' }) },
      { id: '2', from: 'sent', at: 2, read: read(ME, ['alice@example.test'], 'Re: Projet', 'Salut Alice'), recipients: [{ address: 'alice@example.test', status: 'delivered' }] },
      { id: '3', from: 'inbox', at: 3, read: read('bob@example.test', [ME], 'Autre') },
      { id: '4', from: 'inbox', at: 4, read: undefined },
    ], ME);
    expect(conversations.map((c) => c.key)).toEqual(['bob@example.test', 'alice@example.test']);
    const alice = conversations[1];
    expect(alice.title).toBe('Alice');
    expect(alice.messages.map((m) => [m.id, m.showSubject])).toEqual([['1', true], ['2', false]]);
    expect(alice.failed).toBe(false);
  });

  it('keeps group conversations apart and marks failed deliveries', () => {
    const [group] = conversationsOf([
      { id: '1', from: 'sent', at: 1, read: read(ME, ['b@x.test', 'a@x.test'], 'Réunion', 'Demain ?', { cc: [ME] }), recipients: [{ address: 'a@x.test', status: 'failed' }] },
    ], ME);
    expect(group.participants).toEqual(['a@x.test', 'b@x.test']);
    expect(group.failed).toBe(true);
    expect(participantsOf(read(ME, [ME]), ME)).toEqual([ME]);
  });

  it('builds reply subjects without stacking prefixes', () => {
    expect(baseSubject('Re: RE: Fwd: Projet')).toBe('Projet');
    expect(replySubject('Re: Projet')).toBe('Re: Projet');
    expect(replySubject('')).toBe('Message');
  });

  it('folds the quoted history of a reply but never a whole message', () => {
    expect(splitQuoted('Oui, demain.\n\nMessage précédent :\nOn se voit ?')).toEqual({ body: 'Oui, demain.', quoted: 'Message précédent :\nOn se voit ?' });
    expect(splitQuoted('Parfait\n\n> ligne 1\n>\n> ligne 2\n')).toEqual({ body: 'Parfait', quoted: '> ligne 1\n>\n> ligne 2' });
    expect(splitQuoted('Le 3 déc. 2026, Alice a écrit :\n> rien')).toEqual({ body: 'Le 3 déc. 2026, Alice a écrit :\n> rien', quoted: '' });
    expect(splitQuoted('Pas de citation')).toEqual({ body: 'Pas de citation', quoted: '' });
  });
});

describe('chat subjects', () => {
  it('takes a new conversation subject from its first line', () => {
    expect(firstLineSubject('\n  Salut Bob\nSuite')).toBe('Salut Bob');
    expect(firstLineSubject('   ')).toBe('Message');
    expect(firstLineSubject('x'.repeat(80))).toHaveLength(60);
  });
  it('hides a subject that only repeats the text or is generic', () => {
    expect(subjectAdds('Re: Salut Bob', 'Salut Bob, ça va ?')).toBe(false);
    expect(subjectAdds('Message', 'Bonjour')).toBe(false);
    expect(subjectAdds('Souper vendredi', 'Vers 19 h ?')).toBe(true);
  });
});
