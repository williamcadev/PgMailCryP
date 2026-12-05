// SPDX-License-Identifier: Apache-2.0
// Conversation grouping for the OpenPGP chat view. Pure functions over
// messages already decrypted in this tab.

type Address = { address?: string | null; name?: string | null };
export type ChatRead = {
  email: { from?: Address | null; to?: Address[] | null; cc?: Address[] | null; subject?: string | null; text?: string | null; html?: string | null; messageId?: string | null; references?: string | null };
};
type Delivery = { address: string; status: string };
export type ChatSource<R extends ChatRead = ChatRead, D extends Delivery = Delivery> = {
  id: string; from: 'inbox' | 'sent'; at: number; read?: R; unread?: boolean;
  recipients?: D[];
};
export type ChatMessage<R extends ChatRead = ChatRead, D extends Delivery = Delivery> = ChatSource<R, D> & { showSubject: boolean };
export type Conversation<R extends ChatRead = ChatRead, D extends Delivery = Delivery> = {
  key: string; title: string; participants: string[]; messages: ChatMessage<R, D>[]; failed: boolean; unread: number;
};

const clean = (value?: string | null) => (value ?? '').trim().toLowerCase();
/** Subject without reply/forward prefixes, to tell a new topic from a reply. */
export const baseSubject = (subject?: string | null) => (subject ?? '').replace(/^\s*((re|fwd?|tr|réf?)\s*:\s*)+/i, '').trim();
export const replySubject = (subject?: string | null) => {
  const base = baseSubject(subject);
  return base ? `Re: ${base}` : 'Message';
};

/**
 * Everyone in the message but this mailbox: a conversation is the same set of
 * people, whoever wrote last. A message to oneself is its own conversation.
 */
export function participantsOf(read: ChatRead, self: string): string[] {
  const me = clean(self);
  const all = [read.email.from, ...(read.email.to ?? []), ...(read.email.cc ?? [])].map((item) => clean(item?.address)).filter(Boolean);
  const others = [...new Set(all.filter((address) => address !== me))].sort();
  return others.length ? others : [me];
}

export function conversationsOf<R extends ChatRead, D extends Delivery>(sources: ChatSource<R, D>[], self: string): Conversation<R, D>[] {
  const names = new Map<string, string>();
  const groups = new Map<string, ChatSource<R, D>[]>();
  for (const source of [...sources].sort((a, b) => a.at - b.at)) {
    if (!source.read) continue;
    const email = source.read.email;
    for (const item of [email.from, ...(email.to ?? []), ...(email.cc ?? [])]) {
      const address = clean(item?.address);
      if (address && item?.name?.trim()) names.set(address, item.name.trim());
    }
    const key = participantsOf(source.read, self).join(',');
    groups.set(key, [...(groups.get(key) ?? []), source]);
  }
  const conversations: Conversation<R, D>[] = [];
  for (const [key, items] of groups) {
    const participants = key.split(',');
    let previous = '';
    const messages = items.map((item) => {
      const subject = baseSubject(item.read?.email.subject);
      const showSubject = !!subject && subject.toLowerCase() !== previous.toLowerCase();
      if (subject) previous = subject;
      return { ...item, showSubject };
    });
    conversations.push({
      key, participants, messages,
      title: participants.map((address) => names.get(address) ?? address).join(', '),
      failed: items.some((item) => item.recipients?.some((r) => r.status === 'failed' || r.status === 'uncertain')),
      unread: items.filter((item) => item.unread).length,
    });
  }
  return conversations.sort((a, b) => b.messages[b.messages.length - 1].at - a.messages[a.messages.length - 1].at);
}

const QUOTE_START = /^\s*(message précédent\s*:|-{2,}\s*original message\s*-*|le .{3,200} a écrit\s*:|on .{3,200} wrote\s*:)\s*$/i;
/**
 * The new text of a reply and the quoted history below it, which the chat
 * view folds. A message that is only a quote stays fully visible.
 */
export function splitQuoted(text: string): { body: string; quoted: string } {
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  let cut = lines.findIndex((line) => QUOTE_START.test(line));
  if (cut < 0) {
    // A trailing block of "> " lines (blank lines allowed inside).
    let start = lines.length;
    for (let i = lines.length - 1; i >= 0; i--) {
      if (/^\s*>/.test(lines[i])) start = i;
      else if (lines[i].trim() === '' && start === i + 1) continue;
      else break;
    }
    cut = start < lines.length ? start : -1;
  }
  if (cut < 0) return { body: text.trim(), quoted: '' };
  const body = lines.slice(0, cut).join('\n').trim();
  const quoted = lines.slice(cut).join('\n').trim();
  return body ? { body, quoted } : { body: text.trim(), quoted: '' };
}

/** Subject of a new conversation: its first line, as a chat has no subject field. */
export function firstLineSubject(text: string): string {
  const line = text.split('\n').map((part) => part.trim()).find(Boolean) ?? '';
  if (!line) return 'Message';
  return line.length > 60 ? `${line.slice(0, 59).trimEnd()}…` : line;
}

/** A subject worth showing above the text: not the generic one, not the text's own start. */
export function subjectAdds(subject: string | null | undefined, body: string): boolean {
  const base = baseSubject(subject).replace(/…$/, '').trim();
  if (!base || base === 'Message') return false;
  return !body.trim().toLowerCase().startsWith(base.toLowerCase());
}

/** Whether a decrypted message matches a search, on this device only. */
export function matchesSearch(read: ChatRead | undefined, terms: string[]): boolean {
  if (!terms.length) return true;
  if (!read) return false;
  const email = read.email;
  const haystack = [
    email.subject, email.text ?? email.html,
    ...[email.from, ...(email.to ?? []), ...(email.cc ?? [])].flatMap((item) => [item?.name, item?.address]),
  ].filter(Boolean).join(' ').normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
  return terms.every((term) => haystack.includes(term));
}

export const searchTerms = (query: string) => query.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase().split(/\s+/).filter(Boolean);
