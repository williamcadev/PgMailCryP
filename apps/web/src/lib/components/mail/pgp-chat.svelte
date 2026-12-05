<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  // OpenPGP mail as conversations: received and sent messages grouped by
  // correspondent, shown as bubbles, with a reply bar at the bottom. Everything
  // here is decrypted in this tab; replies go through the same encrypted send
  // as the composer (signed, encrypted to compared keys, no plaintext path).
  import { tick } from 'svelte';
  import type * as openpgp from 'openpgp';
  import { page } from '$app/state';
  import { Button } from '$lib/components/ui/button/index.js';
  import ArrowLeftIcon from '@lucide/svelte/icons/arrow-left';
  import SendHorizontalIcon from '@lucide/svelte/icons/send-horizontal';
  import PaperclipIcon from '@lucide/svelte/icons/paperclip';
  import PlusIcon from '@lucide/svelte/icons/plus';
  import XIcon from '@lucide/svelte/icons/x';
  import FileIcon from '@lucide/svelte/icons/file';
  import { mailboxPgpPublicKey, pgpSendScope, pgpSent, retryPgpSend } from '$lib/rpc/pgp.remote';
  import { base64Bytes, bytesBase64, type PgpAttachment } from '$lib/client/pgp-compose';
  import { loadPgpContacts } from '$lib/client/pgp-local';
  import { sendEncrypted } from '$lib/client/pgp-session.svelte';
  import { deliveryLabel, type DeliveryState } from '$lib/shared/delivery-label';
  import { MAX_PGP_ATTACHMENT_BYTES } from '@doota/mail-core/pgp-wire';
  import { contactHref, missingContact } from '$lib/client/pgp-missing-contact';
  import type { readPgpMime } from '$lib/client/pgp-inbox';
  import { conversationsOf, splitQuoted, replySubject, firstLineSubject, subjectAdds, matchesSearch, type ChatSource } from './pgp-chat';

  type Read = Awaited<ReturnType<typeof readPgpMime>>;
  type Recipient = DeliveryState & { address: string };
  let {
    mailboxId, address, displayName = null, key, inbox, sent, opened, onRefresh, selected = $bindable(null),
    terms = [], more = false, onMore = () => {}, onRead = () => {},
  }: {
    mailboxId: string; address: string; displayName?: string | null;
    key: openpgp.PrivateKey | null | undefined;
    inbox: { id: string; receivedAt: Date | string | number; readAt?: Date | string | number | null }[];
    sent: { id: string; createdAt: Date | string | number; recipients: Recipient[] }[];
    opened: Record<string, Read>;
    onRefresh: () => Promise<void>;
    selected?: string | null;
    terms?: string[]; more?: boolean; onMore?: () => void; onRead?: (ids: string[]) => void;
  } = $props();

  const userId = $derived(page.data.user?.id as string);
  const published = $derived(mailboxPgpPublicKey(mailboxId));
  const scope = $derived(pgpSendScope(mailboxId));

  const sources = $derived<ChatSource<Read, Recipient>[]>([
    ...inbox.map((item) => ({ id: item.id, from: 'inbox' as const, at: new Date(item.receivedAt).getTime(), read: opened[`inbox:${item.id}`], unread: !item.readAt })),
    ...sent.map((item) => ({ id: item.id, from: 'sent' as const, at: new Date(item.createdAt).getTime(), read: opened[`sent:${item.id}`], recipients: item.recipients })),
  ]);
  const all = $derived(conversationsOf(sources, address));
  // Search over this tab's decrypted text: a conversation matches by name or any message.
  const conversations = $derived(terms.length ? all.filter((c) => matchesSearch({ email: { subject: c.title, to: c.participants.map((a) => ({ address: a })) } }, terms) || c.messages.some((m) => matchesSearch(m.read, terms))) : all);
  // A new conversation: recipients typed (or picked from compared contacts),
  // then the same reply bar. It becomes a normal conversation once sent.
  const NEW = '__new__';
  let recipientsText = $state('');
  const parseRecipients = (value: string) => [...new Set(value.split(/[,;\s]+/).map((part) => part.trim().toLowerCase()).filter((part) => part.includes('@')))].sort();
  const contacts = $derived(typeof localStorage === 'undefined' || !userId ? [] : loadPgpContacts(localStorage, userId).map((c) => c.address.toLowerCase()).filter((a) => a !== address.toLowerCase()));
  const waiting = $derived(sources.filter((item) => !item.read).length);

  const current = $derived(selected === NEW
    ? { key: NEW, title: 'Nouveau message', participants: parseRecipients(recipientsText), messages: [] as typeof conversations[number]['messages'], failed: false }
    : all.find((c) => c.key === selected));
  // Opening a conversation marks its received messages read.
  $effect(() => {
    const ids = current?.messages.filter((m) => m.from === 'inbox' && m.unread).map((m) => m.id) ?? [];
    if (ids.length) onRead(ids);
  });

  const day = (at: number) => new Date(at).toLocaleDateString('fr-CA', { weekday: 'long', day: 'numeric', month: 'long' });
  const time = (at: number) => new Date(at).toLocaleTimeString('fr-CA', { hour: '2-digit', minute: '2-digit' });
  const short = (at: number) => {
    const date = new Date(at), now = new Date();
    return date.toDateString() === now.toDateString() ? time(at) : date.toLocaleDateString('fr-CA', { day: 'numeric', month: 'short' });
  };
  const initials = (name: string) => (name.replace(/@.*/, '').match(/[\p{L}\p{N}]/gu) ?? ['?']).slice(0, 2).join('').toUpperCase();

  // Reply bar
  let text = $state(''), attachments = $state<PgpAttachment[]>([]);
  let busy = $state(false), error = $state('');
  let input = $state<HTMLTextAreaElement | null>(null), scroller = $state<HTMLDivElement | null>(null), files = $state<HTMLInputElement | null>(null);
  const fail = (cause: unknown) => { const body = (cause as { body?: { message?: unknown } } | null)?.body; error = cause instanceof Error ? cause.message : typeof body?.message === 'string' ? body.message : 'Envoi impossible.'; };

  function open(keyName: string) { selected = keyName; text = ''; attachments = []; error = ''; }
  function startNew() { open(NEW); recipientsText = ''; void tick().then(() => document.getElementById('chat-recipients')?.focus()); }
  // Newest message in view whenever a conversation opens or grows.
  $effect(() => {
    void current?.messages.length; void selected;
    void tick().then(() => { if (scroller) scroller.scrollTop = scroller.scrollHeight; });
  });
  function grow() {
    if (!input) return;
    input.style.height = 'auto';
    input.style.height = `${Math.min(input.scrollHeight, 160)}px`;
  }
  function keydown(event: KeyboardEvent) {
    // Enter sends on a keyboard; on touch screens it is a new line (send button).
    if (event.key === 'Enter' && !event.shiftKey && !event.isComposing && matchMedia('(pointer: fine)').matches) { event.preventDefault(); void send(); }
  }
  async function addFiles(event: Event) {
    const element = event.currentTarget as HTMLInputElement;
    error = '';
    try {
      const added: PgpAttachment[] = [];
      for (const file of element.files ?? []) added.push({ name: file.name, contentType: file.type || 'application/octet-stream', base64: bytesBase64(new Uint8Array(await file.arrayBuffer())) });
      const next = [...attachments, ...added];
      if (next.length > 20 || next.reduce((sum, item) => sum + base64Bytes(item.base64).byteLength, 0) > MAX_PGP_ATTACHMENT_BYTES) throw new Error('Maximum : 20 pièces et 4 Mio au total.');
      attachments = next;
    } catch (cause) { fail(cause); } finally { element.value = ''; }
  }

  async function send() {
    const conversation = current;
    if (!conversation || !key || !published.current || busy || (!text.trim() && !attachments.length)) return;
    if (!conversation.participants.length) { error = 'Indique au moins une adresse.'; return; }
    busy = true; error = '';
    const last = [...conversation.messages].reverse().find((m) => m.read);
    const email = last?.read?.email;
    const references = [email?.references, email?.messageId].filter(Boolean).join(' ');
    try {
      await sendEncrypted({
        userId, mailboxId, key, publishedFingerprint: published.current.fingerprint, contacts: loadPgpContacts(localStorage, userId),
        value: {
          from: address, ...(displayName ? { fromName: displayName } : {}),
          to: conversation.participants, cc: [], bcc: [],
          subject: email ? replySubject(email.subject) : firstLineSubject(text), text: text.trim(), attachments: $state.snapshot(attachments),
          ...(email?.messageId ? { inReplyTo: email.messageId } : {}), ...(references ? { references } : {}),
        },
        id: crypto.randomUUID(), revision: 0, pending: null, scope: scope.current,
      });
      text = ''; attachments = []; void tick().then(grow);
      if (conversation.key === NEW) selected = conversation.participants.join(',');
      await pgpSent(mailboxId).refresh();
      await onRefresh();
    } catch (cause) { fail(cause); } finally { busy = false; input?.focus(); }
  }
  async function retry(id: string) {
    busy = true; error = '';
    try { await retryPgpSend({ mailboxId, id, confirmPossibleDuplicate: false }); await pgpSent(mailboxId).refresh(); }
    catch (cause) { fail(cause); } finally { busy = false; }
  }
  function download(filename: string, content: string | ArrayBuffer | Uint8Array) {
    const bytes = typeof content === 'string' ? new TextEncoder().encode(content) : new Uint8Array(content);
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
    const link = document.createElement('a'); link.href = url; link.download = filename; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
</script>

<div class="@container flex h-full min-h-0 overflow-hidden" data-pgp-chat>
  <!-- Conversation list -->
  <div class="@3xl:w-[340px] @3xl:shrink-0 flex min-h-0 w-full flex-col border-r {selected ? '@3xl:flex hidden' : 'flex'}">
    <div class="min-h-0 flex-1 overflow-y-auto">
      {#each conversations as conversation (conversation.key)}
        {@const last = conversation.messages[conversation.messages.length - 1]}
        <button type="button" class="hover:bg-muted/60 flex w-full items-center gap-3 px-3 py-2.5 text-left {selected === conversation.key ? 'bg-muted' : ''}" onclick={() => open(conversation.key)}>
          <span class="bg-brand/15 text-brand grid size-11 shrink-0 place-items-center rounded-full text-sm font-semibold">{initials(conversation.title)}</span>
          <span class="min-w-0 flex-1">
            <span class="flex items-baseline gap-2"><span class="min-w-0 flex-1 truncate text-[15px] {conversation.unread ? 'font-bold' : 'font-medium'}">{conversation.title}</span><span class="text-muted-foreground shrink-0 text-[11px]">{short(last.at)}</span></span>
            <span class="text-muted-foreground block truncate text-[13px]">{last.from === 'sent' ? 'Toi : ' : ''}{last.read ? splitQuoted(last.read.email.text ?? '').body.replace(/\s+/g, ' ') || (last.read.email.attachments.length ? '📎 Pièce jointe' : last.read.email.subject || '…') : 'Déchiffrement…'}</span>
          </span>
          {#if conversation.unread}<span class="bg-brand text-brand-foreground grid min-w-5 shrink-0 place-items-center rounded-full px-1.5 text-[11px] font-semibold tabular-nums" title="Non lus">{conversation.unread}</span>{/if}
          {#if conversation.failed}<span class="bg-destructive size-2 shrink-0 rounded-full" title="Échec de livraison"></span>{/if}
        </button>
      {:else}
        <p class="text-muted-foreground p-6 text-center text-sm">{!key ? 'Déverrouille ta clé pour voir tes conversations.' : waiting ? 'Déchiffrement…' : terms.length ? 'Aucune conversation ne correspond.' : 'Aucune conversation. Écris ton premier message.'}</p>
      {/each}
      {#if key && more}<div class="p-3 text-center"><Button variant="outline" size="sm" onclick={onMore}>Charger les messages plus anciens</Button></div>{/if}
      {#if key && waiting && conversations.length}<p class="text-muted-foreground p-3 text-center text-xs">Déchiffrement de {waiting} message{waiting > 1 ? 's' : ''}…</p>{/if}
    </div>
    {#if key}
      <div class="border-t p-3 pb-[max(0.75rem,env(safe-area-inset-bottom))]">
        <Button class="w-full" onclick={startNew}><PlusIcon class="size-4" /> Nouvelle conversation</Button>
      </div>
    {/if}
  </div>

  <!-- Open conversation -->
  <div class="min-h-0 min-w-0 flex-1 flex-col {selected ? 'flex' : '@3xl:flex hidden'}">
    {#if current}
      <div class="flex h-14 shrink-0 items-center gap-2 border-b px-2">
        <button type="button" class="@3xl:hidden grid size-10 place-items-center rounded-full" title="Retour" aria-label="Retour" onclick={() => (selected = null)}><ArrowLeftIcon class="size-5" /></button>
        <span class="bg-brand/15 text-brand grid size-9 shrink-0 place-items-center rounded-full text-xs font-semibold">{current.key === NEW ? (current.participants.length ? initials(current.participants[0]) : '+') : initials(current.title)}</span>
        {#if current.key === NEW}
          <label class="flex min-w-0 flex-1 items-center gap-2 text-sm">
            <span class="text-muted-foreground">À</span>
            <input id="chat-recipients" bind:value={recipientsText} list="chat-contacts" inputmode="email" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="adresse@domaine" class="min-w-0 flex-1 bg-transparent py-2 text-[16px] outline-none" />
            <datalist id="chat-contacts">{#each contacts as contact (contact)}<option value={contact}></option>{/each}</datalist>
          </label>
        {:else}
          <div class="min-w-0 flex-1 leading-tight">
            <p class="truncate text-[15px] font-semibold">{current.title}</p>
            {#if current.title !== current.participants.join(', ')}<p class="text-muted-foreground truncate font-mono text-[11px]">{current.participants.join(', ')}</p>{/if}
          </div>
        {/if}
      </div>

      <div bind:this={scroller} class="bg-muted/30 min-h-0 flex-1 overflow-y-auto px-3 py-4">
        <div class="mx-auto flex max-w-3xl flex-col gap-1.5">
          {#if current.key === NEW}
            <div class="text-muted-foreground mx-auto mt-6 max-w-sm text-center text-[13px]">
              <p>Le message est chiffré et signé sur cet appareil.</p>
              <p class="mt-1">Chaque destinataire doit être un contact dont tu as comparé l’empreinte.</p>
              {#if contacts.length}
                <div class="mt-4 flex flex-wrap justify-center gap-1.5">
                  {#each contacts.slice(0, 8) as contact (contact)}
                    <button type="button" class="bg-background hover:bg-muted rounded-full border px-3 py-1 font-mono text-[12px]" onclick={() => { recipientsText = parseRecipients(`${recipientsText} ${contact}`).join(', '); input?.focus(); }}>{contact}</button>
                  {/each}
                </div>
              {/if}
            </div>
          {/if}
          {#each current.messages as message, index (message.from + message.id)}
            {@const previous = current.messages[index - 1]}
            {@const mine = message.from === 'sent'}
            {#if !previous || new Date(previous.at).toDateString() !== new Date(message.at).toDateString()}
              <p class="text-muted-foreground my-2 text-center text-[11px] first-letter:uppercase">{day(message.at)}</p>
            {/if}
            <div class="flex {mine ? 'justify-end' : 'justify-start'}">
              <div class="max-w-[85%] @3xl:max-w-[70%] rounded-2xl px-3 py-2 text-[15px] leading-snug shadow-sm {mine ? 'bg-brand rounded-br-md text-white' : 'bg-background rounded-bl-md border'}">
                {#if !message.read}
                  <p class="italic opacity-70">{key ? 'Déchiffrement…' : 'Message chiffré'}</p>
                {:else}
                  {@const parts = splitQuoted(message.read.email.text || message.read.email.html || '')}
                  {#if message.showSubject && subjectAdds(message.read.email.subject, parts.body)}<p class="mb-1 text-[12px] font-semibold opacity-80">{message.read.email.subject}</p>{/if}
                  {#if !mine && current.participants.length > 1}<p class="text-brand mb-0.5 text-[12px] font-semibold">{message.read.email.from?.name || message.read.email.from?.address}</p>{/if}
                  {#if parts.body}<p class="whitespace-pre-wrap break-words">{parts.body}</p>{/if}
                  {#if parts.quoted}
                    <details class="mt-1 text-[13px]">
                      <summary class="cursor-pointer list-none opacity-70 select-none" title="Texte cité">•••</summary>
                      <p class="mt-1 border-l-2 pl-2 whitespace-pre-wrap break-words opacity-80 {mine ? 'border-white/50' : ''}">{parts.quoted}</p>
                    </details>
                  {/if}
                  {#each message.read.email.attachments as part, i (i)}
                    <button type="button" class="mt-1.5 flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-[13px] {mine ? 'bg-white/15 hover:bg-white/25' : 'bg-muted hover:bg-muted/70'}" onclick={() => download(part.filename || `piece-${i + 1}`, part.content)}>
                      <FileIcon class="size-4 shrink-0" /><span class="truncate">{part.filename || `Pièce ${i + 1}`}</span>
                    </button>
                  {/each}
                  {#if message.read.signatureStatus === 'invalid'}<p class="mt-1 text-[12px] font-semibold text-red-600 {mine ? 'text-white' : ''}">Signature INVALIDE : ne fais pas confiance à ce contenu.</p>{/if}
                {/if}
                <p class="mt-0.5 text-right text-[10px] {mine ? 'text-white/75' : 'text-muted-foreground'}">
                  {time(message.at)}{#if !mine && message.read && message.read.signatureStatus === 'verified'}{' · signé ✓'}{/if}{#if !mine && message.read && !message.read.encryptedLayers}{' · non chiffré'}{/if}
                </p>
              </div>
            </div>
            {#if mine && message.recipients}
              {@const failed = message.recipients.filter((r) => r.status === 'failed' || r.status === 'uncertain')}
              {#if failed.length}
                <div class="flex justify-end">
                  <p class="text-destructive text-[11px]">{failed.map((r) => `${r.address} : ${deliveryLabel(r)}`).join(' · ')} · <button type="button" class="underline" disabled={busy} onclick={() => retry(message.id)}>Réessayer</button></p>
                </div>
              {:else if index === current.messages.length - 1}
                <p class="text-muted-foreground text-right text-[11px]">{message.recipients.map((r) => deliveryLabel(r)).filter((v, i, all) => all.indexOf(v) === i).join(' · ')}</p>
              {/if}
            {/if}
          {/each}
        </div>
      </div>

      <div class="bg-background shrink-0 border-t px-2 pt-2 pb-[max(0.5rem,env(safe-area-inset-bottom))]">
        {#if error}<p role="alert" class="text-destructive px-2 pb-2 text-xs">{error}{#if missingContact(error)} <a class="font-medium underline" href={contactHref(mailboxId, missingContact(error)!)}>Comparer son empreinte dans Contacts</a>{/if}</p>{/if}
        {#if !key}
          <p class="text-muted-foreground px-2 pb-1 text-sm">Déverrouille ta clé pour répondre.</p>
        {:else}
          {#if attachments.length}
            <div class="flex flex-wrap gap-1.5 px-1 pb-2">
              {#each attachments as part, i (i)}
                <span class="bg-muted flex max-w-56 items-center gap-1 rounded-full py-1 pr-1 pl-2.5 text-xs"><span class="truncate">{part.name}</span><button type="button" class="hover:bg-background grid size-5 place-items-center rounded-full" aria-label="Retirer {part.name}" onclick={() => (attachments = attachments.filter((_, index) => index !== i))}><XIcon class="size-3" /></button></span>
              {/each}
            </div>
          {/if}
          {#if scope.current?.internalOnly}<p class="text-muted-foreground px-2 pb-1 text-[11px]">Envoi limité aux adresses @{scope.current.domain}.</p>{/if}
          <form class="flex items-end gap-1.5" onsubmit={(event) => { event.preventDefault(); void send(); }}>
            <input bind:this={files} type="file" multiple class="hidden" onchange={addFiles} />
            <button type="button" class="text-muted-foreground hover:text-foreground grid size-10 shrink-0 place-items-center rounded-full" title="Joindre un fichier" aria-label="Joindre un fichier" disabled={busy} onclick={() => files?.click()}><PaperclipIcon class="size-5" /></button>
            <textarea bind:this={input} bind:value={text} rows="1" oninput={grow} onkeydown={keydown} disabled={busy} placeholder="Message chiffré" aria-label="Message" class="bg-muted max-h-40 min-h-10 min-w-0 flex-1 resize-none rounded-3xl px-4 py-2.5 text-[16px] leading-5 outline-none focus-visible:ring-2 focus-visible:ring-brand/40"></textarea>
            <button type="submit" class="bg-brand grid size-10 shrink-0 place-items-center rounded-full text-white disabled:opacity-40" title="Chiffrer et envoyer" aria-label="Chiffrer et envoyer" disabled={busy || (!text.trim() && !attachments.length)}><SendHorizontalIcon class="size-5" /></button>
          </form>
        {/if}
      </div>
    {:else}
      <div class="text-muted-foreground grid h-full place-items-center p-8 text-center text-sm">
        <p>Choisis une conversation.<br />Les messages sont déchiffrés uniquement dans cet onglet.</p>
      </div>
    {/if}
  </div>
</div>
