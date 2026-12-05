<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  // An OpenPGP personal mailbox shown like any other: Inbox, Drafts and Sent
  // lists with a reading pane. The server only returns ids, dates and delivery
  // states; subjects, senders and bodies are decrypted here, in this tab.
  import * as openpgp from 'openpgp';
  import { page } from '$app/state';
  import { goto } from '$app/navigation';
  import { Button } from '$lib/components/ui/button/index.js';
  import LockIcon from '@lucide/svelte/icons/lock';
  import RefreshCwIcon from '@lucide/svelte/icons/refresh-cw';
  import ArrowLeftIcon from '@lucide/svelte/icons/arrow-left';
  import MessagesSquareIcon from '@lucide/svelte/icons/messages-square';
  import ListIcon from '@lucide/svelte/icons/list';
  import SearchIcon from '@lucide/svelte/icons/search';
  import XIcon from '@lucide/svelte/icons/x';
  import PgpChat from './pgp-chat.svelte';
  import { pgpInbox, pgpDrafts, pgpSent, pgpUnread, pgpMailboxUsage, deletePgpDraft, deletePgpMessages, deletePgpSent, markPgpRead, movePgpMessages, retryPgpSend, mailboxPgpPublicKey } from '$lib/rpc/pgp.remote';
  import { matchesSearch, searchTerms } from './pgp-chat';
  import { PGP_TRASH_DAYS } from '@doota/mail-core/pgp-folders';
  import { bytesBase64, decryptPgpDraft, type PgpCompose } from '$lib/client/pgp-compose';
  import { decryptPgpMime, readPgpMime } from '$lib/client/pgp-inbox';
  import { deliveryLabel } from '$lib/shared/delivery-label';
  import { loadDeviceKey, loadPgpContacts, localPgpDrafts, removeLocalPgpDraft, type LocalPgpDraft } from '$lib/client/pgp-local';
  import { pgpKeys, sendEncrypted, type PgpPrefill } from '$lib/client/pgp-session.svelte';
  import { compose } from '$lib/client/compose.svelte.js';

  let { mailboxId, address, folder, displayName = null }: { mailboxId: string; address: string; folder: string; displayName?: string | null } = $props();
  const userId = $derived(page.data.user?.id as string);
  const key = $derived(pgpKeys.get(userId, mailboxId));
  const keyHref = $derived(`/pgmailcryp?mailbox=${encodeURIComponent(mailboxId)}`);
  // URL folder ids follow the sidebar; received mail lives in inbox, archive or trash.
  const RECEIVED = { inbox: 'inbox', archived: 'archive', archive: 'archive', trash: 'trash' } as const;
  const stored = $derived(RECEIVED[folder as keyof typeof RECEIVED] ?? null);
  const kind = $derived(folder === 'drafts' ? 'drafts' : folder === 'sent' ? 'sent' : stored === 'inbox' ? 'inbox' : stored ? 'received' : null);
  // Conversations (bubbles, reply bar) by default; the classic list stays one tap away.
  const VIEW_KEY = 'pgmailcryp:mail-view';
  let view = $state<'chat' | 'list'>(typeof localStorage !== 'undefined' && localStorage.getItem(VIEW_KEY) === 'list' ? 'list' : 'chat');
  const chat = $derived(view === 'chat' && (kind === 'inbox' || kind === 'sent'));
  const receivedList = $derived(kind === 'inbox' || kind === 'received');
  function toggleView() { view = view === 'chat' ? 'list' : 'chat'; localStorage.setItem(VIEW_KEY, view); }
  const title = $derived(chat ? 'Conversations' : ({ inbox: 'Réception', archive: 'Archives', trash: 'Corbeille' } as Record<string, string>)[stored ?? ''] ?? ({ drafts: 'Brouillons', sent: 'Envois' } as Record<string, string>)[kind ?? ''] ?? 'Dossier');

  // Pages grow by 50; a refresh keeps every page already shown.
  const PAGE = 50;
  let inboxLimit = $state(PAGE), sentLimit = $state(PAGE);
  $effect(() => { void mailboxId; void folder; inboxLimit = PAGE; selected = null; });
  const inbox = $derived(pgpInbox({ mailboxId, folder: chat ? 'inbox' : stored ?? 'inbox', limit: inboxLimit }));
  const drafts = $derived(pgpDrafts(mailboxId));
  const sent = $derived(pgpSent({ mailboxId, limit: sentLimit }));
  const unread = $derived(pgpUnread(mailboxId));
  const usage = $derived(pgpMailboxUsage(mailboxId));
  const mb = (bytes: number) => `${Math.round(bytes / 1024 / 1024)} Mo`;
  const nearlyFull = $derived(!!usage.current?.quota && usage.current.used / usage.current.quota >= 0.8);
  const moreInbox = $derived((inbox.current?.length ?? 0) >= inboxLimit);
  const moreSent = $derived((sent.current?.length ?? 0) >= sentLimit);

  // Search runs over what this tab has decrypted; the server never sees it.
  let search = $state('');
  const terms = $derived(searchTerms(search));

  type Read = Awaited<ReturnType<typeof readPgpMime>>;
  type Summary = { subject: string; who: string; preview: string };
  // Decrypted on this device only, forgotten with the component or on lock.
  let opened = $state<Record<string, Read>>({});
  let draftValues = $state<Record<string, PgpCompose>>({});
  let localDrafts = $state<LocalPgpDraft[]>([]);
  let selected = $state<string | null>(null);
  let chatSelected = $state<string | null>(null);
  let passphrase = $state(''), busy = $state(false), error = $state('');
  const fail = (cause: unknown) => { const body = (cause as { body?: { message?: unknown } } | null)?.body; error = cause instanceof Error ? cause.message : typeof body?.message === 'string' ? body.message : 'Opération impossible.'; };

  const options = () => key ? { contacts: [...loadPgpContacts(localStorage, userId), { address, fingerprint: key.getFingerprint().toUpperCase(), publicKeyArmored: key.toPublic().armor() }] } : {};
  async function fetchMessage(id: string, from: 'inbox' | 'sent'): Promise<Read> {
    const response = await fetch(from === 'inbox' ? `/api/pgp/${mailboxId}/${id}` : `/api/pgp/${mailboxId}/objects/sent/${id}`, { cache: 'no-store' });
    if (!response.ok) throw new Error(`Lecture impossible (${response.status}).`);
    const keys = pgpKeys.all(userId, mailboxId);
    return from === 'inbox' ? decryptPgpMime(await response.text(), keys, options()) : readPgpMime(new Uint8Array(await response.arrayBuffer()), keys, options());
  }
  async function fetchDraft(id: string): Promise<PgpCompose> {
    const local = localDrafts.find((item) => item.id === id && item.kind === 'draft');
    let ciphertext = local?.ciphertext;
    if (!ciphertext) { const response = await fetch(`/api/pgp/${mailboxId}/objects/draft/${id}`, { cache: 'no-store' }); if (!response.ok) throw new Error(`Lecture impossible (${response.status}).`); ciphertext = await response.text(); }
    return decryptPgpDraft(ciphertext, key!);
  }

  // Decrypt the visible list one item at a time once the key is open.
  $effect(() => {
    if (!key) { opened = {}; draftValues = {}; return; }
    const wanted: ['inbox' | 'sent', string][] = [
      ...(receivedList || chat ? (inbox.current ?? []).map((m) => ['inbox', m.id] as ['inbox', string]) : []),
      ...(kind === 'sent' || chat ? (sent.current ?? []).map((m) => ['sent', m.id] as ['sent', string]) : []),
    ];
    const draftIds = kind === 'drafts' ? [...new Set([...(drafts.current ?? []).map((d) => d.id), ...localDrafts.filter((d) => d.kind === 'draft').map((d) => d.id)])] : [];
    let cancelled = false;
    void (async () => {
      await Promise.resolve(); // reads below must not subscribe this effect
      // Newest first: the conversations a person sees first are readable first.
      for (const [from, id] of wanted.reverse()) { if (cancelled) return; if (opened[`${from}:${id}`]) continue; try { opened[`${from}:${id}`] = await fetchMessage(id, from); } catch { /* shown as unreadable */ } }
      for (const id of draftIds) { if (cancelled) return; if (draftValues[id]) continue; try { draftValues[id] = await fetchDraft(id); } catch { /* shown as unreadable */ } }
    })();
    return () => { cancelled = true; };
  });
  $effect(() => { void mailboxId; void kind; localPgpDrafts(userId, mailboxId).then((items) => { localDrafts = items; }).catch(() => {}); });

  const summary = (read: Read | undefined, outgoing = false): Summary => read
    ? { subject: read.email.subject || '(sans objet)', who: outgoing ? (read.email.to ?? []).map((t) => t.address).join(', ') : read.email.from?.name || read.email.from?.address || '(inconnu)', preview: (read.email.text ?? '').replace(/\s+/g, ' ').slice(0, 120) }
    : { subject: key ? 'Déchiffrement…' : 'Message chiffré', who: key ? '' : 'Déverrouille ta clé pour le lire', preview: '' };
  const when = (date: Date | string | number) => new Date(date).toLocaleString('fr-CA', { dateStyle: 'medium', timeStyle: 'short' });

  async function unlock() {
    const device = loadDeviceKey(localStorage, userId, mailboxId);
    if (!device) { void goto(keyHref); return; }
    busy = true; error = '';
    try { await pgpKeys.unlock(userId, mailboxId, device, passphrase); }
    catch { error = 'Phrase de passe incorrecte ou clé invalide.'; }
    finally { passphrase = ''; busy = false; }
  }
  async function refresh() {
    error = '';
    try { await Promise.all([inbox.refresh(), drafts.refresh(), sent.refresh(), unread.refresh()]); localDrafts = await localPgpDrafts(userId, mailboxId); } catch (cause) { fail(cause); }
  }

  function openCompose(pgp: PgpPrefill) { compose.start({ prefill: { mailboxId, pgp } }); }
  function reply(read: Read, forward = false) {
    const email = read.email;
    openCompose(forward
      ? { subject: `Fwd: ${email.subject ?? ''}`, text: `\n\nMessage transféré :\n${email.text ?? ''}`, attachments: email.attachments.map((part, i) => ({ name: part.filename ?? `piece-${i + 1}`, contentType: part.mimeType, base64: typeof part.content === 'string' ? bytesBase64(new TextEncoder().encode(part.content)) : bytesBase64(new Uint8Array(part.content)) })) }
      : { to: email.replyTo?.[0]?.address ?? email.from?.address ?? '', subject: /^re:/i.test(email.subject ?? '') ? email.subject! : `Re: ${email.subject ?? ''}`, text: `\n\nMessage précédent :\n${email.text ?? ''}`, inReplyTo: email.messageId ?? '', references: [email.references, email.messageId].filter(Boolean).join(' ') });
  }
  function resumeDraft(id: string, revision: number) {
    const value = draftValues[id];
    if (!value) return;
    openCompose({ to: value.to.join(', '), cc: value.cc.join(', '), bcc: value.bcc.join(', '), subject: value.subject, text: value.text, attachments: value.attachments, inReplyTo: value.inReplyTo, references: value.references, draftId: id, revision });
  }
  async function removeDraft(id: string, revision: number) {
    busy = true; error = '';
    try { if (revision > 0) await deletePgpDraft({ mailboxId, id, revision }); await removeLocalPgpDraft(userId, mailboxId, id); delete draftValues[id]; await refresh(); }
    catch (cause) { fail(cause); } finally { busy = false; }
  }
  /** An encrypted send interrupted before the server confirmed it: resend the
   * very same ciphertext and id, so the server can recognize a duplicate. */
  async function resendPending(id: string) {
    const item = localDrafts.find((d) => d.id === id && d.kind === 'pending');
    const published = await mailboxPgpPublicKey(mailboxId);
    if (!item || !key || !published) return;
    busy = true; error = '';
    try { await sendEncrypted({ userId, mailboxId, key, publishedFingerprint: published.fingerprint, contacts: [], value: { from: address, to: [], cc: [], bcc: [], subject: '', text: '', attachments: [] }, id, revision: item.revision, pending: item, scope: null }); await refresh(); }
    catch (cause) { fail(cause); } finally { busy = false; }
  }
  async function retry(id: string) {
    busy = true; error = '';
    try { await retryPgpSend({ mailboxId, id, confirmPossibleDuplicate: false }); await sent.refresh(); } catch (cause) { fail(cause); } finally { busy = false; }
  }
  function download(filename: string, bytes: Uint8Array) {
    const url = URL.createObjectURL(new Blob([new Uint8Array(bytes)], { type: 'application/octet-stream' }));
    const link = document.createElement('a'); link.href = url; link.download = filename; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const draftRows = $derived.by(() => {
    const rows = new Map<string, { id: string; revision: number; updatedAt: number; pending: boolean }>();
    for (const d of drafts.current ?? []) rows.set(d.id, { id: d.id, revision: d.revision, updatedAt: new Date(d.updatedAt).getTime(), pending: false });
    for (const d of localDrafts) { const known = rows.get(d.id); if (!known || d.updatedAt > known.updatedAt) rows.set(d.id, { id: d.id, revision: Math.max(d.revision, known?.revision ?? 0), updatedAt: d.updatedAt, pending: d.kind === 'pending' }); }
    return [...rows.values()].sort((a, b) => b.updatedAt - a.updatedAt);
  });
  /** Opening a message marks it read; the mark is the only thing the server learns. */
  async function markRead(ids: string[], read = true) {
    const rows = (inbox.current ?? []).filter((row) => ids.includes(row.id) && !!row.readAt !== read);
    if (!rows.length) return;
    try { await markPgpRead({ mailboxId, ids: rows.map((row) => row.id), read }); await Promise.all([inbox.refresh(), unread.refresh()]); } catch (cause) { fail(cause); }
  }
  function openItem(id: string) { selected = id; if (receivedList) void markRead([id]); }
  async function move(id: string, to: 'inbox' | 'archive' | 'trash') {
    busy = true; error = '';
    try { await movePgpMessages({ mailboxId, ids: [id], folder: to }); selected = null; await Promise.all([inbox.refresh(), unread.refresh()]); }
    catch (cause) { fail(cause); } finally { busy = false; }
  }
  async function destroy(ids: string[] | 'all') {
    const all = ids === 'all';
    if (!confirm(all ? 'Vider la corbeille ? Les messages seront supprimés définitivement du serveur.' : 'Supprimer définitivement ce message du serveur ?')) return;
    busy = true; error = '';
    try { await deletePgpMessages(all ? { mailboxId, emptyTrash: true } : { mailboxId, ids }); if (!all) for (const id of ids) delete opened[`inbox:${id}`]; selected = null; await Promise.all([inbox.refresh(), unread.refresh()]); }
    catch (cause) { fail(cause); } finally { busy = false; }
  }
  async function destroySent(id: string) {
    if (!confirm('Supprimer définitivement cette copie envoyée du serveur ? Les destinataires gardent leur exemplaire.')) return;
    busy = true; error = '';
    try { await deletePgpSent({ mailboxId, ids: [id] }); delete opened[`sent:${id}`]; selected = null; await sent.refresh(); }
    catch (cause) { fail(cause); } finally { busy = false; }
  }
  const listed = $derived.by(() => {
    const from = kind === 'sent' ? 'sent' : 'inbox';
    const rows = (kind === 'sent' ? sent.current : inbox.current) ?? [];
    return terms.length ? rows.filter((row) => matchesSearch(opened[`${from}:${row.id}`], terms)) : rows;
  });
  const searching = $derived(terms.length > 0 && listed.length === 0 && ((kind === 'sent' ? sent.current : inbox.current)?.some((row) => !opened[`${kind === 'sent' ? 'sent' : 'inbox'}:${row.id}`]) ?? false));
  const currentRow = $derived(receivedList && selected ? inbox.current?.find((row) => row.id === selected) : undefined);
  const current = $derived(selected ? opened[`${kind === 'sent' ? 'sent' : 'inbox'}:${selected}`] : undefined);
  const currentSent = $derived(kind === 'sent' && selected ? sent.current?.find((s) => s.id === selected) : undefined);
</script>

{#snippet header()}
  <div class="flex h-14 items-center gap-2 border-b px-4">
    <div class="min-w-0 flex-1">
      <h2 class="font-heading flex items-center gap-1.5 text-[15px] leading-tight font-semibold tracking-tight">{title}{#if !key}<LockIcon class="text-muted-foreground size-3.5" />{/if}</h2>
      <span class="text-muted-foreground mt-1 block truncate font-mono text-[11px] leading-none">{address} · OpenPGP</span>
    </div>
    {#if kind === 'inbox' || kind === 'sent'}
      <button type="button" title={chat ? 'Vue liste' : 'Vue conversations'} aria-label={chat ? 'Vue liste' : 'Vue conversations'} class="text-muted-foreground hover:text-foreground hover:bg-muted grid size-8 place-items-center rounded-lg" onclick={toggleView}>{#if chat}<ListIcon class="size-4" />{:else}<MessagesSquareIcon class="size-4" />{/if}</button>
    {/if}
    <button type="button" title="Actualiser" class="text-muted-foreground hover:text-foreground hover:bg-muted grid size-8 place-items-center rounded-lg" onclick={refresh}><RefreshCwIcon class="size-4" /></button>
  </div>
  {#if !key}
    <form class="grid grid-cols-[minmax(0,1fr)] gap-2 border-b p-3 text-sm" onsubmit={(event) => { event.preventDefault(); void unlock(); }}>
      <p>Boîte verrouillée. Déverrouille ta clé pour lire et écrire sur cet appareil.</p>
      <div class="flex gap-2"><input class="min-w-0 flex-1 rounded-md border bg-background p-2" type="password" placeholder="Phrase de passe" aria-label="Phrase de passe" bind:value={passphrase} autocomplete="off" /><Button type="submit" disabled={busy || !passphrase}>Déverrouiller</Button></div>
      <a class="text-xs underline" href={keyHref}>Clé de l’appareil</a>
    </form>
  {/if}
  {#if key}
    <div class="border-b px-3 py-2">
      <label class="bg-muted flex items-center gap-2 rounded-lg px-2.5">
        <SearchIcon class="text-muted-foreground size-4 shrink-0" />
        <input type="search" data-pgp-search bind:value={search} placeholder="Rechercher (sur cet appareil)" aria-label="Rechercher dans les messages déchiffrés" autocomplete="off" class="min-w-0 flex-1 bg-transparent py-1.5 text-[16px] outline-none sm:text-sm" />
        {#if search}<button type="button" class="text-muted-foreground hover:text-foreground grid size-6 place-items-center" aria-label="Effacer la recherche" onclick={() => (search = '')}><XIcon class="size-3.5" /></button>{/if}
      </label>
    </div>
  {/if}
  {#if nearlyFull && usage.current}
    <p role="status" class="border-b bg-amber-500/10 px-4 py-2 text-xs">Boîte presque pleine : {mb(usage.current.used)} sur {mb(usage.current.quota)}. Au-delà, les nouveaux messages attendent chez l’expéditeur. Vide la corbeille ou supprime des messages.</p>
  {/if}
  {#if stored === 'trash' && !chat}
    <div class="text-muted-foreground flex items-center gap-2 border-b px-4 py-2 text-xs">
      <span class="min-w-0 flex-1">Supprimés définitivement après {PGP_TRASH_DAYS} jours.</span>
      {#if inbox.current?.length}<button type="button" class="text-destructive underline" disabled={busy} onclick={async () => { await destroy('all'); void usage.refresh(); }}>Vider la corbeille</button>{/if}
    </div>
  {/if}
  {#if error}<p role="alert" class="border-b p-3 text-sm text-destructive">{error}</p>{/if}
{/snippet}

{#if chat}
<div class="@container flex h-full min-h-0 flex-col overflow-hidden" data-pgp-mailbox>
  <!-- On a narrow screen an open conversation takes the whole height. -->
  <div class="shrink-0 {chatSelected ? '@4xl:block hidden' : ''}">{@render header()}</div>
  <div class="min-h-0 flex-1">
    <PgpChat {mailboxId} {address} {displayName} {key} inbox={inbox.current ?? []} sent={sent.current ?? []} {opened} {terms} more={moreInbox || moreSent} onMore={() => { if (moreInbox) inboxLimit += PAGE; if (moreSent) sentLimit += PAGE; }} onRead={(ids) => markRead(ids)} onRefresh={refresh} bind:selected={chatSelected} />
  </div>
</div>
{:else}
<div class="@container flex h-full min-h-0 overflow-hidden" data-pgp-mailbox>
  <div class="@4xl:w-[360px] @4xl:shrink-0 relative flex min-h-0 w-full flex-col border-r {selected ? '@4xl:flex hidden' : 'flex'}">
    {@render header()}
    <div class="min-h-0 flex-1 overflow-y-auto">
      {#if !kind}
        <p class="text-muted-foreground p-4 text-sm">Ce dossier n’existe pas pour une boîte chiffrée. Utilise Réception, Archives, Corbeille, Brouillons ou Envois.</p>
      {:else if kind === 'drafts'}
        {#each draftRows.filter((row) => !terms.length || matchesSearch(draftValues[row.id] && { email: { subject: draftValues[row.id].subject, text: draftValues[row.id].text, to: draftValues[row.id].to.map((a) => ({ address: a })) } }, terms)) as row (row.id)}
          {@const value = draftValues[row.id]}
          <div class="hover:bg-muted/50 flex items-start gap-2 border-b px-4 py-3">
            <button type="button" class="min-w-0 flex-1 text-left" disabled={!value || row.pending} onclick={() => resumeDraft(row.id, row.revision)}>
              <p class="truncate text-sm font-medium">{value ? value.subject || '(sans objet)' : key ? 'Déchiffrement…' : 'Brouillon chiffré'}</p>
              <p class="text-muted-foreground truncate text-xs">{row.pending ? 'Envoi chiffré en attente de confirmation' : value ? (value.to.join(', ') || 'Aucun destinataire') : ''}</p>
              <p class="text-faint text-[11px]">{when(row.updatedAt)}</p>
            </button>
            {#if key && row.pending}<button type="button" class="text-xs underline" disabled={busy} onclick={() => resendPending(row.id)}>Réessayer l’envoi</button>{/if}
            {#if key && !row.pending}<button type="button" class="text-muted-foreground text-xs underline" disabled={busy} onclick={() => removeDraft(row.id, row.revision)}>Supprimer</button>{/if}
          </div>
        {:else}<p class="text-muted-foreground p-4 text-sm">Aucun brouillon.</p>{/each}
      {:else}
        {#each listed as item (item.id)}
          {@const info = summary(opened[`${kind === 'sent' ? 'sent' : 'inbox'}:${item.id}`], kind === 'sent')}
          {@const date = 'receivedAt' in item ? item.receivedAt : item.createdAt}
          {@const fresh = 'readAt' in item && !item.readAt}
          <button type="button" class="hover:bg-muted/50 block w-full border-b px-4 py-3 text-left {selected === item.id ? 'bg-muted' : ''}" onclick={() => openItem(item.id)}>
            <div class="flex items-baseline gap-2">{#if fresh}<span class="bg-brand size-2 shrink-0 self-center rounded-full" title="Non lu"></span>{/if}<span class="min-w-0 flex-1 truncate text-sm {fresh ? 'font-bold' : 'font-medium'}">{info.who || info.subject}</span><span class="text-faint shrink-0 text-[11px]">{when(date)}</span></div>
            {#if info.who}<p class="truncate text-sm {fresh ? 'font-semibold' : ''}">{info.subject}</p>{/if}
            {#if info.preview}<p class="text-muted-foreground truncate text-xs">{info.preview}</p>{/if}
            {#if 'recipients' in item && item.recipients.some((r) => ['failed', 'uncertain'].includes(r.status))}<p class="text-destructive text-xs">Échec de livraison</p>{/if}
          </button>
        {:else}<p class="text-muted-foreground p-4 text-sm">{terms.length ? (searching ? 'Déchiffrement en cours, résultats à venir…' : 'Aucun message ne correspond.') : ({ inbox: 'Aucun message reçu.', archive: 'Aucun message archivé.', trash: 'La corbeille est vide.' } as Record<string, string>)[stored ?? ''] ?? 'Aucun envoi.'}</p>{/each}
        {#if kind === 'sent' ? moreSent : moreInbox}
          <div class="p-3 text-center"><Button variant="outline" size="sm" onclick={() => { if (kind === 'sent') sentLimit += PAGE; else inboxLimit += PAGE; }}>Charger les messages plus anciens</Button></div>
        {/if}
        {#if terms.length && (kind === 'sent' ? moreSent : moreInbox)}<p class="text-muted-foreground px-4 pb-3 text-center text-xs">La recherche couvre seulement les messages chargés.</p>{/if}
      {/if}
    </div>
  </div>

  <div class="relative min-h-0 min-w-0 flex-1 flex-col overflow-y-auto {selected ? 'flex' : '@4xl:flex hidden'}">
    {#if selected && kind !== 'drafts'}
      <div class="flex h-14 items-center gap-2 border-b px-4">
        <button type="button" class="@4xl:hidden grid size-8 place-items-center rounded-lg" title="Retour" onclick={() => (selected = null)}><ArrowLeftIcon class="size-4" /></button>
        <h2 class="min-w-0 flex-1 truncate font-semibold">{current ? current.email.subject || '(sans objet)' : 'Message chiffré'}</h2>
      </div>
      <div class="grid gap-3 p-4 text-sm">
        {#if !current}
          <p class="text-muted-foreground">{key ? 'Déchiffrement sur cet appareil…' : 'Déverrouille ta clé pour lire ce message.'}</p>
        {:else}
          <p>{kind === 'sent' ? 'À' : 'De'} : {kind === 'sent' ? (current.email.to ?? []).map((t) => t.address).join(', ') : current.email.from?.name ? `${current.email.from.name} <${current.email.from.address}>` : current.email.from?.address ?? '(inconnu)'}</p>
          <p class="text-muted-foreground text-xs">{current.encryptedLayers ? 'Chiffré par l’expéditeur.' : 'Courriel ordinaire : le serveur l’a vu avant le chiffrement de stockage.'} {current.signatureStatus === 'verified' ? `Signature vérifiée avec la clé comparée (${current.signerFingerprint}).` : current.signatureStatus === 'invalid' ? 'Signature INVALIDE : ne fais pas confiance à ce contenu.' : current.signatureStatus === 'unverified' ? 'Signature présente, identité non vérifiée.' : 'Sans signature.'}</p>
          {#if currentSent}<ul class="grid gap-1 text-xs">{#each currentSent.recipients as r (r.address)}<li class:text-destructive={r.status === 'failed'}>{r.address} : {deliveryLabel(r)}</li>{/each}</ul>
            {#if currentSent.recipients.some((r) => r.status === 'failed')}<Button variant="outline" disabled={busy} onclick={() => retry(currentSent.id)}>Réessayer les destinataires en échec</Button>{/if}{/if}
          <pre class="whitespace-pre-wrap break-words border-t pt-3 font-sans">{current.email.text || current.email.html || '(sans texte)'}</pre>
          {#if !current.email.text && current.email.html}<p class="text-muted-foreground text-xs">Source HTML affichée comme texte. Aucune image distante chargée.</p>{/if}
          <div class="flex flex-wrap gap-2">
            {#each current.email.attachments as part, i (i)}<Button variant="outline" onclick={() => download(part.filename || `piece-${i + 1}`, typeof part.content === 'string' ? new TextEncoder().encode(part.content) : new Uint8Array(part.content))}>Télécharger {part.filename || `pièce ${i + 1}`}</Button>{/each}
          </div>
          <div class="flex flex-wrap gap-2 border-t pt-3">
            {#if receivedList}<Button onclick={() => reply(current)}>Répondre</Button>{/if}
            <Button variant="outline" onclick={() => reply(current, true)}>Transférer</Button>
          </div>
          {#if currentSent && !currentSent.recipients.some((r) => r.status === 'queued' || r.status === 'sending')}
            <div><Button variant="ghost" size="sm" disabled={busy} onclick={() => destroySent(currentSent.id)}>Supprimer la copie envoyée</Button></div>
          {/if}
        {/if}
        {#if currentRow}
          <div class="flex flex-wrap gap-2">
            {#if stored === 'inbox'}<Button variant="outline" size="sm" disabled={busy} onclick={() => move(currentRow.id, 'archive')}>Archiver</Button>{/if}
            {#if stored !== 'inbox'}<Button variant="outline" size="sm" disabled={busy} onclick={() => move(currentRow.id, 'inbox')}>{stored === 'trash' ? 'Restaurer' : 'Remettre en réception'}</Button>{/if}
            {#if stored !== 'trash'}<Button variant="outline" size="sm" disabled={busy} onclick={() => move(currentRow.id, 'trash')}>Mettre à la corbeille</Button>{/if}
            {#if stored === 'trash'}<Button variant="destructive" size="sm" disabled={busy} onclick={() => destroy([currentRow.id])}>Supprimer définitivement</Button>{/if}
            <Button variant="ghost" size="sm" disabled={busy} onclick={() => { void markRead([currentRow.id], false); selected = null; }}>Marquer non lu</Button>
          </div>
        {/if}
      </div>
    {:else}
      <div class="text-muted-foreground grid h-full place-items-center p-8 text-center text-sm">
        <div class="grid gap-2"><LockIcon class="mx-auto size-6" /><p>Les messages sont déchiffrés uniquement dans cet onglet.</p></div>
      </div>
    {/if}
  </div>
</div>
{/if}
