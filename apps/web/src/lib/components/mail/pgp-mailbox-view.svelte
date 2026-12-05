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
  import PgpChat from './pgp-chat.svelte';
  import { pgpInbox, pgpDrafts, pgpSent, deletePgpDraft, retryPgpSend, mailboxPgpPublicKey } from '$lib/rpc/pgp.remote';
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
  const kind = $derived(folder === 'drafts' ? 'drafts' : folder === 'sent' ? 'sent' : folder === 'inbox' ? 'inbox' : null);
  // Conversations (bubbles, reply bar) by default; the classic list stays one tap away.
  const VIEW_KEY = 'pgmailcryp:mail-view';
  let view = $state<'chat' | 'list'>(typeof localStorage !== 'undefined' && localStorage.getItem(VIEW_KEY) === 'list' ? 'list' : 'chat');
  const chat = $derived(view === 'chat' && (kind === 'inbox' || kind === 'sent'));
  function toggleView() { view = view === 'chat' ? 'list' : 'chat'; localStorage.setItem(VIEW_KEY, view); }
  const title = $derived(chat ? 'Conversations' : ({ inbox: 'Réception', drafts: 'Brouillons', sent: 'Envois' } as Record<string, string>)[kind ?? ''] ?? 'Dossier');

  const inbox = $derived(pgpInbox(mailboxId));
  const drafts = $derived(pgpDrafts(mailboxId));
  const sent = $derived(pgpSent(mailboxId));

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
      ...(kind === 'inbox' || chat ? (inbox.current ?? []).map((m) => ['inbox', m.id] as ['inbox', string]) : []),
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
    try { await Promise.all([inbox.refresh(), drafts.refresh(), sent.refresh()]); localDrafts = await localPgpDrafts(userId, mailboxId); } catch (cause) { fail(cause); }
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
  {#if error}<p role="alert" class="border-b p-3 text-sm text-destructive">{error}</p>{/if}
{/snippet}

{#if chat}
<div class="@container flex h-full min-h-0 flex-col overflow-hidden" data-pgp-mailbox>
  <!-- On a narrow screen an open conversation takes the whole height. -->
  <div class="shrink-0 {chatSelected ? '@4xl:block hidden' : ''}">{@render header()}</div>
  <div class="min-h-0 flex-1">
    <PgpChat {mailboxId} {address} {displayName} {key} inbox={inbox.current ?? []} sent={sent.current ?? []} {opened} onRefresh={refresh} bind:selected={chatSelected} />
  </div>
</div>
{:else}
<div class="@container flex h-full min-h-0 overflow-hidden" data-pgp-mailbox>
  <div class="@4xl:w-[360px] @4xl:shrink-0 relative flex min-h-0 w-full flex-col border-r {selected ? '@4xl:flex hidden' : 'flex'}">
    {@render header()}
    <div class="min-h-0 flex-1 overflow-y-auto">
      {#if !kind}
        <p class="text-muted-foreground p-4 text-sm">Ce dossier n’existe pas encore pour une boîte chiffrée. Utilise Réception, Brouillons ou Envois.</p>
      {:else if kind === 'drafts'}
        {#each draftRows as row (row.id)}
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
        {#each (kind === 'inbox' ? inbox.current : sent.current) ?? [] as item (item.id)}
          {@const info = summary(opened[`${kind === 'sent' ? 'sent' : 'inbox'}:${item.id}`], kind === 'sent')}
          {@const date = 'receivedAt' in item ? item.receivedAt : item.createdAt}
          <button type="button" class="hover:bg-muted/50 block w-full border-b px-4 py-3 text-left {selected === item.id ? 'bg-muted' : ''}" onclick={() => (selected = item.id)}>
            <div class="flex items-baseline gap-2"><span class="min-w-0 flex-1 truncate text-sm font-medium">{info.who || info.subject}</span><span class="text-faint shrink-0 text-[11px]">{when(date)}</span></div>
            {#if info.who}<p class="truncate text-sm">{info.subject}</p>{/if}
            {#if info.preview}<p class="text-muted-foreground truncate text-xs">{info.preview}</p>{/if}
            {#if 'recipients' in item && item.recipients.some((r) => ['failed', 'uncertain'].includes(r.status))}<p class="text-destructive text-xs">Échec de livraison</p>{/if}
          </button>
        {:else}<p class="text-muted-foreground p-4 text-sm">{kind === 'inbox' ? 'Aucun message reçu.' : 'Aucun envoi.'}</p>{/each}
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
            {#if kind === 'inbox'}<Button onclick={() => reply(current)}>Répondre</Button>{/if}
            <Button variant="outline" onclick={() => reply(current, true)}>Transférer</Button>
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
