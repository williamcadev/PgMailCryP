<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  // OpenPGP composer for personal mailboxes, used by the Compose drawer and the
  // mobile compose page. Encrypts and signs on this device; drafts are saved
  // encrypted. There is no fallback to a server-readable send.
  import { onDestroy } from 'svelte';
  import * as openpgp from 'openpgp';
  import { page } from '$app/state';
  import { Button } from '$lib/components/ui/button/index.js';
  import { mailboxPgpPublicKey, pgpDrafts, pgpSendScope, pgpSent, savePgpDraft } from '$lib/rpc/pgp.remote';
  import { base64Bytes, bytesBase64, encryptPgpDraft, type PgpAttachment, type PgpCompose } from '$lib/client/pgp-compose';
  import { loadDeviceKey, loadPgpContacts, saveLocalPgpDraft, type LocalPgpDraft } from '$lib/client/pgp-local';
  import { pgpKeys, sendEncrypted, type PgpPrefill } from '$lib/client/pgp-session.svelte';
  import { MAX_PGP_ATTACHMENT_BYTES } from '@doota/mail-core/pgp-wire';
  import { contactHref, missingContact } from '$lib/client/pgp-missing-contact';

  let { mailboxId, address, displayName, prefill, onSent }: { mailboxId: string; address: string; displayName?: string | null; prefill?: PgpPrefill; onSent?: () => void } = $props();
  const userId = $derived(page.data.user?.id as string);
  const published = $derived(mailboxPgpPublicKey(mailboxId));
  const scope = $derived(pgpSendScope(mailboxId));
  const deviceKey = $derived(typeof localStorage === 'undefined' ? null : loadDeviceKey(localStorage, userId, mailboxId));
  const key = $derived(pgpKeys.get(userId, mailboxId));
  const setupHref = $derived(`/pgmailcryp?mailbox=${encodeURIComponent(mailboxId)}`);

  let passphrase = $state('');
  // The drawer remounts per compose, so the entry prefill is read once.
  /* svelte-ignore state_referenced_locally */
  const start = prefill ?? {};
  let toText = $state(start.to ?? ''), ccText = $state(start.cc ?? ''), bccText = $state(start.bcc ?? ''), subject = $state(start.subject ?? ''), text = $state(start.text ?? '');
  let attachments = $state<PgpAttachment[]>(start.attachments ?? []);
  let draftId = start.draftId ?? crypto.randomUUID(), revision = start.revision ?? 0;
  const threading = { ...(start.inReplyTo ? { inReplyTo: start.inReplyTo } : {}), ...(start.references ? { references: start.references } : {}) };
  let pending = $state<LocalPgpDraft | null>(null);
  let busy = $state(false), dirty = $state(false), error = $state(''), status = $state('');
  let timer: ReturnType<typeof setTimeout> | undefined;
  let chain: Promise<void> = Promise.resolve();

  const parse = (value: string) => value.split(/[,;\n]/).map((part) => part.trim().toLowerCase()).filter(Boolean);
  const message = (): PgpCompose => ({ from: address, ...(displayName ? { fromName: displayName } : {}), to: parse(toText), cc: parse(ccText), bcc: parse(bccText), subject, text, attachments: $state.snapshot(attachments), ...threading });
  const fail = (cause: unknown) => { const body = (cause as { body?: { message?: unknown } } | null)?.body; error = cause instanceof Error ? cause.message : typeof body?.message === 'string' ? body.message : 'Opération impossible.'; };

  async function unlock() {
    if (!deviceKey) return;
    busy = true; error = '';
    try { await pgpKeys.unlock(userId, mailboxId, deviceKey, passphrase); }
    catch { error = 'Phrase de passe incorrecte ou clé invalide.'; }
    finally { passphrase = ''; busy = false; }
  }

  function changed() {
    if (!key || pending) return;
    dirty = true; clearTimeout(timer);
    timer = setTimeout(() => void save(), 800);
  }
  /** Encrypted draft: kept on this device first, then synchronized. */
  function save() {
    clearTimeout(timer);
    if (!key || !dirty || pending) return chain;
    const value = message(), id = draftId, k = key;
    chain = chain.then(async () => {
      try {
        const ciphertext = await encryptPgpDraft(value, k);
        await saveLocalPgpDraft(userId, mailboxId, { id, revision, ciphertext, updatedAt: Date.now(), kind: 'draft' }).catch(() => {});
        revision = (await savePgpDraft({ mailboxId, id, revision, ciphertext })).revision;
        await saveLocalPgpDraft(userId, mailboxId, { id, revision, ciphertext, updatedAt: Date.now(), kind: 'draft' }).catch(() => {});
        dirty = false; status = 'Brouillon chiffré sauvegardé.'; void pgpDrafts(mailboxId).refresh();
      } catch (cause) { fail(cause); status = 'Copie chiffrée gardée sur cet appareil ; la synchronisation a échoué.'; }
    });
    return chain;
  }
  onDestroy(() => { if (dirty) void save(); });

  async function addFiles(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    error = '';
    try {
      const added: PgpAttachment[] = [];
      for (const file of input.files ?? []) added.push({ name: file.name, contentType: file.type || 'application/octet-stream', base64: bytesBase64(new Uint8Array(await file.arrayBuffer())) });
      const next = [...attachments, ...added];
      if (next.length > 20 || next.reduce((sum, item) => sum + base64Bytes(item.base64).byteLength, 0) > MAX_PGP_ATTACHMENT_BYTES) throw new Error('Maximum : 20 pièces et 4 Mio au total.');
      attachments = next; changed();
    } catch (cause) { fail(cause); } finally { input.value = ''; }
  }

  async function send() {
    if (!key || !published.current) return;
    busy = true; error = ''; clearTimeout(timer);
    try {
      await chain;
      await sendEncrypted({ userId, mailboxId, key, publishedFingerprint: published.current.fingerprint, contacts: loadPgpContacts(localStorage, userId), value: message(), id: draftId, revision, pending, scope: scope.current, onPending: (item) => { pending = item; } });
      dirty = false; pending = null;
      toText = ccText = bccText = subject = text = ''; attachments = []; draftId = crypto.randomUUID(); revision = 0;
      status = 'Envoi chiffré mis en file.';
      void pgpSent(mailboxId).refresh(); void pgpDrafts(mailboxId).refresh();
      onSent?.();
    } catch (cause) { fail(cause); } finally { busy = false; }
  }
</script>

<div class="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-3 text-sm" data-pgp-compose>
  {#if error}<p role="alert" class="rounded-md border border-destructive p-2">{error}{#if missingContact(error)} <a class="font-medium underline" href={contactHref(mailboxId, missingContact(error)!)}>Comparer son empreinte dans Contacts</a>{/if}</p>{/if}
  {#if published.loading}
    <p class="text-muted-foreground">Chargement de la clé…</p>
  {:else if !published.current || !deviceKey}
    <p>{published.current ? 'Ta clé privée n’est pas sur cet appareil (Tor Browser l’efface à sa fermeture).' : 'Cette boîte n’a pas encore de clé publiée.'} Importe ou crée ta clé, puis reviens écrire ici.</p>
    <a class="font-medium text-primary underline" href={setupHref}>{published.current ? 'Importer ma clé' : 'Créer ma clé'}</a>
  {:else if !key}
    <p>Déverrouille ta clé pour chiffrer et signer sur cet appareil. Elle reste ouverte dans cet onglet seulement.</p>
    <form class="flex gap-2" onsubmit={(event) => { event.preventDefault(); void unlock(); }}>
      <input class="min-w-0 flex-1 rounded-md border bg-background p-2" type="password" placeholder="Phrase de passe" bind:value={passphrase} autocomplete="off" aria-label="Phrase de passe" />
      <Button type="submit" disabled={busy || !passphrase}>Déverrouiller</Button>
    </form>
  {:else}
    {#if scope.current?.internalOnly}<p class="text-muted-foreground text-xs">Envoi limité aux adresses <strong>@{scope.current.domain}</strong> par l’administrateur.</p>{/if}
    <fieldset class="grid gap-2" disabled={busy || !!pending}>
      <label class="grid gap-1">À<input class="rounded-md border bg-background p-2" bind:value={toText} oninput={changed} placeholder="adresse@domaine, …" /></label>
      <div class="grid grid-cols-2 gap-2"><label class="grid min-w-0 gap-1">Cc<input class="min-w-0 rounded-md border bg-background p-2" bind:value={ccText} oninput={changed} /></label><label class="grid min-w-0 gap-1">Cci<input class="min-w-0 rounded-md border bg-background p-2" bind:value={bccText} oninput={changed} /></label></div>
      <label class="grid gap-1">Objet (chiffré)<input class="rounded-md border bg-background p-2" bind:value={subject} oninput={changed} /></label>
      <label class="grid gap-1">Message<textarea class="min-h-40 rounded-md border bg-background p-2" bind:value={text} oninput={changed}></textarea></label>
      <label class="grid gap-1 text-xs">Pièces jointes · 4 Mio au total<input class="w-full min-w-0" type="file" multiple onchange={addFiles} /></label>
      {#each attachments as part, i (i)}<div class="flex items-center gap-2 text-xs"><span class="truncate">{part.name}</span><button type="button" class="underline" onclick={() => { attachments = attachments.filter((_, index) => index !== i); changed(); }}>Retirer</button></div>{/each}
    </fieldset>
    <p class="text-muted-foreground text-xs">Chaque destinataire doit avoir une clé dont tu as comparé l’empreinte (<a class="underline" href={`/app/contacts?mailbox=${encodeURIComponent(mailboxId)}`}>Contacts</a>). Aucun envoi en clair n’est possible.</p>
    <div class="flex items-center gap-2">
      <Button disabled={busy || !toText.trim()} onclick={send}>{busy ? 'Chiffrement…' : pending ? 'Réessayer le même envoi' : 'Chiffrer et envoyer'}</Button>
      {#if status}<span role="status" class="text-muted-foreground text-xs">{status}</span>{/if}
    </div>
  {/if}
</div>
