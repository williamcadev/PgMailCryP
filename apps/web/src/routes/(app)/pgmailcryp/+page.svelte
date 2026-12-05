<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import { onMount } from 'svelte';
  import * as openpgp from 'openpgp';
  import { Button } from '$lib/components/ui/button/index.js';
  import { myMailboxes } from '$lib/rpc/mailbox.remote';
  import { publishMailboxPgpKey, mailboxPgpPublicKey, pgpInbox, pgpSendScope, pgpDrafts, savePgpDraft, deletePgpDraft, pgpSent, retryPgpSend } from '$lib/rpc/pgp.remote';
  import { pgpKeys, sendEncrypted } from '$lib/client/pgp-session.svelte';
  import { contacts as contactBook, loadContacts } from '$lib/client/pgp-contacts.svelte';
  import { bytesBase64, base64Bytes, decryptPgpDraft, encryptPgpDraft, type PgpAttachment, type PgpCompose } from '$lib/client/pgp-compose';
  import { decryptPgpMime, readPgpMime } from '$lib/client/pgp-inbox';
  import { protectKey } from '$lib/client/pgp-keyring';
  import { loadDeviceKey, saveDeviceKey, localPgpDrafts, saveLocalPgpDraft, removeLocalPgpDraft, type DevicePgpKey, type LocalPgpDraft } from '$lib/client/pgp-local';
  import { MAX_PGP_ATTACHMENT_BYTES } from '@doota/mail-core/pgp-wire';
  import type { PageProps } from './$types';

  let { data }: PageProps = $props();
  // Tor Browser erases this device's storage on exit: an unexported key is lost.
  let keyExported = $state(false), keyBackupConfirmed = $state(false);
  const boxesQuery = myMailboxes();
  const boxes = $derived((boxesQuery.current ?? []).filter((box) => box.isPersonal));
  let mailboxId = $state('');
  const box = $derived(boxes.find((item) => item.id === mailboxId));
  const published = $derived(mailboxId ? mailboxPgpPublicKey(mailboxId) : null);
  const inbox = $derived(mailboxId ? pgpInbox(mailboxId) : null);
  const drafts = $derived(mailboxId ? pgpDrafts(mailboxId) : null);
  const sent = $derived(mailboxId ? pgpSent(mailboxId) : null);
  const scope = $derived(mailboxId ? pgpSendScope(mailboxId) : null);
  let deviceKey = $state<DevicePgpKey | null>(null);
  // Shared with the composer drawer: unlocking here also unlocks it there.
  const unlocked = $derived(mailboxId ? pgpKeys.get(data.user.id, mailboxId) : null);
  let passphrase = $state('');
  let legacyAvailable = $state(false);
  const contacts = $derived(contactBook.list);
  let toText = $state(''), ccText = $state(''), bccText = $state('');
  let subject = $state(''), text = $state('');
  let inReplyTo = $state(''), references = $state('');
  let attachments = $state<PgpAttachment[]>([]);
  let draftId = $state(''), revision = $state(0);
  let dirty = $state(false), saving = $state(false), busy = $state(false);
  let localDrafts = $state<LocalPgpDraft[]>([]);
  let pending = $state<LocalPgpDraft | null>(null);
  let received = $state<Awaited<ReturnType<typeof readPgpMime>> | null>(null);
  let error = $state(''), status = $state('');
  let duplicateConfirmed = $state(false);
  let epoch = 0, edits = 0;
  let saveTimer: ReturnType<typeof setTimeout> | undefined;
  let saveChain: Promise<boolean> = Promise.resolve(true);

  const parseAddresses = (value: string) => value.split(/[,;\n]/).map((part) => part.trim().toLowerCase()).filter(Boolean);
  const message = (): PgpCompose => ({ from: box?.address ?? '', ...(box?.displayName ? { fromName: box.displayName } : {}), to: parseAddresses(toText), cc: parseAddresses(ccText), bcc: parseAddresses(bccText), subject, text, attachments: $state.snapshot(attachments), ...(inReplyTo ? { inReplyTo } : {}), ...(references ? { references } : {}) });
  // Server refusals arrive as HTTP errors carrying their message in body.
  const fail = (cause: unknown) => { const body = (cause as { body?: { message?: unknown } } | null)?.body; error = cause instanceof Error ? cause.message : typeof body?.message === 'string' ? body.message : 'Opération impossible.'; };
  async function refreshLocal() { if (mailboxId) localDrafts = await localPgpDrafts(data.user.id, mailboxId); }
  function clearCompose() {
    clearTimeout(saveTimer);
    toText = ''; ccText = ''; bccText = ''; subject = ''; text = ''; attachments = [];
    inReplyTo = ''; references = ''; draftId = crypto.randomUUID(); revision = 0; dirty = false; pending = null; edits++;
  }
  function restoreCompose(value: PgpCompose, id: string, savedRevision: number) {
    toText = value.to.join(', '); ccText = value.cc.join(', '); bccText = value.bcc.join(', ');
    subject = value.subject; text = value.text; attachments = value.attachments;
    inReplyTo = value.inReplyTo ?? ''; references = value.references ?? '';
    draftId = id; revision = savedRevision; dirty = false; pending = null; edits++;
  }
  function changed() {
    if (!unlocked || pending) return;
    dirty = true; edits++;
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => { void saveCurrent(); }, 500);
  }
  function saveCurrent(): Promise<boolean> {
    clearTimeout(saveTimer);
    if (!unlocked || !mailboxId || !dirty || pending) return saveChain;
    const key = unlocked, selected = mailboxId, id = draftId, value = message(), edit = edits, version = epoch;
    saveChain = saveChain.catch(() => false).then(async () => {
      if (version !== epoch) return false;
      saving = true;
      let localSafe = false;
      try {
        const ciphertext = await encryptPgpDraft(value, key);
        const item = { id, revision, ciphertext, updatedAt: Date.now(), kind: 'draft' as const };
        try { await saveLocalPgpDraft(data.user.id, selected, item); localSafe = true; } catch { /* server persistence can still succeed */ }
        try {
          const result = await savePgpDraft({ mailboxId: selected, id, revision: item.revision, ciphertext });
          if (version === epoch && draftId === id) revision = result.revision;
          if (localSafe) await saveLocalPgpDraft(data.user.id, selected, { ...item, revision: result.revision });
          localSafe = true;
          if (version === epoch) status = 'Brouillon chiffré sauvegardé. Objet, texte et pièces jointes restent illisibles côté serveur.';
        } catch (cause) {
          if (version === epoch) {
            fail(cause);
            status = localSafe ? 'Copie chiffrée conservée sur cet appareil. La synchronisation a échoué ; un conflit ne sera jamais écrasé automatiquement.' : 'Le brouillon n’a pas pu être sauvegardé.';
          }
        }
        if (version === epoch && edits === edit && localSafe) dirty = false;
        if (version === epoch) { await refreshLocal(); await drafts?.refresh(); }
        return localSafe;
      } catch (cause) { if (version === epoch) fail(cause); return false; }
      finally { if (version === epoch) saving = false; }
    });
    return saveChain;
  }
  async function switchMailbox(event: Event) {
    const input = event.currentTarget as HTMLSelectElement;
    const next = input.value;
    if (dirty && !await saveCurrent()) { input.value = mailboxId; return; }
    await saveChain;
    epoch++; deviceKey = null; keyExported = keyBackupConfirmed = false; passphrase = ''; received = null; error = ''; status = ''; clearCompose();
    mailboxId = next;
    if (!next) { localDrafts = []; return; }
    try { deviceKey = loadDeviceKey(localStorage, data.user.id, next); await refreshLocal(); } catch (cause) { fail(cause); }
  }
  onMount(() => {
    draftId = crypto.randomUUID();
    try { loadContacts(data.user.id); legacyAvailable = !!localStorage.getItem('pgmailcryp:encrypted-private-key'); } catch (cause) { fail(cause); }
    const beforeUnload = (event: BeforeUnloadEvent) => { if (dirty || saving) { event.preventDefault(); event.returnValue = ''; } };
    const requested = new URL(location.href).searchParams.get('mailbox');
    if (requested) void (async () => {
      const available = await boxesQuery;
      if (!available.some((item) => item.id === requested && item.isPersonal)) return;
      mailboxId = requested;
      deviceKey = loadDeviceKey(localStorage, data.user.id, requested);
      await refreshLocal();
    })().catch(fail);
    window.addEventListener('beforeunload', beforeUnload);
    return () => { epoch++; clearTimeout(saveTimer); received = null; window.removeEventListener('beforeunload', beforeUnload); };
  });
  async function acceptKey(armored: string) {
    if (!mailboxId) throw new Error('Sélectionne une boîte.');
    const privateKey = await openpgp.readPrivateKey({ armoredKey: armored });
    const existing = await mailboxPgpPublicKey(mailboxId);
    if (existing && existing.fingerprint !== privateKey.getFingerprint().toUpperCase()) throw new Error('Cette clé ne correspond pas à la clé déjà publiée pour la boîte.');
    keyExported = keyBackupConfirmed = false;
    deviceKey = await saveDeviceKey(localStorage, data.user.id, mailboxId, armored);
    pgpKeys.forget(data.user.id, mailboxId); passphrase = '';
    status = 'Clé privée protégée enregistrée uniquement sur cet appareil. Exporte une sauvegarde.';
  }
  async function generateKey() {
    if (!box || passphrase.length < 12) { error = 'Choisis une boîte et une phrase de passe de 12 caractères minimum.'; return; }
    busy = true; error = '';
    try {
      const pair = await openpgp.generateKey({ type: 'curve25519', userIDs: [{ email: box.address }], format: 'object' });
      await acceptKey((await protectKey(pair.privateKey, passphrase)).armor());
    } catch (cause) { fail(cause); } finally { busy = false; }
  }
  async function importKey(event: Event) {
    const input = event.currentTarget as HTMLInputElement, file = input.files?.[0];
    if (!file) return;
    busy = true; error = '';
    try {
      if (file.size > 100_000 || passphrase.length < 12) throw new Error('Clé trop volumineuse ou phrase de passe trop courte.');
      const key = await openpgp.readPrivateKey({ armoredKey: await file.text() });
      const plain = key.isDecrypted() ? key : await openpgp.decryptKey({ privateKey: key, passphrase });
      await acceptKey((await protectKey(plain, passphrase)).armor());
    } catch (cause) { fail(cause); } finally { busy = false; input.value = ''; }
  }
  async function importLegacy() {
    busy = true; error = '';
    try {
      const saved = JSON.parse(localStorage.getItem('pgmailcryp:encrypted-private-key') ?? '{}');
      await acceptKey(saved.privateKey);
    } catch (cause) { fail(cause); } finally { busy = false; }
  }
  async function unlock() {
    if (!deviceKey) return;
    busy = true; error = '';
    try { await pgpKeys.unlock(data.user.id, mailboxId, deviceKey, passphrase); status = 'Clé ouverte uniquement dans cet onglet.'; }
    catch { error = 'Phrase de passe incorrecte ou clé invalide.'; }
    finally { passphrase = ''; busy = false; }
  }
  async function lock() {
    busy = true;
    if (dirty && !await saveCurrent()) { busy = false; return; }
    await saveChain; epoch++; pgpKeys.forget(data.user.id, mailboxId); received = null; passphrase = ''; clearCompose(); saving = false; busy = false;
    status = 'Clé et contenu déchiffré retirés de l’écran. Les copies sauvegardées restent chiffrées.';
  }
  function download(filename: string, bytes: Uint8Array) {
    const url = URL.createObjectURL(new Blob([new Uint8Array(bytes)], { type: 'application/octet-stream' }));
    const link = document.createElement('a'); link.href = url; link.download = filename; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  async function publish() {
    if (!deviceKey) return;
    if (data.torAccess && !keyBackupConfirmed) { error = 'Sauvegarde d’abord ta clé privée chiffrée hors de Tor Browser.'; return; }
    busy = true; error = '';
    try { const key = await openpgp.readPrivateKey({ armoredKey: deviceKey.privateKeyArmored }); await publishMailboxPgpKey({ mailboxId, publicKeyArmored: key.toPublic().armor() }); status = 'Clé publique publiée. Les nouvelles réceptions se lisent dans cette messagerie.'; }
    catch (cause) { fail(cause); } finally { busy = false; }
  }
  async function addAttachments(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    busy = true; error = '';
    try {
      const added: PgpAttachment[] = [];
      for (const file of input.files ?? []) {
        if (file.size > MAX_PGP_ATTACHMENT_BYTES) throw new Error('Maximum : 4 Mio de pièces jointes par message.');
        added.push({ name: file.name, contentType: file.type || 'application/octet-stream', base64: bytesBase64(new Uint8Array(await file.arrayBuffer())) });
      }
      const next = [...attachments, ...added];
      if (next.length > 20 || next.reduce((sum, item) => sum + base64Bytes(item.base64).byteLength, 0) > MAX_PGP_ATTACHMENT_BYTES) throw new Error('Maximum : 20 pièces et 4 Mio au total.');
      attachments = next; changed();
    } catch (cause) { fail(cause); } finally { busy = false; input.value = ''; }
  }
  async function loadDraft(id: string, savedRevision: number, local?: LocalPgpDraft) {
    if (!unlocked) return;
    if (dirty && !await saveCurrent()) return;
    busy = true; error = ''; const version = epoch;
    try {
      if (local?.kind === 'pending') { clearCompose(); pending = local; draftId = id; revision = savedRevision; status = 'Envoi en attente retrouvé : réessaie le même identifiant pour éviter un doublon.'; return; }
      let ciphertext = local?.ciphertext;
      if (!ciphertext) { const response = await fetch(`/api/pgp/${mailboxId}/objects/draft/${id}`, { cache: 'no-store' }); if (!response.ok) throw new Error(`Lecture impossible (${response.status}).`); ciphertext = await response.text(); }
      const value = await decryptPgpDraft(ciphertext, unlocked);
      if (version === epoch) restoreCompose(value, id, savedRevision);
    } catch (cause) { if (version === epoch) fail(cause); } finally { busy = false; }
  }
  async function submit() {
    if (!unlocked || !box || !published?.current) return;
    busy = true; error = ''; clearTimeout(saveTimer);
    try {
      await saveChain;
      await sendEncrypted({ userId: data.user.id, mailboxId, key: unlocked, publishedFingerprint: published.current.fingerprint, contacts, value: message(), id: draftId, revision, pending, scope: scope?.current, onPending: (item) => { pending = item; } });
      clearCompose(); await refreshLocal(); await sent?.refresh(); await drafts?.refresh();
      status = 'Envoi chiffré mis en file. Consulte son état : « sent » signifie accepté par le prochain MTA, pas livré dans la boîte finale.';
    } catch (cause) { fail(cause); await refreshLocal().catch(() => {}); } finally { busy = false; }
  }
  async function openMessage(id: string, kind: 'inbox' | 'sent') {
    if (!unlocked || !box) return;
    const version = epoch; busy = true; error = ''; received = null;
    try {
      const url = kind === 'inbox' ? `/api/pgp/${mailboxId}/${id}` : `/api/pgp/${mailboxId}/objects/sent/${id}`;
      const response = await fetch(url, { cache: 'no-store' }); if (!response.ok) throw new Error(`Lecture impossible (${response.status}).`);
      const options = { contacts: [...contacts, { address: box.address, fingerprint: unlocked.getFingerprint().toUpperCase(), publicKeyArmored: unlocked.toPublic().armor() }] };
      const keys = pgpKeys.all(data.user.id, mailboxId);
      const result = kind === 'inbox' ? await decryptPgpMime(await response.text(), keys, options) : await readPgpMime(new Uint8Array(await response.arrayBuffer()), keys, options);
      if (version === epoch) received = result;
    } catch (cause) { if (version === epoch) fail(cause); } finally { busy = false; }
  }
  async function replyOrForward(forward = false) {
    if (!received || !box) return;
    if (dirty && !await saveCurrent()) return;
    const email = received.email;
    clearCompose();
    toText = forward ? '' : email.replyTo?.[0]?.address ?? email.from?.address ?? '';
    subject = `${forward ? 'Fwd' : 'Re'}: ${email.subject ?? ''}`;
    text = `\n\n${forward ? 'Message transféré' : 'Message précédent'} :\n${email.text ?? email.html ?? ''}`;
    if (!forward) { inReplyTo = email.messageId ?? ''; references = [email.references, email.messageId].filter(Boolean).join(' '); }
    else attachments = email.attachments.map((part, i) => ({ name: part.filename ?? `piece-${i + 1}`, contentType: part.mimeType, base64: typeof part.content === 'string' ? bytesBase64(new TextEncoder().encode(part.content)) : bytesBase64(new Uint8Array(part.content)) }));
    changed();
  }
  function duplicateDraft() { if (pending) return; draftId = crypto.randomUUID(); revision = 0; changed(); status = 'Copie créée avec un nouvel identifiant ; l’autre version reste intacte.'; }
  async function newDraft() { if (dirty && !await saveCurrent()) return; if (pending) { error = 'Résous d’abord l’envoi en attente pour éviter un doublon.'; return; } clearCompose(); }
  async function retry(id: string) { busy = true; error = ''; try { await retryPgpSend({ mailboxId, id, confirmPossibleDuplicate: duplicateConfirmed }); await sent?.refresh(); } catch (cause) { fail(cause); } finally { busy = false; duplicateConfirmed = false; } }
</script>

<svelte:head><title>Clé de l’appareil · PgMailCryP</title></svelte:head>
<main class="mx-auto grid w-full max-w-5xl grid-cols-[minmax(0,1fr)] gap-6 p-4 sm:p-8">
  <header class="space-y-2"><h1 class="text-3xl font-semibold">Clé de l’appareil</h1><p class="text-sm text-muted-foreground">Ta clé privée OpenPGP reste sur cet appareil. Elle chiffre et signe tes envois, et déchiffre ta boîte. Un courriel ordinaire reçu reste visible au serveur avant son chiffrement de stockage.</p></header>
  {#if error}<p role="alert" class="rounded-md border border-destructive p-3">{error}</p>{/if}
  {#if status}<p role="status" class="rounded-md border p-3 text-sm">{status}</p>{/if}
  <label class="grid gap-2 text-sm">Boîte personnelle<select class="w-full min-w-0 rounded-md border bg-background p-2" value={mailboxId} disabled={busy} onchange={switchMailbox}><option value="">Choisir une boîte</option>{#each boxes as item (item.id)}<option value={item.id}>{item.address}</option>{/each}</select></label>
  {#if mailboxId}
    <section class="grid gap-3 rounded-xl border p-5"><h2 class="text-lg font-semibold">Clé de cet appareil</h2>
      {#if deviceKey}<p class="break-all font-mono text-xs">{deviceKey.fingerprint}</p>{/if}
      {#if published?.current}<p class="break-all text-xs">Empreinte publiée : {published.current.fingerprint}</p>{/if}
      {#if !unlocked}<label class="grid gap-2 text-sm">Phrase de passe<input class="rounded-md border bg-background p-2" type="password" bind:value={passphrase} autocomplete="off" /></label>{/if}
      <div class="flex flex-wrap gap-2">
        {#if deviceKey}{#if unlocked}<Button disabled={busy} onclick={lock}>Verrouiller</Button>{:else}<Button disabled={busy} onclick={unlock}>Déverrouiller</Button>{/if}<Button variant="outline" onclick={() => { if (!deviceKey) return; download('pgmailcryp-private-encrypted.asc', new TextEncoder().encode(deviceKey.privateKeyArmored)); keyExported = true; }}>Sauvegarder la clé privée chiffrée</Button><Button variant="outline" onclick={() => deviceKey && download('pgmailcryp-public.asc', new TextEncoder().encode(deviceKey.publicKeyArmored))}>Exporter la clé publique</Button>{#if !published?.current}<Button disabled={busy || (data.torAccess && !keyBackupConfirmed)} onclick={publish}>Activer cette boîte avec la clé publique</Button>{/if}
        {:else}<Button disabled={busy || passphrase.length < 12} onclick={generateKey}>Générer ma clé</Button>{#if legacyAvailable}<Button variant="outline" disabled={busy} onclick={importLegacy}>Récupérer la clé de l’ancien atelier</Button>{/if}{/if}
      </div>
      {#if data.torAccess}<p class="rounded-md border border-destructive p-3 text-sm">Tor Browser efface cette clé et les copies locales à sa fermeture ; tes contacts reviennent chiffrés du serveur quand ta clé est ouverte. Garde la clé privée chiffrée dans un fichier hors de Tor Browser, puis réimporte-la à chaque session. Sans ce fichier et sa phrase de passe, tes courriels seront définitivement illisibles.</p>
        {#if deviceKey && !published?.current}<label class="flex items-start gap-2 text-sm"><input type="checkbox" bind:checked={keyBackupConfirmed} disabled={busy || !keyExported} />J’ai retrouvé le fichier de sauvegarde sur mon appareil et j’ai conservé sa phrase de passe.</label>{/if}{/if}
      {#if !deviceKey}<label class="grid gap-2 text-sm">Importer une clé privée (phrase de passe de 12 caractères minimum)<input class="w-full min-w-0" type="file" accept=".asc,.pgp,.gpg" disabled={busy} onchange={importKey} /></label>{/if}
      <p class="text-xs text-muted-foreground">Clé privée protégée stockée par compte et boîte sur cet appareil. Aucun serveur ne peut la récupérer pour toi. La rotation de clé reste bloquée ; conserve ta sauvegarde.</p>
    </section>
    <p class="rounded-md border p-3 text-sm">Les clés de tes correspondants, avec leurs empreintes comparées, sont dans <a class="underline" href={`/app/contacts?mailbox=${encodeURIComponent(mailboxId)}`}>Contacts</a>. Le carnet est sauvegardé chiffré sur le serveur dès que ta clé est ouverte.</p>
    {#if unlocked && published?.current}<p class="rounded-md border p-3 text-sm">Clé ouverte dans cet onglet. Lis et écris depuis <a class="underline" href={`/app?mailbox=${encodeURIComponent(mailboxId)}`}>ta boîte</a> ou le bouton Compose.</p>{/if}
    {#if inbox?.error || sent?.error || drafts?.error || published?.error}<p role="alert" class="text-sm">Une liste n’a pas pu être chargée. Vérifie les droits et les migrations.</p>{/if}
  {/if}
</main>
