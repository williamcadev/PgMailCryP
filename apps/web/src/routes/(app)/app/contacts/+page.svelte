<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  // Contacts: recipient keys whose fingerprints the user compared. Saved on
  // this device and, encrypted and signed with the mailbox key, on the server.
  // Addresses of this server already written to are suggested, never trusted
  // automatically: the directory is the same server that stores the mail.
  import { onMount } from 'svelte';
  import * as openpgp from 'openpgp';
  import { page } from '$app/state';
  import { Button } from '$lib/components/ui/button/index.js';
  import { myMailboxes } from '$lib/rpc/mailbox.remote';
  import { lookupPgpRecipient, mailboxPgpPublicKey, pgpCorrespondents } from '$lib/rpc/pgp.remote';
  import { pgpKeys } from '$lib/client/pgp-session.svelte';
  import { contacts, loadContacts, syncContacts, updateContacts } from '$lib/client/pgp-contacts.svelte';
  import { verifyContact } from '$lib/client/pgp-compose';
  import { loadDeviceKey } from '$lib/client/pgp-local';
  import { compose } from '$lib/client/compose.svelte.js';

  const userId = $derived(page.data.user?.id as string);
  const boxesQuery = myMailboxes();
  const personal = $derived((boxesQuery.current ?? []).filter((box) => box.isPersonal));
  const requested = $derived(page.url.searchParams.get('mailbox'));
  const box = $derived(personal.find((item) => item.id === requested) ?? personal[0]);
  const mailboxId = $derived(box?.id ?? '');
  const published = $derived(mailboxId ? mailboxPgpPublicKey(mailboxId) : null);
  const correspondents = $derived(mailboxId ? pgpCorrespondents(mailboxId) : null);
  const key = $derived(mailboxId ? pgpKeys.get(userId, mailboxId) : null);
  const deviceKey = $derived(mailboxId && typeof localStorage !== 'undefined' ? loadDeviceKey(localStorage, userId, mailboxId) : null);
  const known = $derived(new Set(contacts.list.map((item) => item.address)));
  const suggestions = $derived((correspondents?.current ?? []).filter((item) => !known.has(item.address)));

  let passphrase = $state(''), address = $state(''), armor = $state(''), fingerprint = $state(''), directoryFingerprint = $state('');
  let busy = $state(false), error = $state(''), status = $state('');
  const fail = (cause: unknown) => { const body = (cause as { body?: { message?: unknown } } | null)?.body; error = cause instanceof Error ? cause.message : typeof body?.message === 'string' ? body.message : 'Opération impossible.'; };
  const group = (value: string) => value.replace(/(.{4})/g, '$1 ').trim();
  const day = (value: Date | string | null) => value ? new Date(value).toLocaleDateString('fr-CA', { dateStyle: 'medium' }) : '';

  onMount(() => { if (userId) loadContacts(userId); });
  // Arriving from a refused send: look up the named address once the mailbox is known.
  let asked = false;
  $effect(() => {
    const wanted = page.url.searchParams.get('address');
    if (asked || !wanted || !mailboxId) return;
    asked = true; void lookup(wanted);
  });

  async function unlock() {
    if (!deviceKey) return;
    busy = true; error = '';
    try { await pgpKeys.unlock(userId, mailboxId, deviceKey, passphrase); }
    catch { error = 'Phrase de passe incorrecte ou clé invalide.'; }
    finally { passphrase = ''; busy = false; }
  }

  async function sync() {
    if (!key) return;
    busy = true; error = ''; status = '';
    try { const conflicts = await syncContacts(userId, mailboxId, key); status = conflicts.length ? `Empreintes différentes entre cet appareil et le serveur pour : ${conflicts.join(', ')}. La version de cet appareil est gardée ; compare-les de nouveau.` : 'Carnet synchronisé.'; }
    catch (cause) { fail(cause); } finally { busy = false; }
  }

  async function lookup(value = address) {
    address = value.trim().toLowerCase(); armor = ''; fingerprint = ''; directoryFingerprint = '';
    busy = true; error = ''; status = '';
    try {
      const found = await lookupPgpRecipient(address);
      if (!found) throw new Error('Aucune clé dans l’annuaire de ce serveur. Demande la clé publique à ton correspondant.');
      armor = found.publicKeyArmored; directoryFingerprint = found.fingerprint;
    } catch (cause) { fail(cause); } finally { busy = false; }
  }

  async function save() {
    busy = true; error = ''; status = '';
    try {
      const contact = await verifyContact(address, armor, fingerprint);
      await updateContacts(userId, mailboxId, key, (list) => [...list.filter((item) => item.address !== contact.address), contact]);
      address = armor = fingerprint = directoryFingerprint = '';
      status = key ? 'Contact enregistré et sauvegardé chiffré sur le serveur.' : 'Contact enregistré sur cet appareil. Ouvre ta clé pour le sauvegarder sur le serveur.';
    } catch (cause) { fail(cause); } finally { busy = false; }
  }

  async function remove(target: string) {
    if (!confirm(`Retirer ${target} de tes contacts ? Tu devras comparer son empreinte de nouveau pour lui écrire.`)) return;
    busy = true; error = ''; status = '';
    try { await updateContacts(userId, mailboxId, key, (list) => list.filter((item) => item.address !== target), target); status = 'Contact retiré.'; }
    catch (cause) { fail(cause); } finally { busy = false; }
  }
</script>

<svelte:head><title>Contacts · PgMailCryP</title></svelte:head>
<main class="mx-auto grid w-full max-w-3xl grid-cols-[minmax(0,1fr)] gap-5 p-4 sm:p-8" data-contacts>
  <header class="grid gap-1">
    <h1 class="text-2xl font-semibold">Contacts</h1>
    <p class="text-sm text-muted-foreground">Les clés de tes correspondants, approuvées après comparaison de leur empreinte. Tu ne peux écrire qu’à ces adresses.</p>
  </header>
  {#if error}<p role="alert" class="rounded-md border border-destructive p-3 text-sm">{error}</p>{/if}
  {#if status}<p role="status" class="rounded-md border p-3 text-sm">{status}</p>{/if}

  {#if boxesQuery.loading}
    <p class="text-sm text-muted-foreground">Chargement…</p>
  {:else if !box}
    <p class="text-sm">Aucune boîte OpenPGP personnelle sur ce compte.</p>
  {:else}
    <section class="grid grid-cols-[minmax(0,1fr)] gap-2 rounded-xl border p-4 text-sm">
      {#if key}
        <p>{contacts.synced ? 'Carnet sauvegardé chiffré sur le serveur et signé par ta clé.' : contacts.error || 'Synchronisation…'}</p>
        <Button class="w-fit" variant="outline" disabled={busy} onclick={sync}>Synchroniser</Button>
      {:else if deviceKey && published?.current}
        <p>Ouvre ta clé pour récupérer le carnet sauvegardé sur le serveur et y enregistrer tes changements.</p>
        <form class="flex gap-2" onsubmit={(event) => { event.preventDefault(); void unlock(); }}>
          <input class="min-w-0 flex-1 rounded-md border bg-background p-2" type="password" placeholder="Phrase de passe" bind:value={passphrase} autocomplete="off" aria-label="Phrase de passe" />
          <Button type="submit" disabled={busy || !passphrase}>Déverrouiller</Button>
        </form>
      {:else}
        <p>Ta clé n’est pas sur cet appareil. <a class="underline" href={`/pgmailcryp?mailbox=${encodeURIComponent(mailboxId)}`}>Importe-la</a> pour récupérer ton carnet.</p>
      {/if}
    </section>

    <section class="grid grid-cols-[minmax(0,1fr)] gap-2" aria-labelledby="mine">
      <h2 id="mine" class="font-semibold">Mes contacts ({contacts.list.length})</h2>
      {#each contacts.list as contact (contact.address)}
        <div class="grid gap-1 rounded-lg border p-3 text-sm sm:grid-cols-[1fr_auto] sm:items-center" data-contact={contact.address}>
          <div class="min-w-0">
            <p class="truncate font-medium">{contact.address}</p>
            <p class="break-all font-mono text-xs text-muted-foreground">{group(contact.fingerprint)}</p>
          </div>
          <div class="flex gap-2">
            <Button size="sm" disabled={!key} title={key ? undefined : 'Ouvre ta clé pour écrire'} onclick={() => compose.start({ prefill: { mailboxId, pgp: { to: contact.address } } })}>Écrire</Button>
            <Button size="sm" variant="outline" disabled={busy} onclick={() => remove(contact.address)}>Retirer</Button>
          </div>
        </div>
      {:else}
        <p class="text-sm text-muted-foreground">Aucun contact pour l’instant.</p>
      {/each}
    </section>

    {#if suggestions.length}
      <section class="grid grid-cols-[minmax(0,1fr)] gap-2" aria-labelledby="server">
        <h2 id="server" class="font-semibold">Correspondants de ce serveur</h2>
        <p class="text-xs text-muted-foreground">Adresses @{box.address.split('@')[1]} à qui tu as déjà écrit, absentes de ce carnet (par exemple après l’effacement de Tor Browser).</p>
        {#each suggestions as item (item.address)}
          <div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border p-3 text-sm" data-suggestion={item.address}>
            <span class="min-w-0 truncate">{item.address}{#if item.lastSentAt}<span class="text-muted-foreground"> · dernier envoi {day(item.lastSentAt)}</span>{/if}</span>
            {#if item.fingerprint}<Button size="sm" variant="outline" disabled={busy} onclick={() => lookup(item.address)}>Comparer et ajouter</Button>{:else}<span class="text-xs text-muted-foreground">Pas de clé publiée</span>{/if}
          </div>
        {/each}
      </section>
    {/if}

    <section class="grid grid-cols-[minmax(0,1fr)] gap-3 rounded-xl border p-4" aria-labelledby="add">
      <h2 id="add" class="font-semibold">Ajouter un contact</h2>
      <div class="flex flex-wrap gap-2">
        <input class="min-w-0 flex-1 rounded-md border bg-background p-2 text-sm" type="email" placeholder="adresse@domaine" bind:value={address} aria-label="Adresse du contact" />
        <Button variant="outline" disabled={busy || !address.trim()} onclick={() => lookup()}>Chercher sa clé</Button>
      </div>
      {#if directoryFingerprint}
        <div class="grid gap-1 rounded-md bg-muted p-3 text-sm">
          <p>Empreinte annoncée par ce serveur :</p>
          <p class="break-all font-mono">{group(directoryFingerprint)}</p>
          <p class="text-xs text-muted-foreground">Demande à {address} de te lire son empreinte par un autre moyen (en personne, par téléphone, par Signal), puis tape-la ci-dessous. Ne la copie pas d’ici.</p>
        </div>
      {/if}
      <details class="text-sm" open={!directoryFingerprint && !!address && !!error}>
        <summary class="cursor-pointer">Coller une clé publique reçue autrement</summary>
        <textarea class="mt-2 min-h-24 w-full rounded-md border bg-background p-2 font-mono text-xs" bind:value={armor} aria-label="Clé publique du contact"></textarea>
      </details>
      <label class="grid gap-1 text-sm">Empreinte complète comparée<input class="rounded-md border bg-background p-2 font-mono" bind:value={fingerprint} autocomplete="off" /></label>
      <Button class="w-fit" disabled={busy || !address || !armor || !fingerprint} onclick={save}>Enregistrer le contact</Button>
    </section>
  {/if}
</main>
