<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import * as openpgp from 'openpgp';
  import { goto } from '$app/navigation';
  import Logo from '$lib/components/Logo.svelte';
  import { completeAccountRemote, reserveAccountRemote } from '$lib/rpc/setup.remote';
  import { keepSignedInKey, signInWithKey, signText } from '$lib/client/pgp-auth';
  import { accountStatement } from '$lib/shared/pgp-proof';
  import AccountCreated from './account-created.svelte';

  // One page for the administrator (setup token) and self-registration. No
  // password exists: this browser generates the mailbox's OpenPGP key, the
  // passphrase protects it, and its signature proves ownership to the server.
  let { token, transport, tor }: { token?: string; domain?: string; transport?: string; tor: boolean } = $props();
  const admin = $derived(!!token);

  let name = $state(''), invitation = $state(''), passphrase = $state(''), confirmation = $state('');
  let busy = $state(false), message = $state('');
  let step = $state<'form' | 'backup' | 'done'>('form');
  let downloaded = $state(false), saved = $state(false);
  let pending = $state.raw<{ reservation: string; accountId: string; address: string; key: openpgp.PrivateKey; armored: string; publicKeyArmored: string; signature: string } | null>(null);
  let created = $state<{ accountId: string; address: string } | null>(null);

  async function prepare(event: SubmitEvent) {
    event.preventDefault();
    message = '';
    if (passphrase.length < 12) { message = 'La phrase de passe fait au moins 12 caractères.'; return; }
    if (passphrase !== confirmation) { message = 'Les deux phrases de passe diffèrent.'; return; }
    busy = true;
    try {
      const reserved = await reserveAccountRemote(token ? { name, setupToken: token } : { name, invitation });
      if (!reserved.success) { message = reserved.message; return; }
      const { privateKey } = await openpgp.generateKey({ type: 'curve25519', userIDs: [{ email: reserved.address }], format: 'object' });
      const armored = (await openpgp.encryptKey({ privateKey, passphrase })).armor();
      const fingerprint = privateKey.getFingerprint().toUpperCase();
      const signature = await signText(privateKey, accountStatement({ origin: window.location.origin, account: reserved.address, fingerprint, challenge: reserved.challenge }));
      pending = { reservation: reserved.reservation, accountId: reserved.accountId, address: reserved.address, key: privateKey, armored, publicKeyArmored: privateKey.toPublic().armor(), signature };
      passphrase = confirmation = '';
      step = 'backup';
    } catch {
      message = 'La préparation du compte a échoué. Réessaie.';
    } finally { busy = false; }
  }

  function download() {
    if (!pending) return;
    const url = URL.createObjectURL(new Blob([pending.armored], { type: 'application/pgp-keys' }));
    const link = document.createElement('a');
    link.href = url; link.download = `pgmailcryp-${pending.accountId}-cle-privee.asc`; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    downloaded = true;
  }

  async function finish() {
    if (!pending || !downloaded || !saved) return;
    busy = true; message = '';
    try {
      const result = await completeAccountRemote({ reservation: pending.reservation, publicKeyArmored: pending.publicKeyArmored, signature: pending.signature });
      if (!result.success) { message = result.message; return; }
      // Sign in right away with the same key and keep it on this device. A
      // failure here only means signing in again: the account exists.
      try {
        await signInWithKey(pending.address, pending.key);
        await keepSignedInKey({ key: pending.key, armored: pending.armored });
      } catch { /* the identifier is shown below either way */ }
      created = { accountId: pending.accountId, address: pending.address };
      step = 'done';
    } catch {
      message = 'La création du compte a échoué. Réessaie.';
    } finally { busy = false; }
  }

  async function open() {
    pending = null;
    await goto('/', { invalidateAll: true });
  }
</script>

<svelte:head><title>{admin ? 'Installer PgMailCryP' : 'Créer un compte PgMailCryP'}</title><meta name="referrer" content="no-referrer" /></svelte:head>
<main class="mx-auto grid min-h-screen max-w-xl content-center gap-6 px-5 py-10">
  <header class="space-y-3">
    <Logo size={56} />
    <h1 class="text-3xl font-semibold">{step === 'done' ? 'Compte créé' : admin ? 'Configurer ta messagerie' : 'Créer un compte'}</h1>
    {#if step === 'form'}
      <p class="text-muted-foreground">Aucun courriel ni mot de passe. Le serveur tire au hasard ton identifiant, ton navigateur crée ta clé OpenPGP et ta phrase de passe la protège. Elle ne quitte jamais cet appareil.</p>
    {/if}
  </header>

  {#if step === 'done' && created}
    <AccountCreated accountId={created.accountId} address={created.address} {tor} {admin} onopen={open} />
  {:else if step === 'backup' && pending}
    <section class="grid gap-4 rounded-xl border p-5" aria-live="polite">
      <h2 class="text-xl font-semibold">Sauvegarde ta clé</h2>
      <p>Ta clé privée est le seul moyen d’entrer dans ta boîte et de lire tes messages. Personne, pas même l’administrateur, ne peut la recréer.</p>
      <p class="text-sm text-muted-foreground">Le fichier est chiffré par ta phrase de passe. Range-le hors de cet appareil (clé USB, gestionnaire de mots de passe).{tor ? ' Tor Browser efface tout à la fermeture : sans ce fichier, tu ne pourras plus te connecter.' : ''}</p>
      <button type="button" class="w-fit rounded-md border px-4 py-2" onclick={download}>{downloaded ? 'Télécharger à nouveau' : 'Télécharger la sauvegarde chiffrée'}</button>
      <label class="flex items-start gap-2"><input type="checkbox" bind:checked={saved} disabled={!downloaded} /> J’ai rangé ce fichier en lieu sûr et je connais ma phrase de passe.</label>
      {#if message}<p role="alert" class="text-sm text-destructive">{message}</p>{/if}
      <button type="button" class="rounded-md bg-primary px-4 py-3 text-primary-foreground disabled:opacity-50" disabled={busy || !downloaded || !saved} onclick={finish}>{busy ? 'Création en cours…' : 'Créer mon compte et ma boîte'}</button>
    </section>
  {:else}
    {#if admin}
      <section class="grid gap-2 rounded-xl border p-5" aria-label="Installation">
        <p>Transport SMTP : {transport === 'ready' ? 'Stalwart joignable, authentification réussie.' : 'À vérifier. Tu pourras consulter son état après connexion.'}</p>
        <p class="text-sm text-muted-foreground">Le DNS public, la réception et l’envoi Internet s’activent séparément, depuis le serveur.</p>
      </section>
    {/if}
    <form class="grid gap-4 rounded-xl border p-5" onsubmit={prepare}>
      <h2 class="text-xl font-semibold">{admin ? 'Ton compte administrateur' : 'Ton compte'}</h2>
      {#if !admin}
        <label class="grid gap-2">Code d’invitation<input class="rounded-md border bg-background p-2 font-mono" bind:value={invitation} required maxlength="64" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="XXXXX-XXXXX-XXXXX-XXXXX" /></label>
        <p class="text-sm text-muted-foreground">Remis par l’administrateur du serveur. Chaque code ne sert qu’une fois.</p>
      {/if}
      <label class="grid gap-2">Pseudo affiché<input class="rounded-md border bg-background p-2" bind:value={name} required maxlength="40" autocomplete="off" spellcheck="false" /></label>
      <p class="text-sm text-muted-foreground">Visible par tes destinataires, à l’intérieur du message chiffré. Il ne sert pas à te connecter.</p>
      <label class="grid gap-2">Phrase de passe (12 caractères minimum)<input class="rounded-md border bg-background p-2" type="password" bind:value={passphrase} required minlength="12" maxlength="1024" autocomplete="new-password" /></label>
      <label class="grid gap-2">Confirme la phrase de passe<input class="rounded-md border bg-background p-2" type="password" bind:value={confirmation} required minlength="12" maxlength="1024" autocomplete="new-password" /></label>
      <p class="text-sm text-muted-foreground">Aucune réinitialisation possible : une phrase de plusieurs mots est plus facile à retenir et plus solide.</p>
      {#if message}<p role="alert" class="text-sm text-destructive">{message}</p>{/if}
      <button class="rounded-md bg-primary px-4 py-3 text-primary-foreground disabled:opacity-50" type="submit" disabled={busy}>{busy ? 'Création de ta clé…' : 'Continuer'}</button>
      {#if !admin}<p class="text-sm"><a class="underline underline-offset-4" href="/login">J’ai déjà un identifiant</a></p>{/if}
    </form>
  {/if}
</main>
