<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import { bundledSetupRemote, registerRemote } from '$lib/rpc/setup.remote';
  import { bundledRegistrationSchema, bundledSetupSchema } from '$lib/shared/model/auth.zod.schema';
  import AccountCreated from './account-created.svelte';
  // One form for both the administrator (setup token) and self-registration.
  let { token, domain, transport, tor }: { token?: string; domain: string; transport?: string; tor: boolean } = $props();
  const admin = $derived(!!token);
  // Same fields and result shape; the setup token only adds a hidden field.
  const remote = (token ? bundledSetupRemote : registerRemote) as typeof registerRemote;
  const schema = (token ? bundledSetupSchema : bundledRegistrationSchema) as typeof bundledRegistrationSchema;
  const { fields } = remote;
  let busy = $state(false), message = $state('');
  let created = $state<{ accountId: string; address: string } | null>(null);
</script>

<svelte:head><title>{admin ? 'Installer PgMailCryP' : 'Créer un compte PgMailCryP'}</title><meta name="referrer" content="no-referrer" /></svelte:head>
<main class="mx-auto grid min-h-screen max-w-2xl content-center gap-6 px-5 py-10">
  {#if created}
    <AccountCreated accountId={created.accountId} address={created.address} {tor} {admin} />
  {:else}
    <header class="space-y-3"><p class="text-sm font-medium">PgMailCryP · {domain}</p><h1 class="text-3xl font-semibold">{admin ? 'Configurer ta messagerie' : 'Créer un compte'}</h1>
      <p>Aucun courriel externe n’est demandé. Le serveur tire au hasard ton identifiant de connexion, qui devient aussi ton adresse <strong>identifiant@{domain}</strong>. Ton pseudo est le nom affiché aux personnes à qui tu écris.</p></header>
    {#if admin}
      <section class="grid gap-2 rounded-xl border p-5" aria-label="Installation">
        <p>Transport SMTP : {transport === 'ready' ? 'Stalwart joignable, authentification réussie.' : 'À vérifier. Tu pourras consulter son état après connexion.'}</p>
        <p class="text-sm text-muted-foreground">Le DNS public, la réception et l’envoi Internet s’activent séparément, depuis le serveur.</p>
      </section>
    {/if}
    <form class="grid gap-4 rounded-xl border p-5" {...remote.preflight(schema).enhance(async ({ submit }) => {
      busy = true; message = '';
      try {
        // No page refresh: once an account exists, /setup redirects to the login
        // page, which would hide the identifier before it is copied.
        await submit().updates(); const result = remote.result; if (result?.success) created = { accountId: result.accountId, address: result.address }; else message = result?.message ?? 'Création impossible.'; }
      catch { message = 'La création a échoué. Réessaie.'; }
      finally { busy = false; }
    })}>
      <h2 class="text-xl font-semibold">{admin ? 'Ton compte administrateur' : 'Ton compte'}</h2>
      {#if token}<input type="hidden" {...bundledSetupRemote.fields.setupToken.as('text')} value={token} />{/if}
      {#if !admin}<label class="grid gap-2">Code d’invitation<input class="rounded-md border bg-background p-2 font-mono" {...fields.invitation.as('text')} required maxlength="64" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="XXXXX-XXXXX-XXXXX-XXXXX" /></label>
      <p class="text-sm text-muted-foreground">Remis par l’administrateur du serveur. Chaque code ne sert qu’une fois.</p>{/if}
      <label class="grid gap-2">Pseudo affiché<input class="rounded-md border bg-background p-2" {...fields.name.as('text')} required maxlength="40" autocomplete="off" spellcheck="false" /></label>
      <p class="text-sm text-muted-foreground">Visible par tes destinataires, à l’intérieur du message chiffré. Il ne sert pas à te connecter.</p>
      <label class="grid gap-2">Mot de passe (12 caractères minimum)<input class="rounded-md border bg-background p-2" {...fields.password.as('password')} required minlength="12" autocomplete="new-password" /></label>
      <p class="text-sm text-muted-foreground">Il n’existe pas de réinitialisation par courriel : conserve ce mot de passe dans un gestionnaire de mots de passe.</p>
      {#each fields.allIssues() ?? [] as issue}<p role="alert" class="text-sm text-destructive">{issue.message}</p>{/each}
      {#if message}<p role="alert" class="text-sm text-destructive">{message}</p>{/if}
      <button class="rounded-md bg-primary px-4 py-3 text-primary-foreground disabled:opacity-50" type="submit" disabled={busy}>{busy ? 'Création en cours…' : 'Créer mon compte et ma boîte'}</button>
      {#if !admin}<p class="text-sm"><a class="underline underline-offset-4" href="/login">J’ai déjà un identifiant</a></p>{/if}
    </form>
  {/if}
</main>
