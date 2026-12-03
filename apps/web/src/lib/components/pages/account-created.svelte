<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  let { accountId, address, tor, admin }: { accountId: string; address: string; tor: boolean; admin: boolean } = $props();
  let noted = $state(false), copied = $state(false);
  async function copy() { try { await navigator.clipboard.writeText(accountId); copied = true; } catch { copied = false; } }
</script>

<section class="grid gap-4 rounded-xl border p-5" aria-live="polite">
  <h1 class="text-2xl font-semibold">Compte créé</h1>
  <p>Ton identifiant de connexion, tiré au hasard par le serveur :</p>
  <p class="rounded-md border bg-muted p-4 text-center font-mono text-2xl tracking-widest" data-account-id>{accountId}</p>
  <p>Ton adresse : <strong class="font-mono">{address}</strong></p>
  <p class="text-sm text-muted-foreground">Note-le maintenant. Il n’est envoyé nulle part et il n’existe pas de récupération par courriel.{tor ? ' Tor Browser oublie tout à sa fermeture.' : ''}</p>
  <button type="button" class="w-fit rounded-md border px-4 py-2" onclick={copy}>{copied ? 'Copié' : 'Copier l’identifiant'}</button>
  <label class="flex items-start gap-2"><input type="checkbox" bind:checked={noted} /> J’ai noté mon identifiant et mon mot de passe.</label>
  <p class="text-sm">Après connexion : {admin ? `active la double authentification (TOTP${tor ? '' : ' et une passkey'}), enregistre ses codes de secours, puis ` : ''}crée ta clé OpenPGP sur ton appareil et exporte sa sauvegarde chiffrée.</p>
  <a class="w-fit rounded-md bg-primary px-4 py-3 text-primary-foreground aria-disabled:pointer-events-none aria-disabled:opacity-50" aria-disabled={!noted} href={noted ? "/login" : undefined}>Me connecter</a>
</section>
