<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  let { accountId, address, tor, admin, onopen }: { accountId: string; address: string; tor: boolean; admin: boolean; onopen: () => void } = $props();
  let noted = $state(false), copied = $state(false);
  async function copy() { try { await navigator.clipboard.writeText(accountId); copied = true; } catch { copied = false; } }
</script>

<section class="grid gap-4 rounded-xl border p-5" aria-live="polite">
  <p>Ton identifiant de connexion, tiré au hasard par le serveur :</p>
  <p class="rounded-md border bg-muted p-4 text-center font-mono text-2xl tracking-widest" data-account-id>{accountId}</p>
  <p>Ton adresse : <strong class="font-mono">{address}</strong></p>
  <p class="text-sm text-muted-foreground">Note-le maintenant : pour te connecter il te faudra cet identifiant, ta phrase de passe et, sur un autre appareil{tor ? ' ou après fermeture de Tor Browser' : ''}, le fichier de sauvegarde de ta clé.</p>
  <button type="button" class="w-fit rounded-md border px-4 py-2" onclick={copy}>{copied ? 'Copié' : 'Copier l’identifiant'}</button>
  <label class="flex items-start gap-2"><input type="checkbox" bind:checked={noted} /> J’ai noté mon identifiant.</label>
  {#if admin}<p class="text-sm">Ensuite : active la double authentification (TOTP{tor ? '' : ' et une passkey'}) et enregistre ses codes de secours.</p>{/if}
  <button type="button" class="w-fit rounded-md bg-primary px-4 py-3 text-primary-foreground disabled:opacity-50" disabled={!noted} onclick={onopen}>Ouvrir ma boîte</button>
</section>
