<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import { invalidateAll } from '$app/navigation';
  import { resolve } from '$app/paths';
  import { createInvitationsRemote, revokeInvitationRemote, setInboundPlaintextRemote, setMemberSendRemote } from '$lib/rpc/installation.remote';
  import type { PageProps } from './$types';
  let { data }: PageProps = $props();
  let checking = $state(false), saving = $state(false), sendMessage = $state('');
  let inviteCount = $state(1), inviting = $state(false), inviteMessage = $state(''), freshCodes = $state<string[]>([]);
  const refusal = (cause: unknown, fallback: string) => { const body = (cause as { body?: { message?: unknown } } | null)?.body; return typeof body?.message === 'string' ? body.message : fallback; };
  async function drawInvitations() {
    inviting = true; inviteMessage = '';
    try { freshCodes = (await createInvitationsRemote(inviteCount)).codes; await invalidateAll(); }
    catch (cause) { inviteMessage = refusal(cause, 'Les invitations n’ont pas pu être créées.'); }
    finally { inviting = false; }
  }
  async function revoke(id: string) {
    inviting = true; inviteMessage = '';
    try { await revokeInvitationRemote(id); await invalidateAll(); inviteMessage = 'Invitation retirée.'; }
    catch (cause) { inviteMessage = refusal(cause, 'L’invitation n’a pas pu être retirée.'); }
    finally { inviting = false; }
  }
  const day = (date: Date | string) => new Date(date).toLocaleString('fr-CA', { dateStyle: 'medium', timeStyle: 'short' });
  let inboundMessage = $state('');
  async function chooseInbound(value: 'reject' | 'accept') {
    saving = true; inboundMessage = '';
    try { await setInboundPlaintextRemote(value); await invalidateAll(); inboundMessage = 'Réglage enregistré. Il s’applique au prochain message reçu.'; }
    catch (cause) { const body = (cause as { body?: { message?: unknown } } | null)?.body; inboundMessage = typeof body?.message === 'string' ? body.message : 'Le réglage n’a pas pu être enregistré.'; }
    finally { saving = false; }
  }
  async function chooseMemberSend(value: 'internal' | 'external') {
    saving = true; sendMessage = '';
    try { await setMemberSendRemote(value); await invalidateAll(); sendMessage = 'Réglage enregistré. Il s’applique aussi aux messages encore en file.'; }
    catch (cause) { const body = (cause as { body?: { message?: unknown } } | null)?.body; sendMessage = typeof body?.message === 'string' ? body.message : 'Le réglage n’a pas pu être enregistré.'; }
    finally { saving = false; }
  }
</script>
<svelte:head><title>Installation · PgMailCryP</title></svelte:head>
<main class="mx-auto grid w-full max-w-4xl gap-6 p-5 sm:p-8">
  <header class="space-y-2"><p class="text-sm font-medium">PgMailCryP</p><h1 class="text-3xl font-semibold">Ta messagerie</h1><p>Application et transport sont installés ensemble sur ton serveur.</p></header>
  <section class="grid gap-3 rounded-xl border p-5"><h2 class="text-xl font-semibold">État de l’installation</h2>
    <p>Domaine : <strong>{data.installation.domain}</strong></p>
    <p>Routage local : {data.installation.domainConfigured ? 'configuré' : 'à vérifier'}</p>
    <p role="status">Stalwart et son pont : {data.installation.transport.state === 'ready' ? 'joignables et authentifiés' : data.installation.transport.state === 'unconfigured' ? 'configuration manquante' : 'indisponibles ; les livraisons en attente doivent être conservées'}</p>
    <button class="w-fit rounded-md border px-4 py-2 disabled:opacity-50" disabled={checking} onclick={async () => { checking = true; try { await invalidateAll(); } finally { checking = false; } }}>{checking ? 'Vérification…' : 'Vérifier le transport'}</button>
    <p class="text-sm text-muted-foreground">Environnement local de test. Ces vérifications ne prouvent ni la configuration du DNS public ni la livraison des courriels Internet.</p>
  </section>
  <section class="grid gap-3 rounded-xl border p-5" aria-labelledby="member-send"><h2 id="member-send" class="text-xl font-semibold">Envoi des membres</h2>
    <p>Les personnes inscrites sur ton serveur peuvent écrire :</p>
    <fieldset class="grid gap-2" disabled={saving}>
      <label class="flex items-start gap-2"><input type="radio" name="member-send" value="internal" checked={data.installation.memberSend === 'internal'} onchange={() => chooseMemberSend('internal')} /><span><strong>Seulement aux adresses internes</strong> (@{data.installation.domain})</span></label>
      <label class="flex items-start gap-2"><input type="radio" name="member-send" value="external" checked={data.installation.memberSend === 'external'} onchange={() => chooseMemberSend('external')} /><span><strong>Aussi vers d’autres serveurs</strong>, par exemple d’autres serveurs PgMailCryP</span></label>
    </fieldset>
    {#if sendMessage}<p role="status" class="text-sm">{sendMessage}</p>{/if}
    <p class="text-sm text-muted-foreground">Ton compte administrateur n’est jamais limité. L’envoi vers d’autres serveurs exige aussi que l’envoi Internet soit ouvert sur le serveur, et le destinataire doit avoir une clé OpenPGP. Tout message externe part de ton domaine : un membre qui abuse peut nuire à sa réputation.</p>
  </section>
  <section class="grid gap-3 rounded-xl border p-5" aria-labelledby="inbound-plaintext"><h2 id="inbound-plaintext" class="text-xl font-semibold">Courriels reçus d’Internet</h2>
    <fieldset class="grid gap-2" disabled={saving}>
      <label class="flex items-start gap-2"><input type="radio" name="inbound-plaintext" value="reject" checked={data.installation.inboundPlaintext === 'reject'} onchange={() => chooseInbound('reject')} /><span><strong>Seulement les courriels chiffrés OpenPGP</strong> (PGP/MIME). Les autres sont refusés pendant la connexion SMTP : l’expéditeur reçoit l’erreur et rien n’est conservé ici.</span></label>
      <label class="flex items-start gap-2"><input type="radio" name="inbound-plaintext" value="accept" checked={data.installation.inboundPlaintext === 'accept'} onchange={() => chooseInbound('accept')} /><span><strong>Accepter aussi les courriels en clair</strong>, chiffrés pour le destinataire dès leur arrivée. Le serveur les voit en clair au moment de la réception.</span></label>
    </fieldset>
    {#if inboundMessage}<p role="status" class="text-sm">{inboundMessage}</p>{/if}
    <p class="text-sm text-muted-foreground">Les messages entre comptes de ce serveur sont toujours chiffrés. Les métadonnées SMTP (expéditeur, destinataire, heure) restent visibles dans tous les cas.</p>
  </section>
  <section class="grid gap-3 rounded-xl border p-5" aria-labelledby="invitations"><h2 id="invitations" class="text-xl font-semibold">Invitations</h2>
    <p>{data.installation.registration ? 'Les inscriptions sont ouvertes, sur invitation : chaque nouveau compte demande un code à usage unique, valable 7 jours.' : 'Les inscriptions sont fermées sur ce serveur. Les codes ne serviront qu’une fois l’installateur relancé avec --registration open.'}</p>
    <div class="flex flex-wrap items-end gap-3">
      <label class="grid gap-1 text-sm">Nombre<input class="w-20 rounded-md border bg-background p-2" type="number" min="1" max="10" bind:value={inviteCount} /></label>
      <button class="rounded-md bg-primary px-4 py-2 text-primary-foreground disabled:opacity-50" disabled={inviting} onclick={drawInvitations}>{inviting ? 'Création…' : 'Créer des codes'}</button>
    </div>
    {#if freshCodes.length}<div class="grid gap-2 rounded-md border border-primary p-4" role="status"><p class="font-medium">Copie ces codes maintenant : ils ne seront plus jamais affichés.</p>
      {#each freshCodes as code (code)}<code class="select-all font-mono text-lg">{code}</code>{/each}
      <p class="text-sm text-muted-foreground">Remets chaque code par un canal privé, avec la clé d’accès Tor de la personne.</p></div>{/if}
    {#if inviteMessage}<p role="status" class="text-sm">{inviteMessage}</p>{/if}
    {#each data.installation.invitations as invite (invite.id)}<div class="flex flex-wrap items-center justify-between gap-2 rounded-md border p-3 text-sm"><span>Créée le {day(invite.createdAt)} · expire le {day(invite.expiresAt)}</span><button class="rounded-md border px-3 py-1 disabled:opacity-50" disabled={inviting} onclick={() => revoke(invite.id)}>Retirer</button></div>
    {:else}<p class="text-sm text-muted-foreground">Aucune invitation active.</p>{/each}
  </section>
  <section class="grid gap-3 rounded-xl border p-5"><h2 class="text-xl font-semibold">Tes boîtes personnelles</h2>
    {#each data.installation.mailboxes as box (box.id)}<div class="grid gap-2 rounded-md border p-4"><p class="font-medium">{box.address}</p><p class="text-sm">{box.fingerprint ? 'Clé publique publiée. La clé privée reste sur tes appareils.' : 'Crée ou importe ta clé sur cet appareil, puis publie sa partie publique avant de recevoir du courrier.'}</p><a class="w-fit rounded-md bg-primary px-4 py-2 text-primary-foreground" href={`${resolve('/pgmailcryp')}?mailbox=${encodeURIComponent(box.id)}`}>{box.fingerprint ? 'Ouvrir ma messagerie' : 'Configurer ma clé sur cet appareil'}</a></div>
    {:else}<p>Aucune boîte personnelle autorisée. Les installations déjà peuplées conservent leurs comptes ; utilise la gestion des domaines et boîtes pour compléter leur configuration.</p>{/each}
  </section>
  <section class="grid gap-2 rounded-xl border p-5"><h2 class="text-xl font-semibold">Conserver l’accès à tes messages</h2><p>Exporte ta clé privée chiffrée et garde une sauvegarde hors de ce navigateur. Le serveur ne pourra pas la récupérer pour toi.</p><p class="text-sm text-muted-foreground">Un courriel ordinaire reste lisible pendant son arrivée SMTP, avant son chiffrement de stockage.</p></section>
</main>
