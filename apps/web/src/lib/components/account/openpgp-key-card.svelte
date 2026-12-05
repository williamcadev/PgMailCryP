<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
	// The account's mailbox key: fingerprint, backup test, a fresh Argon2
	// backup, the revocation certificate, rotation and replacement. Every
	// action opens the key here with its passphrase; the server only gets
	// public keys and signatures.
	import KeyRoundIcon from '@lucide/svelte/icons/key-round';
	import * as Card from '$lib/components/ui/card/index.js';
	import { Button } from '$lib/components/ui/button';
	import { toast } from 'svelte-sonner';
	import { myMailboxes } from '$lib/rpc/mailbox.remote';
	import { mailboxPgpKeyHistory, mailboxPgpPublicKey } from '$lib/rpc/pgp.remote';
	import { downloadText, usesArgon2, usesRfc9580 } from '$lib/client/pgp-keyring';
	import { loadDeviceKey } from '$lib/client/pgp-local';
	import { freshBackup, replaceKey, revocationFile, rotateKey } from '$lib/client/pgp-key-actions';
	import { authClient } from '$lib/client/auth-client';
	import * as openpgp from 'openpgp';
	import BackupTest from './backup-test.svelte';

	// Reactive queries, as the other account cards use them.
	const mailboxesQ = myMailboxes();
	const box = $derived(mailboxesQ.current?.find((item) => item.isPersonal) ?? null);
	const publishedQ = $derived(box ? mailboxPgpPublicKey(box.id) : undefined);
	const historyQ = $derived(box ? mailboxPgpKeyHistory(box.id) : undefined);
	const published = $derived(publishedQ?.current ?? null);
	let modern = $state(false);
	$effect(() => { const armored = published?.publicKeyArmored; modern = false; if (armored) usesRfc9580(armored).then((value) => { modern = value; }, () => {}); });
	const history = $derived(historyQ?.current ?? []);
	const grouped = (value: string) => value.replace(/(.{4})/g, '$1 ').trim();

	let deviceArgon2 = $state<boolean | null>(null);
	$effect(() => {
		const id = box?.id;
		if (!id) return;
		void authClient.getSession().then(async (session) => {
			const device = session.data ? loadDeviceKey(localStorage, session.data.user.id, id) : null;
			deviceArgon2 = device ? usesArgon2(await openpgp.readPrivateKey({ armoredKey: device.privateKeyArmored })) : null;
		}).catch(() => { deviceArgon2 = null; });
	});

	let passphrase = $state(''), file = $state<File | null>(null), busy = $state<string | null>(null);
	let pendingBackup = $state<{ name: string; text: string } | null>(null);
	let confirmReplace = $state(false);

	type Box = { id: string; address: string };
	async function act(label: string, run: (target: Box, typed: string) => Promise<{ name: string; text: string }>, mandatoryBackup = false) {
		if (!box || !passphrase) { toast.error('Entre ta phrase de passe.'); return; }
		busy = label;
		const typed = passphrase; passphrase = '';
		try {
			const result = await run(box, typed);
			if (mandatoryBackup) pendingBackup = { name: result.name, text: result.text };
			downloadText(result.name, result.text);
			if (label === 'backup') deviceArgon2 = true;
			if (mandatoryBackup) await Promise.all([mailboxPgpPublicKey(box!.id).refresh(), mailboxPgpKeyHistory(box!.id).refresh()]);
			toast.success(mandatoryBackup ? 'Clé changée. Range la nouvelle sauvegarde : l’ancienne ne suffit plus.' : 'Fichier téléchargé.');
		} catch (cause) {
			toast.error(cause instanceof Error ? cause.message : 'Action impossible.');
		} finally { busy = null; }
	}
	const reasonLabel: Record<string, string> = { rotated: 'sous-clé remplacée', replaced: 'clé remplacée (révoquée)', revoked: 'clé révoquée' };
</script>

<Card.Card class="lg:col-span-2">
	<Card.CardHeader>
		<Card.CardTitle class="flex items-center gap-2"><KeyRoundIcon class="size-4" /> Ma clé OpenPGP</Card.CardTitle>
		<Card.CardDescription>Elle te connecte et ouvre ton courrier. Personne ne peut la recréer : garde une sauvegarde testée et un certificat de révocation.</Card.CardDescription>
	</Card.CardHeader>
	<Card.CardContent class="grid gap-6">
		{#if !box || !published}
			<p class="text-sm text-muted-foreground">Aucune clé publiée pour ce compte.</p>
		{:else}
			<div class="grid gap-1 text-sm">
				<p>Empreinte : <span class="font-mono">{grouped(published.fingerprint)}</span></p>
				<p class="text-muted-foreground">Compare-la avec tes correspondants par un autre canal (en personne, téléphone).</p>
				{#if published.revokedAt}<p class="text-destructive">Cette clé est révoquée.</p>{/if}
				{#if modern && !published.revokedAt}
					<p role="status" class="rounded-md border border-amber-500/50 bg-amber-500/10 p-2 text-xs">Ta clé utilise les algorithmes RFC 9580 (Ed25519/X25519 nouveaux formats). Thunderbird, GnuPG 2.4 et la plupart des logiciels ne peuvent pas encore t’écrire avec. Remplace-la ci-dessous (« Remplacer ma clé ») : la nouvelle clé sera compatible, l’ancienne publiée révoquée. Garde la nouvelle sauvegarde chiffrée.</p>
				{/if}
				{#if deviceArgon2 === false}<p class="text-amber-600 dark:text-amber-400">La copie de cet appareil utilise l’ancienne protection. Télécharge une nouvelle sauvegarde : elle passera à Argon2.</p>{/if}
			</div>

			<section class="grid gap-2">
				<h3 class="font-medium">Tester ma sauvegarde</h3>
				<p class="text-sm text-muted-foreground">Perdre le fichier et la phrase de passe, c’est perdre le compte. Vérifie que ton fichier s’ouvre et contient ta clé actuelle.</p>
				<BackupTest fingerprint={published.fingerprint} publicKeyArmored={published.publicKeyArmored} />
			</section>

			{#if pendingBackup}
				<div role="alert" class="grid gap-2 rounded-lg border border-amber-500 p-3 text-sm">
					<p>Ta clé a changé : seule la nouvelle sauvegarde contient la nouvelle clé. Range-la, puis teste-la ci-dessus.</p>
					<Button variant="outline" class="w-fit" onclick={() => pendingBackup && downloadText(pendingBackup.name, pendingBackup.text)}>Télécharger à nouveau</Button>
				</div>
			{/if}

			<section class="grid gap-3">
				<h3 class="font-medium">Actions sur la clé</h3>
				<label class="grid gap-1 text-sm">Phrase de passe<input class="rounded-md border bg-background p-2" type="password" bind:value={passphrase} autocomplete="off" /></label>
				<label class="grid gap-1 text-sm">Fichier de sauvegarde (si la clé n’est pas sur cet appareil)<input class="w-full min-w-0" type="file" accept=".asc,.pgp,.gpg,.key,text/plain" onchange={(event) => { file = (event.currentTarget as HTMLInputElement).files?.[0] ?? null; }} /></label>
				<div class="flex flex-wrap gap-2">
					<Button variant="outline" disabled={!!busy} onclick={() => act('backup', (target, typed) => freshBackup(target, typed, file))}>{busy === 'backup' ? 'Préparation…' : 'Nouvelle sauvegarde (Argon2)'}</Button>
					<Button variant="outline" disabled={!!busy} onclick={() => act('revocation', (target, typed) => revocationFile(target, typed, file))}>{busy === 'revocation' ? 'Préparation…' : 'Certificat de révocation'}</Button>
					<Button variant="outline" disabled={!!busy || !!published.revokedAt} onclick={() => act('rotate', (target, typed) => rotateKey(target, typed, file), true)}>{busy === 'rotate' ? 'Rotation…' : 'Faire tourner la sous-clé'}</Button>
				</div>
				<p class="text-xs text-muted-foreground">Le certificat de révocation permet de retirer la clé si tu la perds ou si on te la vole (lien « Clé perdue ou volée ? » de la page de connexion). Range-le à part : quiconque l’a peut révoquer ta clé. La rotation garde ton empreinte : tes contacts n’ont rien à refaire.</p>
				<div class="grid gap-2 rounded-lg border border-destructive/40 p-3">
					<p class="text-sm font-medium">Clé compromise ?</p>
					<p class="text-xs text-muted-foreground">Crée une nouvelle clé et publie l’ancienne révoquée. Ton empreinte change : chaque correspondant devra la comparer à nouveau. L’ancienne clé reste dans ta sauvegarde, seulement pour lire le courrier plus ancien.</p>
					<label class="flex items-start gap-2 text-sm"><input type="checkbox" bind:checked={confirmReplace} /> Je remplace ma clé et je préviendrai mes correspondants.</label>
					<Button variant="destructive" class="w-fit" disabled={!!busy || !confirmReplace || !!published.revokedAt} onclick={() => act('replace', (target, typed) => replaceKey(target, typed, file), true)}>{busy === 'replace' ? 'Remplacement…' : 'Remplacer ma clé'}</Button>
				</div>
			</section>

			{#if history.length}
				<section class="grid gap-1 text-sm">
					<h3 class="font-medium">Clés précédentes</h3>
					<ul class="grid gap-1">{#each history as item (item.fingerprint + item.retiredAt)}<li><span class="font-mono text-xs">{grouped(item.fingerprint)}</span> · {reasonLabel[item.reason] ?? item.reason} · {new Date(item.retiredAt).toLocaleDateString()}</li>{/each}</ul>
				</section>
			{/if}
		{/if}
	</Card.CardContent>
</Card.Card>
