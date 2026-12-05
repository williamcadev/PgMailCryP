<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
	// Opens the account key with its passphrase (this device, or the backup
	// file) and signs a confirmation bound to this session. The passphrase and
	// the key never leave this tab.
	import { authClient } from '$lib/client/auth-client';
	import { openSigningKey } from '$lib/client/pgp-auth';
	import { stepUp } from '$lib/client/pgp-keyring';
	import { stepUpDialog } from '$lib/client/step-up.svelte';
	import * as Dialog from '$lib/components/ui/dialog/index.js';
	import { Button } from '$lib/components/ui/button';

	let passphrase = $state(''), file = $state<File | null>(null), busy = $state(false), message = $state('');

	async function confirm(event: SubmitEvent) {
		event.preventDefault();
		busy = true; message = '';
		const typed = passphrase; passphrase = '';
		try {
			const session = await authClient.getSession();
			const address = session.data?.user.email?.toLowerCase();
			if (!address) throw new Error('Session expirée : reconnecte-toi.');
			const opened = await openSigningKey(address, typed, file);
			await stepUp(opened.key);
			file = null;
			stepUpDialog.settle(true);
		} catch (cause) {
			message = cause instanceof Error ? cause.message : 'Confirmation impossible.';
		} finally { busy = false; }
	}
</script>

<Dialog.Root open={stepUpDialog.open} onOpenChange={(open) => { if (!open) { passphrase = ''; message = ''; stepUpDialog.settle(false); } }}>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>Confirme avec ta clé</Dialog.Title>
			<Dialog.Description>Ce changement touche à la protection de ton compte. Une session ouverte ne suffit pas : ta clé OpenPGP doit le signer. Valable dix minutes dans ce navigateur.</Dialog.Description>
		</Dialog.Header>
		<form class="grid gap-3" onsubmit={confirm}>
			<label class="grid gap-1 text-sm">Phrase de passe<input class="rounded-md border bg-background p-2" type="password" bind:value={passphrase} required autocomplete="off" /></label>
			<label class="grid gap-1 text-sm">Fichier de sauvegarde (si la clé n’est pas sur cet appareil)<input class="w-full min-w-0" type="file" accept=".asc,.pgp,.gpg,.key,text/plain" onchange={(event) => { file = (event.currentTarget as HTMLInputElement).files?.[0] ?? null; }} /></label>
			{#if message}<p role="alert" class="text-destructive text-sm">{message}</p>{/if}
			<Dialog.Footer>
				<Button type="button" variant="outline" onclick={() => stepUpDialog.settle(false)}>Annuler</Button>
				<Button type="submit" disabled={busy}>{busy ? 'Signature…' : 'Confirmer'}</Button>
			</Dialog.Footer>
		</form>
	</Dialog.Content>
</Dialog.Root>
