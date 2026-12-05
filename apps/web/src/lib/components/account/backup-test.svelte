<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
	// Opens a backup file with its passphrase, here only, and says whether it
	// would let its owner sign in and read their mail. Nothing is sent.
	import { testBackup, type BackupCheck } from '$lib/client/pgp-keyring';

	let { fingerprint, publicKeyArmored }: { fingerprint: string; publicKeyArmored: string } = $props();
	let file = $state<File | null>(null), passphrase = $state(''), busy = $state(false);
	let result = $state<BackupCheck | null>(null);

	async function run(event: SubmitEvent) {
		event.preventDefault();
		if (!file) return;
		busy = true; result = null;
		const typed = passphrase; passphrase = '';
		try { result = await testBackup(file, typed, { fingerprint, publicKeyArmored }); }
		catch { result = { ok: false, fingerprint: null, argon2: false, retired: 0, currentSubkey: false, problem: 'Fichier illisible.' }; }
		finally { busy = false; }
	}
</script>

<form class="grid gap-2" onsubmit={run} aria-label="Tester ma sauvegarde">
	<label class="grid gap-1 text-sm">Fichier de sauvegarde<input class="w-full min-w-0" type="file" accept=".asc,.pgp,.gpg,.key,text/plain" required onchange={(event) => { file = (event.currentTarget as HTMLInputElement).files?.[0] ?? null; result = null; }} /></label>
	<label class="grid gap-1 text-sm">Phrase de passe<input class="rounded-md border bg-background p-2" type="password" bind:value={passphrase} required autocomplete="off" /></label>
	<button class="w-fit rounded-md border px-3 py-2 text-sm disabled:opacity-50" type="submit" disabled={busy || !file}>{busy ? 'Ouverture du fichier…' : 'Tester ma sauvegarde'}</button>
	{#if result}
		<p role="status" class="text-sm {result.ok ? 'text-emerald-600 dark:text-emerald-400' : 'text-destructive'}">
			{#if result.ok}
				Sauvegarde valide : elle ouvre ta clé ({result.fingerprint}){result.retired ? ` et ${result.retired} ancienne(s) clé(s)` : ''}.
				{result.argon2 ? 'Protégée par Argon2.' : 'Protection ancienne : télécharge une nouvelle sauvegarde (Argon2) et remplace ce fichier.'}
			{:else}
				{result.problem}
			{/if}
		</p>
	{/if}
	<p class="text-muted-foreground text-xs">Le fichier et la phrase de passe restent dans ce navigateur. Teste chaque copie que tu gardes.</p>
</form>
