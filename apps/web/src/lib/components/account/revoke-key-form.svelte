<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
	// A lost or stolen key: publish its revocation certificate, made earlier
	// from Sécurité. No sign-in and no key needed; the certificate is checked
	// against the published key. Afterwards nobody can sign in with that key
	// and directories show it revoked.
	import { loginAddress } from '$lib/shared/account-id';

	let { domain }: { domain: string } = $props();
	let open = $state(false), identifier = $state(''), file = $state<File | null>(null);
	let confirmed = $state(false), busy = $state(false), message = $state(''), done = $state(false);

	async function submit(event: SubmitEvent) {
		event.preventDefault();
		message = '';
		const address = loginAddress(identifier, domain);
		if (!address || !file || !confirmed) { message = 'Identifiant, certificat et confirmation requis.'; return; }
		if (file.size > 20_000) { message = 'Ce fichier n’est pas un certificat de révocation.'; return; }
		busy = true;
		try {
			const response = await fetch('/api/pgp/revoke', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ address, revocationCertificate: await file.text() }) });
			const body = await response.json().catch(() => ({})) as { message?: string };
			if (!response.ok) { message = body?.message ?? 'Révocation refusée.'; return; }
			done = true;
		} catch { message = 'Révocation impossible pour le moment.'; }
		finally { busy = false; }
	}
</script>

<div class="mt-4 text-sm">
	{#if !open}
		<button type="button" class="text-muted-foreground underline underline-offset-4" onclick={() => (open = true)}>Clé perdue ou volée ?</button>
	{:else if done}
		<p role="status">Clé révoquée. Plus personne ne peut se connecter avec elle et les annuaires la montrent révoquée. Demande à l’administrateur un nouveau compte.</p>
	{:else}
		<form class="grid gap-3 rounded-lg border p-4" onsubmit={submit}>
			<p class="font-medium">Révoquer une clé perdue ou volée</p>
			<p class="text-muted-foreground">Utilise le certificat de révocation téléchargé depuis Sécurité. Sans lui, une clé ne peut pas être révoquée. C’est définitif : ce compte ne pourra plus se connecter.</p>
			<label class="grid gap-1">Identifiant<input class="rounded-md border bg-background p-2" bind:value={identifier} required autocomplete="off" spellcheck="false" /></label>
			<label class="grid gap-1">Certificat de révocation<input class="w-full min-w-0" type="file" accept=".asc,.rev,text/plain" required onchange={(event) => { file = (event.currentTarget as HTMLInputElement).files?.[0] ?? null; }} /></label>
			<label class="flex items-start gap-2"><input type="checkbox" bind:checked={confirmed} /> Je comprends que la révocation est définitive.</label>
			{#if message}<p role="alert" class="text-destructive">{message}</p>{/if}
			<button class="rounded-md border px-3 py-2 disabled:opacity-50" type="submit" disabled={busy || !confirmed}>{busy ? 'Vérification…' : 'Révoquer la clé'}</button>
		</form>
	{/if}
</div>
