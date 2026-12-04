<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
	// Fingerprint of the webmail code this tab runs. See client-integrity.ts.
	import { onMount } from 'svelte';
	import { Button } from '$lib/components/ui/button';
	import { acknowledgeClientDigest, checkClientIntegrity, type ClientIntegrity } from '$lib/client/client-integrity';

	let { compact = false }: { compact?: boolean } = $props();
	let result = $state<ClientIntegrity | null>(null);
	let failed = $state(false);
	const grouped = (value: string) => value.slice(0, 32).replace(/(.{4})/g, '$1 ').trim();

	onMount(() => {
		checkClientIntegrity().then((value) => {
			result = value;
			// First visit on this device: remember without alarming anyone.
			if (value.digest && !value.previous && !value.mismatched.length) acknowledgeClientDigest(value.digest);
		}).catch(() => { failed = true; });
	});
</script>

{#if failed}
	<p class="text-xs text-muted-foreground">Empreinte du code indisponible.</p>
{:else if result && !result.digest}
	<p class="text-xs text-muted-foreground">Ce serveur ne publie pas d’empreinte de son code.</p>
{:else if result?.digest}
	<div class="grid gap-1 text-xs {compact ? 'text-muted-foreground' : 'text-sm'}">
		<p>Empreinte du code : <span class="font-mono">{grouped(result.digest)}</span>{#if !compact} ({result.checked} fichiers vérifiés){/if}</p>
		{#if result.mismatched.length}
			<p role="alert" class="text-destructive">Attention : {result.mismatched.length} fichier(s) chargé(s) ne correspondent pas à l’empreinte publiée. N’ouvre pas ta clé ici et préviens l’administrateur.</p>
		{:else if result.changed}
			<div role="status" class="grid gap-1 text-amber-600 dark:text-amber-400">
				<p>Le code a changé depuis ta dernière visite sur cet appareil ({new Date(result.previous!.seenAt).toLocaleDateString()}). C’est normal après une mise à jour annoncée ; sinon, préviens l’administrateur avant d’ouvrir ta clé.</p>
				<Button variant="outline" size="sm" class="w-fit" onclick={() => { acknowledgeClientDigest(result!.digest!); result = { ...result!, changed: false }; }}>J’ai vérifié cette version</Button>
			</div>
		{/if}
		{#if !compact}
			<p class="text-muted-foreground">Ce contrôle détecte un fichier altéré ou une version inattendue. Il ne protège pas d’un serveur malveillant, qui pourrait mentir aussi sur l’empreinte : compare-la avec celle publiée pour cette version, recalculée depuis le code source.</p>
		{/if}
	</div>
{/if}
