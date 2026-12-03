<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
	// The server always redirects (setup, login or the mailbox); this only shows
	// for the instant before that, so it carries the mark and nothing else.
	import Logo from '$lib/components/Logo.svelte';
</script>

<svelte:head><title>PgMailCryP</title></svelte:head>
<main class="grid min-h-[100dvh] place-items-center">
	<Logo size={72} />
</main>
