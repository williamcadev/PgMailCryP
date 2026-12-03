<script lang="ts">
	// SPDX-License-Identifier: Apache-2.0
	import PgpSetup from '$lib/components/pages/pgp-setup.svelte';
	let { data } = $props();
</script>

<PgpSetup tor={data.torAccess} domain={data.domain} />
