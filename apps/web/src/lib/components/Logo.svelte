<script module lang="ts">
	// SPDX-License-Identifier: Apache-2.0
	let seq = 0;
</script>

<script lang="ts">
	// PgMailCryP mark: a padlock whose body is a sealed envelope (source and
	// guide: assets/brand/pgmailcryp). The shackle follows currentColor, so it
	// reads on light and dark surfaces; the envelope keeps the "Sceau" teal.
	// `size` auto-selects detail: the keyhole seal appears at ≥24 px, and below
	// 17 px the pixel-fitted variant (heavier strokes) is drawn.
	// `variant="mono"` is a single currentColor ink with the flap knocked out.
	// On hover the shackle lifts slightly, as if the lock were opening.
	let {
		size = 24,
		variant,
		wordmark = false,
		class: klass = ''
	}: {
		size?: number;
		variant?: 'mono';
		wordmark?: boolean;
		class?: string;
	} = $props();

	const uid = `pmc-mono-${seq++}`;
	const micro = $derived(size < 17);
	const detail = $derived(size >= 24);
</script>

<span class="pmc-logo inline-flex items-center gap-2 leading-none text-foreground {klass}">
	<svg width={size} height={size} viewBox="0 0 64 64" fill="none" role="img" aria-label="PgMailCryP" class="shrink-0">
		<g class="pmc-shackle">
			{#if micro}
				<path d="M21.5 30V20.5a10.5 10.5 0 0 1 21 0V30" stroke="currentColor" stroke-width="8" stroke-linecap="round" />
			{:else}
				<path d="M21 31V21a11 11 0 0 1 22 0v10" stroke="currentColor" stroke-width="6" stroke-linecap="round" />
			{/if}
		</g>
		{#if variant === 'mono'}
			<defs>
				<mask id={uid} maskUnits="userSpaceOnUse" x="0" y="0" width="64" height="64">
					<rect width="64" height="64" fill="white" />
					<path d="M15 33.5l17 12 17-12" stroke="black" stroke-width={micro ? 6 : 4} stroke-linecap="round" stroke-linejoin="round" />
					{#if detail}
						<circle cx="32" cy="46" r="4.2" fill="black" />
						<rect x="30.4" y="46" width="3.2" height="6.5" rx="1.6" fill="black" />
					{/if}
				</mask>
			</defs>
			<g mask="url(#{uid})">
				{#if micro}
					<rect x="8" y="27" width="48" height="31" rx="6" fill="currentColor" />
				{:else}
					<rect x="9" y="28" width="46" height="29" rx="6" fill="currentColor" />
				{/if}
			</g>
		{:else}
			{#if micro}
				<rect x="8" y="27" width="48" height="31" rx="6" fill="#14B8A6" />
			{:else}
				<rect x="9" y="28" width="46" height="29" rx="6" fill="#14B8A6" />
			{/if}
			<path d="M15 33.5l17 12 17-12" stroke="#0B1220" stroke-width={micro ? 6 : 4} stroke-linecap="round" stroke-linejoin="round" />
			{#if detail}
				<circle cx="32" cy="46" r="4.2" fill="#0B1220" />
				<rect x="30.4" y="46" width="3.2" height="6.5" rx="1.6" fill="#0B1220" />
			{/if}
		{/if}
	</svg>
	{#if wordmark}
		<span class="font-heading font-extrabold tracking-tight" style="font-size:{size * 0.72}px"
			>PgMail<span class={variant === 'mono' ? '' : 'pmc-accent'}>CryP</span></span
		>
	{/if}
</span>

<style>
	/* "Sceau profond" on light surfaces, "Sceau clair" on dark ones (guide contrast ≥ 5:1). */
	.pmc-accent {
		color: #0f766e;
	}
	:global(.dark) .pmc-accent {
		color: #5eead4;
	}
	.pmc-shackle {
		transition: transform var(--dur-base, 200ms) var(--ease-out, cubic-bezier(0.16, 1, 0.3, 1));
	}
	.pmc-logo:hover .pmc-shackle {
		transform: translateY(-2.5px);
	}
	@media (prefers-reduced-motion: reduce) {
		.pmc-shackle {
			transition: none;
		}
		.pmc-logo:hover .pmc-shackle {
			transform: none;
		}
	}
</style>
