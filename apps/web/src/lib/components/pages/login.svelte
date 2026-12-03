<script lang="ts">
	// SPDX-License-Identifier: Apache-2.0
	import AtSignIcon from '@lucide/svelte/icons/at-sign';
	import Lock from '@lucide/svelte/icons/lock';
	import FingerprintIcon from '@lucide/svelte/icons/fingerprint';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { authClient } from '$lib/client/auth-client';
	import { toast } from 'svelte-sonner';
	import AuthShell from './auth-shell.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import * as Field from '$lib/components/ui/field/index.js';
	import * as InputOTP from '$lib/components/ui/input-otp/index.js';
	import { InputGroup, InputGroupAddon, InputGroupInput } from '$lib/components/ui/input-group';
	import { Spinner } from '$lib/components/ui/spinner/index.js';
	import { page } from '$app/state';
	import { loginAddress } from '$lib/shared/account-id';

	// Bundled PgMailCryP: sign in with the server-drawn identifier. Tor Browser
	// has no passkeys and there is no email reset, so neither is offered.
	let { account = null }: { account?: { domain: string; registration: boolean; tor: boolean } | null } = $props();

	let email = $state(page?.url.searchParams.get('email') ?? '');
	let password = $state('');
	let code = $state('');
	// 'entering': credentials verified, navigating in — the slow stretch (session
	// write, onboarding derivation, first layout loads) that used to render as a
	// dead form. It gets its own full-card state instead.
	let step = $state<'credentials' | 'totp' | 'entering'>('credentials');
	let useBackup = $state(false);
	let loading = $state(false);
	let passkeyLoading = $state(false);

	const shell = $derived(
		step === 'credentials'
			? {
					title: account ? 'PgMailCryP' : 'Doota',
					description: page.url.searchParams.has('add')
						? 'Add another account to this device.'
						: account
							? `Connexion à ${account.domain}`
							: 'Log in to your mailbox.'
				}
			: step === 'entering'
				? { title: 'Doota', description: 'Signing you in…' }
				: {
						title: 'Two-factor check',
						description: useBackup
							? 'Enter one of your backup codes.'
							: 'Enter the 6-digit code from your authenticator app.'
					}
	);

	async function enter() {
		step = 'entering';
		// Add-account (multiSession): a session was already live, so every layout
		// holds the previous account's data. Only a full document load resets it.
		if (page.url.searchParams.has('add')) {
			window.location.assign(resolve('/'));
			return;
		}
		await goto(resolve('/'));
	}

	async function loginPassword(e: SubmitEvent) {
		e.preventDefault();
		const address = account ? loginAddress(email, account.domain) : email;
		if (!address) {
			toast.error('Identifiant invalide : 10 caractères, lettres et chiffres.');
			return;
		}
		loading = true;
		const { data, error } = await authClient.signIn.email({ email: address, password });
		loading = false;
		if (error) {
			toast.error(error.message ?? 'Login failed.');
			return;
		}
		if (data && 'twoFactorRedirect' in data && data.twoFactorRedirect) {
			step = 'totp';
			return;
		}
		await enter();
	}

	async function verifyCode(e: SubmitEvent) {
		e.preventDefault();
		loading = true;
		const res = useBackup
			? await authClient.twoFactor.verifyBackupCode({ code })
			: await authClient.twoFactor.verifyTotp({ code });
		loading = false;
		if (res.error) {
			toast.error(res.error.message ?? 'Invalid code.');
			return;
		}
		await enter();
	}

	// No TOTP after passkey — a passkey is already two factors.
	async function loginPasskey() {
		passkeyLoading = true;
		const res = await authClient.signIn.passkey();
		passkeyLoading = false;
		if (res?.error) {
			toast.error(res.error.message ?? 'Passkey login failed.');
			return;
		}
		await enter();
	}
</script>

<AuthShell title={shell.title} description={shell.description}>
	{#if step === 'entering'}
		<div class="text-muted-foreground flex flex-col items-center gap-3 py-10 text-sm" role="status">
			<Spinner class="size-6" />
			<span>Loading your mailbox…</span>
		</div>
	{:else if step === 'credentials'}
		<form onsubmit={loginPassword}>
			<Field.Group>
				<Field.Field>
					{#if account}
					<Field.Label>Identifiant</Field.Label>
					<InputGroup>
						<InputGroupInput
							type="text"
							placeholder="ex. k7q2m9xd4p"
							bind:value={email}
							required
							autocapitalize="none"
							spellcheck="false"
							autocomplete="username"
						/>
						<InputGroupAddon align="inline-end">@{account.domain}</InputGroupAddon>
					</InputGroup>
					{:else}
					<Field.Label>Email</Field.Label>
					<InputGroup>
						<InputGroupInput
							type="email"
							inputmode="email"
							placeholder="you@yourdomain.com"
							bind:value={email}
							required
							autocomplete="username webauthn"
						/>
						<InputGroupAddon align="inline-start">
							<AtSignIcon />
						</InputGroupAddon>
					</InputGroup>
					{/if}
				</Field.Field>
				<Field.Field>
					<Field.Label>Password</Field.Label>
					<InputGroup>
						<InputGroupInput
							type="password"
							placeholder="Password"
							bind:value={password}
							required
							autocomplete="current-password"
						/>
						<InputGroupAddon align="inline-start">
							<Lock />
						</InputGroupAddon>
					</InputGroup>
					{#if account}
					<Field.Description>
						Aucune réinitialisation par courriel. Les codes de secours remplacent l’application TOTP.
					</Field.Description>
					{:else}
					<Field.Description>
						<a href={resolve('/forgot-password')} class="underline underline-offset-4">
							Forgot password?
						</a>
					</Field.Description>
					{/if}
				</Field.Field>
				<Field.Field>
					<Button class="w-full" type="submit" disabled={loading || passkeyLoading}>
						{#if loading}<Spinner class="mr-1" />{/if}
						{loading ? (account ? 'Vérification…' : 'Checking…') : account ? 'Se connecter' : 'Log in'}
					</Button>
				</Field.Field>
				{#if account?.registration}
				<Field.Field>
					<Button class="w-full" variant="outline" href="/inscription">Créer un compte</Button>
				</Field.Field>
				{/if}
				{#if !account?.tor}
				<Field.Separator>Or</Field.Separator>
				<Field.Field>
					<Button
						class="w-full"
						variant="outline"
						type="button"
						disabled={loading || passkeyLoading}
						onclick={loginPasskey}
					>
						{#if passkeyLoading}<Spinner />{:else}<FingerprintIcon />{/if}
						{passkeyLoading ? 'Waiting for your passkey…' : 'Log in with passkey'}
					</Button>
				</Field.Field>
				{/if}
			</Field.Group>
		</form>
	{:else}
		<form onsubmit={verifyCode}>
			<Field.Group>
				<Field.Field>
					{#if useBackup}
						<Field.Label>Backup code</Field.Label>
						<Input
							type="text"
							inputmode="numeric"
							bind:value={code}
							required
							autocomplete="one-time-code"
						/>
					{:else}
						<Field.Label>Authenticator code</Field.Label>
						<InputOTP.Root maxlength={6} bind:value={code}>
							{#snippet children({ cells })}
								<InputOTP.Group>
									{#each cells as cell (cell)}
										<InputOTP.Slot {cell} />
									{/each}
								</InputOTP.Group>
							{/snippet}
						</InputOTP.Root>
					{/if}
				</Field.Field>
				<Field.Field>
					<Button class="w-full" type="submit" disabled={loading}>
						{#if loading}<Spinner class="mr-1" />{/if}
						{loading ? 'Verifying…' : 'Verify'}
					</Button>
				</Field.Field>
				<Field.Field>
					<Button
						variant="ghost"
						type="button"
						onclick={() => {
							useBackup = !useBackup;
							code = '';
						}}
					>
						{useBackup ? 'Use authenticator code instead' : 'Lost your authenticator? Use a backup code'}
					</Button>
				</Field.Field>
			</Field.Group>
		</form>
	{/if}
</AuthShell>
