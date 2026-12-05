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
	import { tick } from 'svelte';
	import { MediaQuery } from 'svelte/reactivity';
	import { loginAddress } from '$lib/shared/account-id';
	import KeyRoundIcon from '@lucide/svelte/icons/key-round';
	import UserIcon from '@lucide/svelte/icons/user-round';
	import { confirmAfterSignIn, keepSignedInKey, openSigningKey, signInWithKey, type OpenedKey } from '$lib/client/pgp-auth';
	import RevokeKeyForm from '$lib/components/account/revoke-key-form.svelte';
	import ClientIntegrityNote from '$lib/components/account/client-integrity.svelte';

	// Bundled PgMailCryP: no password. The identifier names the account and the
	// OpenPGP key, opened here with its passphrase, signs a server challenge.
	// Tor Browser has no passkeys and there is no email reset.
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
	// Opens the OpenPGP key in this tab only; never sent, cleared right after use.
	let keyPassphrase = $state('');
	let keyFile = $state<File | null>(null);
	let opened: OpenedKey | null = null;
	// Narrow screens: one question per screen, identifier → key file →
	// passphrase; the TOTP screen follows the signature as before.
	const narrow = new MediaQuery('max-width: 639px');
	const stepped = $derived(!!account && narrow.current);
	const parts = ['id', 'file', 'passphrase'] as const;
	let part = $state<(typeof parts)[number]>('id');
	const shows = (name: (typeof parts)[number]) => !stepped || part === name;
	let form = $state<HTMLFormElement>();
	async function goTo(next: (typeof parts)[number]) {
		part = next;
		await tick();
		form?.querySelector<HTMLElement>(`[data-login-part="${next}"] input`)?.focus();
	}

	const shell = $derived(
		step === 'credentials'
			? {
					title: 'PgMailCryP',
					description: page.url.searchParams.has('add')
						? 'Add another account to this device.'
						: account
							? 'Ton identifiant et la phrase de passe de ta clé.'
							: 'Log in to your mailbox.'
				}
			: step === 'entering'
				? { title: 'PgMailCryP', description: account ? 'Connexion…' : 'Signing you in…' }
				: {
						title: account ? 'Double authentification' : 'Two-factor check',
						description: useBackup
							? account ? 'Entre un de tes codes de secours.' : 'Enter one of your backup codes.'
							: account ? 'Entre le code à 6 chiffres de ton application TOTP.' : 'Enter the 6-digit code from your authenticator app.'
					}
	);

	async function openKey() {
		const key = opened;
		opened = null;
		if (!key) return;
		try {
			if (!await keepSignedInKey(key)) toast.warning('Connecté, mais cette clé ne correspond à aucune boîte publiée.');
			await confirmAfterSignIn(key);
		} catch {
			toast.warning('Connecté. Ouvre ta clé depuis ta boîte.');
		}
	}

	async function enter() {
		step = 'entering';
		await openKey();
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
		if (stepped && part !== 'passphrase') {
			if (part === 'id' && !loginAddress(email, account!.domain)) {
				toast.error('Identifiant invalide : 10 caractères, lettres et chiffres.');
				return;
			}
			return goTo(part === 'id' ? 'file' : 'passphrase');
		}
		if (account) return loginKey();
		loading = true;
		const { data, error } = await authClient.signIn.email({ email, password });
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

	async function loginKey() {
		const address = account ? loginAddress(email, account.domain) : null;
		if (!address) {
			toast.error('Identifiant invalide : 10 caractères, lettres et chiffres.');
			return;
		}
		loading = true;
		const passphrase = keyPassphrase;
		keyPassphrase = '';
		try {
			opened = await openSigningKey(address, passphrase, keyFile);
			const { twoFactor } = await signInWithKey(address, opened.key);
			if (twoFactor) {
				step = 'totp';
				return;
			}
			await enter();
		} catch (cause) {
			opened = null;
			toast.error(cause instanceof Error ? cause.message : 'Connexion impossible.');
		} finally {
			loading = false;
		}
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

<AuthShell title={shell.title} description={shell.description} logo={!!account}>
	{#if step === 'entering'}
		<div class="text-muted-foreground flex flex-col items-center gap-3 py-10 text-sm" role="status">
			<Spinner class="size-6" />
			<span>{account ? 'Ouverture de ta boîte…' : 'Loading your mailbox…'}</span>
		</div>
	{:else if step === 'credentials'}
		<form onsubmit={loginPassword} bind:this={form}>
			<Field.Group>
				{#if account}
				{#if stepped}<p class="text-muted-foreground text-xs" aria-live="polite">Étape {parts.indexOf(part) + 1} sur 3{part === 'id' ? '' : ` · ${email.trim()}`}</p>{/if}
				<Field.Field class={shows('id') ? '' : 'hidden'} data-login-part="id">
					<Field.Label>Identifiant</Field.Label>
					<InputGroup>
						<InputGroupInput
							type="text"
							placeholder="ex. k7q2m9xd4p"
							bind:value={email}
							required={shows('id')}
							autocapitalize="none"
							spellcheck="false"
							autocomplete="username"
						/>
						<InputGroupAddon align="inline-start">
							<UserIcon />
						</InputGroupAddon>
					</InputGroup>
				</Field.Field>
				<Field.Field class={shows('passphrase') ? '' : 'hidden'} data-login-part="passphrase">
					<Field.Label>Phrase de passe</Field.Label>
					<InputGroup>
						<InputGroupInput
							type="password"
							placeholder="Phrase de passe de ta clé OpenPGP"
							bind:value={keyPassphrase}
							required={shows('passphrase')}
							autocomplete="off"
							data-key-passphrase
						/>
						<InputGroupAddon align="inline-start">
							<KeyRoundIcon />
						</InputGroupAddon>
					</InputGroup>
					<Field.Description>
						Elle ouvre ta clé dans ce navigateur et n’est jamais envoyée au serveur.
					</Field.Description>
				</Field.Field>
				<Field.Field class={shows('file') ? '' : 'hidden'} data-login-part="file">
					<Field.Label>Fichier de sauvegarde de ta clé{account.tor ? '' : ' (si elle n’est pas sur cet appareil)'}</Field.Label>
					<input
						class="w-full min-w-0 text-sm file:mr-3 file:rounded-md file:border file:bg-background file:px-3 file:py-1"
						type="file"
						accept=".asc,.pgp,.gpg,.key,text/plain"
						aria-label="Fichier de sauvegarde de ta clé"
						onchange={(event) => { keyFile = (event.currentTarget as HTMLInputElement).files?.[0] ?? null; }}
					/>
					{#if stepped}
					<Field.Description>{keyFile ? `Choisi : ${keyFile.name}` : account.tor ? 'Obligatoire dans Tor Browser.' : 'Laisse vide si ta clé est déjà sur cet appareil.'}</Field.Description>
					{/if}
					{#if account.tor}
					<Field.Description>Tor Browser efface ta clé à chaque fermeture : choisis le fichier exporté à la création du compte.</Field.Description>
					{/if}
				</Field.Field>
				{:else}
				<Field.Field>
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
					<Field.Description>
						<a href={resolve('/forgot-password')} class="underline underline-offset-4">
							Forgot password?
						</a>
					</Field.Description>
				</Field.Field>
				{/if}
				<Field.Field>
					<Button class="w-full" type="submit" disabled={loading || passkeyLoading}>
						{#if loading}<Spinner class="mr-1" />{/if}
						{loading ? (account ? 'Signature avec ta clé…' : 'Checking…') : stepped && part !== 'passphrase' ? 'Continuer' : account ? 'Se connecter' : 'Log in'}
					</Button>
					{#if stepped && part !== 'id'}
					<Button class="w-full" variant="ghost" type="button" disabled={loading} onclick={() => goTo(part === 'passphrase' ? 'file' : 'id')}>Retour</Button>
					{/if}
				</Field.Field>
				{#if !stepped || part === 'id'}
				{#if account?.registration}
				<Field.Field>
					<Button class="w-full" variant="outline" href="/inscription">Créer un compte</Button>
				</Field.Field>
				{/if}
				{#if !account?.tor}
				<Field.Separator>{account ? 'ou' : 'Or'}</Field.Separator>
				<Field.Field>
					<Button
						class="w-full"
						variant="outline"
						type="button"
						disabled={loading || passkeyLoading}
						onclick={loginPasskey}
					>
						{#if passkeyLoading}<Spinner />{:else}<FingerprintIcon />{/if}
						{passkeyLoading ? (account ? 'En attente de ta passkey…' : 'Waiting for your passkey…') : account ? 'Se connecter avec une passkey' : 'Log in with passkey'}
					</Button>
				</Field.Field>
				{/if}
				{/if}
			</Field.Group>
		</form>
		{#if account && (!stepped || part === 'id')}<RevokeKeyForm domain={account.domain} /><div class="mt-4"><ClientIntegrityNote compact /></div>{/if}
	{:else}
		<form onsubmit={verifyCode}>
			<Field.Group>
				<Field.Field>
					{#if useBackup}
						<Field.Label>{account ? 'Code de secours' : 'Backup code'}</Field.Label>
						<Input
							type="text"
							inputmode="numeric"
							bind:value={code}
							required
							autocomplete="one-time-code"
						/>
					{:else}
						<Field.Label>{account ? 'Code TOTP' : 'Authenticator code'}</Field.Label>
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
						{loading ? (account ? 'Vérification…' : 'Verifying…') : account ? 'Vérifier' : 'Verify'}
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
						{useBackup ? (account ? 'Utiliser le code TOTP' : 'Use authenticator code instead') : account ? 'Application perdue ? Utilise un code de secours' : 'Lost your authenticator? Use a backup code'}
					</Button>
				</Field.Field>
			</Field.Group>
		</form>
	{/if}
</AuthShell>
