<script lang="ts">
	import { goto } from '$app/navigation';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { loadSession, logout, session } from '#lib/session.svelte.ts';
	import Logo from '#lib/Logo.svelte';

	let password = $state('');
	let confirm = $state('');
	let code = $state('');
	let error = $state('');
	let sending = $state(false);
	let totp = $state<{ secret: string; qr_svg: string } | null>(null);

	let step = $derived(session.current?.must_change_password ? 'password' : 'totp');

	onMount(async () => {
		const s = await loadSession();
		if (!s) goto('/sign-in', { replaceState: true });
		else if (s.state === 'full') goto('/', { replaceState: true });
		else if (!s.must_change_password) await prepareTotp();
	});

	async function prepareTotp() {
		const r = await api<{ secret: string; qr_svg: string }>('first-access/totp', { method: 'POST' });
		if (r.ok) totp = r.data;
		else error = r.data.error ?? 'Cannot set up TOTP.';
	}

	async function savePassword(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		if (password !== confirm) {
			error = 'The two passwords do not match.';
			return;
		}
		sending = true;
		const r = await api('first-access/password', { body: { password } });
		sending = false;
		if (!r.ok) {
			error = r.data.error ?? 'Password not accepted.';
			return;
		}
		await loadSession();
		await prepareTotp();
	}

	async function confirmTotp(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		sending = true;
		const r = await api('first-access/totp/confirm', { body: { code } });
		sending = false;
		if (!r.ok) {
			error = r.data.error ?? 'Code not valid.';
			code = '';
			return;
		}
		await loadSession();
		goto('/', { replaceState: true });
	}

	async function cancel() {
		await logout();
		goto('/sign-in', { replaceState: true });
	}
</script>

<svelte:head><title>First sign-in · opnsdash</title></svelte:head>

<Logo />

{#if step === 'password'}
	<h1 class="title">Choose your password</h1>
	<p class="note space">It replaces the temporary one. At least 12 characters: a sentence works well.</p>
	<form class="form" onsubmit={savePassword}>
		<input type="text" autocomplete="username" value={session.current?.name ?? ''} hidden readonly />
		<div class="field">
			<label for="new-password">New password</label>
			<input id="new-password" type="password" bind:value={password} autocomplete="new-password" minlength="12" required />
		</div>
		<div class="field">
			<label for="repeat">Repeat the password</label>
			<input id="repeat" type="password" bind:value={confirm} autocomplete="new-password" minlength="12" required />
		</div>
		{#if error}<p class="error" role="alert">{error}</p>{/if}
		<button class="btn" type="submit" disabled={sending}>Continue</button>
	</form>
{:else}
	<h1 class="title">Set up TOTP</h1>
	<p class="note space">
		Scan the code with an authenticator app (for example Aegis, 2FAS or Google Authenticator), then enter
		the 6-digit code it shows. The dashboard stays locked until this step is done.
	</p>
	{#if totp}
		<div class="qr" data-testid="qr">{@html totp.qr_svg}</div>
		<p class="note">
			Cannot scan it? Enter this key by hand:
			<span class="mono secret" data-testid="secret">{totp.secret}</span>
		</p>
		<form class="form" onsubmit={confirmTotp}>
			<div class="field">
				<label for="code">6-digit code</label>
				<input id="code" class="code" bind:value={code} inputmode="numeric" autocomplete="one-time-code" maxlength="7" required />
			</div>
			{#if error}<p class="error" role="alert">{error}</p>{/if}
			<button class="btn" type="submit" disabled={sending}>Activate</button>
		</form>
	{:else if error}
		<p class="error" role="alert">{error}</p>
	{/if}
{/if}
<button class="cancel" type="button" onclick={cancel}>Sign out</button>

<style>
	.title { font-size: 24px; font-weight: 600; letter-spacing: -0.03em; margin: 0 0 8px; }
	.space { margin-bottom: 20px; }
	.qr { background: #fff; border-radius: 10px; padding: 12px; width: 224px; margin: 0 auto 12px; }
	.qr :global(svg) { display: block; width: 200px; height: 200px; }
	.secret { display: block; word-break: break-all; color: var(--fg); margin: 4px 0 16px; }
	.cancel { margin-top: 20px; background: none; border: 0; color: var(--fg-3); cursor: pointer; padding: 0; font-size: 13px; }
	.cancel:hover { color: var(--fg); }
</style>
