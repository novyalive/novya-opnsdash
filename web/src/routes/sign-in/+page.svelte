<script lang="ts">
	import { goto } from '$app/navigation';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { loadSession, session } from '#lib/session.svelte.ts';
	import Logo from '#lib/Logo.svelte';

	let name = $state('');
	let password = $state('');
	let code = $state('');
	let needsCode = $state(false);
	let error = $state('');
	let sending = $state(false);
	let codeInput: HTMLInputElement | undefined = $state();

	onMount(async () => {
		const s = await loadSession();
		if (s?.state === 'full') goto('/', { replaceState: true });
		else if (s) goto('/first-sign-in', { replaceState: true });
	});

	async function signIn(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		sending = true;
		const r = await api<{ state?: string; step?: string }>('access', {
			body: { name, password, code: needsCode ? code : null }
		});
		sending = false;
		if (r.ok) {
			goto(r.data.state === 'full' ? '/' : '/first-sign-in', { replaceState: true });
		} else if (r.data.step === 'code') {
			needsCode = true;
			setTimeout(() => codeInput?.focus());
		} else {
			error = r.data.error ?? 'Sign-in failed.';
			code = '';
		}
	}
</script>

<svelte:head><title>Sign in · opnsdash</title></svelte:head>

<Logo />
<h1 class="title">Sign in</h1>

{#if session.loaded && session.noUser}
	<section class="card empty" data-testid="no-user">
		<span>There are no users yet.</span>
		<span class="note">Create the first one from the container's command line:</span>
		<code class="mono">opnsdash user create &lt;name&gt;</code>
	</section>
{:else}
	<form class="form" onsubmit={signIn}>
		<div class="field">
			<label for="name">Username</label>
			<input id="name" bind:value={name} autocomplete="username" required disabled={needsCode} />
		</div>
		<div class="field">
			<label for="password">Password</label>
			<input id="password" type="password" bind:value={password} autocomplete="current-password" required disabled={needsCode} />
		</div>
		{#if needsCode}
			<div class="field">
				<label for="code">Code from the authenticator app</label>
				<input
					id="code"
					class="code"
					bind:this={codeInput}
					bind:value={code}
					inputmode="numeric"
					autocomplete="one-time-code"
					maxlength="7"
					required
				/>
			</div>
		{/if}
		{#if error}<p class="error" role="alert">{error}</p>{/if}
		<button class="btn" type="submit" disabled={sending}>{needsCode ? 'Verify' : 'Sign in'}</button>
	</form>
{/if}

<style>
	.title { font-size: 24px; font-weight: 600; letter-spacing: -0.03em; margin: 0 0 20px; }
</style>
