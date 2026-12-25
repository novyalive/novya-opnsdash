<script lang="ts">
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';

	type User = {
		name: string;
		totp_active: boolean;
		must_change_password: boolean;
		last_access: number | null;
		created_at: number;
		blocked_until: number | null;
	};

	let users = $state<User[]>([]);
	let me = $state('');
	let name = $state('');
	let error = $state('');
	let sending = $state(false);
	let created = $state<{ name: string; password: string } | null>(null);
	let copied = $state(false);

	const date = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
	const relative = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });

	function when(t: number | null) {
		if (t === null) return 'never';
		const s = t - Date.now() / 1000;
		const steps: [number, Intl.RelativeTimeFormatUnit][] = [[60, 'second'], [3600, 'minute'], [86400, 'hour'], [Infinity, 'day']];
		let div = 1;
		for (const [limit, unit] of steps) {
			if (Math.abs(s) < limit) return relative.format(Math.round(s / div), unit);
			div = limit;
		}
		return date.format(new Date(t * 1000));
	}

	async function load() {
		const r = await api<{ users: User[]; me: string }>('users');
		if (r.ok) {
			users = r.data.users;
			me = r.data.me;
		} else error = r.data.error ?? 'Cannot read the users.';
	}
	onMount(load);

	async function add(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		sending = true;
		const r = await api<{ name: string; password: string }>('users', { body: { name } });
		sending = false;
		if (!r.ok) {
			error = r.data.error ?? 'User not created.';
			return;
		}
		created = r.data;
		copied = false;
		name = '';
		await load();
	}

	async function copy() {
		if (!created) return;
		try {
			await navigator.clipboard.writeText(created.password);
			copied = true;
		} catch {
			copied = false;
		}
	}

	async function reset(u: User) {
		if (!confirm(`Reset the TOTP of ${u.name}? They will have to set it up again at the next sign-in, and their sessions will be closed.`)) return;
		const r = await api(`users/${encodeURIComponent(u.name)}/reset-totp`, { method: 'POST' });
		if (!r.ok) error = r.data.error ?? 'TOTP not reset.';
		await load();
	}

	async function remove(u: User) {
		if (!confirm(`Remove the user ${u.name}? Their entries in the audit log stay.`)) return;
		const r = await api(`users/${encodeURIComponent(u.name)}`, { method: 'DELETE' });
		if (!r.ok) error = r.data.error ?? 'User not removed.';
		await load();
	}
</script>

<section class="card setcard">
	<form onsubmit={add}>
		<div class="body">
			<h2>Add a user</h2>
			<p class="desc">
				The dashboard generates a temporary password and shows it only once. At the first sign-in the user chooses their own
				password and sets up TOTP.
			</p>
			<div class="field narrow">
				<label for="nu">Username</label>
				<input id="nu" bind:value={name} placeholder="e.g. alice" autocomplete="off" required />
			</div>
			{#if error}<p class="error" role="alert">{error}</p>{/if}
			{#if created}
				<div class="callout ok" data-testid="temporary-password">
					<span>User <b>{created.name}</b> created. Temporary password, to be handed over in person:</span>
					<span class="mono pwd">{created.password}</span>
					<span class="note">Copy it now: it will not be shown again.</span>
					<div><button class="btn sec sm" type="button" onclick={copy}>{copied ? 'Copied' : 'Copy'}</button></div>
				</div>
			{/if}
		</div>
		<div class="foot">The addition is recorded in the audit log.<button class="btn" type="submit" disabled={sending}>Add</button></div>
	</form>
</section>

<div class="card tw">
	<table class="t" data-testid="users">
		<thead>
			<tr><th>User</th><th>TOTP</th><th>Last sign-in</th><th>Created</th><th class="r"></th></tr>
		</thead>
		<tbody>
			{#each users as u (u.name)}
				<tr>
					<td>
						<span class="who">
							<span class="avatar">{u.name.slice(0, 2).toUpperCase()}</span>
							<span><b>{u.name}</b>{#if u.name === me}&nbsp;<span class="f3">(you)</span>{/if}</span>
						</span>
					</td>
					<td>
						{#if u.blocked_until}
							<span class="st"><i class="dot" style="--c:var(--crit)"></i>Blocked</span>
						{:else if u.totp_active}
							<span class="st"><i class="dot" style="--c:var(--ok)"></i>Active</span>
						{:else}
							<span class="st"><i class="dot" style="--c:var(--warn)"></i>To be set up</span>
						{/if}
					</td>
					<td class="f2">{when(u.last_access)}</td>
					<td class="f2">{date.format(new Date(u.created_at * 1000))}</td>
					<td class="r">
						{#if u.name === me}
							<span class="f3">you cannot act on yourself</span>
						{:else}
							<span class="acts">
								<button class="btn sec sm" type="button" disabled={!u.totp_active} onclick={() => reset(u)}>Reset TOTP</button>
								<button class="btn sec sm" type="button" onclick={() => remove(u)}>Remove</button>
							</span>
						{/if}
					</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>

<div class="sec">
	<div class="sec-h"><h2>Sign-in rules</h2><span class="f3">not configurable</span></div>
	<div class="card rows">
		<div><span>Session</span><span class="m">expires after 12 h, or after 1 h of inactivity</span></div>
		<div><span>Wrong attempts</span><span class="m">after 5, the account is blocked for 15 minutes</span></div>
		<div><span>Password</span><span class="m">at least 12 characters</span></div>
		<div><span>Lost TOTP</span><span class="m">another user resets it from here, or from the command line</span></div>
		<div><span>First user</span><span class="m mono">opnsdash user create</span></div>
	</div>
</div>

<style>
	.narrow { max-width: 320px; margin-bottom: 14px; }
	.pwd { font-size: 16px; color: var(--fg); user-select: all; }
	.who { display: inline-flex; align-items: center; gap: 10px; }
	.who b { font-weight: 500; }
	.avatar {
		width: 26px; height: 26px; border-radius: 50%; display: grid; place-items: center; font-size: 10px; font-weight: 600;
		background: linear-gradient(135deg, #3a3a3a, #1a1a1a); color: #ededed;
	}
	:global(:root[data-theme='light']) .avatar { background: linear-gradient(135deg, #e5e5e5, #cfcfcf); color: #171717; }
	.acts { display: inline-flex; gap: 8px; }
</style>
