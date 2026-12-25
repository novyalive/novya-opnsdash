<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import Health from '#lib/Health.svelte';
	import type { Severity } from '#lib/health.ts';
	import { ACCESS } from '#lib/health.ts';
	import { plural } from '#lib/plural.ts';
	import { when } from '#lib/time.ts';

	type Firewall = {
		id: number;
		name: string;
		site: string | null;
		url: string;
		version: string | null;
		last_poll: number | null;
		last_contact: number | null;
		failed_polls: number;
		last_error: string | null;
		blocked: boolean;
		access: string | null;
		health: Severity;
		open_events: number;
	};

	let list = $state<Firewall[]>([]);
	let now = $state(Date.now() / 1000);
	let loaded = $state(false);
	let error = $state('');
	let timer: ReturnType<typeof setInterval> | undefined;

	async function load() {
		const r = await api<{ firewall: Firewall[]; now: number }>('firewall');
		loaded = true;
		if (!r.ok) {
			error = r.data.error ?? 'Cannot read the firewalls.';
			return;
		}
		error = '';
		list = r.data.firewall;
		now = r.data.now;
	}

	onMount(() => {
		load();
		// The poller updates every 30 s; the list is read again twice as often.
		timer = setInterval(load, 15_000);
	});
	onDestroy(() => clearInterval(timer));
</script>

<svelte:head><title>Firewalls · opnsdash</title></svelte:head>

<div class="ph">
	<div>
		<h1>Firewalls</h1>
		<p>All the firewalls of the fleet, with version and last poll.</p>
	</div>
	<div class="right">
		<a class="btn link-btn" href="/firewall/register">Register a firewall</a>
	</div>
</div>

{#if error && list.length > 0}<p class="note notice" role="status" data-testid="stale-data">{error}</p>{/if}
{#if error && !(list.length > 0)}
	<section class="card empty"><p class="error">{error}</p></section>
{:else if loaded && list.length === 0}
	<section class="card empty" data-testid="empty">No firewalls registered.</section>
{:else if list.length > 0}
	<div class="card tw">
		<table class="t" data-testid="firewall">
			<thead><tr><th>Firewall</th><th>Site</th><th>Health</th><th>Version</th><th>Last poll</th><th>Access</th><th>Address</th></tr></thead>
			<tbody>
				{#each list as f (f.id)}
					<tr>
						<td><a class="name" href="/firewall/{f.id}">{f.name}</a></td>
						<td class="f2">{f.site ?? '—'}</td>
						<td data-testid="health">
							<span title={f.last_error ?? undefined}><Health g={f.health} /></span>
							{#if f.open_events > 0}<span class="f3 n">· {plural(f.open_events, 'event')}</span>{/if}
						</td>
						<td class="mono" data-testid="version">{f.version ?? '—'}</td>
						<td class="f2" data-testid="last-poll">{when(f.last_poll, now)}</td>
						<td class="f2">{f.access ? ACCESS[f.access] : '—'}</td>
						<td class="mono f3">{f.url.replace('https://', '')}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
{/if}

<style>
	.name { font-weight: 500; }
	.name:hover { text-decoration: underline; text-underline-offset: 3px; }
	.n { font-size: 13px; margin-left: 4px; }
	.link-btn { display: inline-flex; align-items: center; }
</style>
