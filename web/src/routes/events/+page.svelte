<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import Health from '#lib/Health.svelte';
	import type { Severity } from '#lib/health.ts';
	import { formatDateTime, duration } from '#lib/time.ts';

	type Event = {
		id: number;
		firewall_id: number;
		firewall: string;
		title: string;
		severity: Severity;
		opened_at: number;
		closed_at: number | null;
		details: string | null;
	};

	let events = $state<Event[]>([]);
	let now = $state(Date.now() / 1000);
	let loaded = $state(false);
	let error = $state('');
	let timer: ReturnType<typeof setInterval> | undefined;

	let open = $derived(events.filter((e) => e.closed_at === null));
	let closed = $derived(events.filter((e) => e.closed_at !== null));

	async function load() {
		const r = await api<{ events: Event[]; now: number }>('events');
		loaded = true;
		if (r.ok) {
			error = '';
			events = r.data.events;
			now = r.data.now;
		} else error = r.data.error ?? 'Cannot read the events.';
	}
	onMount(() => {
		load();
		timer = setInterval(load, 15_000);
	});
	onDestroy(() => clearInterval(timer));
</script>

<svelte:head><title>Events · opnsdash</title></svelte:head>

<div class="ph">
	<div>
		<h1>Events</h1>
		<p>They open when a condition occurs and close on their own when it clears.</p>
	</div>
</div>

{#if error && events.length > 0}<p class="note notice" role="status" data-testid="stale-data">{error}</p>{/if}
{#if error && !(events.length > 0)}
	<section class="card empty"><p class="error">{error}</p></section>
{:else if loaded && events.length === 0}
	<section class="card empty" data-testid="empty">No events.</section>
{:else}
	{#each [{ title: 'Open', entries: open, id: 'open-events' }, { title: 'Closed', entries: closed, id: 'closed-events' }] as grp (grp.id)}
		<div class="sec first">
			<div class="sec-h"><h2>{grp.title}</h2><span class="f3">{grp.entries.length}</span></div>
			{#if grp.entries.length === 0}
				<section class="card empty">{grp.id === 'open-events' ? 'No open events: all is well.' : 'No closed events.'}</section>
			{:else}
				<div class="card tw">
					<table class="t" data-testid={grp.id}>
						<thead><tr><th>Event</th><th>Firewall</th><th>Severity</th><th>Opened</th><th>Duration</th></tr></thead>
						<tbody>
							{#each grp.entries as e (e.id)}
								<tr>
									<td><b class="ev">{e.title}</b>{#if e.details}<span class="d">{e.details}</span>{/if}</td>
									<td><a class="fw" href="/firewall/{e.firewall_id}">{e.firewall}</a></td>
									<td><Health g={e.severity} /></td>
									<td class="f2">{formatDateTime(e.opened_at)}</td>
									<td class="f2">{e.closed_at === null ? `ongoing for ${duration(now - e.opened_at)}` : duration(e.closed_at - e.opened_at)}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</div>
	{/each}
{/if}

<style>
	.first:first-of-type { margin-top: 0; }
	.ev { font-weight: 500; display: block; }
	.d { display: block; font-size: 12.5px; color: var(--fg-3); white-space: normal; max-width: 60ch; }
	.fw:hover { text-decoration: underline; text-underline-offset: 3px; }
</style>
