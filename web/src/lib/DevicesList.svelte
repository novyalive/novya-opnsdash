<script lang="ts">
	// Devices: three donuts (address type, vendor, and site or interface), search, filters and table.
	import Donut from '#lib/Donut.svelte';
	import DevicesTable from '#lib/DevicesTable.svelte';
	import NamesNote from '#lib/NamesNote.svelte';
	import { KIND_COLOR, type Device, FILTERS, type Filter, PASSES, searchDevices, searchOnlyHaproxy } from '#lib/devices.ts';
	import type { OnlyHaproxy } from '#lib/names.ts';

	let {
		list,
		now,
		showFirewall = false,
		showNames = false,
		onlyHaproxy = [],
		limit = 60,
		third,
		filter = $bindable('all'),
		q = $bindable('')
	}: {
		list: Device[];
		now: number;
		showFirewall?: boolean;
		/** FQDN column, with the "HAProxy only" rows and search by published name. */
		showNames?: boolean;
		onlyHaproxy?: OnlyHaproxy[];
		limit?: number;
		/** The third donut: by site (fleet) or by interface (one firewall). */
		third: 'site' | 'interface';
		filter?: Filter;
		q?: string;
	} = $props();
	const searched = $derived(q.trim().toLowerCase());
	const filtered = $derived(searchDevices(list.filter(PASSES[filter]), searched, showNames));
	// The filters are about devices: "HAProxy only" rows appear only under "All". Without any device
	// there is nothing to filter.
	const filteredOnly = $derived(filter === 'all' || !list.length ? searchOnlyHaproxy(onlyHaproxy, searched) : []);

	function topFive(count: Map<string, number>, others: string) {
		const all = [...count].sort((a, b) => b[1] - a[1]);
		const top = all.slice(0, 5).map(([name, value], k) => ({ name, value, color: `var(--c${k + 1})` }));
		const rest = all.slice(5).reduce((s, [, v]) => s + v, 0);
		return rest ? [...top, { name: others, value: rest, color: 'var(--fg-3)' }] : top;
	}
	function countBy(field: (d: Device) => string) {
		const m = new Map<string, number>();
		for (const d of list) m.set(field(d), (m.get(field(d)) ?? 0) + 1);
		return m;
	}
	const byKind = $derived([
		{ name: 'DHCP', value: list.filter((d) => d.kind === 'dhcp').length, color: KIND_COLOR.dhcp },
		{ name: 'DHCP reserved', value: list.filter((d) => d.kind === 'reserved').length, color: KIND_COLOR.reserved },
		{ name: 'Static IP', value: list.filter((d) => d.kind === 'static').length, color: KIND_COLOR.static }
	]);
	const vendors = $derived(countBy((d) => d.vendor ?? 'Unknown'));
	const thirdSlices = $derived(
		third === 'site'
			? topFive(countBy((d) => d.site ?? 'No site'), 'Others')
			: topFive(countBy((d) => d.interface), 'Others')
	);
</script>

{#if list.length}
	<div class="grid3" data-testid="donuts-devices">
		<Donut title="By address type" slices={byKind} label={list.length === 1 ? 'device' : 'devices'} />
		<Donut title="By vendor" slices={topFive(vendors, 'Others')} center={vendors.size} label={vendors.size === 1 ? 'vendor' : 'vendors'} />
		<Donut title={third === 'site' ? 'By site' : 'By interface'} slices={thirdSlices} label={list.length === 1 ? 'device' : 'devices'} />
	</div>
{/if}

<div class="bar">
	<div class="search"><input bind:value={q} placeholder={showNames ? 'Search IP, FQDN, MAC, name or vendor' : 'Search IP, MAC, name or vendor'} aria-label="Search devices" data-testid="search-devices" /></div>
	{#if list.length}
		<div class="seg" role="group" aria-label="Filter" data-testid="filter-devices">
			{#each FILTERS as [k, t] (k)}
				<button type="button" aria-pressed={filter === k} onclick={() => (filter = k)}>{t}</button>
			{/each}
		</div>
	{/if}
	<span class="f3 count">
		{#if list.length}<span data-testid="devices-count">{filtered.length} of {list.length}</span>{/if}
		{#if filteredOnly.length}{#if list.length}plus{/if} <span data-testid="only-count">{filteredOnly.length} HAProxy only</span>{/if}
	</span>
</div>

{#if showNames}<div class="note-names"><NamesNote /></div>{/if}

{#if filtered.length === 0 && filteredOnly.length === 0}
	<section class="card empty">
		<span>
			No device matches the search.
			{#if showNames && searched}To search for names that lead to a firewall itself, use Ctrl+K.{/if}
		</span>
		<button class="btn sec" type="button" onclick={() => ((filter = 'all'), (q = ''))}>Clear the search</button>
	</section>
{:else}
	<DevicesTable list={filtered} onlyHaproxy={filteredOnly} {now} {showFirewall} {showNames} {searched} onlyNames={list.length === 0} {limit} />
{/if}

<style>
	.grid3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; margin-bottom: 16px; }
	.bar { display: flex; gap: 12px; flex-wrap: wrap; align-items: center; margin-bottom: 14px; }
	.search { display: flex; align-items: center; border: 1px solid var(--line-2); border-radius: 6px; background: var(--bg); height: 36px; width: 300px; max-width: 100%; }
	.search:focus-within { border-color: var(--fg-2); }
	.search input { border: 0; background: transparent; flex: 1; padding: 0 10px; height: 100%; outline: 0; min-width: 0; }
	.seg { display: inline-flex; border: 1px solid var(--line); border-radius: 7px; padding: 2px; background: var(--card); flex-wrap: wrap; }
	.seg button { border: 0; background: transparent; border-radius: 5px; padding: 4px 10px; font-size: 13px; color: var(--fg-2); cursor: pointer; }
	.seg button:hover { color: var(--fg); }
	.seg button[aria-pressed='true'] { background: var(--hover); color: var(--fg); box-shadow: 0 0 0 1px var(--line-2); }
	.count { margin-left: auto; font-size: 13px; }
	.note-names { margin-bottom: 10px; }
	@media (max-width: 900px) { .grid3 { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
	@media (max-width: 640px) { .grid3 { grid-template-columns: 1fr; } .count { margin-left: 0; } }
</style>
