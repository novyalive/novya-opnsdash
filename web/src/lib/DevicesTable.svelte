<script lang="ts">
	// Devices table. The service decides what is online and what is new.
	// With published names it has the FQDN column and, at the bottom, the "HAProxy only" rows: addresses
	// HAProxy sends names to that are not devices. They are visible even when the list is cut.
	import PublishedNames from '#lib/PublishedNames.svelte';
	import type { OnlyHaproxy } from '#lib/names.ts';
	import { KIND_COLOR, type Device, KIND } from '#lib/devices.ts';
	import { format, when, sameDay } from '#lib/time.ts';

	let {
		list,
		onlyHaproxy = [],
		now,
		showFirewall = false,
		showNames = false,
		onlyNames = false,
		searched = '',
		limit = 60
	}: {
		list: Device[];
		onlyHaproxy?: OnlyHaproxy[];
		now: number;
		showFirewall?: boolean;
		showNames?: boolean;
		/** No firewall shows its devices: only the list of addresses and names is left. */
		onlyNames?: boolean;
		/** The search text, lower case: matching names come first in their cell. */
		searched?: string;
		limit?: number;
	} = $props();

	let all = $state(false);
	const visible = $derived(all ? list : list.slice(0, limit));
	const onlyVisible = $derived(all ? onlyHaproxy : onlyHaproxy.slice(0, limit));
	function explainKind(d: Device) {
		if (d.kind === 'static') return 'IP configured on the device: seen on the network by the firewall, no DHCP lease';
		if (d.kind === 'reserved') return 'DHCP lease with a fixed reservation';
		return d.lease_expiry ? `DHCP lease, expires ${when(d.lease_expiry, now)}` : 'DHCP lease';
	}
	const day = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short' });
	const time = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' });
</script>

<div class="card tw">
	<table class="t" class:narrow={showNames} data-testid="devices">
		<thead>
			<tr>
				{#if !onlyNames}<th>Status</th>{/if}<th>Device</th><th>IP</th>{#if showNames}<th>FQDN</th>{/if}
				{#if !onlyNames}<th>MAC</th><th>Vendor</th><th>Interface</th><th>Type</th>{/if}
				{#if showFirewall}<th>Firewall</th>{/if}{#if !onlyNames}<th class="first">First seen</th>{/if}
			</tr>
		</thead>
		<tbody>
			{#each visible as d (`${d.firewall_id}-${d.mac}-${d.ip}`)}
				<tr>
					<td>
						{#if d.online}<span class="st"><i class="dot" style="--c:var(--ok)"></i>Online</span>
						{:else}<span class="st"><i class="dot down"></i><span class="f2">{when(d.last, now)}</span></span>{/if}
					</td>
					<td>
						{#if d.name}<b class="name">{d.name}</b>{:else}<span class="f3">No name</span>{/if}
						{#if d.is_new}<span class="is_new">New</span>{/if}
					</td>
					<td class="mono ip">{d.ip}</td>
					{#if showNames}<td class="fqdn">{#if d.names.length}<PublishedNames names={d.names} {searched} />{/if}</td>{/if}
					<td class="mono f3">{d.mac}</td>
					<td class="f2">{d.vendor ?? '—'}</td>
					<td class="f2">{d.interface}</td>
					<td><span class="kind" style="--c:{KIND_COLOR[d.kind]}" title={explainKind(d)}><i></i>{KIND[d.kind]}</span></td>
					{#if showFirewall}{@render cellFirewall(d)}{/if}
					<td class="f3">{sameDay(d.first, now) ? `today, ${format(time, d.first)}` : format(day, d.first)}</td>
				</tr>
			{/each}
			{#each onlyVisible as s (`${s.firewall_id}-${s.address}`)}
				<tr>
					{#if !onlyNames}<td class="f3">—</td>{/if}
					<td>
						<span class="kind" style="--c:var(--fg-3)" title="HAProxy sends names to this address, but the firewall does not currently list it among its devices"
							><i></i>HAProxy only</span
						>
					</td>
					<td class="mono ip" data-testid="ip">{s.address}</td>
					<td class="fqdn"><PublishedNames names={s.names} {searched} /></td>
					{#if !onlyNames}<td class="f3">—</td><td class="f3">—</td><td class="f3">—</td><td class="f3">—</td>{/if}
					{#if showFirewall}{@render cellFirewall(s)}{/if}
					{#if !onlyNames}<td class="f3">—</td>{/if}
				</tr>
			{/each}
		</tbody>
	</table>
	{#if !all && (list.length > limit || onlyHaproxy.length > limit)}
		<div class="others">
			<button class="btn sec" type="button" onclick={() => (all = true)}>Show all {list.length + onlyHaproxy.length}</button>
		</div>
	{/if}
</div>

{#snippet cellFirewall(x: { firewall_id: number; firewall: string; site: string | null })}
	<td><a class="fw" href="/firewall/{x.firewall_id}">{x.firewall}</a><div class="f3 site">{x.site ?? ''}</div></td>
{/snippet}

<style>
	/* The FQDN column leaves little room: long IPs (IPv6) and names wrap before the table scrolls. */
	.narrow th, .narrow td { padding-left: 10px; padding-right: 10px; }
	.narrow .first { white-space: normal; }
	.narrow .ip { white-space: normal; overflow-wrap: anywhere; min-width: 130px; }
	.narrow .fqdn { white-space: normal; min-width: 200px; }
	.name { font-weight: 500; }
	.is_new {
		margin-left: 8px; font-size: 11.5px; padding: 1px 7px; border-radius: 999px; color: var(--s1);
		border: 1px solid color-mix(in srgb, var(--s1) 45%, var(--line));
	}
	.dot.down { background: transparent; box-shadow: inset 0 0 0 1.5px var(--down); }
	.kind { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; border: 1px solid var(--line-2); border-radius: 5px; padding: 0 7px; color: var(--fg-2); white-space: nowrap; }
	.kind i { width: 6px; height: 6px; border-radius: 2px; background: var(--c); }
	.fw:hover { text-decoration: underline; text-underline-offset: 3px; }
	.site { font-size: 12.5px; }
	.others { border-top: 1px solid var(--line); padding: 12px 16px; display: flex; justify-content: center; }
</style>
