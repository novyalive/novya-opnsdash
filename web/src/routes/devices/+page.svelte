<script lang="ts">
	import { page } from '$app/state';
	import { onDestroy, onMount } from 'svelte';
	import DevicesList from '#lib/DevicesList.svelte';
	import { type Device, type Filter, type FirewallState, readDevices } from '#lib/devices.ts';
	import type { OnlyHaproxy } from '#lib/names.ts';
	import { plural } from '#lib/plural.ts';

	let list = $state.raw<Device[]>([]);
	let onlyHaproxy = $state.raw<OnlyHaproxy[]>([]);
	let firewall = $state<FirewallState[]>([]);
	let now = $state(Date.now() / 1000);
	let loaded = $state(false);
	let error = $state('');
	let timer: ReturnType<typeof setInterval> | undefined;
	let filter = $state<Filter>('all');
	let q = $state('');
	// From the quick search: /devices?q=10.0.0.5, even when the page is already open.
	$effect(() => {
		const searched = page.url.searchParams.get('q');
		if (searched === null) return;
		q = searched;
		filter = 'all';
	});

	async function load() {
		const r = await readDevices();
		loaded = true;
		if (!r.list) {
			error = r.error;
			return;
		}
		error = '';
		list = r.list.devices;
		onlyHaproxy = r.list.haproxy_only;
		firewall = r.list.firewall;
		now = r.list.now;
	}
	onMount(() => {
		load();
		timer = setInterval(load, 60_000);
	});
	onDestroy(() => clearInterval(timer));

	const online = $derived(list.filter((d) => d.online).length);
	const is_new = $derived(list.filter((d) => d.is_new).length);
	const staticIps = $derived(list.filter((d) => d.kind === 'static').length);
	const withoutDevices = $derived(firewall.filter((f) => f.privilege !== 'enabled'));
	const lostDevices = $derived(firewall.filter((f) => f.privilege === 'lost'));
	const lostHaproxy = $derived(firewall.filter((f) => f.haproxy_privilege === 'lost'));
	// `null`: not known yet.
	const withoutNames = $derived(firewall.filter((f) => f.haproxy_privilege !== null && f.haproxy_privilege !== 'enabled'));
	const incomplete = $derived(firewall.filter((f) => f.incomplete_names));
	const firewallNames = (v: FirewallState[]) => v.map((f) => f.name).join(', ');
	const truncated = $derived(firewall.filter((f) => f.truncated));
</script>

<svelte:head><title>Devices · opnsdash</title></svelte:head>

<div class="ph">
	<div>
		<h1>Devices</h1>
		<p>{plural(list.length, 'device')} seen by the firewalls in the last 90 days, including those with a static IP.</p>
	</div>
</div>

{#if error && firewall.length > 0}<p class="note notice" role="status" data-testid="stale-data">{error}</p>{/if}
{#if error && !(firewall.length > 0)}
	<section class="card empty"><p class="error">{error}</p></section>
{:else if loaded && firewall.length === 0}
	<section class="card empty" data-testid="empty">No firewalls registered.</section>
{:else if loaded}
	<div class="card strip" data-testid="summary">
		<button type="button" onclick={() => (filter = 'online')}><div class="lab"><i class="dot" style="--c:var(--ok)"></i>Online now</div><div class="big tn">{online}</div><div class="sub">seen in the last 30 minutes</div></button>
		<button type="button" onclick={() => (filter = 'static')}><div class="lab"><i class="dot" style="--c:var(--c6)"></i>With a static IP</div><div class="big tn">{staticIps}</div><div class="sub">on the network without a DHCP lease</div></button>
		<button type="button" onclick={() => (filter = 'dhcp')}><div class="lab"><i class="dot" style="--c:var(--c1)"></i>From DHCP</div><div class="big tn">{list.length - staticIps}</div><div class="sub">active or reserved leases</div></button>
		<button type="button" onclick={() => (filter = 'is_new')}><div class="lab"><i class="dot" style="--c:var(--s1)"></i>New</div><div class="big tn">{is_new}</div><div class="sub">first seen in the last 24 h</div></button>
	</div>

	{#if lostDevices.length}{@render lost('Devices', lostDevices, 'lost-devices-privilege')}{/if}
	{#if lostHaproxy.length}{@render lost('HAProxy', lostHaproxy, 'lost-haproxy-privilege')}{/if}
	{#if truncated.length}
		<p class="note notice" data-testid="truncated">
			List cut on {firewallNames(truncated)}: the firewall returned only part of its devices.
		</p>
	{/if}
	{#if incomplete.length}
		<p class="note notice" data-testid="incomplete-names">
			List of published names cut on {firewallNames(incomplete)}: the HAProxy configuration is too large.
		</p>
	{/if}

	<div class="sec">
		{#if list.length === 0}
			<section class="card empty" class:spaced={onlyHaproxy.length}>
				No devices yet. They are read every 5 minutes from the firewalls that grant the Devices privilege.
			</section>
		{/if}
		{#if list.length || onlyHaproxy.length}
			<DevicesList {list} {onlyHaproxy} {now} showFirewall showNames third="site" bind:filter bind:q />
		{/if}
		<div class="note footnote" data-testid="footnote">
			<p>
				A firewall sees the devices on the networks it is directly connected to, including those with a static IP. Devices behind
				another router do not appear. There is no export: the inventory stays in the dashboard.{withoutDevices.length
					? ` ${plural(withoutDevices.length, 'firewall has', 'firewalls have')} no Devices privilege: devices are not read there.`
					: ''}
			</p>
			<p>
				The FQDNs of HTTPS sites on port 443 open with a click; other ports, TLS passthrough and suffixes stay as text. The names
				that lead to a firewall itself are on its details page.{withoutNames.length
					? ` On ${plural(withoutNames.length, 'firewall')} the FQDN column stays empty: the HAProxy privilege or the os-haproxy plugin is missing.`
					: ''}
			</p>
		</div>
	</div>
{/if}

{#snippet lost(privilege: string, firewalls: FirewallState[], testid: string)}
	<p class="note notice" role="alert" data-testid={testid}>
		<i class="dot" style="--c:var(--warn)"></i><span
			>{privilege} privilege lost on {firewallNames(firewalls)}: usually an OPNsense update removed the ACL file. Reinstall it with the
			registration script or, with the Tunnel connection, with Regenerate credentials.</span
		>
	</p>
{/snippet}

<style>
	.strip { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); }
	.strip > * { padding: 18px 20px; border-left: 1px solid var(--line); min-width: 0; }
	.strip button { all: unset; cursor: pointer; padding: 18px 20px; border-left: 1px solid var(--line); min-width: 0; }
	.strip button:first-child { border-left: 0; }
	.strip button:hover { background: var(--hover); }
	.strip button:hover .big { text-decoration: underline; text-decoration-thickness: 1px; text-underline-offset: 4px; }
	.strip button:focus-visible { outline: 2px solid var(--s1); outline-offset: -2px; }
	.strip > *:first-child { border-left: 0; }
	.lab { display: flex; align-items: center; gap: 8px; color: var(--fg-2); font-size: 13px; }
	.big { font-size: 32px; font-weight: 600; letter-spacing: -0.04em; line-height: 1.15; margin-top: 6px; }
	.sub { font-size: 13px; color: var(--fg-3); margin-top: 2px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
	.notice { margin-top: 16px; display: flex; align-items: center; gap: 8px; }
	.footnote { margin-top: 14px; max-width: 80ch; }
	.footnote p { margin: 0 0 6px; }
	.spaced { margin-bottom: 16px; }
	@media (max-width: 900px) {
		.strip { grid-template-columns: repeat(2, minmax(0, 1fr)); }
		.strip > :nth-child(3) { border-left: 0; }
		.strip > :nth-child(n + 3) { border-top: 1px solid var(--line); }
	}
</style>
