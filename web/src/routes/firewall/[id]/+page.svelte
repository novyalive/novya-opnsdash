<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onDestroy, onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import TrafficChart from '#lib/TrafficChart.svelte';
	import DevicesList from '#lib/DevicesList.svelte';
	import PublishedNames from '#lib/PublishedNames.svelte';
	import NamesNote from '#lib/NamesNote.svelte';
	import HaproxyPrivilegeNote from '#lib/HaproxyPrivilegeNote.svelte';
	import { type Device, readDevices } from '#lib/devices.ts';
	import type { PublishedName } from '#lib/names.ts';
	import Health from '#lib/Health.svelte';
	import { plural } from '#lib/plural.ts';
	import { rate, rateParts } from '#lib/traffic.ts';
	import { type Updates, isCheckOld, checkText, stateText } from '#lib/updates.ts';
	import { ACCESS, type Severity } from '#lib/health.ts';
	import { formatDateTime, duration, when } from '#lib/time.ts';

	type Measurement = { metric: string; subject: string; value: number; ts: number };
	type Event = {
		id: number;
		title: string;
		severity: Severity;
		opened_at: number;
		closed_at: number | null;
		details: string | null;
	};
	type Detail = {
		firewall: {
			id: number;
			name: string;
			site_id: number | null;
			site: string | null;
			url: string;
			api_key_end: string;
			version: string | null;
			last_poll: number | null;
			last_contact: number | null;
			failed_polls: number;
			last_error: string | null;
			access: string | null;
			health: Severity;
			blocked: boolean;
			approved_fingerprint: string;
			seen_fingerprint: string | null;
			cert_expiry: number | null;
			devices_privilege: string | null;
			transport: 'direct' | 'tunnel';
			tunnel_address: string | null;
			tunnel_endpoint: string | null;
			tunnel_handshake: number | null;
		};
		measurements: Measurement[];
		events: Event[];
		firmware: Updates | null;
		gateway: Gateway[];
		/** Only those that lead to the firewall itself (127.0.0.1). */
		published_names: PublishedName[];
		/** The firewall's effective thresholds, in the units shown (%, hours, days). */
		thresholds: Record<string, number>;
		now: number;
	};
	type Link = { command: string; link_expires_at: number };
	type RotationState = { state: 'waiting' | 'in_progress' | 'succeeded' | 'failed' | 'expired'; error: string | null; expires_at: number };

	type Gateway = {
		name: string;
		address: string | null;
		state: 'online' | 'not_monitored' | 'down' | 'forced_down' | 'latency' | 'loss' | 'latency_loss' | 'waiting';
		latency: number | null;
		loss: number | null;
		latencies: [number, number][];
	};
	const GW_STATE: Record<Gateway['state'], [string, string]> = {
		online: ['Online', 'var(--ok)'],
		not_monitored: ['Not monitored', 'var(--down)'],
		down: ['Down', 'var(--crit)'],
		forced_down: ['Forced down', 'var(--crit)'],
		latency: ['High latency', 'var(--warn)'],
		loss: ['Packet loss', 'var(--warn)'],
		latency_loss: ['Latency and packet loss', 'var(--warn)'],
		waiting: ['Waiting for dpinger', 'var(--down)']
	};
	const ms = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
	function sparkline(points: [number, number][], w = 96, h = 24) {
		if (points.length < 2) return '';
		const max = Math.max(...points.map((p) => p[1])) || 1;
		const t0 = points[0][0];
		const dt = points[points.length - 1][0] - t0 || 1;
		return points.map((p, k) => `${k ? 'L' : 'M'}${(((p[0] - t0) / dt) * w).toFixed(1)} ${(h - 2 - (p[1] / max) * (h - 6)).toFixed(1)}`).join('');
	}

	type Interface = { interface: string; name: string; points: [number, number, number][] };
	type Traffic = { interfaces: Interface[]; now: number; hours: number; step: number };
	const PERIODS = [
		{ hours: 24, text: '24 h', long: 'last 24 hours' },
		{ hours: 168, text: '7 d', long: 'last 7 days, 5-minute averages' },
		{ hours: 720, text: '30 d', long: 'last 30 days, hourly averages' }
	];
	let period = $state(24);

	let d = $state<Detail | null>(null);
	let traffic = $state<Traffic | null>(null);
	let selected = $state('');
	let error = $state('');
	let timer: ReturnType<typeof setInterval> | undefined;
	const id = () => encodeURIComponent(page.params.id ?? '');

	// Management: the forms have their own state, so the 15 s refresh does not erase what the user is
	// typing.
	let sites = $state<{ id: number; name: string }[]>([]);
	let edit = $state<{ name: string; site_id: number; url: string } | null>(null);
	let toApprove = $state<string | null>(null);
	let editOutcome = $state<{ ok: boolean; text: string } | null>(null);
	let saving = $state(false);
	let key = $state<{ api_key: string; api_secret: string } | null>(null);
	let keyOutcome = $state<{ ok: boolean; text: string } | null>(null);
	let confirm = $state('');
	let removalError = $state('');
	// Tunnel connection (ADR 0005): Regenerate credentials with a link for the firewall and, after the
	// removal, the command that takes away from the firewall what the script created.
	let tunnelActive = $state(false);
	// The command with the link: present only when just created (the dashboard keeps only the token's hash).
	let rotation = $state<Link | null>(null);
	let rotationState = $state<RotationState | null>(null);
	let rotationOutcome = $state<{ ok: boolean; text: string } | null>(null);
	// Without an active Tunnel the dashboard cannot give a removal link: `link` stays null.
	let removed = $state<{ name: string; link: { command: string; expires_at: number } | null } | null>(null);
	let copied = $state('');
	let copyError = $state('');
	async function copy(text: string) {
		copyError = '';
		try {
			await navigator.clipboard.writeText(text);
			copied = text;
			setTimeout(() => (copied = ''), 2000);
		} catch {
			copyError = 'The browser does not allow copying: select the command by hand.';
		}
	}
	let keepBlocked = $state(false);
	let fingerprintError = $state('');
	let approving = $state(false);

	async function approve(fingerprint: string) {
		fingerprintError = '';
		approving = true;
		const r = await api(`firewall/${id()}/fingerprint`, { body: { fingerprint } });
		approving = false;
		if (!r.ok) {
			fingerprintError = r.data.error ?? 'Fingerprint not approved.';
			return;
		}
		await load();
	}
	const DAY = 86_400;
	const longDate = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short', year: 'numeric' });

	let devices = $state.raw<Device[]>([]);
	async function loadDevices() {
		const { list } = await readDevices(id());
		if (list) devices = list.devices;
	}

	let trafficRequest = 0;
	async function loadTraffic() {
		const mine = ++trafficRequest;
		const r = await api<Traffic>(`firewall/${id()}/traffic?hours=${period}`);
		if (!r.ok || mine !== trafficRequest) return;
		traffic = r.data;
		if (!traffic.interfaces.some((i) => i.interface === selected)) selected = traffic.interfaces[0]?.interface ?? '';
	}
	const current = $derived(traffic?.interfaces.find((i) => i.interface === selected));
	const last = (i: Interface) => i.points[i.points.length - 1];
	// Table for those who do not use the chart: the average of each hour.
	const hourly = $derived.by(() => {
		const m = new Map<number, [number, number, number]>();
		for (const [ts, a, b] of current?.points ?? []) {
			const h = Math.floor(ts / 3600) * 3600;
			const v = m.get(h) ?? [0, 0, 0];
			m.set(h, [v[0] + a, v[1] + b, v[2] + 1]);
		}
		return [...m].map(([h, [a, b, n]]) => [h, a / n, b / n] as const).reverse();
	});
	const shortDateTime = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });

	async function load() {
		loadTraffic();
		loadDevices();
		const r = await api<Detail>(`firewall/${id()}`);
		if (r.ok) {
			d = r.data;
			error = '';
			if (!edit) reset();
		} else error = r.data.error ?? 'Firewall not found.';
	}
	function reset() {
		if (!d) return;
		const f = d.firewall;
		edit = { name: f.name, site_id: f.site_id ?? 0, url: f.url };
		toApprove = null;
	}
	onMount(async () => {
		load();
		timer = setInterval(load, 15_000);
		const [r, t, s] = await Promise.all([
			api<{ sites: { id: number; name: string }[] }>('sites'),
			api<{ active: boolean }>('tunnel'),
			api<RotationState | null>(`firewall/${id()}/tunnel/rotation`)
		]);
		if (r.ok) sites = r.data.sites;
		if (t.ok) tunnelActive = t.data.active;
		// The last rotation, unless it succeeded: waiting or in progress it is followed, failed or expired
		// it stays visible until a new link is requested.
		if (s.ok && s.data && s.data.state !== 'succeeded') rotationState = s.data;
	});
	onDestroy(() => clearInterval(timer));

	async function save(e?: SubmitEvent, fingerprint?: string) {
		e?.preventDefault();
		if (!edit) return;
		editOutcome = null;
		saving = true;
		// With the Tunnel the address cannot be changed: it is not sent.
		const { url, ...rest } = edit;
		const body = d?.firewall.transport === 'tunnel' ? rest : { ...rest, url };
		const r = await api<{ seen_fingerprint?: string }>(`firewall/${id()}`, {
			method: 'PATCH',
			body: { ...body, ...(fingerprint ? { approve_fingerprint: fingerprint } : {}) }
		});
		saving = false;
		if (r.status === 409 && r.data.seen_fingerprint) {
			toApprove = r.data.seen_fingerprint;
			return;
		}
		if (!r.ok) {
			editOutcome = { ok: false, text: r.data.error ?? 'Change not saved.' };
			return;
		}
		toApprove = null;
		editOutcome = { ok: true, text: 'Changes saved.' };
		edit = null;
		await load();
	}

	async function replaceKey(e: SubmitEvent) {
		e.preventDefault();
		if (!key) return;
		keyOutcome = null;
		saving = true;
		const r = await api<{ access: string | null }>(`firewall/${id()}/api-key`, { body: key });
		saving = false;
		if (!r.ok) {
			keyOutcome = { ok: false, text: r.data.error ?? 'API key not replaced.' };
			return;
		}
		key = null;
		const a = r.data.access ? ACCESS[r.data.access] : 'access to be verified';
		keyOutcome = { ok: true, text: `API key replaced: ${a}.` };
		await load();
	}

	// Regenerate credentials: the link for the firewall. Running the script again generates a new
	// WireGuard key and API key; the dashboard replaces the old ones only if the checks through the
	// Tunnel succeed.
	async function regenerate() {
		rotationOutcome = null;
		saving = true;
		const r = await api<Link>(`firewall/${id()}/tunnel/link`, { method: 'POST' });
		saving = false;
		if (!r.ok) {
			rotationOutcome = { ok: false, text: r.data.error ?? 'Link not created.' };
			return;
		}
		rotation = r.data;
		rotationState = { state: 'waiting', error: null, expires_at: r.data.link_expires_at };
	}

	async function followRotation() {
		const r = await api<RotationState | null>(`firewall/${id()}/tunnel/rotation`);
		if (!r.ok || !r.data || !rotationState) return;
		rotationState = r.data;
		if (r.data.state === 'succeeded') {
			rotation = null;
			rotationState = null;
			rotationOutcome = { ok: true, text: 'Credentials replaced: new WireGuard key and API key.' };
			await load();
		} else if (r.data.state !== 'waiting' && r.data.state !== 'in_progress') rotation = null;
	}

	$effect(() => {
		if (rotationState?.state !== 'waiting' && rotationState?.state !== 'in_progress') return;
		const t = setInterval(followRotation, 2000);
		return () => clearInterval(t);
	});

	async function remove() {
		removalError = '';
		const name = d?.firewall.name ?? '';
		const inTunnel = d?.firewall.transport === 'tunnel';
		// With the Tunnel the response carries the command with the removal link.
		const r = await api<{ removal_command?: string; link_expires_at?: number }>(`firewall/${id()}`, { method: 'DELETE', body: { confirm } });
		if (!r.ok) {
			removalError = r.data.error ?? 'Firewall not removed.';
			return;
		}
		clearInterval(timer);
		rotationState = null;
		if (!inTunnel) {
			await goto('/firewall');
			return;
		}
		const { removal_command: command, link_expires_at: expires_at } = r.data ?? {};
		removed = { name, link: command && expires_at ? { command, expires_at } : null };
	}

	const one = (m: string) => d?.measurements.find((x) => x.metric === m);
	const all = (m: string) => d?.measurements.filter((x) => x.metric === m) ?? [];
	const level = (v: number, warn: number, crit: number) => (v >= crit ? 'var(--crit)' : v >= warn ? 'var(--warn)' : 'var(--ok)');
	const pct = (v: number) => `${Math.round(v)}%`;
</script>

<svelte:head><title>{d?.firewall.name ?? 'Firewall'} · opnsdash</title></svelte:head>

<div class="crumb"><a href="/firewall">Firewalls</a><span>/</span><span>{d?.firewall.name ?? ''}</span></div>

{#if removed}
	<section class="card setcard" data-testid="removed-tunnel">
		<div class="body">
			<h2>{removed.name} is no longer in the fleet</h2>
			{#if removed.link}
				{@const link = removed.link}
				<p class="desc">
					The Tunnel is closed, and measurements, events, devices and published names are deleted. To leave the firewall as it was, run
					this command on it as root: it removes WireGuard, rules, cron jobs, user and group created at registration, and the ACL file
					if no other group uses the Opnsdash privileges.
				</p>
				<pre class="code" data-testid="command-removal"><span class="c"># on the firewall, as root</span>
{link.command}</pre>
				<p class="actions">
					<button class="btn sec sm" type="button" onclick={() => copy(link.command)}>{copied === link.command ? 'Copied' : 'Copy the command'}</button>
					<span class="f3">The link is valid until {formatDateTime(link.expires_at)}.</span>
				</p>
				{#if copyError}<p class="error" role="alert">{copyError}</p>{/if}
			{:else}
				<p class="desc">
					Measurements, events, devices and published names are deleted. The Tunnel connection is not active on this dashboard, so there
					is no removal link: on the firewall, remove by hand the WireGuard instance <span class="mono">opnsdash</span> and its peer, the
					two floating rules, the cron jobs, the <span class="mono">opnsdash</span> user and group and the ACL file.
				</p>
			{/if}
		</div>
		<div class="foot"><span>The removal is in the audit log.</span><a class="btn link-btn" href="/firewall">Back to the firewalls</a></div>
	</section>
{:else if error && !d}
	<section class="card empty"><p class="error">{error}</p></section>
{:else if d}
	{@const f = d.firewall}
	{#if error}<p class="note notice" role="status" data-testid="stale-data">{error}</p>{/if}
	<div class="ph">
		<div>
			<h1>{f.name}</h1>
			<p class="meta">
				<Health g={f.health} />
				<span>OPNsense <span class="mono">{f.version ?? '—'}</span></span>
				<span data-testid="site">{f.site ?? 'no site'}</span>
				<span>{f.access ? ACCESS[f.access] : 'Access to be verified'}</span>
				<span>last poll {when(f.last_poll, d.now)}</span>
				<span data-testid="transport">{f.transport === 'tunnel' ? 'Tunnel connection' : 'Direct connection'}</span>
				<span class="mono f3">{f.url.replace('https://', '')}</span>
			</p>
		</div>
	</div>
	{#if f.blocked && f.seen_fingerprint && !keepBlocked}
		<div class="alarm" role="alert" data-testid="changed-fingerprint">
			<h3><i class="dot" style="--c:var(--crit)"></i>The certificate fingerprint has changed</h3>
			<p>
				The dashboard has stopped polling this firewall and no longer sends it the API key. Approve the new fingerprint only if you
				know that the certificate was renewed or replaced: compare it with the one in System › Trust › Certificates.
			</p>
			<div class="fpc">
				<span class="f3">Approved</span><span class="mono f2">{f.approved_fingerprint}</span>
				<span class="f3">New</span><span class="mono" data-testid="new-fingerprint">{f.seen_fingerprint}</span>
			</div>
			{#if fingerprintError}<p class="error" role="alert">{fingerprintError}</p>{/if}
			<div class="acts">
				<button class="btn danger" type="button" disabled={approving} onclick={() => approve(f.seen_fingerprint ?? '')}>Approve the new fingerprint</button>
				<button class="btn sec" type="button" onclick={() => (keepBlocked = true)}>Keep it blocked</button>
			</div>
		</div>
	{:else if f.last_error}<p class="note notice" data-testid="last-error">Last poll: {f.last_error}</p>{/if}
	{#if d.published_names.length}
		<div class="names" data-testid="names-firewall">
			<span class="f2">Published names</span>
			<PublishedNames names={d.published_names} withServer />
			<NamesNote />
		</div>
	{/if}

	<div class="grid4" data-testid="resources">
		{#each [{ name: 'CPU', m: one('cpu'), warn: 101, crit: 101 }, { name: 'Memory', m: one('memory'), warn: d.thresholds.memory ?? 90, crit: 101 }] as r (r.name)}
			<section class="card resource">
				<span class="lab">{r.name}</span>
				{#if r.m}
					<span class="big tn">{pct(r.m.value)}</span>
					<span class="bar"><i style="width:{Math.min(100, r.m.value)}%;background:{level(r.m.value, r.warn, r.crit)}"></i></span>
				{:else}
					<span class="big f3">—</span>
				{/if}
			</section>
		{/each}
		<section class="card resource">
			<span class="lab">Disk</span>
			{#each all('disk') as m (m.subject)}
				<span class="row"><span class="mono f2">{m.subject}</span><span class="tn">{pct(m.value)}</span></span>
				<span class="bar"><i style="width:{Math.min(100, m.value)}%;background:{level(m.value, d.thresholds.disk_warning ?? 85, d.thresholds.disk_critical ?? 95)}"></i></span>
			{:else}
				<span class="big f3">—</span>
			{/each}
		</section>
		<section class="card resource">
			<span class="lab">Temperature</span>
			{#each all('temperature') as m (m.subject)}
				<span class="row"><span class="mono f2 short">{m.subject}</span><span class="tn">{Math.round(m.value)} °C</span></span>
			{:else}
				<span class="f3 note">no sensors</span>
			{/each}
		</section>
	</div>

	<div class="sec" data-testid="traffic">
		<div class="sec-h">
			<h2>Traffic</h2>
			<span class="f3 small">{PERIODS.find((p) => p.hours === period)?.long}</span>
			<div class="seg" role="group" aria-label="Period" data-testid="period">
				{#each PERIODS as p (p.hours)}
					<button type="button" aria-pressed={period === p.hours} onclick={() => ((period = p.hours), loadTraffic())}>{p.text}</button>
				{/each}
			</div>
		</div>
		{#if !traffic || traffic.interfaces.length === 0}
			<section class="card empty">
				No data yet: traffic is computed between two polls, so the first value arrives after about a minute.
			</section>
		{:else}
			<div class="card">
				<div class="mtabs" role="group" aria-label="Interface" style="grid-template-columns:repeat({Math.min(4, traffic.interfaces.length)},minmax(0,1fr))">
					{#each traffic.interfaces as i (i.interface)}
						{@const u = last(i)}
						<button type="button" aria-pressed={selected === i.interface} onclick={() => (selected = i.interface)}>
							<div class="lab">{i.name} <span class="mono f3">{i.interface}</span></div>
							<div class="val">{rateParts(u?.[1])[0]}<small>{rateParts(u?.[1])[1]}</small></div>
							<div class="delta">inbound, {rate(u?.[2])} outbound</div>
						</button>
					{/each}
				</div>
				{#if current}
					<div class="chartwrap">
						<TrafficChart points={current.points} from={traffic.now - traffic.hours * 3600} to={traffic.now} name={`${current.name} traffic`} step={traffic.step} />
					</div>
					<div class="lgd"><span><i style="--c:var(--s1)"></i>Inbound</span><span><i style="--c:var(--s2)"></i>Outbound</span></div>
					<details class="hourly-table">
						<summary>Hourly averages</summary>
						<div class="tw">
							<table class="t">
								<thead><tr><th>Hour</th><th class="r">Inbound</th><th class="r">Outbound</th></tr></thead>
								<tbody>
									{#each hourly as [h, a, b] (h)}
										<tr><td class="f2">{shortDateTime.format(new Date(h * 1000))}</td><td class="r tn">{rate(a)}</td><td class="r tn">{rate(b)}</td></tr>
									{/each}
								</tbody>
							</table>
						</div>
					</details>
				{/if}
			</div>
		{/if}
	</div>

	<div class="sec">
		<div class="sec-h"><h2>Gateways</h2></div>
		{#if d.gateway.length === 0}
			<section class="card empty">
				{f.access === 'limited' ? 'With Limited access the gateway status cannot be read.' : 'No gateways read so far.'}
			</section>
		{:else}
			<div class="card rows" data-testid="gateway">
				{#each d.gateway as g (g.name)}
					{@const [label, color] = GW_STATE[g.state]}
					<div class="gw">
						<span class="ctr"><i class="dot" class:down={g.state === 'not_monitored' || g.state === 'waiting'} style="--c:{color}"></i></span>
						<span class="gwt">
							<span class="t">{g.name}{#if g.address}<span class="mono f3">&nbsp;{g.address}</span>{/if}</span>
							<span class="d"
								>{label}{#if g.latency !== null}, latency {ms.format(g.latency)} ms{/if}{#if g.loss !== null}, loss {ms.format(g.loss)}%{/if}{#if g.state === 'not_monitored'}: dpinger has no data, the monitor is off{/if}</span
							>
						</span>
						<span class="m">
							{#if g.latencies.length > 1}
								<svg width="96" height="24" viewBox="0 0 96 24" role="img" aria-label="Latency of {g.name} over the last 24 hours"
									><path d={sparkline(g.latencies)} fill="none" style="stroke:var(--fg-3)" stroke-width="1.4" stroke-linejoin="round" /></svg
								>
							{/if}
						</span>
					</div>
				{/each}
			</div>
		{/if}
	</div>

	<div class="sec" data-testid="devices-firewall">
		<div class="sec-h">
			<h2>Connected devices</h2>
			{#if f.devices_privilege === 'enabled'}
				<span class="f3 small">{devices.filter((x) => x.online).length} online of {devices.length}</span>
				<a class="other" href="/devices">Whole fleet</a>
			{/if}
		</div>
		{#if f.devices_privilege === 'lost'}
			<section class="card empty">
				<span class="st"><i class="dot" style="--c:var(--warn)"></i>Privilege lost</span>
				<span class="f2"
					>The Devices privilege used to work, now it returns 403. Usually an OPNsense update removed the ACL file: {f.transport === 'tunnel'
						? 'the Regenerate credentials command, further down this page, reinstalls it.'
						: 'reinstall it with the registration script.'} The devices already seen stay.</span
				>
				{#if f.transport !== 'tunnel'}<a class="btn sec" href="/firewall/register">Show the script</a>{/if}
			</section>
		{:else if f.devices_privilege !== 'enabled'}
			<section class="card empty">
				<span class="st"><i class="dot" style="--c:var(--fg-3)"></i>Not enabled</span>
				<span class="f2"
					>The Devices privilege has not been granted on this firewall, so the dashboard neither reads nor stores the devices of its
					networks.</span
				>
			</section>
		{/if}
		{#if devices.length}
			<DevicesList list={devices} now={d.now} limit={25} third="interface" />
		{:else if f.devices_privilege === 'enabled'}
			<section class="card empty">No devices yet: they are read every 5 minutes.</section>
		{/if}
	</div>

	{#if f.transport === 'tunnel'}
		{@const old = f.tunnel_handshake === null || d.now - f.tunnel_handshake > 180}
		<div class="sec">
			<div class="sec-h"><h2>Tunnel</h2></div>
			<div class="card rows" data-testid="tunnel">
				<div><span>Address of the firewall in the Tunnel</span><span class="m mono">{f.tunnel_address ?? '—'}</span></div>
				<div>
					<span>Last handshake</span>
					<span class="m"
						>{#if old}<i class="dot" style="--c:var(--warn)"></i>&nbsp;{/if}{f.tunnel_handshake === null
							? 'never'
							: `${when(f.tunnel_handshake, d.now)}, ${formatDateTime(f.tunnel_handshake)}`}</span
					>
				</div>
				<div><span>Public endpoint of the firewall</span><span class="m mono">{f.tunnel_endpoint ?? '—'}</span></div>
			</div>
		</div>
	{/if}

	<div class="sec">
		<div class="sec-h"><h2>Certificate</h2></div>
		<div class="card rows" data-testid="certificate">
			<div><span>Approved fingerprint (SHA-256)</span><span class="m mono fingerprint">{f.approved_fingerprint}</span></div>
			<div>
				<span>Expiry</span>
				<span class="m"
					>{#if f.cert_expiry === null}—{:else}{#if f.cert_expiry - d.now < (d.thresholds.certificate ?? 30) * DAY}<i class="dot" style="--c:var(--warn)"></i>&nbsp;{/if}{f.cert_expiry <= d.now
							? `expired ${plural(Math.floor((d.now - f.cert_expiry) / DAY), 'day')} ago`
							: `in ${plural(Math.floor((f.cert_expiry - d.now) / DAY), 'day')}`}, {longDate.format(new Date(f.cert_expiry * 1000))}{/if}</span
				>
			</div>
		</div>
	</div>

	{#if d.firmware}
		{@const a = d.firmware}
		<div class="sec">
			<div class="sec-h"><h2>Updates</h2></div>
			<div class="card rows" data-testid="updates-firewall">
				<div><span>Status</span><span class="m">{stateText(a)}</span></div>
				{#if a.state === 'available' && a.new_version}<div><span>Available version</span><span class="m mono">{a.new_version}</span></div>{/if}
				<div><span>Reboot after the update</span><span class="m">{a.reboot === null ? '—' : a.reboot ? 'yes' : 'no'}</span></div>
				<div>
					<span>Last update check</span>
					<span class="m" title={a.last_check_text ?? undefined}
						>{#if isCheckOld(a, d.now)}<i class="dot" style="--c:var(--warn)"></i>&nbsp;{/if}{checkText(a, d.now)}</span
					>
				</div>
			</div>
		</div>
	{/if}

	<div class="sec">
		<div class="sec-h"><h2>Events</h2></div>
		{#if d.events.length === 0}
			<section class="card empty">No events.</section>
		{:else}
			<div class="card tw">
				<table class="t" data-testid="events-firewall">
					<thead><tr><th>Event</th><th>Severity</th><th>Opened</th><th>Duration</th></tr></thead>
					<tbody>
						{#each d.events as e (e.id)}
							<tr class:closed={e.closed_at !== null}>
								<td><b class="ev">{e.title}</b>{#if e.details}<span class="d">{e.details}</span>{/if}</td>
								<td><Health g={e.severity} /></td>
								<td class="f2">{formatDateTime(e.opened_at)}</td>
								<td class="f2">{e.closed_at === null ? `ongoing for ${duration(d.now - e.opened_at)}` : duration(e.closed_at - e.opened_at)}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}
	</div>

	<div class="sec" data-testid="management">
		<div class="sec-h"><h2>Management</h2></div>
		{#if edit}
			<section class="card setcard">
				<form onsubmit={(e) => save(e)}>
					<div class="body">
						<h2>Edit</h2>
						<p class="desc">
							{#if f.transport === 'tunnel'}
								If you move the firewall to another site, its data stays. The address in the Tunnel cannot be changed: the registration
								sets it.
							{:else}
								If you move the firewall to another site, its data stays. If you change the address, the dashboard checks the certificate
								fingerprint again before sending the credentials.
							{/if}
						</p>
						<div class="fields">
							<div class="field"><label for="e-n">Name</label><input id="e-n" bind:value={edit.name} required /></div>
							<div class="field">
								<label for="e-i">Site</label>
								<select id="e-i" bind:value={edit.site_id}>
									{#if !f.site_id}<option value={0} disabled>Choose…</option>{/if}
									{#each sites as i (i.id)}<option value={i.id}>{i.name}</option>{/each}
								</select>
							</div>
							{#if f.transport === 'direct'}
								<div class="field"><label for="e-u">Address</label><input id="e-u" class="mono" bind:value={edit.url} required /></div>
							{/if}
						</div>
						{#if toApprove}
							<div class="callout warning" data-testid="fingerprint-to-approve" role="alert">
								<span>
									At the new address the certificate has a different fingerprint from the approved one. The credentials were not sent.
									Compare it with the firewall's own (System › Trust › Certificates) before approving it:
								</span>
								<span class="mono fingerprint">{toApprove}</span>
								<span class="acts">
									<button class="btn danger sm" type="button" disabled={saving} onclick={() => save(undefined, toApprove ?? undefined)}>Approve and save</button>
									<button class="btn sec sm" type="button" onclick={() => (toApprove = null)}>Cancel</button>
								</span>
							</div>
						{/if}
						{#if editOutcome}<p class={editOutcome.ok ? 'note' : 'error'} role="status">{editOutcome.text}</p>{/if}
					</div>
					<div class="foot">
						<span>Every change is recorded in the audit log.</span>
						<button class="btn" type="submit" disabled={saving}>{saving ? 'Contacting the firewall…' : 'Save'}</button>
					</div>
				</form>
			</section>
		{/if}

		{#if f.transport === 'direct'}
			<section class="card setcard">
				<form onsubmit={replaceKey}>
					<div class="body">
						<h2>API key</h2>
						<p class="desc">
							The key in use ends with <span class="mono">…{f.api_key_end}</span>; the secret is encrypted. A new key is tried on the
							firewall before it is saved, and the dashboard checks the privileges again.
						</p>
						{#if key}
							<div class="fields two">
								<div class="field"><label for="k-key">New API key</label><input id="k-key" bind:value={key.api_key} autocomplete="off" required /></div>
								<div class="field"><label for="k-secret">New API secret</label><input id="k-secret" type="password" bind:value={key.api_secret} autocomplete="off" required /></div>
							</div>
						{/if}
						{#if keyOutcome}<p class={keyOutcome.ok ? 'note' : 'error'} role="status">{keyOutcome.text}</p>{/if}
					</div>
					<div class="foot">
						<span>The replacement is recorded in the audit log.</span>
						{#if key}
							<span class="acts right-end">
								<button class="btn sec" type="button" onclick={() => (key = null)}>Cancel</button>
								<button class="btn" type="submit" disabled={saving}>Replace</button>
							</span>
						{:else}
							<button class="btn sec" type="button" onclick={() => ((key = { api_key: '', api_secret: '' }), (keyOutcome = null))}>Replace the API key</button>
						{/if}
					</div>
				</form>
			</section>
		{:else}
			<section class="card setcard" data-testid="credentials-tunnel">
				<div class="body">
					<h2>Credentials</h2>
					<p class="desc">
						The key in use ends with <span class="mono">…{f.api_key_end}</span>; the secret is encrypted. Regenerate credentials gives a
						command to run on the firewall: the script generates a new WireGuard key and API key and delivers them through the Tunnel. The
						dashboard repeats the checks and replaces the credentials only if they succeed.
					</p>
					{#if rotation && rotationState?.state === 'waiting'}
						<pre class="code" data-testid="command-rotation"><span class="c"># on the firewall, as root</span>
{rotation.command}</pre>
						<p class="actions">
							<button class="btn sec sm" type="button" onclick={() => rotation && copy(rotation.command)}
								>{copied === rotation.command ? 'Copied' : 'Copy the command'}</button
							>
							<span class="f3">The link works only once, until {formatDateTime(rotation.link_expires_at)}.</span>
						</p>
						{#if copyError}<p class="error" role="alert">{copyError}</p>{/if}
						<HaproxyPrivilegeNote />
					{/if}
					{#if rotationState}
						<div class="rot-state" data-testid="rotation-state" data-state={rotationState.state}>
							{#if rotationState.state === 'waiting'}
								Waiting for the firewall to use the link…
								{#if !rotation}The command is no longer on this page: if you did not copy it, generate a new link.{/if}
							{:else if rotationState.state === 'in_progress'}
								The firewall has used the link: waiting for the Tunnel with the new key and for the credentials, then the checks run.
							{:else if rotationState.state === 'failed'}
								<span class="error">Failed: {rotationState.error}. The dashboard keeps the previous credentials, but the firewall may already
									be using the new key: in that case it stays unreachable until you generate a new link and run the command again.</span>
							{:else if rotationState.state === 'expired'}
								The link expired without being used: the credentials have not changed.
							{/if}
						</div>
					{/if}
					{#if !tunnelActive}
						<p class="note">The Tunnel connection is not active on this dashboard: the credentials cannot be regenerated.</p>
					{/if}
					{#if rotationOutcome}<p class={rotationOutcome.ok ? 'note' : 'error'} role="status">{rotationOutcome.text}</p>{/if}
				</div>
				<div class="foot">
					<span>The rotation is recorded in the audit log.</span>
					{#if tunnelActive && rotationState?.state !== 'in_progress'}
						<button class="btn sec" type="button" disabled={saving} onclick={regenerate}
							>{rotationState?.state === 'waiting' ? 'Generate a new link' : 'Regenerate credentials'}</button
						>
					{/if}
				</div>
			</section>
		{/if}

		<section class="card setcard danger-zone">
			<div class="body">
				<h2>Remove from the fleet</h2>
				<p class="desc">
					{#if f.transport === 'tunnel'}
						Immediately removes <b class="strong">{f.name}</b> from the Tunnel and deletes its measurements, events, devices and published
						names. The entries with its name stay in the audit log.
						{#if tunnelActive}
							Afterwards it shows the command that removes from the firewall what the script created.
						{:else}
							The Tunnel connection is not active on this dashboard: what the script created on the firewall must be removed by hand.
						{/if}
					{:else}
						Immediately deletes the measurements, events, devices and published names of <b class="strong">{f.name}</b>. The entries with its
						name stay in the audit log. Nothing changes on the firewall: user, API key and ACL file must be removed by hand.
					{/if}
				</p>
				<div class="field confirm">
					<label for="rmq">Type <span class="mono strong">{f.name}</span> to confirm</label>
					<input id="rmq" bind:value={confirm} autocomplete="off" spellcheck="false" />
				</div>
				{#if removalError}<p class="error" role="alert">{removalError}</p>{/if}
			</div>
			<div class="foot">
				This cannot be undone.
				<button class="btn danger" type="button" disabled={confirm.trim() !== f.name} onclick={remove}>Remove the firewall</button>
			</div>
		</section>
	</div>
{/if}

<style>
	.link-btn { display: inline-flex; align-items: center; }
	.rot-state { margin-top: 14px; font-size: 13.5px; color: var(--fg-2); }
	pre.code .c { color: var(--fg-3); }
	pre.code {
		margin: 12px 0 0; background: var(--bg); border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px;
		font: 12.5px/1.65 'Geist Mono', ui-monospace, monospace; overflow-x: auto; color: var(--fg-2); white-space: pre;
	}
	.actions { margin: 10px 0 14px; display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
	.crumb { font-size: 13px; color: var(--fg-3); margin-bottom: 10px; display: flex; gap: 6px; }
	.crumb a:hover { color: var(--fg); }
	.meta { display: flex; flex-wrap: wrap; gap: 6px 18px; align-items: center; }
	.names { margin: -12px 0 24px; font-size: 13.5px; display: grid; gap: 4px; }
	.notice { margin: -12px 0 20px; }
	.grid4 { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 16px; }
	.resource { padding: 16px 18px; display: flex; flex-direction: column; gap: 8px; min-width: 0; }
	.lab { color: var(--fg-2); font-size: 13px; }
	.big { font-size: 28px; font-weight: 600; letter-spacing: -0.04em; line-height: 1.1; }
	.bar { height: 6px; border-radius: 3px; background: var(--hover); overflow: hidden; display: block; }
	.bar i { display: block; height: 100%; border-radius: 3px; }
	.row { display: flex; justify-content: space-between; gap: 8px; font-size: 13.5px; }
	.short { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
	.ev { font-weight: 500; display: block; }
	.d { display: block; font-size: 12.5px; color: var(--fg-3); white-space: normal; max-width: 60ch; }
	tr.closed { opacity: 0.65; }
	.small { font-size: 13px; }
	.other { margin-left: auto; font-size: 13px; color: var(--fg-2); }
	.other:hover { color: var(--fg); }
	.sec-h .seg { margin-left: auto; }
	.seg { display: inline-flex; border: 1px solid var(--line); border-radius: 7px; padding: 2px; background: var(--card); }
	.seg button { border: 0; background: transparent; border-radius: 5px; padding: 4px 10px; font-size: 13px; color: var(--fg-2); cursor: pointer; }
	.seg button:hover { color: var(--fg); }
	.seg button[aria-pressed='true'] { background: var(--hover); color: var(--fg); box-shadow: 0 0 0 1px var(--line-2); }
	.mtabs { display: grid; border-bottom: 1px solid var(--line); }
	.mtabs button { all: unset; cursor: pointer; padding: 16px 20px; border-left: 1px solid var(--line); position: relative; min-width: 0; }
	.mtabs button:first-child { border-left: 0; }
	.mtabs button:hover { background: var(--hover); }
	.mtabs button:focus-visible { outline: 2px solid var(--s1); outline-offset: -2px; }
	.mtabs button[aria-pressed='true']::after { content: ''; position: absolute; left: 0; right: 0; bottom: -1px; height: 2px; background: var(--fg); }
	.mtabs .lab { font-size: 13px; color: var(--fg-2); }
	.mtabs .val { font-size: 24px; font-weight: 600; letter-spacing: -0.035em; margin-top: 2px; white-space: nowrap; }
	.mtabs .val small { font-size: 14px; font-weight: 500; color: var(--fg-2); letter-spacing: 0; margin-left: 3px; }
	.mtabs .delta { font-size: 12.5px; color: var(--fg-3); }
	.chartwrap { padding: 20px 20px 12px; }
	.lgd { display: flex; gap: 16px; font-size: 13px; color: var(--fg-2); padding: 0 20px 16px; flex-wrap: wrap; }
	.lgd span { display: inline-flex; align-items: center; gap: 7px; }
	.lgd i { width: 12px; height: 2px; border-radius: 2px; background: var(--c); }
	.hourly-table { border-top: 1px solid var(--line); }
	.hourly-table summary { padding: 12px 20px; cursor: pointer; font-size: 13px; color: var(--fg-2); }
	.hourly-table .tw { max-height: 320px; overflow-y: auto; }
	.fields { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; margin-bottom: 14px; }
	.fields.two { grid-template-columns: repeat(2, minmax(0, 1fr)); }
	.callout.warning { border-color: color-mix(in srgb, var(--warn) 50%, var(--line)); margin-bottom: 14px; }
	.fingerprint { overflow-wrap: anywhere; color: var(--fg); }
	.strong { font-weight: 500; color: var(--fg); }
	.alarm {
		border: 1px solid color-mix(in srgb, var(--crit) 55%, var(--line)); background: color-mix(in srgb, var(--crit) 6%, var(--card));
		border-radius: 10px; padding: 18px 20px; margin: -8px 0 28px;
	}
	.alarm h3 { margin: 0 0 6px; font-size: 15px; font-weight: 600; display: flex; gap: 8px; align-items: center; }
	.alarm p { margin: 0 0 14px; color: var(--fg-2); max-width: 70ch; }
	.fpc { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 6px 14px; font-size: 12.5px; margin-bottom: 16px; }
	.fpc .mono { word-break: break-all; }
	.rows .gw { grid-template-columns: 14px minmax(0, 1fr) auto; }
	.gwt { display: flex; flex-direction: column; min-width: 0; }
	.gwt .t { font-weight: 500; }
	.gwt .d { font-size: 12.5px; color: var(--fg-3); }
	.dot.down { background: transparent; box-shadow: inset 0 0 0 1.5px var(--down); }
	.rows .fingerprint { overflow-wrap: anywhere; text-align: right; font-size: 12px; }
	.confirm { max-width: 380px; margin-bottom: 8px; }
	.right-end { margin-left: auto; }
	.right-end .btn { margin-left: 0; }
	@media (max-width: 900px) { .grid4 { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
	@media (max-width: 640px) {
		.grid4, .fields, .fields.two { grid-template-columns: 1fr; }
		.mtabs { grid-template-columns: 1fr !important; }
		.mtabs button { border-left: 0; border-top: 1px solid var(--line); }
		.mtabs button:first-child { border-top: 0; }
		.chartwrap { padding: 16px 12px 8px; }
		.setcard .foot { flex-wrap: wrap; }
	}
</style>
