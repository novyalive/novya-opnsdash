<script lang="ts">
	// Overview: the whole fleet or a single site (?site=id).
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onDestroy, onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import Donut from '#lib/Donut.svelte';
	import TrafficChart from '#lib/TrafficChart.svelte';
	import FleetMap from '#lib/FleetMap.svelte';
	import Health from '#lib/Health.svelte';
	import { COLOR, LABEL, type Severity } from '#lib/health.ts';
	import { session } from '#lib/session.svelte.ts';
	import { plural } from '#lib/plural.ts';
	import { formatDateTime, duration, when } from '#lib/time.ts';
	import { rate, rateParts } from '#lib/traffic.ts';

	type Event = { title: string; details: string | null; severity: Severity; opened_at: number };
	type Fw = {
		id: number;
		name: string;
		site_id: number | null;
		site: string | null;
		version: string | null;
		health: Severity;
		access: string | null;
		open_events: number;
		event: Event | null;
		last_wan: number | null;
		average_wan: number | null;
	};
	type Site = { id: number; name: string; health: Severity; firewall: number; wan: [number, number][] };
	type Recent = { id: number; firewall_id: number; firewall: string; title: string; severity: Severity; opened_at: number; closed_at: number | null };
	type Overview = {
		now: number;
		hours: number;
		last_round: number | null;
		site: [number, string] | null;
		sites: Site[];
		firewall: Fw[];
		recent: Recent[];
		trend: { step: number; wan_in: [number, number][]; wan_out: [number, number][]; latency: [number, number][] };
	};

	let p = $state<Overview | null>(null);
	let all = $state<{ id: number; name: string }[]>([]);
	let hours = $state(24);
	let metric = $state<'in' | 'out' | 'lat'>('in');
	let error = $state('');
	let timer: ReturnType<typeof setInterval> | undefined;

	const scope = $derived(Number(page.url.searchParams.get('site')) || null);

	let request = 0;
	async function load() {
		const q = new URLSearchParams({ hours: String(hours) });
		if (scope) q.set('site', String(scope));
		const mine = ++request;
		const r = await api<Overview>(`overview?${q}`);
		// Response for a scope or a period that is no longer the selected one.
		if (mine !== request) return;
		if (r.ok) {
			p = r.data;
			error = '';
		} else error = r.data.error ?? 'Overview not available.';
	}
	onMount(async () => {
		timer = setInterval(load, 30_000);
		const r = await api<{ sites: { id: number; name: string }[] }>('sites');
		if (r.ok) all = r.data.sites;
	});
	onDestroy(() => clearInterval(timer));
	// Reload when the scope or the period changes.
	$effect(() => {
		void scope;
		void hours;
		load();
	});

	function choose(id: number | null) {
		goto(id ? `/?site=${id}` : '/');
	}

	const fws = $derived(p?.firewall ?? []);
	const count = $derived({
		critical: fws.filter((f) => f.health === 'critical').length,
		unreachable: fws.filter((f) => f.health === 'unreachable').length,
		warning: fws.filter((f) => f.health === 'warning').length,
		ok: fws.filter((f) => f.health === 'ok').length
	});
	const urgent = $derived(fws.filter((f) => f.health === 'critical' || f.health === 'unreachable'));
	const notices = $derived(fws.filter((f) => f.health === 'warning'));
	const reachable = $derived(fws.length - count.unreachable);
	const last = (s: [number, number][]) => (s.length ? s[s.length - 1][1] : null);
	const average = (s: [number, number][]) => (s.length ? s.reduce((t, x) => t + x[1], 0) / s.length : null);
	const peak = (s: [number, number][]) => (s.length ? Math.max(...s.map((x) => x[1])) : null);
	const ms = (v: number | null) => (v === null ? '—' : `${new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(v)} ms`);

	const METRICS = $derived(
		p
			? {
					in: { lab: 'WAN inbound', series: p.trend.wan_in, fmt: rate },
					out: { lab: 'WAN outbound', series: p.trend.wan_out, fmt: rate },
					lat: { lab: 'Gateway latency', series: p.trend.latency, fmt: (v: number) => ms(v) }
				}
			: null
	);

	const versions = $derived.by(() => {
		const m = new Map<string, number>();
		for (const f of fws) m.set(f.version ?? '—', (m.get(f.version ?? '—') ?? 0) + 1);
		const all = [...m].sort((a, b) => b[0].localeCompare(a[0], undefined, { numeric: true }));
		const top = all.slice(0, 5).map(([name, value], k) => ({ name, value, color: `var(--c${k + 1})` }));
		const rest = all.slice(5).reduce((s, [, v]) => s + v, 0);
		return rest ? [...top, { name: 'Others', value: rest, color: 'var(--fg-3)' }] : top;
	});
	const traffic = $derived.by(() => {
		if (!p) return [];
		const slices = p.site
			? fws.map((f) => ({ name: f.name, value: f.average_wan ?? 0 }))
			: p.sites.map((i) => ({ name: i.name, value: average(i.wan) ?? 0 }));
		return slices
			.sort((a, b) => b.value - a.value)
			.slice(0, 6)
			.map((f, k) => ({ ...f, color: `var(--c${k + 1})` }));
	});
	const totalWan = $derived(traffic.reduce((s, f) => s + f.value, 0));
	const WEIGHT: Record<Severity, number> = { unreachable: 3, critical: 2, warning: 1, ok: 0 };
	const initials = (n: string) => n.split(/\s+/).map((x) => x[0]).join('').slice(0, 2).toUpperCase();
	function sparkline(s: [number, number][], w = 300, h = 36) {
		if (s.length < 2) return '';
		const max = Math.max(...s.map((x) => x[1])) || 1;
		const t0 = s[0][0];
		const dt = s[s.length - 1][0] - t0 || 1;
		return s.map((x, k) => `${k ? 'L' : 'M'}${(((x[0] - t0) / dt) * w).toFixed(1)} ${(h - 2 - (x[1] / max) * (h - 6)).toFixed(1)}`).join('');
	}
	const PERIODS: [number, string][] = [
		[24, '24 hours'],
		[168, '7 days'],
		[720, '30 days']
	];
</script>

<svelte:head><title>Overview · opnsdash</title></svelte:head>

{#if p?.site}
	<div class="crumb"><a href="/" onclick={(e) => (e.preventDefault(), choose(null))}>All sites</a><span>/</span><span>{p.site[1]}</span></div>
{/if}
<div class="ph">
	<div>
		<h1>Overview</h1>
		<p>The state of the fleet at a glance, from the open events.</p>
	</div>
	<div class="right">
		<select class="scope" aria-label="Site" data-testid="scope" value={scope ?? ''} onchange={(e) => choose(Number((e.currentTarget as HTMLSelectElement).value) || null)}>
			<option value="">All sites</option>
			{#each all as i (i.id)}<option value={i.id}>{i.name}</option>{/each}
		</select>
	</div>
</div>

{#if error && p}<p class="note notice" role="status" data-testid="stale-data">{error}</p>{/if}
{#if error && !p}
	<section class="card empty"><p class="error">{error}</p></section>
{:else if p && fws.length === 0 && !p.site}
	<section class="card empty" data-testid="empty">
		<span>No firewalls registered.</span>
		<a class="btn link-btn" href="/firewall/register">Register the first firewall</a>
	</section>
{:else if p}
	<section class="card hero" data-testid="hero">
		<div class="hero-l">
			<div>
				<span class="live"><i></i>Live <span class="f3 light">{p.last_round ? `last poll ${when(p.last_round, p.now)}` : 'waiting for the first poll'}</span></span>
				<h2 class="title">
					{urgent.length ? `${plural(urgent.length, 'firewall needs', 'firewalls need')} action` : notices.length ? `Nothing urgent, ${plural(notices.length, 'warning')}` : 'The whole fleet is healthy'}
				</h2>
				<p class="lede">
					{p.site ? `${p.site[1]}: ` : ''}{plural(fws.length, 'firewall')}{p.site ? '' : ` in ${plural(p.sites.length, 'site')}`}, polled read-only every 30 seconds.
				</p>
			</div>
			<div class="metrics">
				<div><div class="v">{rateParts(last(p.trend.wan_in))[0]}<small>{rateParts(last(p.trend.wan_in))[1]}</small></div><div class="l">WAN inbound now</div></div>
				<div><div class="v">{ms(last(p.trend.latency)).replace(' ms', '')}<small>ms</small></div><div class="l">average gateway latency</div></div>
				<div><div class="v">{reachable}<small>/ {fws.length}</small></div><div class="l">reachable</div></div>
			</div>
			<div class="chips" data-testid="counts">
				{#each [['critical', 'critical'], ['unreachable', 'unreachable'], ['warning', 'warning'], ['ok', 'OK']] as [g, t] (g)}
					<a class="chip" href="/firewall"><Health g={g as Severity} text="" /><b>{count[g as Severity]}</b>{t}</a>
				{/each}
			</div>
		</div>
		<div class="hero-r"><FleetMap sites={p.sites} firewall={fws} choose={(id) => choose(id)} /></div>
	</section>

	<div class="grid3 sec">
		<Donut
			title="Fleet health"
			info="now"
			center={fws.length}
			label={fws.length === 1 ? 'firewall' : 'firewalls'}
			slices={(['ok', 'warning', 'critical', 'unreachable'] as Severity[]).map((g) => ({ name: LABEL[g], value: count[g], color: COLOR[g], down: g === 'unreachable' }))}
		/>
		<Donut
			title={p.site ? 'WAN traffic by firewall' : 'WAN traffic by site'}
			info="average of the period"
			slices={traffic}
			format={rate}
			center={rateParts(totalWan)[0]}
			label={`${rateParts(totalWan)[1]} average`}
		/>
		<Donut title="Installed versions" slices={versions} center={fws.length} label={fws.length === 1 ? 'firewall' : 'firewalls'} />
	</div>

	<div class="cols sec">
		<div>
			<div class="sec-h"><h2>Needs attention</h2><a class="other" href="/events">All events</a></div>
			<div class="card rows" data-testid="urgent">
				{#each urgent as f (f.id)}
					<a href="/firewall/{f.id}">
						<span class="ctr"><i class="dot" class:down={f.health === 'unreachable'} style="--c:{COLOR[f.health]}"></i></span>
						<span class="text"><span class="t">{f.name}{#if f.site}<span class="tag">{f.site}</span>{/if}</span><span class="d">{f.event?.title}{f.event?.details ? `: ${f.event.details}` : ''}</span></span>
						<span class="m">{f.event ? `for ${duration(p.now - f.event.opened_at)}` : ''}</span>
					</a>
				{:else}
					<div><span class="ctr"><i class="dot" style="--c:var(--ok)"></i></span><span class="d">No critical or unreachable firewalls.</span><span></span></div>
				{/each}
			</div>
			{#if notices.length}
				<details class="card others-notices" open>
					<summary><i class="dot" style="--c:var(--warn)"></i><span>{plural(notices.length, 'warning')}</span></summary>
					<div class="rows">
						{#each notices as f (f.id)}
							<a href="/firewall/{f.id}">
								<span class="ctr"><i class="dot" style="--c:var(--warn)"></i></span>
								<span class="text"><span class="t">{f.name}{#if f.site}<span class="tag">{f.site}</span>{/if}</span><span class="d">{f.event?.title}{f.event?.details ? `: ${f.event.details}` : ''}</span></span>
								<span class="m">{f.event ? `for ${duration(p.now - f.event.opened_at)}` : ''}</span>
							</a>
						{/each}
					</div>
				</details>
			{/if}
		</div>
		<div>
			<div class="sec-h"><h2>Recent activity</h2><a class="other" href="/events">Events</a></div>
			<div class="card feed" data-testid="recent">
				{#each p.recent as e (e.id)}
					<a class="ev" href="/firewall/{e.firewall_id}">
						<span class="node"><i class="dot" class:down={e.severity === 'unreachable'} style="--c:{e.closed_at ? 'var(--ok)' : COLOR[e.severity]}"></i></span>
						<span class="text"><span class="t">{e.title}</span><span class="d">{e.firewall}</span></span>
						<span class="m">{formatDateTime(e.opened_at)}<br />{e.closed_at ? `lasted ${duration(e.closed_at - e.opened_at)}` : `open for ${duration(p.now - e.opened_at)}`}</span>
					</a>
				{:else}
					<div class="empty f3">No events.</div>
				{/each}
			</div>
		</div>
	</div>

	<div class="sec">
		<div class="sec-h">
			<h2>Trend</h2>
			<div class="seg right-end" role="group" aria-label="Period">
				{#each PERIODS as [o, t] (o)}<button type="button" aria-pressed={hours === o} onclick={() => (hours = o)}>{t}</button>{/each}
			</div>
		</div>
		{#if METRICS}
			{@const M = METRICS[metric]}
			<div class="card">
				<div class="mtabs" role="group" aria-label="Metric">
					{#each (['in', 'out', 'lat'] as const) as k (k)}
						{@const X = METRICS[k]}
						<button type="button" aria-pressed={metric === k} onclick={() => (metric = k)}>
							<div class="lab">{X.lab}</div>
							<div class="val">{k === 'lat' ? ms(last(X.series)).replace(' ms', '') : rateParts(last(X.series))[0]}<small>{k === 'lat' ? 'ms' : rateParts(last(X.series))[1]}</small></div>
							<div class="delta">average {average(X.series) === null ? '—' : X.fmt(average(X.series) ?? 0)}, peak {peak(X.series) === null ? '—' : X.fmt(peak(X.series) ?? 0)}</div>
						</button>
					{/each}
					<div class="tab-stopped">
						<div class="lab">Reachable</div>
						<div class="val">{reachable}<small>/ {fws.length}</small></div>
						<div class="delta">firewalls that respond</div>
					</div>
				</div>
				<div class="chartwrap">
					{#if M.series.length}
						<TrafficChart
							points={M.series.map(([t, v]) => [t, v, v] as [number, number, number])}
							from={p.now - p.hours * 3600}
							to={p.now}
							name={M.lab}
							step={p.trend.step}
							series={[{ name: metric === 'lat' ? 'Average latency' : metric === 'in' ? 'Inbound' : 'Outbound', color: 'var(--s1)', i: 1 }]}
							format={M.fmt}
							axisFormat={metric === 'lat' ? (v) => `${v} ms` : undefined}
							description={metric === 'lat' ? 'average latency of the monitored gateways, in ms' : 'sum of the firewalls, in bit/s'}
						/>
					{:else}
						<p class="note">No data yet for {M.lab} in this period.</p>
					{/if}
				</div>
			</div>
		{/if}
	</div>

	{#if !p.site && p.sites.length}
		<div class="sec">
			<div class="sec-h"><h2>Sites</h2></div>
			<div class="grid3" data-testid="sites">
				{#each [...p.sites].sort((a, b) => WEIGHT[b.health] - WEIGHT[a.health] || a.name.localeCompare(b.name)) as i (i.id)}
					<a class="card icard" href="/?site={i.id}" onclick={(e) => (e.preventDefault(), choose(i.id))}>
						<div class="top">
							<span class="ava">{initials(i.name)}</span>
							<div class="nm-w"><div class="nm">{i.name}</div><div class="sub">{plural(i.firewall, 'firewall')}</div></div>
							<span class="pill"><Health g={i.health} /></span>
						</div>
						<svg width="100%" height="36" viewBox="0 0 300 36" preserveAspectRatio="none" aria-hidden="true"><path d={sparkline(i.wan)} fill="none" style="stroke:var(--fg-3)" stroke-width="1.4" vector-effect="non-scaling-stroke" /></svg>
						<div class="bot">
							<span class="points">
								{#each fws.filter((f) => f.site_id === i.id) as f (f.id)}
									<i class="dot" class:down={f.health === 'unreachable'} style="--c:{COLOR[f.health]}" title="{f.name}: {LABEL[f.health]}"></i>
								{/each}
							</span>
							<span class="tn">{rate(last(i.wan))}</span>
						</div>
					</a>
				{/each}
			</div>
		</div>
	{/if}

	<div class="sec">
		<div class="sec-h"><h2>Firewalls</h2><a class="other" href="/firewall">See all</a></div>
		{#if fws.length === 0}
			<section class="card empty">No firewalls in this site.</section>
		{:else}
			<div class="card tw">
				<table class="t" data-testid="firewall-overview">
					<thead><tr><th>Firewall</th><th>Health</th><th>Site</th><th>Version</th><th class="r">WAN</th></tr></thead>
					<tbody>
						{#each fws as f (f.id)}
							<tr>
								<td><a class="name" href="/firewall/{f.id}">{f.name}</a></td>
								<td><Health g={f.health} /></td>
								<td class="f2">{f.site ?? '—'}</td>
								<td class="mono">{f.version ?? '—'}</td>
								<td class="r tn">{rate(f.last_wan)}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}
	</div>
{/if}

<p class="service st f3" data-testid="service">
	<i class="dot" style="--c:var(--ok)"></i>Service running, version{' '}<span class="mono">{session.current?.version}</span>
</p>

<style>
	.crumb { font-size: 13px; color: var(--fg-3); margin-bottom: 10px; display: flex; gap: 6px; }
	.crumb a:hover { color: var(--fg); }
	.scope { height: 34px; border: 1px solid var(--line-2); border-radius: 6px; background: var(--card); padding: 0 8px; max-width: 100%; }
	.link-btn { display: inline-flex; align-items: center; }
	.hero {
		display: grid; grid-template-columns: minmax(0, 5fr) minmax(0, 7fr); overflow: hidden; position: relative; isolation: isolate; min-height: 380px;
		background: linear-gradient(180deg, color-mix(in srgb, var(--card) 70%, transparent), var(--card));
	}
	.hero::before {
		content: ''; position: absolute; inset: 0; z-index: -1; border-radius: inherit;
		background-image: radial-gradient(color-mix(in srgb, var(--fg) 14%, transparent) 1px, transparent 1px); background-size: 20px 20px;
		-webkit-mask-image: radial-gradient(ellipse 70% 80% at 70% 50%, #000 30%, transparent 75%);
		mask-image: radial-gradient(ellipse 70% 80% at 70% 50%, #000 30%, transparent 75%);
	}
	.hero-l { padding: 32px; display: flex; flex-direction: column; gap: 22px; justify-content: space-between; min-width: 0; }
	.hero-r { border-left: 1px solid var(--line); display: flex; align-items: center; justify-content: center; padding: 12px; min-width: 0; }
	.live { display: inline-flex; align-items: center; gap: 8px; font-size: 13px; font-weight: 500; flex-wrap: wrap; }
	.live i { width: 8px; height: 8px; border-radius: 50%; background: var(--ok); animation: pulse 2s infinite; }
	@keyframes pulse { 0% { box-shadow: 0 0 0 0 color-mix(in srgb, var(--ok) 60%, transparent); } 70% { box-shadow: 0 0 0 7px transparent; } 100% { box-shadow: 0 0 0 0 transparent; } }
	.light { font-weight: 400; }
	.title {
		font-size: 36px; line-height: 1.08; letter-spacing: -0.045em; font-weight: 600; margin: 12px 0 10px; max-width: 16ch;
		background: linear-gradient(180deg, var(--fg) 30%, color-mix(in srgb, var(--fg) 55%, transparent)); -webkit-background-clip: text; background-clip: text; color: transparent;
	}
	.lede { color: var(--fg-2); margin: 0; max-width: 42ch; }
	.metrics { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; }
	.metrics .v { font-size: 26px; font-weight: 600; letter-spacing: -0.045em; line-height: 1.1; font-variant-numeric: tabular-nums; white-space: nowrap; }
	.metrics .v small, .val small { font-size: 14px; font-weight: 500; color: var(--fg-2); letter-spacing: 0; margin-left: 3px; }
	.metrics .l { font-size: 12.5px; color: var(--fg-3); }
	.chips { display: flex; gap: 8px; flex-wrap: wrap; }
	.chip { display: inline-flex; align-items: center; gap: 7px; border: 1px solid var(--line-2); border-radius: 999px; padding: 4px 12px 4px 10px; font-size: 13px; }
	.chip:hover { border-color: var(--fg-3); }
	.chip b { font-weight: 600; font-variant-numeric: tabular-nums; }
	.grid3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; }
	.cols { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); gap: 16px; }
	.other { margin-left: auto; font-size: 13px; color: var(--fg-2); }
	.other:hover { color: var(--fg); }
	.rows > :global(*) { grid-template-columns: 20px minmax(0, 1fr) auto; }
	.rows a:hover { background: var(--hover); }
	.ctr { display: grid; place-items: center; }
	.text { display: flex; flex-direction: column; min-width: 0; }
	.text .t { font-weight: 500; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
	.text .d { font-size: 13px; color: var(--fg-2); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
	.tag { font-size: 12px; font-weight: 400; color: var(--fg-2); border: 1px solid var(--line); border-radius: 5px; padding: 0 6px; margin-left: 8px; }
	.dot.down { background: transparent; box-shadow: inset 0 0 0 1.5px var(--down); }
	.others-notices { margin-top: 12px; }
	.others-notices summary { list-style: none; cursor: pointer; padding: 11px 16px; color: var(--fg-2); font-size: 13px; display: flex; gap: 8px; align-items: center; }
	.others-notices summary::-webkit-details-marker { display: none; }
	.others-notices .rows { border-top: 1px solid var(--line); }
	.feed { padding: 4px 0; }
	.ev { display: grid; grid-template-columns: 28px minmax(0, 1fr) auto; gap: 10px; padding: 10px 16px; align-items: start; position: relative; }
	.ev::before { content: ''; position: absolute; left: 29px; top: 0; bottom: 0; width: 1px; background: var(--line); }
	.ev:first-child::before { top: 18px; }
	.ev:last-child::before { bottom: calc(100% - 18px); }
	.node { width: 28px; display: grid; place-items: center; padding-top: 6px; position: relative; z-index: 1; }
	.node .dot { box-shadow: 0 0 0 4px var(--card); }
	.ev .m { font-size: 12.5px; color: var(--fg-3); text-align: right; white-space: nowrap; }
	.ev:hover .t { text-decoration: underline; text-underline-offset: 3px; }
	.empty { padding: 14px 16px; font-size: 13px; }
	.right-end { margin-left: auto; }
	.seg { display: inline-flex; border: 1px solid var(--line); border-radius: 7px; padding: 2px; background: var(--card); }
	.seg button { border: 0; background: transparent; border-radius: 5px; padding: 4px 10px; font-size: 13px; color: var(--fg-2); cursor: pointer; }
	.seg button[aria-pressed='true'] { background: var(--hover); color: var(--fg); box-shadow: 0 0 0 1px var(--line-2); }
	.mtabs { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); border-bottom: 1px solid var(--line); }
	.mtabs > * { padding: 16px 20px; border-left: 1px solid var(--line); position: relative; min-width: 0; }
	.mtabs > :first-child { border-left: 0; }
	.mtabs button { all: unset; cursor: pointer; padding: 16px 20px; border-left: 1px solid var(--line); position: relative; min-width: 0; }
	.mtabs button:first-child { border-left: 0; }
	.mtabs button:hover { background: var(--hover); }
	.mtabs button:focus-visible { outline: 2px solid var(--s1); outline-offset: -2px; }
	.mtabs button[aria-pressed='true']::after { content: ''; position: absolute; left: 0; right: 0; bottom: -1px; height: 2px; background: var(--fg); }
	.lab { font-size: 13px; color: var(--fg-2); }
	.val { font-size: 24px; font-weight: 600; letter-spacing: -0.035em; margin-top: 2px; white-space: nowrap; }
	.delta { font-size: 12.5px; color: var(--fg-3); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
	.chartwrap { padding: 20px 20px 12px; }
	.icard { padding: 18px; display: flex; flex-direction: column; gap: 14px; }
	.icard:hover { border-color: var(--line-2); }
	.top { display: flex; align-items: flex-start; gap: 12px; }
	.ava { width: 34px; height: 34px; border-radius: 50%; display: grid; place-items: center; font-weight: 600; font-size: 13px; border: 1px solid var(--line-2); background: var(--hover); flex: none; }
	.nm-w { min-width: 0; }
	.nm { font-weight: 600; line-height: 1.25; }
	.sub { font-size: 13px; color: var(--fg-3); }
	.pill { margin-left: auto; border: 1px solid var(--line-2); border-radius: 999px; padding: 1px 10px 1px 8px; font-size: 12.5px; font-weight: 500; }
	.bot { display: flex; align-items: center; gap: 12px; justify-content: space-between; font-size: 13px; color: var(--fg-2); }
	.points { display: flex; gap: 4px; flex-wrap: wrap; }
	.points .dot { width: 10px; height: 10px; border-radius: 3px; }
	.name { font-weight: 500; }
	.name:hover { text-decoration: underline; text-underline-offset: 3px; }
	.service { margin-top: 32px; font-size: 13px; }
	@media (max-width: 1000px) {
		.hero { grid-template-columns: 1fr; }
		.hero-r { border-left: 0; border-top: 1px solid var(--line); }
		.cols { grid-template-columns: 1fr; }
		.mtabs { grid-template-columns: repeat(2, minmax(0, 1fr)); }
		.mtabs > :nth-child(3) { border-left: 0; }
		.mtabs > :nth-child(n + 3) { border-top: 1px solid var(--line); }
	}
	@media (max-width: 900px) { .grid3 { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
	@media (max-width: 640px) {
		.grid3, .metrics { grid-template-columns: 1fr; }
		.hero-l { padding: 22px; }
		.title { font-size: 28px; }
		.mtabs { grid-template-columns: 1fr; }
		.mtabs > * { border-left: 0 !important; border-top: 1px solid var(--line); }
		.mtabs > :first-child { border-top: 0; }
	}
	@media (prefers-reduced-motion: reduce) { .live i { animation: none; } }
</style>
