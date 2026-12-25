<script lang="ts">
	// Fleet map: the poller on the left, the sites in the middle coloured by health, their firewalls on
	// the right. Pulses run along the links, off with prefers-reduced-motion.
	import { COLOR, LABEL, type Severity } from '#lib/health.ts';
	import { plural } from '#lib/plural.ts';
	import { rate } from '#lib/traffic.ts';

	type Fw = { id: number; name: string; site_id: number | null; health: Severity; event: { title: string } | null };
	type Site = { id: number; name: string; health: Severity; wan: [number, number][] };

	let { sites, firewall, choose }: { sites: Site[]; firewall: Fw[]; choose: (id: number) => void } = $props();

	const W = 660;
	// At most 12 rows: beyond that the map is unreadable (the cards below show every site).
	const rows = $derived(sites.slice(0, 12));
	const rowH = $derived(Math.min(62, 360 / Math.max(1, rows.length)));
	const H = $derived(Math.max(220, rowH * rows.length + 40));
	const hx = 70;
	const hy = $derived(H / 2);
	const cx = 300;
	const WEIGHT: Record<Severity, number> = { unreachable: 3, critical: 2, warning: 1, ok: 0 };
	const y = (k: number) => 20 + rowH * (k + 0.5) + (H - 40 - rowH * rows.length) / 2;
	const curve = (k: number) => `M${hx + 26} ${hy} C ${hx + 130} ${hy}, ${cx - 120} ${y(k)}, ${cx} ${y(k)}`;
	const firewallsOf = (i: Site) =>
		firewall
			.filter((f) => f.site_id === i.id)
			.sort((a, b) => WEIGHT[b.health] - WEIGHT[a.health] || a.name.localeCompare(b.name))
			.slice(0, 11);
	const lastWan = (i: Site) => (i.wan.length ? i.wan[i.wan.length - 1][1] : null);
</script>

<svg class="map" viewBox="0 0 {W} {H}" role="img" aria-label="Fleet map: the poller queries {plural(rows.length, 'site')}">
	<defs>
		<linearGradient id="beam" x1="0" x2="1">
			<stop offset="0" style="stop-color:var(--s1);stop-opacity:0" />
			<stop offset=".6" style="stop-color:var(--s1);stop-opacity:1" />
			<stop offset="1" style="stop-color:var(--fg);stop-opacity:1" />
		</linearGradient>
	</defs>
	{#each rows as site, k (site.id)}
		<path class="link" d={curve(k)} />
		<path class="beam" pathLength="100" d={curve(k)} style="animation-delay:{(k * 0.45).toFixed(2)}s" />
		{#each firewallsOf(site) as f, j (f.id)}
			<path class="link" class:down={f.health === 'unreachable'} d="M{cx + 6} {y(k)} Q {cx + 30 + j * 30 - 14} {y(k) + 8} {cx + 30 + j * 30} {y(k) + 8}" />
		{/each}
	{/each}
	<g class="hub">
		<rect x={hx - 22} y={hy - 22} width="44" height="44" rx="12" />
		<rect x={hx - 11} y={hy - 9} width="5" height="18" rx="2.5" class="bar" />
		<rect x={hx - 2.5} y={hy - 3} width="5" height="12" rx="2.5" class="bar" />
		<rect x={hx + 6} y={hy - 13} width="5" height="22" rx="2.5" class="bar" />
	</g>
	<text x={hx} y={hy + 40} text-anchor="middle" class="site">Poller</text>
	<text x={hx} y={hy + 55} text-anchor="middle">every 30 s</text>
	{#each rows as site, k (site.id)}
		<!-- svelte-ignore a11y_click_events_have_key_events -->
		<g class="node" role="button" tabindex="0" aria-label="{site.name}: {LABEL[site.health]}" onclick={() => choose(site.id)} onkeydown={(e) => e.key === 'Enter' && choose(site.id)}>
			<title>{site.name}: {LABEL[site.health]}</title>
			<circle cx={cx} cy={y(k)} r="6" style="fill:{COLOR[site.health]};--c:{COLOR[site.health]}" class:glow={site.health !== 'ok'} />
		</g>
		<text class="site" x={cx + 16} y={y(k) - 11}>{site.name}</text>
		{#if lastWan(site) !== null}<text class="val" x={W - 4} y={y(k) + 4} text-anchor="end">{rate(lastWan(site))}</text>{/if}
		{#each firewallsOf(site) as f, j (f.id)}
			<a href="/firewall/{f.id}" aria-label="{f.name}: {LABEL[f.health]}">
				<title>{f.name}: {LABEL[f.health]}{f.event ? ` — ${f.event.title}` : ''}</title>
				{#if f.health === 'unreachable'}
					<circle class="fw down" cx={cx + 30 + j * 30} cy={y(k) + 8} r="4.5" />
				{:else}
					<circle class="fw" class:glow={f.health !== 'ok'} cx={cx + 30 + j * 30} cy={y(k) + 8} r="5" style="fill:{COLOR[f.health]};--c:{COLOR[f.health]}" />
				{/if}
			</a>
		{/each}
	{/each}
</svg>

<style>
	.map { width: 100%; height: auto; max-height: 400px; overflow: visible; }
	text { font-size: 11.5px; fill: var(--fg-2); }
	text.site { fill: var(--fg); font-weight: 500; font-size: 12px; }
	text.val { fill: var(--fg-3); font-variant-numeric: tabular-nums; }
	.link { fill: none; stroke: var(--line-2); stroke-width: 1.2; }
	.link.down { stroke-dasharray: 3 4; }
	.beam { fill: none; stroke: url(#beam); stroke-width: 2; stroke-linecap: round; stroke-dasharray: 14 86; animation: beam 2.8s linear infinite; }
	@keyframes beam { from { stroke-dashoffset: 100; } to { stroke-dashoffset: 0; } }
	.hub rect { fill: var(--fg); }
	.hub rect.bar { fill: var(--bg); }
	.node { cursor: pointer; outline: none; }
	.node:focus-visible circle { stroke: var(--s1); stroke-width: 2; }
	.fw, .node circle { transition: transform 0.15s; transform-box: fill-box; transform-origin: center; }
	a:hover .fw, .node:hover circle { transform: scale(1.35); }
	.fw.down { fill: var(--card); stroke: var(--down); stroke-width: 1.5; stroke-dasharray: 2 2; }
	.glow { filter: drop-shadow(0 0 6px var(--c)); }
	@media (prefers-reduced-motion: reduce) { .beam { animation: none; display: none; } }
</style>
