<script lang="ts">
	// Line chart on a single scale: traffic by default (inbound and outbound, bit/s); with `series`,
	// `format` and `axisFormat` also other measurements (e.g. latency, in ms).
	// A crosshair follows the pointer (or the arrow keys) with a box showing every series. Pauses
	// between polls longer than the allowed gap break the line.
	import { rate, rateAxis, roundScale } from '#lib/traffic.ts';

	let {
		points: raw,
		from,
		to,
		name,
		step = 30,
		series: SERIES = [
			{ name: 'Inbound', color: 'var(--s1)', i: 1 },
			{ name: 'Outbound', color: 'var(--s2)', i: 2 }
		],
		format = rate,
		axisFormat = rateAxis,
		description = 'inbound and outbound, in bit/s'
	}: {
		points: [number, number, number][];
		from: number;
		to: number;
		name: string;
		step?: number;
		series?: { name: string; color: string; i: 1 | 2 }[];
		format?: (v: number) => string;
		axisFormat?: (v: number) => string;
		description?: string;
	} = $props();

	const H = 240;
	const M = { l: 4, r: 56, t: 12, b: 26 };
	// Beyond three steps (30 s for raw data, 5 min or 1 h for rollups) the line breaks.
	const BASE_GAP = $derived(3 * step);
	const hours = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' });
	const days = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short' });
	const axis = $derived(to - from > 86_400 ? days : hours);
	const dateTime = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });

	let W = $state(600);
	let sel = $state<number | null>(null);

	// More points than pixels: average over groups about 2 px wide, so the line does not turn into noise.
	// The box shows the group's average, with the time it starts at.
	const width = $derived(Math.max(1, (to - from) / Math.max(1, Math.floor((W - M.l - M.r) / 2))));
	const points = $derived.by((): [number, number, number][] => {
		if (raw.length <= (W - M.l - M.r) / 2) return raw;
		const groups = new Map<number, [number, number, number, number]>();
		for (const [ts, i, u] of raw) {
			const g = Math.floor((ts - from) / width);
			const v = groups.get(g) ?? [ts, 0, 0, 0];
			groups.set(g, [v[0], v[1] + i, v[2] + u, v[3] + 1]);
		}
		return [...groups.values()].map(([ts, i, u, n]) => [ts, i / n, u / n]);
	});
	const gap = $derived(Math.max(BASE_GAP, 2.5 * width));

	const max = $derived(roundScale(Math.max(0, ...points.flatMap((p) => [p[1], p[2]])) * 1.05));
	const x = (ts: number) => M.l + ((ts - from) / Math.max(1, to - from)) * (W - M.l - M.r);
	const y = (v: number) => M.t + (1 - v / max) * (H - M.t - M.b);

	function segments(i: 1 | 2): string {
		let d = '';
		points.forEach((p, k) => {
			const fresh = k === 0 || p[0] - points[k - 1][0] > gap;
			d += `${fresh ? 'M' : 'L'}${x(p[0]).toFixed(1)} ${y(p[i]).toFixed(1)}`;
		});
		return d;
	}

	// Points with no neighbour within the gap: a line would not draw them, so they become dots.
	const isolated = $derived(
		points.filter(
			(p, k) => (k === 0 || p[0] - points[k - 1][0] > gap) && (k === points.length - 1 || points[k + 1][0] - p[0] > gap)
		)
	);

	const ticks = $derived(Array.from({ length: 5 }, (_, j) => (max * j) / 4));
	const times = $derived.by(() => {
		const n = W < 520 ? 3 : 6;
		return Array.from({ length: n }, (_, j) => from + ((to - from) * j) / (n - 1));
	});

	function nearest(px: number) {
		if (!points.length) return null;
		const ts = from + ((px - M.l) / (W - M.l - M.r)) * (to - from);
		let best = 0;
		for (let k = 1; k < points.length; k++) if (Math.abs(points[k][0] - ts) < Math.abs(points[best][0] - ts)) best = k;
		return best;
	}

	function followPointer(e: PointerEvent) {
		const r = (e.currentTarget as SVGElement).ownerSVGElement!.getBoundingClientRect();
		sel = nearest(e.clientX - r.left);
	}

	function key(e: KeyboardEvent) {
		if (!points.length) return;
		if (e.key === 'ArrowLeft') sel = Math.max(0, (sel ?? points.length) - 1);
		else if (e.key === 'ArrowRight') sel = Math.min(points.length - 1, (sel ?? -1) + 1);
		else if (e.key === 'Escape') sel = null;
		else return;
		e.preventDefault();
	}

	const p = $derived(sel === null ? null : points[sel]);
</script>

<div class="chart" bind:clientWidth={W} role="figure" aria-label="{name}: {description}">
	<svg width={W} height={H}>
		{#each ticks as t (t)}
			<line x1={M.l} x2={W - M.r} y1={y(t)} y2={y(t)} class="grid" />
			<text x={W - M.r + 10} y={y(t) + 4}>{axisFormat(t)}</text>
		{/each}
		{#each times as t, j (j)}
			<text x={x(t)} y={H - 6} text-anchor={j === 0 ? 'start' : j === times.length - 1 ? 'end' : 'middle'}>{axis.format(new Date(t * 1000))}</text>
		{/each}
		{#each SERIES as s (s.name)}
			<path d={segments(s.i)} fill="none" stroke={s.color} stroke-width="2" stroke-linejoin="round" stroke-linecap="round" />
			{#each isolated as q (q[0])}
				<circle cx={x(q[0])} cy={y(q[s.i])} r="2.5" fill={s.color} />
			{/each}
		{/each}
		{#if p}
			<line x1={x(p[0])} x2={x(p[0])} y1={M.t} y2={H - M.b} class="crosshair" />
			{#each SERIES as s (s.name)}
				<circle cx={x(p[0])} cy={y(p[s.i])} r="4" fill={s.color} class="point" />
			{/each}
		{/if}
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<rect
			x={M.l}
			y="0"
			width={Math.max(0, W - M.l - M.r)}
			height={H}
			fill="transparent"
			tabindex="0"
			role="slider"
			aria-label="Browse the values with the arrow keys"
			aria-valuemin={0}
			aria-valuemax={Math.max(0, points.length - 1)}
			aria-valuenow={sel ?? 0}
			aria-valuetext={p ? `${dateTime.format(new Date(p[0] * 1000))}: ${SERIES.map((s) => `${s.name.toLowerCase()} ${format(p[s.i])}`).join(', ')}` : 'no point selected'}
			onpointermove={followPointer}
			onpointerleave={() => (sel = null)}
			onkeydown={key}
			onblur={() => (sel = null)}
		/>
	</svg>
	{#if p}
		<div class="tip" style="left:{Math.max(0, Math.min(x(p[0]) + 12, W - 190))}px" data-testid="tooltip-traffic">
			<div class="th">{dateTime.format(new Date(p[0] * 1000))}</div>
			{#each SERIES as s (s.name)}
				<div class="tr"><span><i style="background:{s.color}"></i>{s.name}</span><b>{format(p[s.i])}</b></div>
			{/each}
		</div>
	{/if}
</div>

<style>
	.chart { position: relative; width: 100%; }
	svg { display: block; overflow: visible; }
	text { font-size: 11.5px; fill: var(--fg-3); font-variant-numeric: tabular-nums; }
	.grid { stroke: var(--line); }
	.crosshair { stroke: var(--line-2); }
	.point { stroke: var(--card); stroke-width: 2; }
	rect:focus-visible { outline: 2px solid var(--s1); outline-offset: -2px; }
	.tip {
		position: absolute; top: 8px; pointer-events: none; background: var(--card); border-radius: 8px; box-shadow: var(--shadow);
		padding: 10px 12px; font-size: 12.5px; min-width: 180px;
	}
	.th { color: var(--fg-3); margin-bottom: 6px; }
	.tr { display: flex; align-items: center; justify-content: space-between; gap: 16px; }
	.tr span { display: inline-flex; align-items: center; gap: 7px; color: var(--fg-2); }
	.tr i { width: 10px; height: 2px; border-radius: 2px; display: inline-block; }
	.tr b { font-weight: 500; font-variant-numeric: tabular-nums; color: var(--fg); }
</style>
