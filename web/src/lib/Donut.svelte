<script lang="ts">
	// Donut chart: at most 6 slices, 2px gap between them, total in the centre, legend with values and
	// percentages (a slice is never identified by colour alone).
	type Slice = { name: string; value: number; color: string; down?: boolean };

	let {
		title,
		slices,
		center,
		label = '',
		info = '',
		format = (v: number) => nf.format(v)
	}: {
		title: string;
		slices: Slice[];
		center?: string | number;
		label?: string;
		info?: string;
		format?: (v: number) => string;
	} = $props();

	const nf = new Intl.NumberFormat(undefined, { maximumFractionDigits: 0 });
	const SIZE = 168;
	const R = SIZE / 2 - 14;
	const C = 2 * Math.PI * R;

	const visible = $derived(slices.filter((f) => f.value > 0));
	const total = $derived(visible.reduce((s, f) => s + f.value, 0));
	const arcs = $derived.by(() => {
		const gap = visible.length > 1 ? 2 : 0;
		let acc = 0;
		return visible.map((f) => {
			const len = (f.value / total) * C;
			const a = { ...f, length: Math.max(0.5, len - gap), start: acc };
			acc += len;
			return a;
		});
	});
	const pct = (v: number) => `${nf.format((v / total) * 100)}%`;
	let hovered = $state<string | null>(null);
</script>

<div class="card dcard">
	<div class="dh"><h3>{title}</h3>{#if info}<span class="f3">{info}</span>{/if}</div>
	<div class="dbody">
		<div
			class="donut"
			style="width:{SIZE}px;height:{SIZE}px"
			role="img"
			aria-label="{title}: {visible.map((f) => `${f.name} ${format(f.value)}`).join(', ') || 'no data'}"
		>
			<svg width={SIZE} height={SIZE}>
				<circle cx={SIZE / 2} cy={SIZE / 2} r={R} fill="none" stroke-width="20" style="stroke:var(--line)" />
				{#each arcs as a (a.name)}
					<circle
						class="seg"
						class:active={hovered === a.name}
						cx={SIZE / 2}
						cy={SIZE / 2}
						r={R}
						fill="none"
						stroke-width="20"
						style="stroke:{a.color}"
						stroke-dasharray="{a.length} {C}"
						stroke-dashoffset={-a.start}
					/>
				{/each}
			</svg>
			<div class="ctr"><b>{center ?? format(total)}</b><span>{label}</span></div>
		</div>
		<div class="dleg">
			{#each visible as f (f.name)}
				<div role="presentation" onpointerenter={() => (hovered = f.name)} onpointerleave={() => (hovered = null)}>
					<i class="sw" class:down={f.down} style="--c:{f.color}"></i><span class="nm">{f.name}</span><span class="v">{format(f.value)}</span><span class="p">{pct(f.value)}</span>
				</div>
			{:else}
				<span class="f3">No data.</span>
			{/each}
		</div>
	</div>
</div>

<style>
	.dcard { padding: 18px 20px; display: flex; flex-direction: column; gap: 14px; min-width: 0; }
	.dh { display: flex; align-items: baseline; gap: 8px; }
	.dh h3 { margin: 0; font-size: 14px; font-weight: 600; letter-spacing: -0.01em; }
	.dh .f3 { margin-left: auto; font-size: 12.5px; }
	.dbody { display: flex; flex-direction: column; align-items: stretch; gap: 18px; }
	.donut { position: relative; flex: none; align-self: center; }
	.donut svg { display: block; transform: rotate(-90deg); }
	.seg { transition: stroke-width 0.15s; }
	.seg.active { stroke-width: 26; }
	.ctr { position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; pointer-events: none; }
	.ctr b { font-size: 26px; font-weight: 600; letter-spacing: -0.04em; line-height: 1.1; font-variant-numeric: tabular-nums; }
	.ctr span { font-size: 12px; color: var(--fg-3); }
	.dleg { display: flex; flex-direction: column; gap: 7px; min-width: 0; font-size: 13px; }
	.dleg div { display: grid; grid-template-columns: 10px minmax(0, 1fr) auto 38px; gap: 8px; align-items: center; }
	.nm { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; color: var(--fg-2); }
	.v { font-variant-numeric: tabular-nums; text-align: right; }
	.p { font-variant-numeric: tabular-nums; text-align: right; color: var(--fg-3); }
	.sw { width: 10px; height: 10px; border-radius: 3px; background: var(--c); }
	.sw.down { background: transparent; box-shadow: inset 0 0 0 1.5px var(--down); }
	@media (prefers-reduced-motion: reduce) { .seg { transition: none; } }
</style>
