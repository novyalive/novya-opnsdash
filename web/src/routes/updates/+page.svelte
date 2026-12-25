<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import Donut from '#lib/Donut.svelte';
	import { plural } from '#lib/plural.ts';
	import { type Updates, isCheckOld, checkText, stateText } from '#lib/updates.ts';

	let rows = $state<Updates[]>([]);
	let now = $state(Date.now() / 1000);
	let loaded = $state(false);
	let error = $state('');
	let timer: ReturnType<typeof setInterval> | undefined;

	async function load() {
		const r = await api<{ firewall: Updates[]; now: number }>('updates');
		loaded = true;
		if (!r.ok) {
			error = r.data.error ?? 'Cannot read the updates.';
			return;
		}
		error = '';
		rows = r.data.firewall;
		now = r.data.now;
	}
	onMount(() => {
		load();
		timer = setInterval(load, 60_000);
	});
	onDestroy(() => clearInterval(timer));

	const updated = $derived(rows.filter((r) => r.state === 'none'));
	const toUpdate = $derived(rows.filter((r) => r.state === 'available'));
	const unknown = $derived(rows.filter((r) => r.state === 'unknown'));
	const reboot = $derived(rows.filter((r) => r.reboot === true));
	const old = $derived(rows.filter((r) => isCheckOld(r, now)));
	// For a major upgrade OPNsense counts the sets (base, kernel, packages), not the packages.
	const packages = $derived(toUpdate.reduce((s, r) => s + (r.major ? 0 : (r.packages ?? 0)), 0));
	const major = $derived(toUpdate.filter((r) => r.major).length);
	const limited = $derived(rows.filter((r) => r.source === 'info_system').length);

	// Firewalls to update or to check first, then the others.
	const sorted = $derived(
		[...rows].sort((a, b) => {
			const weight = (r: Updates) =>
				(r.state === 'available' ? 2 : 0) + (isCheckOld(r, now) ? 1 : 0);
			return weight(b) - weight(a) || (b.packages ?? 0) - (a.packages ?? 0) || a.name.localeCompare(b.name);
		})
	);

	const versions = $derived.by(() => {
		const m = new Map<string, number>();
		for (const r of rows) m.set(r.version ?? '—', (m.get(r.version ?? '—') ?? 0) + 1);
		const all = [...m].sort((a, b) => b[0].localeCompare(a[0], undefined, { numeric: true }));
		const first = all.slice(0, 5).map(([name, value], k) => ({ name, value, color: `var(--c${k + 1})` }));
		const others = all.slice(5).reduce((s, [, v]) => s + v, 0);
		return others ? [...first, { name: 'Others', value: others, color: 'var(--c6)' }] : first;
	});

	const perSite = $derived.by(() => {
		const m = new Map<string, number>();
		for (const r of toUpdate.filter((r) => !r.major)) {
			const i = r.site ?? 'No site';
			m.set(i, (m.get(i) ?? 0) + (r.packages ?? 0));
		}
		const all = [...m].sort((a, b) => b[1] - a[1]);
		const first = all.slice(0, 5).map(([name, value], k) => ({ name, value, color: `var(--c${k + 1})` }));
		const others = all.slice(5).reduce((s, [, v]) => s + v, 0);
		return others ? [...first, { name: 'Others', value: others, color: 'var(--c6)' }] : first;
	});
</script>

<svelte:head><title>Updates · opnsdash</title></svelte:head>

<div class="ph">
	<div>
		<h1>Updates</h1>
		<p>
			Which firewalls have pending updates, whether a reboot is needed and when they did their last update check. The dashboard
			reads the status: it does not update and does not start checks.
		</p>
	</div>
</div>

{#if error && rows.length > 0}<p class="note notice" role="status" data-testid="stale-data">{error}</p>{/if}
{#if error && !(rows.length > 0)}
	<section class="card empty"><p class="error">{error}</p></section>
{:else if loaded && rows.length === 0}
	<section class="card empty" data-testid="empty">No firewalls registered.</section>
{:else if rows.length > 0}
	<div class="card strip" data-testid="summary">
		<div>
			<div class="lab"><i class="dot" style="--c:var(--ok)"></i>Up to date</div>
			<div class="big tn">{updated.length}</div>
			<div class="sub">of {rows.length}{unknown.length ? `, ${unknown.length} unknown` : ''}</div>
		</div>
		<div>
			<div class="lab"><i class="dot" style="--c:var(--warn)"></i>To update</div>
			<div class="big tn">{toUpdate.length}</div>
			<div class="sub">
				{plural(packages, 'package')} in total{major ? `, ${plural(major, 'series change')}` : ''}{limited ? `, ${limited} without details` : ''}
			</div>
		</div>
		<div>
			<div class="lab">Reboot needed</div>
			<div class="big tn">{reboot.length}</div>
			<div class="sub">after the update</div>
		</div>
		<div>
			<div class="lab"><i class="dot" style="--c:var(--warn)"></i>Old check</div>
			<div class="big tn">{old.length}</div>
			<div class="sub">over the threshold, check the cron job</div>
		</div>
	</div>

	<div class="grid3 sec">
		<Donut
			title="Update status"
			slices={[
				{ name: 'Up to date', value: updated.length, color: 'var(--ok)' },
				{ name: 'To update', value: toUpdate.length, color: 'var(--warn)' },
				{ name: 'Unknown', value: unknown.length, color: 'var(--down)', down: true }
			]}
			center={toUpdate.length}
			label="to update"
		/>
		<Donut title="Installed versions" slices={versions} center={rows.length} label={rows.length === 1 ? 'firewall' : 'firewalls'} />
		<Donut title="Pending packages" info="by site" slices={perSite} label={packages === 1 ? 'package' : 'packages'} />
	</div>

	<div class="sec">
		<div class="sec-h"><h2>Firewalls</h2></div>
		<div class="card tw">
			<table class="t" data-testid="updates">
				<thead>
					<tr><th>Firewall</th><th>Version</th><th>Status</th><th>Reboot</th><th>Last check</th></tr>
				</thead>
				<tbody>
					{#each sorted as r (r.id)}
						{@const old = isCheckOld(r, now)}
						<tr>
							<td><a class="name" href="/firewall/{r.id}">{r.name}</a><div class="f3 site">{r.site ?? ''}</div></td>
							<td class="mono">{r.version ?? '—'}{#if r.state === 'available' && r.new_version}<span class="f3">&nbsp;→ {r.new_version}</span>{/if}</td>
							<td>
								<span class="st"
									><i class="dot" class:down={r.state === 'unknown'} style="--c:{r.state === 'available' ? 'var(--warn)' : r.state === 'none' ? 'var(--ok)' : 'var(--down)'}"></i>{stateText(r)}</span
								>
							</td>
							<td class="f2">{r.reboot === null ? '—' : r.reboot ? 'yes' : 'no'}</td>
							<td title={r.last_check_text ?? undefined}>
								{#if old}<span class="st"><i class="dot" style="--c:var(--warn)"></i>{checkText(r, now)}</span>
								{:else}<span class="f2">{checkText(r, now)}</span>{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
		<p class="note footnote">
			With Limited access the dashboard knows only whether there are updates, from the text of system_information. The status is
			"unknown" when the firewall's cache is empty, for example after a reboot: the "Firmware update check" cron job fills it.
		</p>
	</div>
{/if}

<style>
	.strip { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); }
	.strip > * { padding: 18px 20px; border-left: 1px solid var(--line); min-width: 0; }
	.strip > *:first-child { border-left: 0; }
	.lab { display: flex; align-items: center; gap: 8px; color: var(--fg-2); font-size: 13px; }
	.big { font-size: 32px; font-weight: 600; letter-spacing: -0.04em; line-height: 1.15; margin-top: 6px; }
	.sub { font-size: 13px; color: var(--fg-3); margin-top: 2px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
	.grid3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; }
	.name { font-weight: 500; }
	.name:hover { text-decoration: underline; text-underline-offset: 3px; }
	.site { font-size: 12.5px; }
	.down { background: transparent; box-shadow: inset 0 0 0 1.5px var(--down); }
	.footnote { margin-top: 14px; max-width: 80ch; }
	@media (max-width: 900px) {
		.grid3 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
		.strip { grid-template-columns: repeat(2, minmax(0, 1fr)); }
		.strip > :nth-child(3) { border-left: 0; }
		.strip > :nth-child(n + 3) { border-top: 1px solid var(--line); }
	}
	@media (max-width: 640px) { .grid3 { grid-template-columns: 1fr; } }
</style>
