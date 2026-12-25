<script lang="ts">
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { plural } from '#lib/plural.ts';
	import { formatDateTime } from '#lib/time.ts';

	type Key = { key: string; label: string; unit: string; min: number; max: number };
	type FleetThreshold = Key & { value: number; default: number };
	type Exception = Key & {
		scope: 'site' | 'firewall';
		id: number;
		name: string;
		site: string | null;
		value: number;
		fleet: number;
		modified_at: number;
		modified_by: string;
	};
	type Entry = { id: number; name: string };

	let fleet = $state<FleetThreshold[]>([]);
	let exceptions = $state<Exception[]>([]);
	let values = $state<Record<string, number>>({});
	let fleetOutcome = $state<{ ok: boolean; text: string } | null>(null);
	let exceptionsError = $state('');
	let sending = $state(false);

	let sites = $state<Entry[]>([]);
	let firewall = $state<Entry[]>([]);
	let draft = $state<{ scope: 'site' | 'firewall'; id: number; key: string; value: number | null } | null>(null);

	// Units arrive in the plural ("hours"): "1 hour", "2 hours".
	const text = (k: Key, v: number) => (k.unit === '%' ? `${v}%` : plural(v, k.unit.replace(/s$/, ''), k.unit));

	async function load() {
		const r = await api<{ fleet: FleetThreshold[]; exceptions: Exception[] }>('thresholds');
		if (!r.ok) {
			exceptionsError = r.data.error ?? 'Cannot read the thresholds.';
			return;
		}
		fleet = r.data.fleet;
		exceptions = r.data.exceptions;
		values = Object.fromEntries(fleet.map((s) => [s.key, s.value]));
	}
	onMount(async () => {
		await load();
		const [i, f] = await Promise.all([
			api<{ sites: Entry[] }>('sites'),
			api<{ firewall: Entry[] }>('firewall')
		]);
		if (i.ok) sites = i.data.sites;
		if (f.ok) firewall = f.data.firewall;
	});

	async function saveFleet(e: SubmitEvent) {
		e.preventDefault();
		fleetOutcome = null;
		sending = true;
		const r = await api<{ modified: number }>('thresholds', { method: 'PUT', body: { values } });
		sending = false;
		if (!r.ok) {
			fleetOutcome = { ok: false, text: r.data.error ?? 'Thresholds not saved.' };
			return;
		}
		const n = r.data.modified;
		fleetOutcome = { ok: true, text: n === 0 ? 'No changes.' : `${plural(n, 'threshold')} changed.` };
		await load();
	}

	function open() {
		exceptionsError = '';
		const scope = sites.length ? 'site' : 'firewall';
		draft = { scope, id: (scope === 'site' ? sites : firewall)[0]?.id ?? 0, key: fleet[0]?.key ?? '', value: null };
	}
	function changeScope() {
		if (!draft) return;
		draft.id = (draft.scope === 'site' ? sites : firewall)[0]?.id ?? 0;
	}

	async function saveException(e: SubmitEvent) {
		e.preventDefault();
		if (!draft) return;
		exceptionsError = '';
		const r = await api('thresholds/exceptions', { body: draft });
		if (!r.ok) {
			exceptionsError = r.data.error ?? 'Exception not saved.';
			return;
		}
		draft = null;
		await load();
	}

	async function remove(x: Exception) {
		if (!confirm(`Remove the "${x.label}" exception of ${x.name}? The threshold of the level above will apply again.`)) return;
		exceptionsError = '';
		const r = await api('thresholds/exceptions', { body: { scope: x.scope, id: x.id, key: x.key, value: null } });
		if (!r.ok) exceptionsError = r.data.error ?? 'Exception not removed.';
		await load();
	}

	const newKey = $derived(fleet.find((k) => k.key === draft?.key));
</script>

<section class="card setcard">
	<form onsubmit={saveFleet}>
		<div class="body">
			<h2>Fleet thresholds</h2>
			<p class="desc">
				They apply to all firewalls, unless there is an exception. Memory must stay over the threshold for 10 minutes before the
				health changes, and under it for 10 minutes before it goes back to normal.
			</p>
			<div class="fields" data-testid="fleet-thresholds">
				{#each fleet as s (s.key)}
					<div class="field">
						<label for="s-{s.key}">{s.label}</label>
						<div class="inwrap">
							<input id="s-{s.key}" type="number" min={s.min} max={s.max} step="1" required bind:value={values[s.key]} />
							<span>{s.unit}</span>
						</div>
						{#if values[s.key] !== s.default}<span class="pred">default: {text(s, s.default)}</span>{/if}
					</div>
				{/each}
			</div>
			{#if fleetOutcome}<p class={fleetOutcome.ok ? 'note' : 'error'} role="status">{fleetOutcome.text}</p>{/if}
		</div>
		<div class="foot">Every change is recorded in the audit log.<button class="btn" type="submit" disabled={sending}>Save</button></div>
	</form>
</section>

<section class="card setcard">
	<div class="body">
		<h2>Exceptions</h2>
		<p class="desc">
			An exception on a site or a firewall overrides the fleet threshold, and a firewall's exception overrides its site's. The
			most specific one always wins. It applies from the next poll.
		</p>
		{#if exceptions.length === 0}
			<p class="note" data-testid="no-exceptions">No exceptions: the fleet thresholds apply.</p>
		{:else}
			<div class="card rows list" data-testid="exceptions">
				{#each exceptions as x (`${x.scope}-${x.id}-${x.key}`)}
					<div>
						<span class="text">
							<span class="t">
								{#if x.scope === 'firewall'}<a href="/firewall/{x.id}">{x.name}</a>{:else}{x.name}{/if}
								<span class="tag">{x.scope === 'firewall' ? (x.site ?? 'firewall') : 'site'}</span>
							</span>
							<span class="d">{x.label}: {text(x, x.value)} instead of {text(x, x.fleet)}</span>
						</span>
						<span class="m">
							<span class="who">{x.modified_by}, {formatDateTime(x.modified_at)}</span>
							<button class="btn sec sm" type="button" onclick={() => remove(x)}>Remove</button>
						</span>
					</div>
				{/each}
			</div>
		{/if}
		{#if draft}
			<form class="new" onsubmit={saveException} data-testid="new-exception">
				<div class="fields">
					<div class="field">
						<label for="e-scope">On</label>
						<select id="e-scope" bind:value={draft.scope} onchange={changeScope}>
							<option value="site" disabled={sites.length === 0}>A site</option>
							<option value="firewall" disabled={firewall.length === 0}>A firewall</option>
						</select>
					</div>
					<div class="field">
						<label for="e-id">{draft.scope === 'firewall' ? 'Firewall' : 'Site'}</label>
						<select id="e-id" bind:value={draft.id}>
							{#each draft.scope === 'firewall' ? firewall : sites as v (v.id)}<option value={v.id}>{v.name}</option>{/each}
						</select>
					</div>
					<div class="field">
						<label for="e-key">Threshold</label>
						<select id="e-key" bind:value={draft.key}>
							{#each fleet as s (s.key)}<option value={s.key}>{s.label}</option>{/each}
						</select>
					</div>
					<div class="field">
						<label for="e-value">Value</label>
						<div class="inwrap">
							<input id="e-value" type="number" min={newKey?.min} max={newKey?.max} step="1" required bind:value={draft.value} />
							<span>{newKey?.unit ?? ''}</span>
						</div>
					</div>
				</div>
				<div class="acts">
					<button class="btn" type="submit">Save the exception</button>
					<button class="btn sec" type="button" onclick={() => (draft = null)}>Cancel</button>
				</div>
			</form>
		{/if}
		{#if exceptionsError}<p class="error" role="alert">{exceptionsError}</p>{/if}
	</div>
	<div class="foot">
		Every exception is recorded in the audit log.
		{#if !draft}
			<button class="btn sec" type="button" disabled={sites.length === 0 && firewall.length === 0} onclick={open}>Add an exception</button>
		{/if}
	</div>
</section>

<style>
	.fields { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px 16px; margin-bottom: 14px; }
	.inwrap { display: flex; align-items: center; border: 1px solid var(--line-2); border-radius: 6px; background: var(--bg); }
	.inwrap:focus-within { border-color: var(--fg-2); }
	.field .inwrap input { border: 0; background: transparent; min-width: 0; flex: 1; }
	.inwrap span { padding: 0 10px; color: var(--fg-3); font-size: 13px; white-space: nowrap; }
	.pred { display: block; font-size: 12px; color: var(--fg-3); margin-top: 4px; }
	.list { margin-bottom: 14px; }
	.text { min-width: 0; display: flex; flex-direction: column; gap: 2px; }
	.t { font-weight: 500; display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
	.t a:hover { text-decoration: underline; text-underline-offset: 3px; }
	.tag { font-size: 11.5px; font-weight: 400; color: var(--fg-3); border: 1px solid var(--line-2); border-radius: 999px; padding: 0 7px; }
	.d { font-size: 13px; color: var(--fg-2); }
	.m { display: flex; align-items: center; gap: 12px; }
	.who { font-size: 12.5px; color: var(--fg-3); }
	.new { border-top: 1px solid var(--line); padding-top: 16px; margin-bottom: 8px; }
	.fields:has(+ .acts) { grid-template-columns: repeat(4, minmax(0, 1fr)); }
	@media (max-width: 900px) { .fields, .fields:has(+ .acts) { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
	@media (max-width: 640px) {
		.fields, .fields:has(+ .acts) { grid-template-columns: 1fr; }
		.rows > * { grid-template-columns: 1fr; }
		.m { justify-content: space-between; }
	}
</style>
