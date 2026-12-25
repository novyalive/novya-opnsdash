<script lang="ts">
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import Health from '#lib/Health.svelte';
	import type { Severity } from '#lib/health.ts';

	type Site = { id: number; name: string; firewall: number; health: Severity };

	let list = $state<Site[]>([]);
	let loaded = $state(false);
	let name = $state('');
	let error = $state('');
	let sending = $state(false);
	// Rename in progress: the id and the name being typed.
	let rename = $state<{ id: number; name: string } | null>(null);
	let rowError = $state('');

	async function load() {
		const r = await api<{ sites: Site[] }>('sites');
		loaded = true;
		if (r.ok) list = r.data.sites;
		else error = r.data.error ?? 'Cannot read the sites.';
	}
	onMount(load);

	async function create(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		sending = true;
		const r = await api('sites', { body: { name } });
		sending = false;
		if (!r.ok) {
			error = r.data.error ?? 'Site not created.';
			return;
		}
		name = '';
		await load();
	}

	async function saveName(e: SubmitEvent) {
		e.preventDefault();
		if (!rename) return;
		rowError = '';
		const r = await api(`sites/${rename.id}`, { method: 'PATCH', body: { name: rename.name } });
		if (!r.ok) {
			rowError = r.data.error ?? 'Name not changed.';
			return;
		}
		rename = null;
		await load();
	}

	async function remove(i: Site) {
		if (!confirm(`Delete the site ${i.name}?`)) return;
		rowError = '';
		const r = await api(`sites/${i.id}`, { method: 'DELETE' });
		if (!r.ok) rowError = r.data.error ?? 'Site not deleted.';
		await load();
	}
</script>

<section class="card setcard">
	<form onsubmit={create}>
		<div class="body">
			<h2>New site</h2>
			<p class="desc">Usually a customer or a location. After creating it, register its firewalls.</p>
			<div class="field narrow">
				<label for="ni">Name</label>
				<input id="ni" bind:value={name} placeholder="e.g. Head office" autocomplete="off" maxlength="64" required />
			</div>
			{#if error}<p class="error" role="alert">{error}</p>{/if}
		</div>
		<div class="foot">The creation is recorded in the audit log.<button class="btn" type="submit" disabled={sending}>Create</button></div>
	</form>
</section>

{#if rowError}<p class="error row-error" role="alert">{rowError}</p>{/if}

{#if loaded && list.length === 0}
	<section class="card empty" data-testid="empty">No sites. Create one to register firewalls.</section>
{:else if list.length > 0}
	<div class="card tw">
		<table class="t" data-testid="sites">
			<thead><tr><th>Site</th><th>Health</th><th class="r">Firewalls</th><th class="r"></th></tr></thead>
			<tbody>
				{#each list as i (i.id)}
					<tr>
						<td>
							{#if rename?.id === i.id}
								<form class="inline" onsubmit={saveName}>
									<input aria-label="New name" bind:value={rename.name} maxlength="64" required />
									<button class="btn sm" type="submit">Save</button>
									<button class="btn sec sm" type="button" onclick={() => (rename = null)}>Cancel</button>
								</form>
							{:else}
								<b class="name">{i.name}</b>
							{/if}
						</td>
						<td>{#if i.firewall === 0}<span class="f3">—</span>{:else}<Health g={i.health} />{/if}</td>
						<td class="r tn">{i.firewall}</td>
						<td class="r">
							<span class="acts">
								<button class="btn sec sm" type="button" onclick={() => (rename = { id: i.id, name: i.name })}>Rename</button>
								<button
									class="btn sec sm"
									type="button"
									disabled={i.firewall > 0}
									title={i.firewall > 0 ? 'First remove or move its firewalls' : undefined}
									onclick={() => remove(i)}>Delete</button
								>
							</span>
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
{/if}
<p class="note footnote">
	A site can be deleted only when it is empty: first move or remove its firewalls from their details page. This way no data
	disappears by mistake.
</p>

<style>
	.narrow { max-width: 320px; margin-bottom: 14px; }
	.name { font-weight: 500; }
	.inline { display: flex; gap: 8px; align-items: center; }
	.inline input {
		height: 28px; padding: 0 8px; border: 1px solid var(--line-2); border-radius: 6px; background: var(--bg); outline: 0;
		min-width: 0; width: 220px;
	}
	.row-error { margin: 0 0 12px; }
	.footnote { margin-top: 14px; }
</style>
