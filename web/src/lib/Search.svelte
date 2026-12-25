<script lang="ts">
	// Quick search: Ctrl+K (⌘K) from any page. Arrows to choose, Enter to open, Esc to close. Firewalls,
	// devices (IP, MAC, name), published names, sites, pages; devices of firewalls without the privilege
	// do not appear (the service filters them out).
	import { goto } from '$app/navigation';
	import { tick } from 'svelte';
	import { api } from '#lib/api.ts';
	import { type PublishedName, withPort } from '#lib/names.ts';
	import { COLOR, type Severity } from '#lib/health.ts';

	type Found = { id: number; name: string; detail: string | null; health: Severity };
	type DeviceFound = { firewall_id: number; firewall: string; ip: string; mac: string; name: string | null; vendor: string | null; online: boolean };
	type NameFound = Omit<PublishedName, 'server_port'> & { firewall_id: number; firewall: string; of_firewall: boolean };
	type Entry = { href: string; grp: string; text: string; mono?: boolean; secondary?: string; note: string; color?: string; down?: boolean };

	const PAGES: [string, string][] = [
		['Overview', '/'],
		['Firewalls', '/firewall'],
		['Updates', '/updates'],
		['Events', '/events'],
		['Audit log', '/audit-log'],
		['Devices', '/devices'],
		['Settings', '/settings'],
		['Register a firewall', '/firewall/register'],
		['Thresholds', '/settings'],
		['Sites', '/settings/sites'],
		['Users', '/settings/users']
	];

	let isOpen = $state(false);
	let q = $state('');
	let sel = $state(0);
	let entries = $state<Entry[]>([]);
	let field = $state<HTMLInputElement | null>(null);
	let request = 0;

	export async function open() {
		isOpen = true;
		q = '';
		sel = 0;
		entries = [];
		// Focus first: keys typed while the results load must not get lost.
		await tick();
		field?.focus();
		await update();
	}
	function close() {
		isOpen = false;
	}

	async function update() {
		const n = ++request;
		const t = q.trim().toLowerCase();
		const pages: Entry[] = PAGES.filter(([p]) => !t || p.toLowerCase().includes(t)).map(([p, href]) => ({
			href,
			grp: 'Pages',
			text: p,
			note: 'Page'
		}));
		const r = await api<{ firewall: Found[]; sites: Found[]; devices: DeviceFound[]; names: NameFound[] }>(`search?q=${encodeURIComponent(q)}`);
		if (n !== request) return; // a newer request has started
		const fw: Entry[] = r.ok
			? r.data.firewall.map((f) => ({ href: `/firewall/${f.id}`, grp: 'Firewalls', text: f.name, note: f.detail ?? '', color: COLOR[f.health], down: f.health === 'unreachable' }))
			: [];
		const dv: Entry[] = r.ok
			? r.data.devices.map((d) => ({
					href: `/devices?q=${encodeURIComponent(d.ip)}`,
					grp: 'Devices',
					text: d.ip,
					mono: true,
					secondary: d.name ?? d.vendor ?? d.mac,
					note: d.firewall,
					color: d.online ? 'var(--ok)' : 'var(--down)',
					down: !d.online
				}))
			: [];
		// A name leads to its row on the Devices page, or to the firewall's details if it is the firewall's own.
		const nm: Entry[] = r.ok
			? r.data.names.map((n) => ({
					href: n.of_firewall ? `/firewall/${n.firewall_id}` : `/devices?q=${encodeURIComponent(n.name)}`,
					grp: 'Published names',
					text: withPort(n),
					mono: true,
					secondary: n.address,
					note: n.firewall
				}))
			: [];
		const inf: Entry[] = r.ok
			? r.data.sites.map((i) => ({ href: `/?site=${i.id}`, grp: 'Sites', text: i.name, note: i.detail ?? '', color: COLOR[i.health] }))
			: [];
		entries = [...fw, ...dv, ...nm, ...inf, ...pages];
		sel = Math.min(sel, Math.max(0, entries.length - 1));
	}

	function go(v: Entry | undefined) {
		if (!v) return;
		close();
		goto(v.href);
	}

	function keys(e: KeyboardEvent) {
		if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
			e.preventDefault();
			if (isOpen) close();
			else open();
			return;
		}
		if (!isOpen) return;
		if (e.key === 'Escape') {
			e.preventDefault();
			close();
		} else if (e.key === 'ArrowDown') {
			e.preventDefault();
			sel = Math.min(entries.length - 1, sel + 1);
			document.getElementById(`search-${sel}`)?.scrollIntoView({ block: 'nearest' });
		} else if (e.key === 'ArrowUp') {
			e.preventDefault();
			sel = Math.max(0, sel - 1);
			document.getElementById(`search-${sel}`)?.scrollIntoView({ block: 'nearest' });
		} else if (e.key === 'Enter') {
			e.preventDefault();
			go(entries[sel]);
		}
	}
</script>

<svelte:window onkeydown={keys} />

<button class="search" type="button" onclick={open} data-testid="open-search" aria-keyshortcuts="Control+K">
	<svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><circle cx="7" cy="7" r="4.5" fill="none" stroke="currentColor" stroke-width="1.5" /><path d="M10.5 10.5L14 14" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" /></svg>
	<span class="lbl">Search</span><span class="kbd">Ctrl K</span>
</button>

{#if isOpen}
	<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
	<div class="backdrop" onclick={(e) => e.target === e.currentTarget && close()}>
		<div class="box" role="dialog" aria-modal="true" aria-label="Search" data-testid="search">
			<input
				bind:this={field}
				bind:value={q}
				oninput={() => ((sel = 0), update())}
				placeholder="Search for a firewall, IP, FQDN, MAC or page…"
				autocomplete="off"
				spellcheck="false"
				role="combobox"
				aria-expanded="true"
				aria-controls="search-results"
				aria-activedescendant={entries.length ? `search-${sel}` : undefined}
			/>
			<div class="results" id="search-results" role="listbox">
				<!-- No key: the same IP or name can be on several firewalls. -->
				{#each entries as v, k}
					{#if k === 0 || entries[k - 1].grp !== v.grp}<div class="grp" role="presentation">{v.grp}</div>{/if}
					<div
						class="it"
						class:sel={k === sel}
						id="search-{k}"
						role="option"
						aria-selected={k === sel}
						tabindex="-1"
						onclick={() => go(v)}
						onmousemove={() => (sel = k)}
					>
						{#if v.color}<i class="dot" class:down={v.down} style="--c:{v.color}"></i>{/if}
						<span class:mono={v.mono}>{v.text}</span>
						{#if v.secondary}<span class="f2 sec">{v.secondary}</span>{/if}
						<span class="f3 note">{v.note}</span>
					</div>
				{:else}
					<div class="grp">No results</div>
				{/each}
			</div>
		</div>
	</div>
{/if}

<style>
	.search {
		display: inline-flex; align-items: center; gap: 8px; height: 32px; padding: 0 8px 0 10px; border: 1px solid var(--line);
		border-radius: 6px; background: var(--card); color: var(--fg-2); cursor: pointer; font-size: 13px; min-width: 200px;
	}
	.search:hover { color: var(--fg); border-color: var(--line-2); }
	.kbd { margin-left: auto; font-family: 'Geist Mono', monospace; font-size: 11px; border: 1px solid var(--line); border-radius: 4px; padding: 0 5px; color: var(--fg-3); }
	.backdrop { position: fixed; inset: 0; z-index: 80; background: rgba(0, 0, 0, 0.55); display: flex; align-items: flex-start; justify-content: center; padding-top: 14vh; }
	:global(:root[data-theme='light']) .backdrop { background: rgba(0, 0, 0, 0.2); }
	.box { width: min(620px, calc(100% - 32px)); background: var(--card); border-radius: 12px; box-shadow: var(--shadow); overflow: hidden; }
	input { width: 100%; border: 0; outline: 0; background: transparent; padding: 16px 18px; font-size: 16px; border-bottom: 1px solid var(--line); }
	.results { max-height: 50vh; overflow: auto; padding: 6px; }
	.grp { font-size: 12px; color: var(--fg-3); padding: 8px 12px 4px; }
	.it { display: flex; align-items: center; gap: 10px; padding: 9px 12px; border-radius: 7px; cursor: pointer; min-width: 0; }
	.it.sel { background: var(--hover); }
	.it > span { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
	.sec { font-size: 13px; margin-top: 0; }
	.note { margin-left: auto; font-size: 13px; flex: none; }
	.dot.down { background: transparent; box-shadow: inset 0 0 0 1.5px var(--c); }
	@media (max-width: 640px) {
		.search { min-width: 0; padding: 0 9px; }
		.search .lbl, .search .kbd { display: none; }
	}
</style>
