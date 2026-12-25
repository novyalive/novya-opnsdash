<script lang="ts">
	import { page } from '$app/state';
	import type { LayoutProps } from './$types';

	let { children }: LayoutProps = $props();
	const TABS = [
		{ href: '/settings', title: 'Thresholds', text: 'Thresholds that decide the health of the firewalls.' },
		{ href: '/settings/sites', title: 'Sites', text: 'Sites group the firewalls, on a single level.' },
		{ href: '/settings/users', title: 'Users', text: 'All users have the same permissions. TOTP is mandatory.' }
	];
	let current = $derived(TABS.find((s) => s.href === page.url.pathname) ?? TABS[0]);
</script>

<svelte:head><title>{current.title} · Settings · opnsdash</title></svelte:head>

<div class="ph">
	<div>
		<h1>Settings</h1>
		<p>{current.text}</p>
	</div>
</div>
<nav class="subnav" aria-label="Settings">
	{#each TABS as s (s.href)}
		<a href={s.href} aria-current={s.href === page.url.pathname ? 'page' : undefined}>{s.title}</a>
	{/each}
</nav>
{@render children()}

<style>
	.subnav { display: flex; gap: 4px; border-bottom: 1px solid var(--line); margin: -8px 0 28px; overflow-x: auto; }
	.subnav a { padding: 8px 12px; font-size: 14px; color: var(--fg-2); border-bottom: 2px solid transparent; margin-bottom: -1px; white-space: nowrap; }
	.subnav a:hover { color: var(--fg); }
	.subnav a[aria-current='page'] { color: var(--fg); border-color: var(--fg); }
</style>
