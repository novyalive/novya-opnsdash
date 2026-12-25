<script lang="ts">
	import '@fontsource/geist-sans/400.css';
	import '@fontsource/geist-sans/500.css';
	import '@fontsource/geist-sans/600.css';
	import '@fontsource/geist-mono/400.css';
	import '../app.css';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { onMount } from 'svelte';
	import Search from '#lib/Search.svelte';
	import { SECTIONS, active } from '#lib/sections.ts';
	import { session, loadSession, logout } from '#lib/session.svelte.ts';
	import type { LayoutProps } from './$types';

	let { children }: LayoutProps = $props();

	type Theme = 'dark' | 'light';
	let theme: Theme = $state('dark');

	function apply(t: Theme) {
		theme = t;
		document.documentElement.dataset.theme = t;
		try {
			localStorage.setItem('opnsdash-theme', t);
		} catch {
			// storage not available: the theme lasts only for this visit
		}
	}

	onMount(() => {
		const ended = () => {
			session.current = null;
			goto('/sign-in', { replaceState: true });
		};
		window.addEventListener('session-ended', ended);
		return () => window.removeEventListener('session-ended', ended);
	});

	onMount(() => {
		let saved: string | null = null;
		try {
			saved = localStorage.getItem('opnsdash-theme');
		} catch {
			saved = null;
		}
		apply(saved === 'light' ? 'light' : 'dark');
	});

	// Pages visible without a full session. The real check is on the server (all of /api requires the
	// session): this only decides what to show.
	const PUBLIC_PAGES = ['/sign-in', '/first-sign-in'];
	let isPublic = $derived(PUBLIC_PAGES.includes(page.url.pathname));
	let ready = $derived(session.current?.state === 'full');

	$effect(() => {
		const path = page.url.pathname;
		if (PUBLIC_PAGES.includes(path)) return;
		loadSession().then((s) => {
			if (!s) goto('/sign-in', { replaceState: true });
			else if (s.state === 'setup') goto('/first-sign-in', { replaceState: true });
		});
	});

	let initials = $derived((session.current?.name ?? '').slice(0, 2).toUpperCase());

	async function signOut() {
		await logout();
		goto('/sign-in', { replaceState: true });
	}
</script>

{#if isPublic}
	<main class="public">
		{@render children()}
	</main>
{:else if ready}

<header>
	<div class="h1row">
		<a class="brand" href="/" aria-label="opnsdash, overview">
			<svg width="24" height="24" viewBox="0 0 24 24" aria-hidden="true">
				<rect x="1" y="1" width="22" height="22" rx="6" fill="var(--fg)" />
				<rect x="6" y="7" width="2.6" height="10" rx="1.3" fill="var(--bg)" />
				<rect x="10.7" y="10" width="2.6" height="7" rx="1.3" fill="var(--bg)" />
				<rect x="15.4" y="5" width="2.6" height="12" rx="1.3" fill="var(--bg)" />
			</svg>
			<span class="name">opnsdash</span>
		</a>
		<div class="right">
			<Search />
			<span class="avatar" title={session.current?.name} aria-label={`User ${session.current?.name}`}
				>{initials}</span
			>
			<button class="logout" type="button" data-testid="logout" onclick={signOut}>Sign out</button>
			<button
				class="ibtn"
				type="button"
				data-testid="theme"
				aria-label={theme === 'dark' ? 'Switch to the light theme' : 'Switch to the dark theme'}
				onclick={() => apply(theme === 'dark' ? 'light' : 'dark')}
			>
				{#if theme === 'dark'}
					<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"
						><circle cx="8" cy="8" r="3" fill="none" stroke="currentColor" stroke-width="1.5" /><path
							d="M8 1v1.5M8 13.5V15M1 8h1.5M13.5 8H15M3 3l1 1M12 12l1 1M3 13l1-1M12 4l1-1"
							stroke="currentColor"
							stroke-width="1.5"
							stroke-linecap="round"
						/></svg
					>
				{:else}
					<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"
						><path
							d="M13.5 9.5A5.5 5.5 0 0 1 6.5 2.5a5.5 5.5 0 1 0 7 7z"
							fill="none"
							stroke="currentColor"
							stroke-width="1.5"
							stroke-linejoin="round"
						/></svg
					>
				{/if}
			</button>
		</div>
	</div>
	<nav class="tabs" aria-label="Sections">
		{#each SECTIONS as s (s.href)}
			<a href={s.href} aria-current={active(s.href, page.url.pathname) ? 'page' : undefined}
				><span>{s.title}</span></a
			>
		{/each}
	</nav>
</header>

<main>
	{@render children()}
</main>
{/if}

<style>
	header { border-bottom: 1px solid var(--line); background: var(--bg); position: sticky; top: 0; z-index: 20; }
	.h1row { max-width: 1200px; margin: 0 auto; padding: 14px 24px 0; display: flex; align-items: center; gap: 12px; }
	.brand { display: flex; align-items: center; gap: 10px; font-weight: 600; }
	.right { margin-left: auto; display: flex; align-items: center; gap: 8px; }
	.ibtn {
		width: 32px; height: 32px; display: grid; place-items: center; border: 1px solid var(--line);
		border-radius: 6px; background: var(--card); cursor: pointer; color: var(--fg-2);
	}
	.ibtn:hover { color: var(--fg); border-color: var(--line-2); }
	nav.tabs { max-width: 1200px; margin: 0 auto; padding: 0 16px; display: flex; gap: 4px; overflow-x: auto; scrollbar-width: none; }
	nav.tabs a { padding: 12px 8px 11px; color: var(--fg-2); border-bottom: 2px solid transparent; white-space: nowrap; font-size: 14px; }
	nav.tabs a:hover { color: var(--fg); }
	nav.tabs a span { padding: 5px 8px; border-radius: 6px; }
	nav.tabs a:hover span { background: var(--hover); }
	nav.tabs a[aria-current='page'] { color: var(--fg); border-bottom-color: var(--fg); }
	.avatar {
		width: 28px; height: 28px; border-radius: 50%; display: grid; place-items: center; font-size: 11px;
		font-weight: 600; background: linear-gradient(135deg, #3a3a3a, #1a1a1a); color: #ededed;
	}
	:global(:root[data-theme='light']) .avatar { background: linear-gradient(135deg, #e5e5e5, #cfcfcf); color: #171717; }
	.logout {
		height: 32px; padding: 0 10px; border: 1px solid var(--line); border-radius: 6px; background: var(--card);
		color: var(--fg-2); cursor: pointer; font-size: 13px;
	}
	.logout:hover { color: var(--fg); border-color: var(--line-2); }
	main.public { max-width: 420px; padding-top: 12vh; }
	@media (max-width: 640px) {
		.h1row { padding: 12px 16px 0; gap: 8px; }
		.brand .name { display: none; }
	}
</style>
