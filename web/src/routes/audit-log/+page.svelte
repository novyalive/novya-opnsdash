<script lang="ts">
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';

	type Entry = {
		id: number;
		at: number;
		user: string | null;
		action: string;
		text: string;
		subject: string | null;
		details: string | null;
	};

	let entries = $state<Entry[]>([]);
	let has_more = $state(false);
	let error = $state('');
	let loading = $state(true);

	const dateTime = new Intl.DateTimeFormat(undefined, {
		day: 'numeric',
		month: 'short',
		year: 'numeric',
		hour: '2-digit',
		minute: '2-digit'
	});

	async function load() {
		loading = true;
		const before = entries.length ? `&before=${entries[entries.length - 1].id}` : '';
		const r = await api<{ entries: Entry[]; has_more: boolean }>(`audit?limit=50${before}`);
		loading = false;
		if (!r.ok) {
			error = r.data.error ?? 'Cannot read the audit log.';
			return;
		}
		entries = [...entries, ...r.data.entries];
		has_more = r.data.has_more;
	}

	onMount(load);

	const who = (v: Entry) => v.user ?? 'Command line';
	const initials = (v: Entry) => (v.user ?? 'cli').slice(0, 2).toUpperCase();
	const isAlarm = (v: Entry) => v.action === 'failed_access' || v.action === 'blocked_account';
</script>

<svelte:head><title>Audit log · opnsdash</title></svelte:head>

<div class="ph">
	<div>
		<h1>Audit log</h1>
		<p>Who did what in the dashboard. The log cannot be changed or deleted.</p>
	</div>
</div>

{#if error}
	<section class="card empty"><p class="error">{error}</p></section>
{:else if !loading && entries.length === 0}
	<section class="card empty" data-testid="empty">No entries.</section>
{:else}
	<div class="card feed" data-testid="audit-log">
		{#each entries as v (v.id)}
			<div class="ev">
				<span class="node">
					<span class="avatar" class:alarm={isAlarm(v)}>{initials(v)}</span>
				</span>
				<span class="body">
					<span class="t"><b>{who(v)}</b> {v.text}{#if v.subject}&nbsp;<span class="mono">{v.subject}</span>{/if}</span>
					{#if v.details}<span class="d">{v.details}</span>{/if}
				</span>
				<time class="m" datetime={new Date(v.at * 1000).toISOString()}>{dateTime.format(new Date(v.at * 1000))}</time>
			</div>
		{/each}
	</div>
	{#if has_more}
		<button class="more" type="button" onclick={load} disabled={loading}>Show older entries</button>
	{/if}
{/if}

<style>
	.feed { position: relative; padding: 4px 0; }
	.ev {
		display: grid; grid-template-columns: 28px minmax(0, 1fr) auto; gap: 10px; padding: 10px 16px;
		align-items: start; position: relative;
	}
	.ev::before { content: ''; position: absolute; left: 29px; top: 0; bottom: 0; width: 1px; background: var(--line); }
	.ev:first-child::before { top: 18px; }
	.ev:last-child::before { bottom: calc(100% - 18px); }
	.node { width: 28px; display: grid; place-items: center; padding-top: 2px; position: relative; z-index: 1; }
	.avatar {
		width: 22px; height: 22px; border-radius: 50%; display: grid; place-items: center; font-size: 9.5px;
		font-weight: 600; background: linear-gradient(135deg, #3a3a3a, #1a1a1a); color: #ededed;
		box-shadow: 0 0 0 4px var(--card);
	}
	:global(:root[data-theme='light']) .avatar { background: linear-gradient(135deg, #e5e5e5, #cfcfcf); color: #171717; }
	.avatar.alarm { background: color-mix(in srgb, var(--warn) 30%, var(--card)); color: var(--fg); }
	.body { min-width: 0; display: flex; flex-direction: column; }
	.t { overflow-wrap: anywhere; font-weight: 400; }
	.t b { font-weight: 500; }
	.d { font-size: 13px; color: var(--fg-2); overflow-wrap: anywhere; }
	.m { font-size: 12.5px; color: var(--fg-3); text-align: right; white-space: nowrap; }
	.more {
		margin-top: 12px; height: 32px; padding: 0 12px; border: 1px solid var(--line); border-radius: 6px;
		background: var(--card); color: var(--fg-2); cursor: pointer;
	}
	.more:hover { color: var(--fg); }
	@media (max-width: 640px) {
		.ev { grid-template-columns: 28px minmax(0, 1fr); }
		.m { grid-column: 2; text-align: left; }
	}
</style>
