<script lang="ts">
	// The published names leading to an address: links, text for non-web ports, a note for suffixes and
	// the default. Text only: the names come from a firewall (see names.ts), which can publish thousands
	// of them, so a button shows the ones beyond the first.
	import { type PublishedName, entries } from '#lib/names.ts';
	import { plural } from '#lib/plural.ts';

	const FIRST = 50;
	let {
		names,
		withServer = false,
		searched = ''
	}: {
		names: PublishedName[];
		/** Also show the server's address and port, with the names side by side. */
		withServer?: boolean;
		/** The search text, lower case: those names come first. */
		searched?: string;
	} = $props();
	let all = $state(false);
	const list = $derived(entries(names, withServer, searched));
	const visible = $derived(all ? list : list.slice(0, FIRST));
</script>

<ul class:row={withServer} data-testid="names">
	{#each visible as v (v.text + ' ' + v.server)}
		<li>
			{#if v.link}<a class="mono" href={v.link} target="_blank" rel="noopener noreferrer">{v.text}</a>
			{:else if v.note}<span class="f3 n">{v.text}</span>
			{:else}<span class="mono f2">{v.text}</span>{/if}
			{#if withServer}<span class="mono f3">{v.server}</span>{/if}
		</li>
	{/each}
</ul>
{#if visible.length < list.length}
	<button class="btn sec sm" type="button" onclick={() => (all = true)}>Show {plural(list.length - visible.length, 'more name')}</button>
{/if}

<style>
	ul { list-style: none; margin: 0; padding: 0; }
	.row { display: flex; flex-wrap: wrap; gap: 2px 18px; }
	li { overflow-wrap: anywhere; min-width: 0; }
	a { text-decoration: underline; text-decoration-color: var(--line-2); text-underline-offset: 3px; }
	a:hover { text-decoration-color: currentColor; }
	.n { font-size: 12.5px; }
	button { margin: 6px 0 2px; justify-self: start; }
</style>
