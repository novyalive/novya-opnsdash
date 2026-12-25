<script lang="ts">
	// Moving from one firewall to another (Ctrl+K) restarts the page: data and forms of the first one
	// must not stay on the second.
	import { page } from '$app/state';
	import type { LayoutProps } from './$types';

	let { children }: LayoutProps = $props();
</script>

{#key page.params.id}
	{@render children()}
{/key}
