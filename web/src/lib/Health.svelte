<script lang="ts">
	import { COLOR, LABEL, type Severity } from '#lib/health.ts';
	let { g, text }: { g: Severity; text?: string } = $props();
</script>

<span class="st" data-health={g}
	><i class="dot" class:down={g === 'unreachable'} style="--c:{COLOR[g]}" aria-hidden="true"></i>{text ?? LABEL[g]}</span
>

<style>
	.down { background: transparent; box-shadow: inset 0 0 0 1.5px var(--down); }
</style>
