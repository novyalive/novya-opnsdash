<script lang="ts">
	// A page with only a heading and an empty box.
	let { title, description, message }: { title: string; description: string; message: string } =
		$props();
</script>

<svelte:head><title>{title} · opnsdash</title></svelte:head>

<div class="ph">
	<div>
		<h1>{title}</h1>
		<p>{description}</p>
	</div>
</div>
<section class="card empty" data-testid="empty">{message}</section>
