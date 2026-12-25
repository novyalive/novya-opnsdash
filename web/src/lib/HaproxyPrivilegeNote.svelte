<!-- Tunnel connection: how to get published names. The ready-made command does not grant the privilege (ADR 0006). -->
<p class="note">
	To also see the names published by HAProxy, end the command with <span class="mono f2">| sh -s -- --haproxy</span>. It grants the
	<b>Opnsdash: read-only HAProxy</b> privilege, which reads the whole <span class="mono">haproxy.conf</span>, secrets included. If already granted, it stays.
</p>

<style>
	.note { margin-top: 10px; max-width: 80ch; }
	b { font-weight: 500; }
</style>
