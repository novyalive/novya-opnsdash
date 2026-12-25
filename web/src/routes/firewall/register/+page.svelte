<script lang="ts">
	// Guided registration: Prepare, Connect, Verify, Done.
	// The dashboard reads the certificate without credentials; the API key is sent only after the user
	// has approved the fingerprint.
	// With the Tunnel active, the connection is chosen first (ADR 0005). The Tunnel steps are Prepare
	// (reserves the address and gives the command with the registration link), Run the command on the
	// firewall (the page follows the registration on its own), Done.
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import HaproxyPrivilegeNote from '#lib/HaproxyPrivilegeNote.svelte';
	import { plural } from '#lib/plural.ts';
	import { formatDateTime } from '#lib/time.ts';

	type Site = { id: number; name: string };
	type Certificate = { url: string; fingerprint: string; expiry: number | null };
	type Verify = { level: 'ok' | 'warning' | 'error'; title: string; details: string };
	type Registered = { id: number; name: string; version: string; fingerprint: string; checks: Verify[] };

	type Pending = {
		id: number;
		name: string;
		site: string;
		address: string;
		created_by: string;
		expires_at: number;
		state: 'waiting' | 'in_progress' | 'failed' | 'expired_link';
		error: string | null;
		link_expires_at: number | null;
	};
	type Link = { command: string; link_expires_at: number };
	type Tunnel = { active: false } | { active: true; endpoint: string; link: string; pending: Pending[] };

	const DIRECT_STEPS = [
		['Prepare', 'on the firewall'],
		['Connect', 'address and API key'],
		['Verify', 'and approve the fingerprint'],
		['Done', 'first poll']
	];
	const TUNNEL_STEPS = [
		['Prepare', 'name and site'],
		['Run', 'the command on the firewall'],
		['Done', 'first poll']
	];
	const NEW_SITE = -1;

	let step = $state(1);
	let script = $state('');
	let sites = $state<Site[]>([]);
	let form = $state({ site_id: 0, new_site: '', name: '', url: '', api_key: '', api_secret: '' });
	let certificate = $state<Certificate | null>(null);
	let registered = $state<Registered | null>(null);
	let error = $state('');
	let waiting = $state(false);
	let tunnel = $state<Tunnel | null>(null);
	// null = to be chosen (only with the Tunnel active).
	let transport = $state<'direct' | 'tunnel' | null>(null);
	let pending = $state<Pending | null>(null);
	// The command with the link: present only when the link has just been created (the dashboard keeps
	// only the token's hash).
	let command = $state<Link | null>(null);
	// Firewall registered with the Tunnel: the page finds it by name when the pending registration
	// disappears.
	let joined = $state<{ id: number; name: string } | null>(null);
	let now = $state(Date.now() / 1000);

	const STEPS = $derived(transport === 'tunnel' ? TUNNEL_STEPS : DIRECT_STEPS);

	async function loadTunnel() {
		const r = await api<Tunnel>('tunnel');
		if (r.ok) tunnel = r.data;
		now = Date.now() / 1000;
	}

	onMount(async () => {
		const [s, i] = await Promise.all([
			fetch('/api/registration/script-acl', { credentials: 'same-origin' }),
			api<{ sites: Site[] }>('sites'),
			loadTunnel()
		]);
		if (s.ok) script = await s.text();
		if (i.ok) {
			sites = i.data.sites;
			form.site_id = sites[0]?.id ?? NEW_SITE;
		}
		// Without the Tunnel there is only the Direct connection.
		if (!tunnel?.active) transport = 'direct';
	});

	const host = $derived(form.url.trim().replace(/^https:\/\//, '').replace(/\/.*$/, '') || '<firewall-address>');

	function download() {
		const a = document.createElement('a');
		a.href = URL.createObjectURL(new Blob([script], { type: 'text/x-shellscript' }));
		a.download = 'opnsdash-install-acl.sh';
		a.click();
		URL.revokeObjectURL(a.href);
	}

	// The file downloaded from OPNsense contains "key=..." and "secret=...".
	async function readKeyFile(e: Event) {
		const f = (e.currentTarget as HTMLInputElement).files?.[0];
		if (!f) return;
		const text = await f.text();
		const key = /^key=(.+)$/m.exec(text)?.[1]?.trim();
		const secret = /^secret=(.+)$/m.exec(text)?.[1]?.trim();
		if (key && secret) {
			form.api_key = key;
			form.api_secret = secret;
			error = '';
		} else error = 'The file does not contain the key= and secret= lines of the OPNsense API key.';
	}

	async function readCertificate(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		waiting = true;
		const r = await api<Certificate>('registration/certificate', { body: { url: form.url } });
		waiting = false;
		if (!r.ok) {
			error = r.data.error ?? 'Certificate not read.';
			return;
		}
		certificate = r.data;
		step = 3;
	}

	// The selected site, created if it is new. `null` if it was not created (the error is already set).
	async function selectedSite(): Promise<number | null> {
		if (form.site_id !== NEW_SITE) return form.site_id;
		const r = await api<{ id: number }>('sites', { body: { name: form.new_site } });
		if (!r.ok) {
			error = r.data.error ?? 'Site not created.';
			return null;
		}
		sites = [...sites, { id: r.data.id, name: form.new_site.trim() }];
		form.site_id = r.data.id;
		return r.data.id;
	}

	async function register() {
		if (!certificate) return;
		error = '';
		waiting = true;
		const site_id = await selectedSite();
		if (site_id === null) {
			waiting = false;
			return;
		}
		const r = await api<Registered>('firewall', {
			body: {
				name: form.name,
				site_id,
				url: certificate.url,
				api_key: form.api_key,
				api_secret: form.api_secret,
				fingerprint: certificate.fingerprint
			}
		});
		waiting = false;
		if (!r.ok) {
			error = r.data.error ?? 'Registration failed.';
			return;
		}
		registered = r.data;
		step = 4;
	}

	// Tunnel connection, step 1: reserves the address and gets the command with the link.
	async function prepare(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		waiting = true;
		const site_id = await selectedSite();
		if (site_id === null) {
			waiting = false;
			return;
		}
		const r = await api<Link & { pending: Pending }>('tunnel/pending', { body: { name: form.name, site_id } });
		waiting = false;
		if (!r.ok) {
			error = r.data.error ?? 'Registration not prepared.';
			return;
		}
		pending = r.data.pending;
		command = { command: r.data.command, link_expires_at: r.data.link_expires_at };
		step = 2;
		loadTunnel();
	}

	// A new link for a pending registration: the old one stops working.
	async function newLink(s: Pending) {
		error = '';
		const r = await api<Link>(`tunnel/pending/${s.id}/link`, { method: 'POST' });
		if (!r.ok) {
			error = r.data.error ?? 'Link not created.';
			return;
		}
		transport = 'tunnel';
		pending = { ...s, state: 'waiting', error: null, link_expires_at: r.data.link_expires_at };
		command = r.data;
		step = 2;
		loadTunnel();
	}

	// Follows a registration already started by the firewall (the command is no longer needed).
	function follow(s: Pending) {
		transport = 'tunnel';
		pending = s;
		command = null;
		error = '';
		step = 2;
	}

	async function cancel(s: Pending) {
		error = '';
		const r = await api(`tunnel/pending/${s.id}`, { method: 'DELETE' });
		if (!r.ok && r.status !== 404) {
			error = r.data.error ?? 'Pending registration not cancelled.';
			return;
		}
		if (pending?.id === s.id) {
			pending = null;
			command = null;
			transport = null;
			step = 1;
		}
		await loadTunnel();
	}

	// Step 2: the page follows the registration. When the pending registration is gone, the firewall is
	// in the fleet (or the registration was cancelled elsewhere, or it expired).
	async function update(id: number) {
		const r = await api<Pending>(`tunnel/pending/${id}`);
		if (pending?.id !== id) return;
		now = Date.now() / 1000;
		if (r.ok) {
			pending = r.data;
			return;
		}
		if (r.status !== 404) return;
		const name = pending.name;
		const f = await api<{ firewall: { id: number; name: string }[] }>('firewall');
		const found = f.ok ? f.data.firewall.find((x) => x.name === name) : undefined;
		if (pending?.id !== id) return;
		pending = null;
		command = null;
		if (found) {
			joined = found;
			step = 3;
		} else {
			error = `The registration of ${name} is gone: it was cancelled or it expired.`;
			transport = null;
			step = 1;
		}
		loadTunnel();
	}

	$effect(() => {
		if (transport !== 'tunnel' || step !== 2 || !pending) return;
		const id = pending.id;
		const t = setInterval(() => update(id), 2000);
		return () => clearInterval(t);
	});

	function choose(c: 'direct' | 'tunnel') {
		transport = c;
		error = '';
		step = 1;
	}

	function startOver() {
		form = { ...form, name: '', url: '', api_key: '', api_secret: '', new_site: '' };
		certificate = null;
		registered = null;
		pending = null;
		command = null;
		joined = null;
		error = '';
		step = 1;
		if (tunnel?.active) transport = null;
	}

	let copied = $state(false);
	async function copy(text: string) {
		try {
			await navigator.clipboard.writeText(text);
			copied = true;
			setTimeout(() => (copied = false), 2000);
		} catch {
			error = 'The browser does not allow copying: select the command by hand.';
		}
	}

	const expiresIn = (t: number) => {
		const h = Math.max(0, Math.floor((t - now) / 3600));
		return h >= 1 ? `in ${h} h` : `in ${Math.max(1, Math.floor((t - now) / 60))} min`;
	};
	const PENDING_STATE = {
		waiting: 'waiting for the command on the firewall',
		in_progress: 'in progress on the firewall',
		failed: 'failed: a new link is needed',
		expired_link: 'link expired'
	};

	const daysLeft = (t: number | null) => (t === null ? null : Math.floor((t - Date.now() / 1000) / 86_400));
	const COLOR = { ok: 'var(--ok)', warning: 'var(--warn)', error: 'var(--crit)' };
	const LABEL = { ok: 'OK', warning: 'To fix', error: 'Error' };
</script>

<svelte:head><title>Register a firewall · opnsdash</title></svelte:head>

<div class="crumb"><a href="/firewall">Firewalls</a><span>/</span><span>Registration</span></div>
<div class="ph">
	<div>
		<h1>Register a firewall</h1>
		<p>The dashboard never logs in to the firewall: you do the steps on the firewall, then it checks them.</p>
	</div>
</div>

{#if transport !== null}
	<ol class="steps" data-testid="steps" style="--n:{STEPS.length}">
		{#each STEPS as [t, d], k (t)}
			<li data-s={k + 1 < step ? 'done' : k + 1 === step ? 'current' : ''} aria-current={k + 1 === step ? 'step' : undefined}>
				<b>{k + 1}. {t}</b><span>{d}</span>
			</li>
		{/each}
	</ol>
{/if}

{#if transport === null}
	{#if error && !tunnel?.active}<p class="error" role="alert">{error}</p>{/if}
	{#if tunnel?.active}
		<section class="card setcard" data-testid="choose-connection">
			<div class="body">
				<h2>Connection</h2>
				<p class="desc">How the dashboard reaches the firewall. It cannot be changed after registration: remove the firewall and register it again.</p>
				<div class="choices">
					<button class="choice" type="button" onclick={() => choose('direct')}
						><b>Direct</b><span
							>The dashboard contacts the firewall's address: it must be able to reach it, on the same network, over a VPN or through an open port.</span
						></button
					>
					<button class="choice" type="button" onclick={() => choose('tunnel')}
						><b>Tunnel</b><span
							>The firewall opens an outbound WireGuard tunnel to the dashboard. The firewall needs no inbound rules, static IPs or
							DDNS.</span
						></button
					>
				</div>
				{#if error}<p class="error" role="alert">{error}</p>{/if}
			</div>
		</section>
		{#if tunnel.pending.length}
			<div class="sec" data-testid="pending">
				<div class="sec-h"><h2>Pending registrations</h2></div>
				<div class="card rows pending">
					{#each tunnel.pending as s (s.id)}
						<div class="row">
							<span class="text"
								><span class="t">{s.name}</span><span class="dd"
									>{s.site} · <span class="mono">{s.address}</span> · {PENDING_STATE[s.state]} · expires {expiresIn(s.expires_at)} · prepared by {s.created_by}</span
								></span
							>
							<span class="acts">
								{#if s.state === 'in_progress'}
									<button class="btn sec sm" type="button" onclick={() => follow(s)}>Follow</button>
								{:else}
									<button class="btn sec sm" type="button" onclick={() => newLink(s)}>New link</button>
								{/if}
								<button class="btn sec sm" type="button" onclick={() => cancel(s)}>Cancel</button>
							</span>
						</div>
					{/each}
				</div>
			</div>
		{/if}
	{/if}
{:else if transport === 'tunnel' && tunnel?.active && step === 1}
	<section class="card setcard" data-testid="tunnel-prepare">
		<form onsubmit={prepare}>
			<div class="body">
				<h2>Name and site</h2>
				<p class="desc">
					The dashboard reserves an address in the Tunnel for the firewall for 24 hours and gives you the command to run. The firewall will
					open the Tunnel over UDP to <span class="mono">{tunnel.endpoint}</span>.
				</p>
				<div class="grid">
					<div class="field">
						<label for="t-i">Site</label>
						<select id="t-i" bind:value={form.site_id}>
							{#each sites as i (i.id)}<option value={i.id}>{i.name}</option>{/each}
							<option value={NEW_SITE}>New site…</option>
						</select>
					</div>
					{#if form.site_id === NEW_SITE}
						<div class="field"><label for="t-ni">Name of the new site</label><input id="t-ni" bind:value={form.new_site} placeholder="e.g. Head office" required /></div>
					{/if}
					<div class="field"><label for="t-n">Firewall name</label><input id="t-n" bind:value={form.name} placeholder="e.g. fw-office" required /></div>
				</div>
				{#if error}<p class="error" role="alert">{error}</p>{/if}
			</div>
			<div class="foot wz">
				<button class="btn sec" type="button" onclick={() => ((transport = null), (error = ''))}>Back</button>
				<button class="btn" type="submit" disabled={waiting}>{waiting ? 'Preparing…' : 'Prepare the command'}</button>
			</div>
		</form>
	</section>
{:else if transport === 'tunnel' && tunnel?.active && step === 2 && pending}
	{@const validLink = pending.state === 'waiting' && command !== null && command.link_expires_at > now}
	<section class="card setcard" data-testid="tunnel-run">
		<div class="body">
			<h2>Run the command on the firewall</h2>
			<p class="desc">
				As root, in the firewall's shell (Console › Shell or SSH). The script installs the ACL file and creates WireGuard, two rules, the
				cron jobs (updates and Tunnel) and a read-only user. It sends the dashboard only the Tunnel's public key and then, inside the
				Tunnel, the API key. It touches only what it created itself. The firewall must reach
				<span class="mono">{tunnel.link}</span> over HTTPS and <span class="mono">{tunnel.endpoint}</span> over UDP.
			</p>
			<div class="callout neutral">
				<div class="fpc">
					<span class="f3">Firewall</span><span>{pending.name}, {pending.site}</span>
					<span class="f3">Address in the Tunnel</span><span class="mono" data-testid="tunnel-address">{pending.address}</span>
					<span class="f3">Reserved</span><span>until {formatDateTime(pending.expires_at)}</span>
				</div>
			</div>
			{#if validLink && command}
				<pre class="code" data-testid="command-tunnel"><span class="c"># on the firewall, as root</span>
{command.command}</pre>
				<p class="actions">
					<button class="btn sec sm" type="button" onclick={() => command && copy(command.command)}>{copied ? 'Copied' : 'Copy the command'}</button>
					<span class="f3" data-testid="link-expiry">The link works only once, until {formatDateTime(command.link_expires_at)}.</span>
				</p>
				<p class="note explain">
					The link in the command is a secret until it is used: whoever uses it first takes the reserved address. The dashboard does not
					keep it: if you close the page, generate a new one.
				</p>
				<HaproxyPrivilegeNote />
			{/if}
			<div class="state" data-testid="registration-state" data-state={pending.state}>
				{#if pending.state === 'in_progress'}
					<i class="dot alive" style="--c:var(--s1)"></i><span
						>The firewall has used the link: waiting for the Tunnel and the credentials, then the checks run (version, privileges, last
						update check).</span
					>
				{:else if pending.state === 'failed'}
					<i class="dot" style="--c:var(--crit)"></i><span>Failed: {pending.error}</span>
				{:else if pending.state === 'expired_link' || (pending.state === 'waiting' && !validLink)}
					<i class="dot" style="--c:var(--warn)"></i><span
						>{pending.state === 'expired_link' ? 'The link has expired.' : 'The command is no longer on this page.'} Generate a new link:
						the address stays reserved.</span
					>
				{:else}
					<i class="dot alive" style="--c:var(--fg-3)"></i><span>Waiting for the firewall to use the link…</span>
				{/if}
			</div>
			{#if error}<p class="error" role="alert">{error}</p>{/if}
		</div>
		<div class="foot wz">
			<button class="btn sec" type="button" onclick={() => pending && cancel(pending)}>Cancel the registration</button>
			{#if pending.state !== 'in_progress' && !validLink}
				<button class="btn" type="button" onclick={() => pending && newLink(pending)}>Generate a new link</button>
			{/if}
		</div>
	</section>
{:else if step === 1 && transport === 'direct'}
	<section class="card setcard" data-testid="prepare">
		<div class="body">
			<h2>Prepare the firewall</h2>
			<p class="desc">Five steps, to be done only once on each firewall. They take about 10 minutes.</p>
			<div>
				<div class="check"
					><input id="c-acl" type="checkbox" /><label class="t" for="c-acl">Install the read-only ACL file</label>
					<span class="d"
						>Adds three privileges to the firewall, which list only exact read URLs: <b>Opnsdash: read-only polling</b>,
						<b>Opnsdash: read-only connected devices</b> and <b>Opnsdash: read-only HAProxy</b>. Run the script from your PC, with your own SSH
						credentials: the dashboard does not store any. It rejects versions before 25.7 and can be run again after every update.</span
					>
					<pre class="code" data-testid="command"><span class="c"># from your PC, in the folder where you downloaded the script</span>
ssh root@{host} 'sh -s' &lt; opnsdash-install-acl.sh</pre>
					<span class="d actions"
						><button class="btn sec sm" type="button" onclick={download} disabled={!script}>Download the script</button>
						<span class="f3">OPNsense reads the file within an hour; the script clears its cache so that it happens at once.</span></span
					>
					<details class="d">
						<summary>Show the script</summary>
						<pre class="code long" data-testid="script">{script}</pre>
					</details>
				</div>
				<label class="check"
					><input type="checkbox" /><span class="t">Create the group <span class="mono">opnsdash-readonly</span></span>
					<span class="d"
						>System › Access › Groups. Privileges: <b>Opnsdash: read-only polling</b> and <b>System: Deny config write</b>, plus
						<b>Opnsdash: read-only connected devices</b> if you want devices and <b>Opnsdash: read-only HAProxy</b> if you want published
						names. The last one reads the whole <span class="mono">haproxy.conf</span>, secrets included. In
						<b>Source Networks</b> enter only the dashboard's IP.</span
					></label
				>
				<label class="check"
					><input type="checkbox" /><span class="t">Create the user <span class="mono">opnsdash-readonly</span> and its API key</span>
					<span class="d"
						>With <b>Scrambled Password</b>, member only of <span class="mono">opnsdash-readonly</span>. Generate an API key: you need the
						downloaded file in the next step.</span
					></label
				>
				<label class="check"
					><input type="checkbox" /><span class="t">Schedule the update check</span>
					<span class="d"
						>System › Settings › Cron: add <b>Firmware update check</b>, every 12 hours. The dashboard only reads the result, it never
						starts the check.</span
					></label
				>
				<label class="check"
					><input type="checkbox" /><span class="t">Enable Hostwatch <span class="f3 optional">(optional)</span></span>
					<span class="d"
						>Interfaces › Neighbors › Automatic discovery. It also reveals devices with a static IP whose traffic does not go through
						the firewall.</span
					></label
				>
			</div>
		</div>
		<div class="foot wz">
			{#if tunnel?.active}<button class="btn sec" type="button" onclick={() => (transport = null)}>Back</button>{:else}<a class="f2" href="/firewall">Cancel</a>{/if}
			<button class="btn" type="button" onclick={() => (step = 2)}>Done, continue</button>
		</div>
	</section>
{:else if step === 2 && transport === 'direct'}
	<section class="card setcard" data-testid="connect">
		<form onsubmit={readCertificate}>
			<div class="body">
				<h2>Connect</h2>
				<p class="desc">
					First the dashboard reads only the firewall's certificate, without sending anything: the API key is sent after you have
					approved the fingerprint. The secret is stored encrypted and the dashboard will use only GET requests.
				</p>
				<div class="grid">
					<div class="field">
						<label for="r-i">Site</label>
						<select id="r-i" bind:value={form.site_id}>
							{#each sites as i (i.id)}<option value={i.id}>{i.name}</option>{/each}
							<option value={NEW_SITE}>New site…</option>
						</select>
					</div>
					{#if form.site_id === NEW_SITE}
						<div class="field"><label for="r-ni">Name of the new site</label><input id="r-ni" bind:value={form.new_site} placeholder="e.g. Head office" required /></div>
					{/if}
					<div class="field"><label for="r-n">Firewall name</label><input id="r-n" bind:value={form.name} placeholder="e.g. fw-office" required /></div>
					<div class="field"><label for="r-u">Address</label><input id="r-u" class="mono" bind:value={form.url} placeholder="e.g. 10.40.2.1 or fw.example.com:8443" required /></div>
					<div class="field">
						<label for="r-f">API key file <span class="f3">(optional)</span></label>
						<input id="r-f" type="file" accept=".txt,text/plain" onchange={readKeyFile} />
					</div>
					<div class="field"><label for="r-k">API key</label><input id="r-k" bind:value={form.api_key} autocomplete="off" required /></div>
					<div class="field"><label for="r-s">API secret</label><input id="r-s" type="password" bind:value={form.api_secret} autocomplete="off" required /></div>
				</div>
				{#if error}<p class="error" role="alert">{error}</p>{/if}
			</div>
			<div class="foot wz">
				<button class="btn sec" type="button" onclick={() => ((step = 1), (error = ''))}>Back</button>
				<button class="btn" type="submit" disabled={waiting}>{waiting ? 'Reading the certificate…' : 'Read the certificate'}</button>
			</div>
		</form>
	</section>
{:else if step === 3 && certificate}
	{@const g = daysLeft(certificate.expiry)}
	<section class="card setcard" data-testid="verify">
		<div class="body">
			<h2>Approve the certificate fingerprint</h2>
			<p class="desc">
				Compare it with the one in System › Trust › Certificates on the firewall. From here on, if the fingerprint changes, the
				dashboard stops polling the firewall until someone approves the new one.
			</p>
			<div class="callout neutral">
				<div class="fpc">
					<span class="f3">Address</span><span class="mono">{certificate.url}</span>
					<span class="f3">SHA-256</span><span class="mono strong" data-testid="fingerprint">{certificate.fingerprint}</span>
					<span class="f3">Expiry</span><span>{g === null ? 'not readable' : g < 0 ? `expired ${plural(-g, 'day')} ago` : `in ${plural(g, 'day')}`}</span>
				</div>
			</div>
			<p class="note explain">
				After the approval the dashboard checks, with the API key and the same GET requests as the poller: version (25.7 or later),
				privileges, last update check. It registers the firewall if the version is supported.
			</p>
			{#if error}<p class="error" role="alert">{error}</p>{/if}
		</div>
		<div class="foot wz">
			<button class="btn sec" type="button" onclick={() => ((step = 2), (error = ''))}>Back</button>
			<button class="btn" type="button" disabled={waiting} onclick={register}>{waiting ? 'Verifying…' : 'Approve and register'}</button>
		</div>
	</section>
{:else if transport === 'tunnel' && step === 3 && joined}
	<section class="card setcard" data-testid="done">
		<div class="body done">
			<div class="large-ok" aria-hidden="true">
				<svg width="22" height="22" viewBox="0 0 16 16"><path d="M3 8.5l3.2 3L13 4.5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" /></svg>
			</div>
			<h2 class="title">{joined.name} is in the fleet</h2>
			<p class="desc">
				The Tunnel is open and the first poll has already started. The results of the checks (version, privileges, last update check)
				are in the output of the command on the firewall.
			</p>
			<div class="acts end">
				<a class="btn" href="/firewall/{joined.id}">Go to the firewall</a>
				<button class="btn sec" type="button" onclick={startOver}>Register another firewall</button>
			</div>
		</div>
		<div class="foot">The registration is in the audit log, with the fingerprint sent by the script on the firewall.</div>
	</section>
{:else if step === 4 && registered}
	<section class="card setcard" data-testid="done">
		<div class="body done">
			<div class="large-ok" aria-hidden="true">
				<svg width="22" height="22" viewBox="0 0 16 16"><path d="M3 8.5l3.2 3L13 4.5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" /></svg>
			</div>
			<h2 class="title">{registered.name} is in the fleet</h2>
			<p class="desc">The first poll has already started; the checks done at registration:</p>
			<div class="card rows" data-testid="checks">
				{#each registered.checks as v (v.title)}
					<div class="row">
						<span><i class="dot" style="--c:{COLOR[v.level]}"></i></span>
						<span class="text"><span class="t">{v.title}</span><span class="dd">{v.details}</span></span>
						<span class="m">{LABEL[v.level]}</span>
					</div>
				{/each}
			</div>
			<div class="acts end">
				<a class="btn" href="/firewall/{registered.id}">Go to the firewall</a>
				<button class="btn sec" type="button" onclick={startOver}>Register another firewall</button>
			</div>
		</div>
		<div class="foot">The registration and the approval of the fingerprint are in the audit log.</div>
	</section>
{/if}

<style>
	.crumb { font-size: 13px; color: var(--fg-3); margin-bottom: 10px; display: flex; gap: 6px; }
	.crumb a:hover { color: var(--fg); }
	.steps { display: grid; grid-template-columns: repeat(var(--n, 4), minmax(0, 1fr)); gap: 10px; margin: 0 0 28px; padding: 0; }
	.steps li { list-style: none; border-top: 2px solid var(--line-2); padding-top: 10px; font-size: 13px; color: var(--fg-3); }
	.steps li b { display: block; font-weight: 500; color: var(--fg-2); font-size: 14px; }
	.steps li[data-s='done'] { border-color: var(--ok); }
	.steps li[data-s='current'] { border-color: var(--fg); }
	.steps li[data-s='current'] b, .steps li[data-s='done'] b { color: var(--fg); }
	.check { display: grid; grid-template-columns: 22px minmax(0, 1fr); gap: 4px 12px; padding: 16px 0; border-top: 1px solid var(--line); }
	.check:first-child { border-top: 0; padding-top: 0; }
	.check input { margin: 3px 0 0; accent-color: var(--s1); width: 15px; height: 15px; }
	.check .t { font-weight: 500; }
	.check .d { grid-column: 2; color: var(--fg-2); font-size: 13.5px; max-width: 78ch; }
	.check .d :global(b) { font-weight: 500; color: var(--fg); }
	.optional { font-weight: 400; }
	.actions { margin-top: 10px; display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
	pre.code {
		grid-column: 2; margin: 10px 0 0; background: var(--bg); border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px;
		font: 12.5px/1.65 'Geist Mono', ui-monospace, monospace; overflow-x: auto; color: var(--fg-2); white-space: pre;
	}
	pre.code .c { color: var(--fg-3); }
	pre.long { max-height: 320px; overflow: auto; }
	details summary { cursor: pointer; margin-top: 10px; }
	.foot.wz .btn { margin-left: 0; }
	.foot.wz > :last-child { margin-left: auto; }
	.grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; margin-bottom: 14px; }
	.field input[type='file'] { height: auto; padding: 7px 10px; }
	.callout.neutral { border-color: var(--line-2); margin-bottom: 14px; }
	.fpc { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 6px 14px; font-size: 13px; }
	.fpc .mono { word-break: break-all; }
	.strong { color: var(--fg); }
	.explain { max-width: 75ch; margin-bottom: 8px; }
	.done { padding: 32px 28px !important; }
	.large-ok { display: grid; place-items: center; width: 52px; height: 52px; border-radius: 50%; background: color-mix(in srgb, var(--ok) 14%, transparent); color: var(--ok); margin-bottom: 18px; }
	.title { font-size: 20px; }
	.rows .row { grid-template-columns: 14px minmax(0, 1fr) auto; }
	.text { display: flex; flex-direction: column; min-width: 0; }
	.text .t { font-weight: 500; }
	.dd { font-size: 12.5px; color: var(--fg-3); white-space: normal; }
	.end { margin-top: 20px; }
	.end .btn { display: inline-flex; align-items: center; }
	.choices { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
	.choice {
		display: flex; flex-direction: column; gap: 6px; text-align: left; padding: 16px 18px; border: 1px solid var(--line-2);
		border-radius: 10px; background: var(--bg); color: var(--fg-2); font: inherit; font-size: 13.5px; cursor: pointer;
	}
	.choice b { color: var(--fg); font-weight: 500; font-size: 15px; }
	.choice:hover { border-color: var(--fg-3); background: var(--hover); }
	.pending .row { grid-template-columns: minmax(0, 1fr) auto; align-items: center; }
	.pending .acts { display: flex; gap: 8px; }
	.state { display: flex; gap: 10px; align-items: baseline; margin-top: 16px; font-size: 13.5px; color: var(--fg-2); }
	.state .dot { flex: none; transform: translateY(-1px); }
	.dot.alive { animation: pulse 1.6s ease-in-out infinite; }
	@keyframes pulse { 50% { opacity: 0.35; } }
	@media (prefers-reduced-motion: reduce) { .dot.alive { animation: none; } }
	@media (max-width: 640px) {
		.choices { grid-template-columns: 1fr; }
		.steps { grid-template-columns: repeat(2, minmax(0, 1fr)); }
		.grid { grid-template-columns: 1fr; }
		.check { grid-template-columns: 22px minmax(0, 1fr); }
	}
</style>
