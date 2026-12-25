// Takes the screenshots of the README, on made-up data (docs/images).
//
//   cargo build && node scripts/screenshots.mjs [path to the binary]
//
// The service runs on a temporary database, filled here; no firewall is contacted: the pictures are
// taken before the first poll. Needs Chrome or Edge.

import { spawn, spawnSync } from 'node:child_process';
import { createHmac, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const root = resolve(import.meta.dirname, '..');
const { chromium } = createRequire(join(root, 'web', 'package.json'))('playwright-core');
const bin = resolve(process.argv[2] ?? join(root, 'target/debug', process.platform === 'win32' ? 'opnsdash.exe' : 'opnsdash'));
const out = join(root, 'docs/images');
mkdirSync(out, { recursive: true });
const dir = mkdtempSync(join(tmpdir(), 'opnsdash-shots-'));
const now = Math.floor(Date.now() / 1000);
const H = 3600, D = 86400;

// Repeatable pseudo-random numbers, so the pictures change only when the interface does.
let seed = 7;
const rnd = () => ((seed = (seed * 16807) % 2147483647) - 1) / 2147483646;

const port = await new Promise((ok) => {
	const s = createServer().listen(0, '127.0.0.1', () => {
		const p = s.address().port;
		s.close(() => ok(p));
	});
});
const env = { ...process.env, OPNSDASH_KEY: randomBytes(32).toString('base64'), OPNSDASH_KEY_FILE: '', OPNSDASH_DB: join(dir, 'demo.db'), OPNSDASH_LISTEN: `127.0.0.1:${port}` };
const base = `http://127.0.0.1:${port}`;
const user = spawnSync(bin, ['user', 'create', 'alice'], { env, encoding: 'utf8' });
const temporary = user.stdout.match(/Temporary password .*: (\S+)/)[1];

function fill() {
	const db = new DatabaseSync(env.OPNSDASH_DB);
	const add = (table, row) => {
		const k = Object.keys(row);
		return Number(db.prepare(`INSERT INTO ${table} (${k}) VALUES (${k.map(() => '?')})`).run(...Object.values(row)).lastInsertRowid);
	};
	db.exec('BEGIN');
	const sites = Object.fromEntries(['Amsterdam', 'Berlin', 'Lisbon', 'Oslo', 'Vienna'].map((name) => [name, add('site', { name, created_at: now - 200 * D })]));
	// name, site, version, connection, access, WAN Mbit/s, CPU, memory, disk
	const firewalls = [
		['ams-edge-01', 'Amsterdam', '26.7.10', 'direct', 'full', 420, 18, 41, 33],
		['ams-edge-02', 'Amsterdam', '26.7.10', 'direct', 'full', 35, 6, 38, 31],
		['ber-office', 'Berlin', '26.7.8', 'tunnel', 'full', 140, 22, 63, 47],
		['ber-lab', 'Berlin', '26.7.10', 'direct', 'full', 60, 31, 55, 88],
		['lis-office', 'Lisbon', '26.7.10', 'tunnel', 'full', 95, 12, 44, 29],
		['osl-warehouse', 'Oslo', '26.1.9', 'tunnel', 'full', 28, 9, 52, 40],
		['vie-branch', 'Vienna', '26.7.10', 'tunnel', 'full', 72, 14, 47, 36],
		['vie-datacenter', 'Vienna', '26.7.10', 'direct', 'full', 610, 37, 58, 42]
	];
	const ids = {};
	firewalls.forEach(([name, site, version, transport, access, wan, cpu, memory, disk], n) => {
		const id = (ids[name] = add('firewall', {
			name, site_id: sites[site], version, transport, access,
			url: transport === 'tunnel' ? `https://10.254.0.${n + 2}:443` : `https://${name}.example.net`,
			api_key: `demo${n}`, api_secret: 'demo', approved_fingerprint: 'AB:'.repeat(31) + 'AB',
			created_at: now - 150 * D, last_poll: now - 20, last_contact: now - 20, cert_expiry: now + (90 + n * 31) * D,
			devices_privilege: 'enabled', devices_read_at: now - 100, devices_base_at: now - 100 * D, devices_source: 'hostwatch', devices_truncated: 0,
			haproxy_privilege: name === 'ber-office' ? 'enabled' : 'without_plugin', haproxy_read_at: now - 200, haproxy_has_answered: 1,
			...(transport === 'tunnel' && { tunnel_address: `10.254.0.${n + 2}`, tunnel_key: randomBytes(32).toString('base64'), tunnel_gui_port: 443, tunnel_endpoint: `198.51.100.${n + 10}:51820`, tunnel_handshake: now - 60 })
		}));
		const measure = db.prepare('INSERT INTO raw_measurement (firewall_id, ts, metric, subject, value) VALUES (?, ?, ?, ?, ?)');
		const older = db.prepare('INSERT INTO measurement_5m (firewall_id, ts, metric, subject, min, average, max, samples) VALUES (?, ?, ?, ?, ?, ?, ?, 5)');
		let noise = 0;
		const write = (ts, five) => {
			// Office hours: more traffic during the day.
			const day = 0.35 + 0.65 * Math.max(0, Math.sin(((ts % D) / D - 0.27) * Math.PI * 1.75)) ** 1.4;
			noise = noise * 0.85 + (rnd() - 0.5) * 0.12;
			const f = Math.max(0.05, day * (1 + noise));
			const values = [
				['cpu', '', cpu * (0.5 + f) + rnd() * 4], ['memory', '', memory + noise * 12], ['disk', '/', disk], ['temperature', 'CPU', 44 + f * 9],
				['traffic_in', 'wan', wan * 1e6 * f], ['traffic_out', 'wan', wan * 0.3e6 * f * (0.8 + rnd() * 0.3)],
				['traffic_in', 'lan', wan * 0.33e6 * f], ['traffic_out', 'lan', wan * 1.02e6 * f],
				['gateway_latency', 'WAN_GW', 6 + n * 1.7 + rnd() * 2.5], ['gateway_loss', 'WAN_GW', 0]
			];
			for (const [m, s, v] of values) five ? older.run(id, ts, m, s, v * 0.95, v, v * 1.06) : measure.run(id, ts, m, s, v);
		};
		const m = now - (now % 60);
		for (let ts = m - 26 * H; ts <= m; ts += 60) write(ts, false);
		for (let ts = now - (now % 300) - 8 * D; ts < now - 26 * H; ts += 300) write(ts, true);
		for (const [i, label] of [['wan', 'WAN'], ['lan', 'LAN']])
			add('traffic_counter', { firewall_id: id, interface: i, name: label, firewall_time: now - 20, received: 1e12, transmitted: 1e12 });
		add('gateway_state', { firewall_id: id, name: 'WAN_GW', address: `203.0.113.${n + 1}`, state: 'online', latency: 6 + n * 1.7, deviation: 0.8, loss: 0, read_at: now - 20 });
		const update = { 'ber-office': ['26.7.10', 9, 0], 'osl-warehouse': ['26.7', 61, 1] }[name];
		add('firmware_state', {
			firewall_id: id, read_at: now - 600, source: 'firmware', state: update ? 'available' : 'none', packages: update?.[1] ?? 0,
			new_version: update?.[0] ?? null, major: update?.[2] ?? 0, reboot: update ? 1 : 0, last_check: now - (5 + n) * H
		});
	});
	add('gateway_state', { firewall_id: ids['ams-edge-01'], name: 'LTE_BACKUP', address: '198.51.100.1', state: 'online', latency: 38.2, deviation: 4.1, loss: 0, read_at: now - 20 });
	add('gateway_state', { firewall_id: ids['vie-branch'], name: 'LTE_BACKUP', address: '198.51.100.65', state: 'down', latency: null, deviation: null, loss: 100, read_at: now - 20 });

	const event = (fw, kind, subject, severity, opened, closed, details) =>
		add('event', { firewall_id: ids[fw], kind, subject, severity, opened_at: now - opened, closed_at: closed === null ? null : now - closed, details });
	event('vie-branch', 'gateway', 'LTE_BACKUP', 'critical', 52 * 60, null, 'loss 100%');
	event('ber-lab', 'disk', '/', 'warning', 9 * H, null, '88% used');
	event('osl-warehouse', 'updates', '', 'warning', 3 * D, null, 'OPNsense 26.7');
	event('ber-office', 'updates', '', 'warning', 20 * H, null, '9 packages to update');
	event('lis-office', 'unreachable', '', 'unreachable', 2 * D, 2 * D - 7 * 60, 'no response within the timeout');
	event('ams-edge-02', 'memory', '', 'warning', 4 * D, 4 * D - 40 * 60, '91% used');
	event('vie-datacenter', 'gateway', 'WAN_GW', 'critical', 5 * D, 5 * D - 3 * 60, 'loss 64%');

	const hosts = [
		['nas', 'static', 'Synology'], ['printer-2f', 'reserved', 'Brother'], ['laptop-anna', 'dhcp', 'Dell'], ['laptop-ben', 'dhcp', 'Lenovo'],
		['wiki', 'static', 'Proxmox'], ['camera-door', 'reserved', 'Axis'], ['phone-lobby', 'dhcp', 'Yealink'], ['ap-floor-1', 'reserved', 'Ubiquiti'],
		['tablet-meeting', 'dhcp', 'Apple'], ['git', 'static', 'Proxmox']
	];
	firewalls.forEach(([name], n) => hosts.slice(0, n === 2 ? 10 : 3 + (n % 4)).forEach(([host, kind, vendor], i) =>
		add('device', {
			firewall_id: ids[name], mac: `02:00:5e:20:${n.toString(16).padStart(2, '0')}:${(i + 16).toString(16)}`, ip: `10.${20 + n}.0.${i + 10}`,
			interface: 'lan', vendor, name: host, address_kind: kind, lease_expiry: kind === 'dhcp' ? now + (3 + i) * H : null,
			first: now - (i === 6 ? 5 * H : (20 + i * 9) * D), last: now - (i === 8 ? 3 * D : 100), base: i === 6 ? 0 : 1
		})
	));
	for (const [host, address, p] of [['files', '10.22.0.10', 5001], ['wiki', '10.22.0.14', 8080], ['git', '10.22.0.19', 3000]])
		add('published_name', { firewall_id: ids['ber-office'], name: `${host}.example.com`, kind: 'exact', port: 443, web: 1, address, server_port: p });
	db.exec('COMMIT');
	db.close();
	return ids;
}

function totp(secret) {
	let bits = '';
	for (const c of secret.replace(/=+$/, '')) bits += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0');
	const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
	const step = Buffer.alloc(8);
	step.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
	const h = createHmac('sha1', key).update(step).digest();
	return String((h.readUInt32BE(h.at(-1) & 15) & 0x7fffffff) % 1e6).padStart(6, '0');
}

const service = spawn(bin, [], { env, stdio: 'ignore' });
let browser;
try {
	for (let i = 0; i < 100; i++) {
		if (await fetch(base + '/api/state').then((r) => r.ok, () => false)) break;
		await new Promise((r) => setTimeout(r, 100));
	}
	// The first round runs at startup on an empty fleet, the next one a minute later.
	await new Promise((r) => setTimeout(r, 1500));
	const ids = fill();
	for (const channel of ['chrome', 'msedge', undefined]) {
		browser = await chromium.launch({ channel }).catch(() => undefined);
		if (browser) break;
	}
	const p = await browser.newPage({ viewport: { width: 1360, height: 850 }, deviceScaleFactor: 1.5, locale: 'en-GB', colorScheme: 'light', reducedMotion: 'reduce' });
	await p.goto(base + '/sign-in');
	await p.fill('#name', 'alice');
	await p.fill('#password', temporary);
	await p.click('button[type=submit]');
	await p.fill('#new-password', 'a long demo passphrase');
	await p.fill('#repeat', 'a long demo passphrase');
	await p.click('button[type=submit]');
	await p.fill('#code', totp((await p.getByTestId('secret').textContent()).trim()));
	await p.click('button[type=submit]');
	await p.waitForURL(base + '/');
	for (const [name, path] of [['overview', '/'], ['firewall', `/firewall/${ids['ams-edge-01']}`], ['devices', `/devices?firewall=${ids['ber-office']}`], ['events', '/events'], ['updates', '/updates']]) {
		await p.goto(base + path, { waitUntil: 'networkidle' });
		await p.screenshot({ path: join(out, name + '.png') });
	}
} finally {
	await browser?.close();
	const stopped = new Promise((r) => service.once('exit', r));
	service.kill();
	await stopped;
	rmSync(dir, { recursive: true, force: true });
}
