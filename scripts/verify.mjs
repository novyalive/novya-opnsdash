// Every check of the project in one command.
//
//   node scripts/verify.mjs           format, lint, Rust tests, interface checks and build,
//                                     headless interface test
//   node scripts/verify.mjs --image   also builds the image and tries the container
//
// Needs Rust (cargo), Node, and Chrome, Chromium or Edge; Podman or Docker for --image.

import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const web = join(root, 'web');
const win = process.platform === 'win32';
const target = process.env.CARGO_TARGET_DIR ?? join(root, 'target');

function step(title, cmd, args, opts = {}) {
	console.log(`\n▶ ${title}`);
	const r = spawnSync(cmd, args, { cwd: root, stdio: 'inherit', shell: win, ...opts });
	if (r.status !== 0) {
		console.error(`\n✖ ${title}: failed (exit code ${r.status})`);
		process.exit(1);
	}
}

function run(cmd, args) {
	return spawnSync(cmd, args, { cwd: root, encoding: 'utf8', shell: win });
}

{
	console.log('\n▶ ACL: the install script embeds acl/ACL.xml exactly');
	const read = (f) => readFileSync(join(root, 'acl', f), 'utf8').replace(/\r\n/g, '\n');
	const m = read('install-acl.sh').match(/<<'(\w+)'\n([\s\S]*?)\n?\1\n/);
	if (!m || m[2].trimEnd() !== read('ACL.xml').trimEnd()) {
		console.error('✖ acl/install-acl.sh does not embed the current acl/ACL.xml');
		process.exit(1);
	}
}
for (const f of ['install-acl.sh', 'verify-acl.sh', 'register-tunnel.sh'])
	step(`Scripts: syntax of ${f}`, 'bash', ['-n', `acl/${f}`]);
step('Interface: dependencies', 'npm', ['ci', '--no-audit', '--no-fund'], { cwd: web });
step('Interface: type check', 'npm', ['run', 'check'], { cwd: web });
step('Interface: build', 'npm', ['run', 'build'], { cwd: web });
step('Rust: format', 'cargo', ['fmt', '--check']);
step('Rust: clippy', 'cargo', ['clippy', '--all-targets', '--', '-D', 'warnings']);
step('Rust: tests', 'cargo', ['test']);
step('Rust: build', 'cargo', ['build']);
step('Interface: headless test', 'node', ['tests/interface.mjs', join(target, 'debug', win ? 'opnsdash.exe' : 'opnsdash')], { cwd: web });

if (process.argv.includes('--image')) {
	const engine = ['podman', 'docker'].find((m) => run(m, ['--version']).status === 0);
	if (!engine) {
		console.error('✖ neither Podman nor Docker found');
		process.exit(1);
	}
	const img = 'opnsdash:verify';
	step(`Image: build with ${engine}`, engine, ['build', '-t', img, '-f', 'Containerfile', '.']);

	console.log('\n▶ Image: without a master key the container does not start');
	const without = run(engine, ['run', '--rm', img]);
	if (without.status !== 2 || !/master key/.test(without.stderr)) {
		console.error(`✖ exit code ${without.status}, stderr: ${without.stderr}`);
		process.exit(1);
	}

	console.log('\n▶ Image: with the key as a secret the container answers');
	mkdirSync(join(root, 'target'), { recursive: true });
	const dir = mkdtempSync(join(root, 'target', 'image-'));
	const file = join(dir, 'key');
	writeFileSync(file, randomBytes(32).toString('base64') + '\n', { mode: 0o444 });
	const name = `opnsdash-verify-${process.pid}`;
	const start = run(engine, [
		'run', '-d', '--name', name, '--read-only', '--tmpfs', '/tmp', '--cap-drop', 'ALL',
		'-p', '127.0.0.1::8080', '-v', `${file}:/run/secrets/opnsdash_key:ro`, img
	]);
	try {
		if (start.status !== 0) throw new Error(start.stderr);
		const port = run(engine, ['port', name, '8080']).stdout.trim().split(':').pop();
		const base = `http://127.0.0.1:${port}`;
		let ok = false;
		for (let i = 0; i < 100 && !ok; i++) {
			try {
				const r = await fetch(`${base}/api/state`);
				ok = r.ok && (await r.json()).database === true;
			} catch {
				await new Promise((r) => setTimeout(r, 200));
			}
		}
		if (!ok) throw new Error('the container does not answer on /api/state');
		const page = await fetch(`${base}/firewall`);
		if (!page.ok || !(await page.text()).includes('<html')) throw new Error('the interface is not served');
		const api = await fetch(`${base}/api/anything`);
		if (api.status !== 401) throw new Error(`without a session the API answers ${api.status}, expected 401`);

		console.log('\n▶ Image: user create and reset-totp in the container');
		const cli = (...a) => run(engine, ['exec', name, '/usr/local/bin/opnsdash', 'user', ...a]);
		const create = cli('create', 'test');
		if (create.status !== 0 || !/[Tt]emporary password.*: \S{20}/.test(create.stdout))
			throw new Error(`user create: ${create.stdout}${create.stderr}`);
		const reset = cli('reset-totp', 'test');
		if (reset.status !== 0) throw new Error(`user reset-totp: ${reset.stderr}`);
		const session = await (await fetch(`${base}/api/session`)).json();
		if (session.no_users !== false) throw new Error('the service does not see the user created from the command line');
	} catch (e) {
		console.error(`✖ ${e.message}\n${run(engine, ['logs', name]).stderr ?? ''}`);
		process.exitCode = 1;
	} finally {
		run(engine, ['rm', '-f', name]);
		rmSync(dir, { recursive: true, force: true });
	}
	if (process.exitCode) process.exit(1);
}

console.log('\n✔ All checks passed');
