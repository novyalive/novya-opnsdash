// Published names (ADR 0006): the FQDNs that a firewall's HAProxy routes to an internal address.
// They come from the configuration of a firewall, which could be compromised: they are untrusted
// input. They are shown only as text, and a link is built only through `entries`.

export type PublishedName = {
	name: string;
	kind: 'exact' | 'suffix' | 'default';
	port: number;
	web: boolean;
	address: string;
	server_port: number | null;
};

/** The names leading to an address that is not a device of that firewall: "HAProxy only". */
export type OnlyHaproxy = {
	firewall_id: number;
	firewall: string;
	site: string | null;
	address: string;
	names: PublishedName[];
};

/** A name as shown. `link` is set only if a browser can open it. */
export type NameEntry = { text: string; link: string | null; note: boolean; server: string };

// An FQDN and nothing else: no scheme, port, path or credentials, and no IP address (the last label
// starts with a letter).
const FQDN = /^(?:[a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{0,62}$/;

function webAddress(n: PublishedName): string | null {
	const valid = n.web && n.kind === 'exact' && n.name.length <= 253 && FQDN.test(n.name);
	return valid ? `https://${n.name}` : null;
}

/** The name, with the port HAProxy listens on when it is not 443. */
export const withPort = (n: Pick<PublishedName, 'name' | 'port'>) => (n.port === 443 ? n.name : `${n.name}:${n.port}`);

function text(n: PublishedName): string {
	if (n.kind === 'default') return n.port === 443 ? 'Any other name' : `Any other name, port ${n.port}`;
	return n.kind === 'suffix' ? `Suffix ${withPort(n)}` : withPort(n);
}

function server(n: PublishedName): string {
	const host = n.address.includes(':') ? `[${n.address}]` : n.address;
	return n.server_port === null ? n.address : `${host}:${n.server_port}`;
}

/**
  * How well a name matches the search (lower case), as in the service's search: 2 is exactly that
  * name, 1 contains it or is the suffix it goes through, 0 no match. With a colon the search is
  * `name:port`; a port on its own is not a name.
 */
export function matchRank(n: PublishedName, searched: string): 0 | 1 | 2 {
	if (!searched || searched.startsWith(':') || n.kind === 'default') return 0;
	const name = searched.includes(':') ? `${n.name}:${n.port}` : n.name;
	if (name === searched) return 2;
	return name.includes(searched) || (n.kind === 'suffix' && searched.endsWith(name.slice(1))) ? 1 : 0;
}

const ORDER: Record<PublishedName['kind'], number> = { exact: 0, suffix: 1, default: 2 };

/**
  * The names to show: the searched ones first, then the exact ones (links first, as the service sorts
  * them), then suffixes and the default. The same name leading to several ports of the same address is
  * a single entry, unless the server is shown too.
 */
export function entries(names: PublishedName[], withServer = false, searched = ''): NameEntry[] {
	const out = new Map<string, NameEntry>();
	const slot = (n: PublishedName) => ORDER[n.kind] - 3 * matchRank(n, searched);
	for (const n of [...names].sort((a, b) => slot(a) - slot(b))) {
		const v = { text: text(n), link: webAddress(n), note: n.kind !== 'exact', server: server(n) };
		const key = withServer ? `${v.text} ${v.server}` : v.text;
		if (!out.has(key)) out.set(key, v);
	}
	return [...out.values()];
}
