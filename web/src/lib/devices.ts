// Devices (API /devices): types, and the colours of the address types.

import { api } from '#lib/api.ts';
import { type PublishedName, type OnlyHaproxy, matchRank } from '#lib/names.ts';

export type Kind = 'static' | 'dhcp' | 'reserved';

export type Device = {
	firewall_id: number;
	firewall: string;
	site: string | null;
	mac: string;
	ip: string;
	interface: string;
	vendor: string | null;
	name: string | null;
	kind: Kind;
	lease_expiry: number | null;
	first: number;
	last: number;
	online: boolean;
	is_new: boolean;
	/** The published names that lead to its IP. */
	names: PublishedName[];
};

/** Privileges and reads of a firewall, to explain what is missing from the list. */
export type FirewallState = {
	id: number;
	name: string;
	privilege: string | null;
	source: string | null;
	truncated: boolean;
	read_at: number | null;
	haproxy_privilege: string | null;
	incomplete_names: boolean;
};

type List = { devices: Device[]; haproxy_only: OnlyHaproxy[]; firewall: FirewallState[]; now: number };
type Received = Omit<List, 'devices'> & {
	/** `names` is the index in the list below: devices with the same IP have the same names. */
	devices: (Omit<Device, 'names'> & { names: number | null })[];
	names: PublishedName[][];
};

/** The devices of the fleet or of one firewall, each with its names (shared, not copied). */
export async function readDevices(firewall?: string): Promise<{ list: List | null; error: string }> {
	const { ok, data } = await api<Received>(firewall === undefined ? 'devices' : `devices?firewall=${firewall}`);
	if (!ok) return { list: null, error: data.error ?? 'Cannot read the devices.' };
	const { names, ...rest } = data;
	const devices = data.devices.map((d) => ({ ...d, names: d.names === null ? [] : (names[d.names] ?? []) }));
	return { list: { ...rest, devices }, error: '' };
}

export const KIND: Record<Kind, string> = { static: 'Static', dhcp: 'DHCP', reserved: 'Reserved' };
export const KIND_COLOR: Record<Kind, string> = { dhcp: 'var(--c1)', static: 'var(--c6)', reserved: 'var(--c3)' };

export type Filter = 'all' | 'online' | 'static' | 'dhcp' | 'is_new';
export const FILTERS: [Filter, string][] = [
	['all', 'All'],
	['online', 'Online'],
	['static', 'Static IP'],
	['dhcp', 'DHCP'],
	['is_new', 'New']
];
export const PASSES: Record<Filter, (d: Device) => boolean> = {
	all: () => true,
	online: (d) => d.online,
	static: (d) => d.kind === 'static',
	dhcp: (d) => d.kind !== 'static',
	is_new: (d) => d.is_new
};

/**
  * The rows matching `t` (lower case, trimmed) in a field or, where they are shown, in the published
  * names. Rows with exactly the searched name come first, so a firewall publishing many names that
  * contain it cannot hide them. Each list of names is checked only once: it can hold thousands of
  * names, shared by thousands of devices.
 */
function search<T extends { names: PublishedName[] }>(rows: T[], fields: (r: T) => (string | null)[], t: string, withNames: boolean): T[] {
	if (!t) return rows;
	const seen = new Map<PublishedName[], number>();
	const best = ({ names }: T) => {
		if (!withNames) return 0;
		let m = seen.get(names);
		if (m === undefined) seen.set(names, (m = names.reduce((x, n) => Math.max(x, matchRank(n, t)), 0)));
		return m;
	};
	const found = rows.filter((r) => best(r) > 0 || fields(r).join(' ').toLowerCase().includes(t));
	return [...found.filter((r) => best(r) === 2), ...found.filter((r) => best(r) < 2)];
}

/** On IP, MAC, name, vendor, firewall, site, interface and, if asked, published names. */
export const searchDevices = (v: Device[], t: string, withNames: boolean) =>
	search(v, (d) => [d.ip, d.mac, d.name, d.vendor, d.firewall, d.site, d.interface], t, withNames);

export const searchOnlyHaproxy = (v: OnlyHaproxy[], t: string) => search(v, (s) => [s.address, s.firewall, s.site], t, true);
