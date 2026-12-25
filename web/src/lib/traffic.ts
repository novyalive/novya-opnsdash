// Traffic formats: rates arrive in bit/s.

const nf0 = new Intl.NumberFormat(undefined, { maximumFractionDigits: 0 });
const nf1 = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });

const UNITS: [number, string][] = [
	[1e9, 'Gbit/s'],
	[1e6, 'Mbit/s'],
	[1e3, 'kbit/s'],
	[1, 'bit/s']
];

/** [number, unit]: 1 234 567 → ["1.2", "Mbit/s"]. */
export function rateParts(v: number | null | undefined): [string, string] {
	if (v == null || !Number.isFinite(v)) return ['—', ''];
	let k = UNITS.findIndex(([d]) => v >= d);
	if (k < 0) k = UNITS.length - 1;
	// 999 600 bit/s rounds to "1000 kbit/s": "1 Mbit/s" is better.
	if (k > 0 && Math.round(v / UNITS[k][0]) >= 1000) k--;
	const [div, u] = UNITS[k];
	const x = v / div;
	return [(x < 10 && div > 1 ? nf1 : nf0).format(x), u];
}

export const rate = (v: number | null | undefined) => rateParts(v).join(' ').trim();

/** Short axis label: 2.5 M, 500 k. */
export function rateAxis(v: number): string {
	if (v === 0) return '0';
	const [div, u] = UNITS.find(([d]) => v >= d) ?? UNITS[UNITS.length - 1];
	return `${nf1.format(v / div)} ${u.replace('bit/s', '').trim()}`.trim();
}

const STEPS = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10];
/** A round maximum with 4 divisions, for round ticks on the axis. */
export function roundScale(v: number): number {
	if (!(v > 0)) return 1000;
	const p = 10 ** Math.floor(Math.log10(v));
	return (STEPS.find((m) => v / p <= m) ?? 10) * p;
}
