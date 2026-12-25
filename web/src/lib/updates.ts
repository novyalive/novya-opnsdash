// Update status of a firewall (API /updates and firewall details).
import { plural } from '#lib/plural.ts';
import { when } from '#lib/time.ts';

export type Updates = {
	id: number;
	name: string;
	site: string | null;
	version: string | null;
	access: string | null;
	state: 'available' | 'none' | 'unknown';
	source: 'firmware' | 'info_system' | null;
	packages: number | null;
	new_version: string | null;
	major: boolean;
	reboot: boolean | null;
	last_check: number | null;
	last_check_text: string | null;
	unknown_since: number | null;
	read_at: number | null;
	/** Effective threshold of the update check for this firewall, in seconds. */
	check_threshold: number;
};

/** Age of the check in seconds, when it can be known (see health.rs). */
export function checkAge(a: Updates, now: number): number | null {
	if (a.last_check !== null) return now - a.last_check;
	if (a.source === 'firmware' && a.state === 'unknown' && a.unknown_since !== null) return now - a.unknown_since;
	return null;
}

export const isCheckOld = (a: Updates, now: number) => (checkAge(a, now) ?? 0) > a.check_threshold;

/** Text of the "Last check" column. */
export function checkText(a: Updates, now: number): string {
	if (a.read_at === null) return 'not read yet';
	if (a.source === 'info_system') return 'not available (Limited access)';
	if (a.last_check !== null) return when(a.last_check, now);
	if (a.last_check_text) return a.last_check_text;
	return 'unknown: the firewall cache is empty';
}

/** Text of the state: "48 packages", "26.1 series available", "up to date", "unknown". */
export function stateText(a: Updates): string {
	if (a.read_at === null) return 'waiting for the first poll';
	if (a.state === 'none') return 'up to date';
	if (a.state === 'unknown') return 'unknown';
	if (a.source === 'info_system') return 'updates pending';
	if (a.major) return `${a.new_version ?? 'new'} series available`;
	return plural(a.packages ?? 0, 'package');
}
