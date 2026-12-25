// Relative times and durations. `now` is the server's time (Unix seconds).

const relative = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
const dateTime = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });

export function when(t: number | null | undefined, now: number): string {
	if (t === null || t === undefined) return 'never';
	const s = Math.round(t - now);
	if (Math.abs(s) < 60) return relative.format(s, 'second');
	if (Math.abs(s) < 3600) return relative.format(Math.round(s / 60), 'minute');
	if (Math.abs(s) < 86400) return relative.format(Math.round(s / 3600), 'hour');
	return relative.format(Math.round(s / 86400), 'day');
}

/** A date the browser cannot show becomes "—": an error here would break the whole page. */
export function format(f: Intl.DateTimeFormat, t: number): string {
	const d = new Date(t * 1000);
	return Number.isNaN(d.getTime()) ? '—' : f.format(d);
}

/** "Today" is the calendar day, not the last 24 hours. */
export function sameDay(a: number, b: number): boolean {
	return new Date(a * 1000).toDateString() === new Date(b * 1000).toDateString();
}

export function formatDateTime(t: number): string {
	return format(dateTime, t);
}

/** "45 s", "12 min", "3 h 20 min", "2 d 4 h". */
export function duration(seconds: number): string {
	const s = Math.max(0, Math.round(seconds));
	if (s < 60) return `${s} s`;
	const m = Math.floor(s / 60);
	if (m < 60) return `${m} min`;
	const h = Math.floor(m / 60);
	if (h < 24) return m % 60 ? `${h} h ${m % 60} min` : `${h} h`;
	const d = Math.floor(h / 24);
	return h % 24 ? `${d} d ${h % 24} h` : `${d} d`;
}
