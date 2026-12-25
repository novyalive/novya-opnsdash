// Health and event severity, with their colours.

export type Severity = 'ok' | 'warning' | 'critical' | 'unreachable';

export const LABEL: Record<Severity, string> = {
	ok: 'OK',
	warning: 'Warning',
	critical: 'Critical',
	unreachable: 'Unreachable'
};

export const COLOR: Record<Severity, string> = {
	ok: 'var(--ok)',
	warning: 'var(--warn)',
	critical: 'var(--crit)',
	unreachable: 'var(--down)'
};

export const ACCESS: Record<string, string> = {
	full: 'Full access',
	limited: 'Limited access',
	denied: 'Access denied'
};
