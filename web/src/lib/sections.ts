// Navigation sections, in order.
export const SECTIONS = [
	{ href: '/', title: 'Overview' },
	{ href: '/firewall', title: 'Firewalls' },
	{ href: '/devices', title: 'Devices' },
	{ href: '/updates', title: 'Updates' },
	{ href: '/events', title: 'Events' },
	{ href: '/audit-log', title: 'Audit log' },
	{ href: '/settings', title: 'Settings' }
] as const;

export function active(href: string, pathname: string): boolean {
	return href === '/' ? pathname === '/' : pathname === href || pathname.startsWith(href + '/');
}
