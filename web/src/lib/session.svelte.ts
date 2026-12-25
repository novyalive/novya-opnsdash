// The user's session: the server owns it, this is only a copy for the interface.
import { api } from './api';

export type Session = {
	name: string;
	state: 'full' | 'setup';
	must_change_password: boolean;
	totp_active: boolean;
	version: string;
};

export const session = $state<{ current: Session | null; noUser: boolean; loaded: boolean }>(
	{ current: null, noUser: false, loaded: false }
);

export async function loadSession(): Promise<Session | null> {
	const r = await api<Session & { no_users?: boolean }>('session');
	// The service is not responding: signed-in users stay on the page, which says so.
	if (r.status === 0 && session.current) return session.current;
	session.current = r.ok ? r.data : null;
	session.noUser = !r.ok && r.data.no_users === true;
	session.loaded = true;
	return session.current;
}

export async function logout() {
	await api('logout', { method: 'POST' });
	session.current = null;
}
