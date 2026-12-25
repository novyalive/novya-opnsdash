// Calls to the binary's JSON API. Errors arrive as { error: "..." }.

export type Reply<T> = { ok: boolean; status: number; data: T & { error?: string } };

// An open page refreshes itself: after a minute without anyone using it, it tells the service, so
// the session expires for inactivity even if the tab stays open.
const IDLE_AFTER_MS = 60_000;
let lastUse = Date.now();
if (typeof window !== 'undefined')
	for (const e of ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart'])
		window.addEventListener(e, () => (lastUse = Date.now()), { passive: true, capture: true });

export async function api<T = Record<string, unknown>>(
	path: string,
	options: { method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'; body?: unknown } = {}
): Promise<Reply<T>> {
	const method = options.method ?? (options.body === undefined ? 'GET' : 'POST');
	let r: Response;
	try {
		r = await fetch(`/api/${path}`, {
			method,
			headers: {
				...(options.body === undefined ? {} : { 'Content-Type': 'application/json' }),
				...(Date.now() - lastUse > IDLE_AFTER_MS ? { 'X-Idle-Page': '1' } : {})
			},
			body: options.body === undefined ? undefined : JSON.stringify(options.body),
			credentials: 'same-origin'
		});
	} catch {
		return { ok: false, status: 0, data: { error: 'The service is not responding: the data on screen may be out of date.' } as T & { error?: string } };
	}
	let data = {} as T & { error?: string };
	if (r.status !== 204) {
		try {
			data = await r.json();
		} catch {
			data = { error: `Unexpected response from the service (${r.status}).` } as T & { error?: string };
		}
	}
	// Session ended while the page was open. `access` and `session` return 401 on their own.
	if (r.status === 401 && path !== 'access' && path !== 'session') window.dispatchEvent(new Event('session-ended'));
	return { ok: r.ok, status: r.status, data };
}
