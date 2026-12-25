-- Initial schema. Times are Unix seconds unless a comment says otherwise.

-- Service state as key/value pairs, including how far the measurement rollups have got.
CREATE TABLE setting (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

INSERT INTO setting (key, value) VALUES ('created_at', strftime('%Y-%m-%dT%H:%M:%SZ', 'now'));

-- Dashboard users and sessions.
CREATE TABLE user (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    hash_password TEXT NOT NULL,               -- argon2id (PHC)
    must_change_password INTEGER NOT NULL DEFAULT 1,
    totp_secret TEXT,                          -- encrypted with the master key (AES-256-GCM)
    totp_active INTEGER NOT NULL DEFAULT 0,
    last_totp_step INTEGER NOT NULL DEFAULT 0, -- a TOTP code is never accepted twice
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    blocked_until INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    last_access INTEGER
) STRICT;

-- Only the SHA-256 of the token is stored: a database backup contains no usable session.
CREATE TABLE session (
    token_sha256 TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES user(id) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK (state IN ('setup', 'full')),
    created_at INTEGER NOT NULL,
    last_activity INTEGER NOT NULL
) STRICT;

CREATE INDEX session_user ON session(user_id);

-- Audit log, append-only: who did what in the dashboard. Just viewing pages is not recorded.
-- The user is plain text, not a foreign key: entries stay after the user is removed.
CREATE TABLE audit_actions (
    id INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    user TEXT,            -- NULL = command line in the container
    action TEXT NOT NULL, -- stable code, e.g. 'access', 'failed_access'
    subject TEXT,         -- what it was done to: a user, a firewall, a site
    details TEXT
) STRICT;

CREATE TRIGGER audit_actions_no_update BEFORE UPDATE ON audit_actions
BEGIN
    SELECT RAISE(ABORT, 'the audit log cannot be modified');
END;

CREATE TRIGGER audit_actions_no_delete BEFORE DELETE ON audit_actions
BEGIN
    SELECT RAISE(ABORT, 'the audit log cannot be deleted');
END;

CREATE TABLE site (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE firewall (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    -- https://host[:port]. With a Tunnel connection it is the address of the GUI inside the
    -- tunnel, for display only: the poller goes through the local forward of the `tunnel` module.
    url TEXT NOT NULL,
    api_key TEXT NOT NULL,
    api_secret TEXT NOT NULL,           -- encrypted with the master key (AES-256-GCM)
    approved_fingerprint TEXT NOT NULL, -- SHA-256 of the approved certificate (TOFU)
    seen_fingerprint TEXT,              -- if not the approved one, the firewall is blocked
    version TEXT,
    failed_polls INTEGER NOT NULL DEFAULT 0,
    last_poll INTEGER,                  -- last attempt
    last_contact INTEGER,               -- last valid response
    last_error TEXT,
    created_at INTEGER NOT NULL,
    access TEXT,                        -- full / limited / denied; NULL until known
    -- The application always sets it. No ON DELETE: a site that still has firewalls cannot be
    -- deleted, as a second barrier after the check in the code.
    site_id INTEGER REFERENCES site(id),
    cert_expiry INTEGER,                -- end of the certificate validity, read at every connection
    -- "Fleet: read-only connected devices" privilege: enabled / not_enabled / lost.
    devices_privilege TEXT,
    devices_read_at INTEGER,
    devices_base_at INTEGER,
    devices_source TEXT,
    devices_truncated INTEGER,
    -- Connection (ADR 0004).
    transport TEXT NOT NULL DEFAULT 'direct' CHECK (transport IN ('direct', 'tunnel')),
    tunnel_address TEXT,                -- e.g. 10.254.0.7
    tunnel_key TEXT,                    -- WireGuard public key of the firewall
    tunnel_gui_port INTEGER,
    tunnel_endpoint TEXT,               -- last public IP:port seen
    tunnel_handshake INTEGER,           -- last handshake
    -- "Fleet: read-only HAProxy" privilege: enabled / not_enabled / lost / without_plugin (without
    -- os-haproxy the API answers 404 before checking privileges). NULL until known.
    haproxy_privilege TEXT,
    haproxy_read_at INTEGER,
    -- It has answered at least once: a later 403 means "lost", even if the plugin was missing in
    -- between.
    haproxy_has_answered INTEGER NOT NULL DEFAULT 0,
    -- The last list was cut short: configuration too large.
    haproxy_incomplete INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE INDEX firewall_by_site ON firewall(site_id);
CREATE UNIQUE INDEX firewall_tunnel_address ON firewall (tunnel_address)
    WHERE tunnel_address IS NOT NULL;
CREATE UNIQUE INDEX firewall_tunnel_key ON firewall (tunnel_key)
    WHERE tunnel_key IS NOT NULL;

CREATE TABLE event (
    id INTEGER PRIMARY KEY,
    firewall_id INTEGER NOT NULL REFERENCES firewall(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    subject TEXT NOT NULL DEFAULT '',   -- e.g. mount point, gateway
    severity TEXT NOT NULL CHECK (severity IN ('warning', 'critical', 'unreachable')),
    opened_at INTEGER NOT NULL,
    closed_at INTEGER,
    details TEXT
) STRICT;

-- At most one open event per (firewall, kind, subject).
CREATE UNIQUE INDEX event_one_open ON event(firewall_id, kind, subject)
    WHERE closed_at IS NULL;
CREATE INDEX event_by_opened_at ON event(opened_at);

-- Raw measurements, one per poll.
CREATE TABLE raw_measurement (
    firewall_id INTEGER NOT NULL REFERENCES firewall(id) ON DELETE CASCADE,
    ts INTEGER NOT NULL,
    metric TEXT NOT NULL,               -- cpu, memory, disk, temperature, ...
    subject TEXT NOT NULL DEFAULT '',   -- mount point, sensor, interface, gateway
    value REAL NOT NULL,
    PRIMARY KEY (firewall_id, metric, subject, ts)
) STRICT;

-- Rollups: 5 minutes kept for 30 days, hourly kept for 1 year. `ts` is the start of the period;
-- `samples` is the weight of each average when rollups are aggregated again.
CREATE TABLE measurement_5m (
    firewall_id INTEGER NOT NULL REFERENCES firewall(id) ON DELETE CASCADE,
    ts INTEGER NOT NULL,
    metric TEXT NOT NULL,
    subject TEXT NOT NULL DEFAULT '',
    min REAL NOT NULL,
    average REAL NOT NULL,
    max REAL NOT NULL,
    samples INTEGER NOT NULL,
    PRIMARY KEY (firewall_id, metric, subject, ts)
) STRICT;

CREATE TABLE measurement_1h (
    firewall_id INTEGER NOT NULL REFERENCES firewall(id) ON DELETE CASCADE,
    ts INTEGER NOT NULL,
    metric TEXT NOT NULL,
    subject TEXT NOT NULL DEFAULT '',
    min REAL NOT NULL,
    average REAL NOT NULL,
    max REAL NOT NULL,
    samples INTEGER NOT NULL,
    PRIMARY KEY (firewall_id, metric, subject, ts)
) STRICT;

-- For retention and for rollups over a time range.
CREATE INDEX raw_measurement_by_ts ON raw_measurement(ts);
CREATE INDEX measurement_5m_by_ts ON measurement_5m(ts);
CREATE INDEX measurement_1h_by_ts ON measurement_1h(ts);

-- Last traffic counters per interface, used to compute the rate at the next poll. The rates are
-- in raw_measurement (traffic_in / traffic_out, bit/s).
CREATE TABLE traffic_counter (
    firewall_id INTEGER NOT NULL REFERENCES firewall(id) ON DELETE CASCADE,
    interface TEXT NOT NULL,            -- OPNsense key: lan, wan, opt1
    name TEXT NOT NULL,                 -- description shown to the user (LAN, WAN, ...)
    firewall_time REAL NOT NULL,        -- `time` in the response
    received INTEGER NOT NULL,          -- bytes: a u64 stored with the same bits in an i64
    transmitted INTEGER NOT NULL,
    era TEXT,                           -- `uptime at attach or stat reset`
    PRIMARY KEY (firewall_id, interface)
) STRICT;

-- Last update status read from each firewall.
CREATE TABLE firmware_state (
    firewall_id INTEGER PRIMARY KEY REFERENCES firewall(id) ON DELETE CASCADE,
    read_at INTEGER NOT NULL,           -- when the dashboard read it
    state TEXT NOT NULL CHECK (state IN ('available', 'none', 'unknown')),
    source TEXT NOT NULL CHECK (source IN ('firmware', 'info_system')),
    packages INTEGER,
    new_version TEXT,
    major INTEGER NOT NULL DEFAULT 0,
    reboot INTEGER,
    last_check INTEGER,                 -- `last_check` as Unix seconds, if recognised
    last_check_text TEXT,               -- `last_check` as received
    message TEXT,
    -- Since when, with Full access, the status has been unknown (no cache): beyond the threshold
    -- it means that no check has been run.
    unknown_since INTEGER
) STRICT;

-- Last state of the gateways of each firewall. Latency and loss over time are in raw_measurement
-- (gateway_latency, gateway_loss).
CREATE TABLE gateway_state (
    firewall_id INTEGER NOT NULL REFERENCES firewall(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    address TEXT,
    state TEXT NOT NULL,
    latency REAL,      -- ms
    deviation REAL,    -- ms
    loss REAL,         -- %
    read_at INTEGER NOT NULL,
    PRIMARY KEY (firewall_id, name)
) STRICT;

-- Fleet thresholds and exceptions: one value per (scope, scope_id, key). The fleet has scope_id 0.
-- A missing value falls back to the level above, down to the default in the code. The exceptions
-- of a firewall or site are deleted with it by the code: a foreign key cannot point to two tables.
CREATE TABLE threshold (
    scope TEXT NOT NULL CHECK (scope IN ('fleet', 'site', 'firewall')),
    scope_id INTEGER NOT NULL,
    key TEXT NOT NULL,
    value REAL NOT NULL,
    modified_at INTEGER NOT NULL,
    modified_by TEXT NOT NULL,
    PRIMARY KEY (scope, scope_id, key)
) STRICT;

-- Devices: one record per (firewall, MAC, IP), with the first and last time the dashboard saw it.
-- Deleted 90 days after it was last seen.
CREATE TABLE device (
    firewall_id INTEGER NOT NULL REFERENCES firewall(id) ON DELETE CASCADE,
    mac TEXT NOT NULL,
    ip TEXT NOT NULL,
    interface TEXT NOT NULL,
    vendor TEXT,
    name TEXT,
    address_kind TEXT,                -- static / dhcp / reserved
    lease_expiry INTEGER,
    first INTEGER NOT NULL,
    last INTEGER NOT NULL,
    base INTEGER NOT NULL DEFAULT 0,  -- found at the first poll: never shown as "New"
    PRIMARY KEY (firewall_id, mac, ip)
) STRICT;
CREATE INDEX device_by_last ON device(last);

-- The WireGuard key of the dashboard: a single row, private key encrypted with the master key.
CREATE TABLE tunnel_key (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    private TEXT NOT NULL,
    network TEXT NOT NULL,            -- e.g. 10.254.0.0/16
    created_at INTEGER NOT NULL
) STRICT;

-- Pending registration of a Tunnel connection: the user asked for the command, which reserves a
-- tunnel address, but the firewall has not completed it yet. After it expires the address is free
-- again (expired rows are deleted at the next reservation). Deleting a site also deletes its
-- pending registrations.
CREATE TABLE pending_registration (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site(id) ON DELETE CASCADE,
    tunnel_address TEXT NOT NULL UNIQUE,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    -- The firewall has used the link: its WireGuard key is in the tunnel and the dashboard is
    -- waiting for the credentials. If the attempt fails, the key is removed and `error` says why.
    key TEXT,
    gui_port INTEGER,
    error TEXT
) STRICT;

-- Registration links (ADR 0005): registration over the tunnel uses a single-use link,
-- `fetch -qo- https://<dashboard>/r/<token> | sh`.
--
-- Only the SHA-256 of the token is stored: the plain token exists only in the response that creates
-- it and in the command that the user pastes on the firewall.
--   registration: tied to a pending registration, valid for 1 h, used up when the firewall POSTs
--                 its public key;
--   rotation:     tied to a firewall with a Tunnel connection (Regenerate credentials), same rules;
--                 `outcome` says how it ended (NULL while in progress, 'ok' or the failure reason);
--   removal:      only serves the removal script, which contains no secrets: valid for 24 h and not
--                 used up. The firewall is already deleted, so there is no reference to it.
CREATE TABLE link_tunnel (
    hash TEXT PRIMARY KEY,
    purpose TEXT NOT NULL CHECK (purpose IN ('registration', 'rotation', 'removal')),
    pending_id INTEGER REFERENCES pending_registration(id) ON DELETE CASCADE,
    firewall_id INTEGER REFERENCES firewall(id) ON DELETE CASCADE,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER,
    outcome TEXT,
    CHECK ((purpose = 'registration') = (pending_id IS NOT NULL)),
    CHECK ((purpose = 'rotation') = (firewall_id IS NOT NULL))
) STRICT;

CREATE INDEX link_tunnel_pending ON link_tunnel(pending_id);
CREATE INDEX link_tunnel_firewall ON link_tunnel(firewall_id);

-- Published names (ADR 0006): the FQDNs that the HAProxy of a firewall routes to an internal
-- address. Only names, addresses and ports are stored: the configuration text, which contains
-- secrets, never gets here. The list of a firewall is rewritten at every read.
CREATE TABLE published_name (
    firewall_id INTEGER NOT NULL REFERENCES firewall(id) ON DELETE CASCADE,
    name TEXT NOT NULL,        -- starts with "*." for a suffix, "*" for the default
    kind TEXT NOT NULL CHECK (kind IN ('exact', 'suffix', 'default')),
    port INTEGER NOT NULL,     -- the one HAProxy listens on
    web INTEGER NOT NULL,      -- https://<name> can be opened
    address TEXT NOT NULL,     -- of the server: an IP in canonical form, or a name
    server_port INTEGER
) STRICT;
CREATE INDEX published_name_firewall ON published_name(firewall_id);
