-- Replica proxies: one client login over a primary and its physical standbys.
-- Text UUIDs are canonical lowercase hyphenated; timestamps are UTC RFC 3339.
-- Secrets are stored as protected-secret ciphertext, never as plaintext.
CREATE TABLE replica_proxies (
    proxy_id TEXT PRIMARY KEY NOT NULL,
    server_id TEXT NOT NULL,
    protocol TEXT NOT NULL,
    username TEXT NOT NULL,
    password_enc TEXT NOT NULL,
    public_host TEXT NOT NULL,
    public_port INTEGER NOT NULL CHECK (public_port BETWEEN 1 AND 65535),
    epoch INTEGER NOT NULL DEFAULT 1 CHECK (epoch > 0),
    fenced INTEGER NOT NULL DEFAULT 1 CHECK (fenced IN (0, 1)),
    cluster_json TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (protocol, username)
);

CREATE TABLE replica_members (
    instance_id TEXT PRIMARY KEY NOT NULL
        REFERENCES instance_metadata(instance_id) ON DELETE RESTRICT,
    proxy_id TEXT NOT NULL REFERENCES replica_proxies(proxy_id) ON DELETE RESTRICT,
    role TEXT NOT NULL CHECK (role IN ('primary', 'replica')),
    state TEXT NOT NULL CHECK (state IN ('syncing', 'ready', 'failed', 'not_running')),
    message TEXT,
    original_json TEXT NOT NULL,
    engine_json TEXT NOT NULL,
    replication_secret_enc TEXT,
    joined_at TEXT NOT NULL
);
CREATE INDEX replica_members_by_proxy ON replica_members(proxy_id);
CREATE UNIQUE INDEX replica_one_primary ON replica_members(proxy_id)
    WHERE role = 'primary';

-- No foreign key to replica_proxies: a finished delete keeps its receipt and audit trail.
CREATE TABLE replica_operations (
    op_id TEXT PRIMARY KEY NOT NULL,
    proxy_id TEXT NOT NULL,
    instance_id TEXT,
    kind TEXT NOT NULL CHECK (kind IN
        ('attach_primary', 'seed', 'promote', 'detach', 'delete', 'rotate')),
    step TEXT NOT NULL,
    seq INTEGER NOT NULL DEFAULT 0,
    wipe INTEGER NOT NULL DEFAULT 0 CHECK (wipe IN (0, 1)),
    actor TEXT NOT NULL,
    plan_json TEXT NOT NULL,
    pending_secret_enc TEXT,
    outcome TEXT NOT NULL CHECK (outcome IN
        ('queued', 'running', 'blocked', 'done', 'rolled_back')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX replica_one_executing ON replica_operations(proxy_id)
    WHERE outcome IN ('running', 'blocked');
CREATE INDEX replica_queue ON replica_operations(proxy_id, outcome, created_at);

CREATE TABLE replica_audit (
    event_id INTEGER PRIMARY KEY,
    op_id TEXT,
    proxy_id TEXT NOT NULL,
    instance_id TEXT,
    actor TEXT NOT NULL,
    event TEXT NOT NULL,
    detail_code TEXT,
    created_at TEXT NOT NULL
);
