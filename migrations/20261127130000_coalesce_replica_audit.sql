-- Refusals repeat without bound, so they are coalesced into one row per
-- (event, proxy, instance, actor, code) with a count, and capped. Accepted
-- operations keep one row each and are never pruned.
ALTER TABLE replica_audit ADD COLUMN kind TEXT NOT NULL DEFAULT 'accepted'
    CHECK (kind IN ('accepted', 'refusal'));
ALTER TABLE replica_audit ADD COLUMN count INTEGER NOT NULL DEFAULT 1 CHECK (count > 0);
ALTER TABLE replica_audit ADD COLUMN last_seen_at TEXT;
ALTER TABLE replica_audit ADD COLUMN refusal_key TEXT;
CREATE UNIQUE INDEX replica_audit_refusal_key ON replica_audit(refusal_key)
    WHERE refusal_key IS NOT NULL;
CREATE INDEX replica_audit_refusal_age ON replica_audit(kind, last_seen_at, event_id);
