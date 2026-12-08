-- A released member is handed back to standalone use in two steps. Until the second one has
-- verified the target and its route, this claim keeps the evidence the release needs: the
-- cluster identity the member was enrolled with, the original-credential record, and the
-- runtime generation the claim is bound to. Another proxy cannot enroll the instance while
-- the claim exists, and the instance cannot be deleted from under it.
CREATE TABLE replica_handoffs (
    instance_id TEXT PRIMARY KEY NOT NULL
        REFERENCES instance_metadata(instance_id) ON DELETE RESTRICT,
    op_id TEXT NOT NULL,
    proxy_id TEXT NOT NULL,
    generation TEXT NOT NULL,
    cluster_json TEXT NOT NULL,
    original_json TEXT NOT NULL,
    engine_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
