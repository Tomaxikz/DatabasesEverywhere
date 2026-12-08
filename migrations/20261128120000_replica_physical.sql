-- Physical replication: the credential of the shared cluster's maintenance role. A physical
-- standby is a clone of the primary's cluster, so its `dbe_admin` password is the cluster's
-- (the first primary's), not the one stored for the standby's own instance. The value is
-- protected-secret ciphertext bound to the proxy; it exists only while the proxy has a
-- cloned member.
ALTER TABLE replica_proxies ADD COLUMN cluster_admin_enc TEXT;
