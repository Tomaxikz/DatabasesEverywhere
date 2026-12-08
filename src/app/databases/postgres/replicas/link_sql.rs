//! psql input for the physical side: a member's replication role and slot on the serving
//! primary, barriers, standby status, promotion, and the conversion of a clone back into the
//! member's own database. The conventions of `sql` apply: values arrive through `\getenv`
//! and psql variables, every changing stage is one serialized transaction that re-reads the
//! recorded identity before it changes anything, and each input reports `DBEV_RESULT:` lines.

use super::sql::{IDENTITY_VARIABLES, STAGE_VARIABLES, TARGET_GUARD, txn_open};
pub(super) use super::wal_sql::{
    capacity_input, databases_input, drop_slot_input, install_link_input, restore_cap_input,
    unlogged_input,
};

pub(super) const LINK_VARIABLES: &str = "\\getenv link DBE_LINK_ROLE\n\\getenv slot DBE_LINK_SLOT\n\\getenv link_marker DBE_LINK_MARKER\n";

/// What the role of a link looks like when it is exactly a link role.
const LINK_ROLE_EXACT: &str = "r.rolcanlogin AND r.rolreplication AND NOT (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolbypassrls OR r.rolinherit) AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member = r.oid OR m.roleid = r.oid)";

/// One database, read-only: which of the categories a fresh cluster does not have exist.
pub(super) fn emptiness_input() -> String {
    r#"\getenv owner DBE_OWNER
\getenv db DBE_DATABASE
WITH databases_actual(x) AS (
    SELECT 'D|' || d.datname || '|' || pg_catalog.pg_get_userbyid(d.datdba) || '|' || d.datistemplate::pg_catalog.text || '|' || d.datallowconn::pg_catalog.text || '|' || d.datconnlimit::pg_catalog.text FROM pg_catalog.pg_database d
    UNION ALL SELECT 'N|' || d.datname FROM pg_catalog.pg_database d WHERE d.datacl IS NULL
    UNION ALL SELECT 'A|' || d.datname || '|' || CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END || '|' || pg_catalog.pg_get_userbyid(a.grantor) || '|' || a.privilege_type || '|' || a.is_grantable::pg_catalog.text FROM pg_catalog.pg_database d, LATERAL pg_catalog.aclexplode(d.datacl) a
),
databases_expected(x) AS (
    VALUES ('D|postgres|dbe_admin|false|true|-1'),
           ('N|postgres'),
           ('D|template0|dbe_admin|true|false|-1'),
           ('A|template0|PUBLIC|dbe_admin|CONNECT|false'),
           ('A|template0|dbe_admin|dbe_admin|CONNECT|false'),
           ('A|template0|dbe_admin|dbe_admin|TEMPORARY|false'),
           ('A|template0|dbe_admin|dbe_admin|CREATE|false'),
           ('D|template1|dbe_admin|true|true|-1'),
           ('A|template1|PUBLIC|dbe_admin|CONNECT|false'),
           ('A|template1|dbe_admin|dbe_admin|CONNECT|false'),
           ('A|template1|dbe_admin|dbe_admin|TEMPORARY|false'),
           ('A|template1|dbe_admin|dbe_admin|CREATE|false'),
           ('D|' || :'db' || '|' || :'owner' || '|false|true|-1'),
           ('A|' || :'db' || '|' || :'owner' || '|' || :'owner' || '|CONNECT|false'),
           ('A|' || :'db' || '|' || :'owner' || '|' || :'owner' || '|TEMPORARY|false'),
           ('A|' || :'db' || '|' || :'owner' || '|' || :'owner' || '|CREATE|false')
),
comments_actual(x) AS (
    SELECT 'D|' || d.datname || '|' || s.description FROM pg_catalog.pg_shdescription s JOIN pg_catalog.pg_database d ON s.classoid = 'pg_catalog.pg_database'::pg_catalog.regclass AND d.oid = s.objoid
    UNION ALL SELECT 'R|' || r.rolname || '|' || s.description FROM pg_catalog.pg_shdescription s JOIN pg_catalog.pg_roles r ON s.classoid = 'pg_catalog.pg_authid'::pg_catalog.regclass AND r.oid = s.objoid
    UNION ALL SELECT 'O|' || s.classoid::pg_catalog.regclass::pg_catalog.text FROM pg_catalog.pg_shdescription s WHERE s.classoid NOT IN ('pg_catalog.pg_database'::pg_catalog.regclass, 'pg_catalog.pg_authid'::pg_catalog.regclass)
),
comments_expected(x) AS (
    VALUES ('D|postgres|default administrative connection database'),
           ('D|template0|unmodifiable empty database'),
           ('D|template1|default template for new databases'),
           ('R|dbe_replication|dbe-managed-replication-v1')
)
SELECT 'DBEV_RESULT:holds:relations'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_toast' AND n.nspname !~ '^pg_temp')
UNION ALL SELECT 'DBEV_RESULT:holds:routines'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema'))
UNION ALL SELECT 'DBEV_RESULT:holds:types'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_toast' AND t.typcategory <> 'A' AND (t.typtype <> 'c' OR t.typrelid = 0))
UNION ALL SELECT 'DBEV_RESULT:holds:schemas'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname NOT IN ('public', 'information_schema') AND nspname !~ '^pg_')
   OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE oid = 2200 AND nspname = 'public' AND nspowner = 'pg_database_owner'::pg_catalog.regrole)
UNION ALL SELECT 'DBEV_RESULT:holds:extensions'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_extension WHERE extname <> 'plpgsql')
UNION ALL SELECT 'DBEV_RESULT:holds:large_objects'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_largeobject_metadata)
UNION ALL SELECT 'DBEV_RESULT:holds:publications'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_publication)
UNION ALL SELECT 'DBEV_RESULT:holds:subscriptions'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_subscription)
UNION ALL SELECT 'DBEV_RESULT:holds:event_triggers'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_event_trigger)
UNION ALL SELECT 'DBEV_RESULT:holds:operators'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_operator o JOIN pg_catalog.pg_namespace n ON n.oid = o.oprnamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema'))
UNION ALL SELECT 'DBEV_RESULT:holds:collations'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_collation c JOIN pg_catalog.pg_namespace n ON n.oid = c.collnamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema'))
UNION ALL SELECT 'DBEV_RESULT:holds:text_search'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_ts_config c JOIN pg_catalog.pg_namespace n ON n.oid = c.cfgnamespace WHERE n.nspname <> 'pg_catalog') OR EXISTS (SELECT 1 FROM pg_catalog.pg_ts_dict c JOIN pg_catalog.pg_namespace n ON n.oid = c.dictnamespace WHERE n.nspname <> 'pg_catalog')
UNION ALL SELECT 'DBEV_RESULT:holds:foreign_servers'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_foreign_server) OR EXISTS (SELECT 1 FROM pg_catalog.pg_foreign_data_wrapper)
UNION ALL SELECT 'DBEV_RESULT:holds:default_privileges'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_default_acl)
UNION ALL SELECT 'DBEV_RESULT:holds:comments'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_description d WHERE d.objoid >= 16384::pg_catalog.oid)
   OR pg_catalog.obj_description(2200, 'pg_namespace') IS DISTINCT FROM 'standard public schema'
UNION ALL SELECT 'DBEV_RESULT:holds:grants' WHERE (SELECT n.nspacl::pg_catalog.text FROM pg_catalog.pg_namespace n WHERE n.oid = 2200::pg_catalog.oid) IS DISTINCT FROM '{pg_database_owner=UC/pg_database_owner,=U/pg_database_owner}'
UNION ALL SELECT 'DBEV_RESULT:holds:settings'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_db_role_setting)
UNION ALL SELECT 'DBEV_RESULT:holds:roles'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname !~ '^pg_' AND rolname NOT IN ('dbe_admin', 'dbe_replication', :'owner')) OR (SELECT pg_catalog.count(*) FROM pg_catalog.pg_roles WHERE rolname IN ('dbe_admin', 'dbe_replication', :'owner')) <> 3 OR EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid = m.roleid JOIN pg_catalog.pg_roles u ON u.oid = m.member WHERE r.rolname !~ '^pg_' AND u.rolname !~ '^pg_')
UNION ALL SELECT 'DBEV_RESULT:holds:databases' WHERE EXISTS (
    (TABLE databases_actual EXCEPT TABLE databases_expected)
    UNION ALL (TABLE databases_expected EXCEPT TABLE databases_actual)
)
UNION ALL SELECT 'DBEV_RESULT:holds:shared_comments' WHERE EXISTS (
    (TABLE comments_actual EXCEPT TABLE comments_expected)
    UNION ALL (TABLE comments_expected EXCEPT TABLE comments_actual)
)
UNION ALL SELECT 'DBEV_RESULT:holds:prepared_transactions'
WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_prepared_xacts);
SELECT 'DBEV_RESULT:inspected:' || pg_catalog.current_database();
"#.to_string()
}

/// Read-only: the role (exactly a link role carrying this link's marker), the slot, and whether
/// the HBA names the role.
pub(super) fn link_state_input() -> String {
    format!(
        "{STAGE_VARIABLES}{LINK_VARIABLES}BEGIN READ ONLY;\n{TARGET_GUARD}SELECT 'DBEV_RESULT:link_role:' || CASE WHEN r.oid IS NULL THEN 'missing' WHEN pg_catalog.shobj_description(r.oid, 'pg_authid') = :'link_marker' AND {LINK_ROLE_EXACT} THEN 'managed' ELSE 'foreign' END FROM (SELECT 1) p LEFT JOIN pg_catalog.pg_roles r ON r.rolname = :'link';\nSELECT 'DBEV_RESULT:link_slot:' || COALESCE((SELECT CASE WHEN slot_type <> 'physical' OR temporary THEN 'wrongtype' WHEN wal_status = 'lost' THEN 'lost' ELSE 'present:' || active::pg_catalog.text END FROM pg_catalog.pg_replication_slots WHERE slot_name = :'slot'), 'missing');\nSELECT 'DBEV_RESULT:link_hba:' || EXISTS (SELECT 1 FROM pg_catalog.pg_hba_file_rules WHERE type = 'local' AND error IS NULL AND auth_method = 'scram-sha-256' AND 'replication' = ANY(database) AND :'link' = ANY(user_name))::pg_catalog.text;\nCOMMIT;\n"
    )
}

/// Maintenance database, one transaction: drops the link role if (and only if) it carries the
/// marker, by OID. Prints `link_remove:ok`, `link_remove:foreign` or `link_remove:standby`.
pub(super) fn drop_link_role_input() -> String {
    let open = txn_open();
    format!(
        "{STAGE_VARIABLES}{LINK_VARIABLES}{open}{TARGET_GUARD}SELECT pg_catalog.pg_is_in_recovery() AS standby \\gset\n\\if :standby\nROLLBACK;\n\\echo 'DBEV_RESULT:link_remove:standby'\n\\quit\n\\endif\nSELECT COALESCE((SELECT r.oid::pg_catalog.text FROM pg_catalog.pg_roles r WHERE r.rolname = :'link'), '') AS cur_oid, COALESCE((SELECT pg_catalog.shobj_description(r.oid, 'pg_authid') FROM pg_catalog.pg_roles r WHERE r.rolname = :'link'), '') AS cur_marker \\gset\nSELECT (:'cur_oid' <> '' AND :'cur_marker' <> :'link_marker') AS foreign_role \\gset\n\\if :foreign_role\nROLLBACK;\n\\echo 'DBEV_RESULT:link_remove:foreign'\n\\quit\n\\endif\nSELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE usename = :'link' AND pid <> pg_catalog.pg_backend_pid();\nSELECT pg_catalog.format('DROP ROLE %I', r.rolname) FROM pg_catalog.pg_roles r WHERE r.oid = NULLIF(:'cur_oid', '')::pg_catalog.oid \\gexec\nCOMMIT;\n\\echo 'DBEV_RESULT:link_remove:ok'\n"
    )
}

pub(super) fn slots_input() -> String {
    "SELECT 'DBEV_RESULT:slot_row:' || slot_name || ':' || active::pg_catalog.text || ':' || (wal_status = 'lost')::pg_catalog.text || ':' || COALESCE(pg_catalog.pg_wal_lsn_diff(pg_catalog.pg_current_wal_lsn(), restart_lsn), 0)::pg_catalog.int8::pg_catalog.text FROM pg_catalog.pg_replication_slots WHERE slot_name LIKE 'dbev\\_s\\_%' ORDER BY slot_name;\n".to_string()
}

pub(super) fn sender_input() -> String {
    "\\getenv link DBE_LINK_ROLE\nSELECT 'DBEV_RESULT:sender:' || pg_catalog.pg_current_wal_flush_lsn()::pg_catalog.text || ':' || COALESCE((SELECT state || '/' || COALESCE(replay_lsn::pg_catalog.text, '') FROM pg_catalog.pg_stat_replication WHERE usename = :'link' ORDER BY backend_start DESC LIMIT 1), 'none/');\n".to_string()
}

/// Writes a WAL record in a transaction on the primary and reads where the log is flushed to,
/// with the cluster and timeline it belongs to.
pub(super) fn barrier_input() -> String {
    format!(
        "{IDENTITY_VARIABLES}BEGIN READ WRITE;\nSET LOCAL synchronous_commit = 'local';\nSET LOCAL log_statement = 'none';\n{TARGET_GUARD}SELECT pg_catalog.pg_is_in_recovery() AS standby \\gset\n\\if :standby\nROLLBACK;\n\\echo 'DBEV_RESULT:barrier:standby'\n\\quit\n\\endif\nSELECT pg_catalog.pg_logical_emit_message(true, 'dbev-replica', 'barrier') AS record_lsn \\gset\nCOMMIT;\nSELECT 'DBEV_RESULT:barrier:' || (SELECT system_identifier::pg_catalog.text FROM pg_catalog.pg_control_system()) || ':' || ('x' || pg_catalog.substr(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_lsn()), 1, 8))::pg_catalog.bit(32)::pg_catalog.int8::pg_catalog.text || ':' || pg_catalog.pg_current_wal_flush_lsn()::pg_catalog.text WHERE pg_catalog.pg_current_wal_flush_lsn() >= :'record_lsn'::pg_catalog.pg_lsn;\n"
    )
}

/// Read-only: what the server says about its recovery, history and WAL receiver. A server that
/// is no longer recovering also reports where its timeline forked: the parent timeline and the
/// position it switched at, read from the timeline's history file.
pub(super) fn standby_status_input() -> String {
    format!(
        r#"{STAGE_VARIABLES}\getenv slot DBE_LINK_SLOT
BEGIN READ ONLY;
{TARGET_GUARD}SELECT pg_catalog.pg_is_in_recovery() AS rec \gset
SELECT (SELECT system_identifier::pg_catalog.text FROM pg_catalog.pg_control_system()) AS sysid, EXISTS (SELECT 1 FROM pg_catalog.pg_stat_wal_receiver WHERE status = 'streaming' AND slot_name = :'slot')::pg_catalog.text AS streaming \gset
\if :rec
SELECT 'DBEV_RESULT:standby:true:' || :'sysid' || ':' || COALESCE((SELECT received_tli::pg_catalog.text FROM pg_catalog.pg_stat_wal_receiver), (SELECT timeline_id::pg_catalog.text FROM pg_catalog.pg_control_checkpoint())) || ':' || COALESCE(pg_catalog.pg_last_wal_replay_lsn()::pg_catalog.text, '') || ':' || COALESCE(pg_catalog.pg_last_wal_receive_lsn()::pg_catalog.text, '') || ':' || :'streaming' || '::';
\else
SELECT pg_catalog.substr(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_lsn()), 1, 8) AS timeline_hex \gset
WITH history AS (SELECT 'pg_wal/' || :'timeline_hex' || '.history' AS path)
SELECT 'DBEV_RESULT:standby:false:' || :'sysid' || ':' || ('x' || :'timeline_hex')::pg_catalog.bit(32)::pg_catalog.int8::pg_catalog.text
       || ':' || pg_catalog.pg_current_wal_lsn()::pg_catalog.text || '::false:'
       || COALESCE((SELECT m[1] || ':' || m[2] FROM pg_catalog.regexp_match(
            pg_catalog.pg_read_file(history.path, GREATEST(0, (pg_catalog.pg_stat_file(history.path, true)).size - 65536), 65536, true),
            '(?:^|\n)(\d+)\t([0-9A-Fa-f]+/[0-9A-Fa-f]+)\t[^\n]*\n?$') AS m), ':') FROM history;
\endif
COMMIT;
"#
    )
}

/// Promotes a standby that is still recovering; prints the answer of `pg_promote`.
pub(super) fn promote_input() -> String {
    format!(
        "{STAGE_VARIABLES}BEGIN READ ONLY;\n{TARGET_GUARD}COMMIT;\nSELECT 'DBEV_RESULT:promote:' || pg_catalog.pg_promote(true, 6)::pg_catalog.text WHERE pg_catalog.pg_is_in_recovery();\nSELECT 'DBEV_RESULT:promote:already' WHERE NOT pg_catalog.pg_is_in_recovery();\n"
    )
}

/// The receiver settings of a server that no longer follows anything.
pub(super) fn clear_recovery_input() -> String {
    format!(
        "{STAGE_VARIABLES}BEGIN READ ONLY;\n{TARGET_GUARD}SELECT pg_catalog.pg_is_in_recovery() AS standby \\gset\nCOMMIT;\n\\if :standby\n\\echo 'DBEV_RESULT:recovery:standby'\n\\quit\n\\endif\nALTER SYSTEM RESET primary_conninfo;\nALTER SYSTEM RESET primary_slot_name;\nALTER SYSTEM RESET recovery_target_timeline;\nSELECT pg_catalog.pg_reload_conf();\n\\echo 'DBEV_RESULT:recovery:cleared'\n"
    )
}

const CONVERT_VARIABLES: &str = "\\getenv db_oid DBE_DB_OID\n\\getenv owner_oid DBE_OWNER_OID\n\\getenv canon_db DBE_CANON_DB\n\\getenv canon_owner DBE_CANON_OWNER\n\\getenv orig_db DBE_ORIG_DB\n\\getenv orig_owner DBE_ORIG_OWNER\n\\getenv expected_sysid DBE_EXPECT_SYSID\n\\getenv proxy_marker DBE_PROXY_MARKER\n\\getenv link_prefix DBE_LINK_PREFIX\n";

/// The conversion's guard: the cluster, the database and its owner by OID, under either the
/// cluster's names or the member's own, and a server that is writable.
const CONVERT_GUARD: &str = "SELECT COALESCE((SELECT system_identifier::pg_catalog.text FROM pg_catalog.pg_control_system()) = :'expected_sysid' AND NOT pg_catalog.pg_is_in_recovery() AND EXISTS (SELECT 1 FROM pg_catalog.pg_database d WHERE d.oid = :'db_oid'::pg_catalog.oid AND d.datname IN (:'canon_db', :'orig_db') AND d.datdba = :'owner_oid'::pg_catalog.oid) AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.oid = :'owner_oid'::pg_catalog.oid AND r.rolname IN (:'canon_owner', :'orig_owner')), false) AS target_ok \\gset\n\\if :target_ok\n\\else\nROLLBACK;\n\\echo 'DBEV_RESULT:target:mismatch'\n\\quit\n\\endif\n";

/// Ends the database's sessions; prints how many remain.
pub(super) fn convert_drain_input() -> String {
    format!(
        "{CONVERT_VARIABLES}SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE datid = :'db_oid'::pg_catalog.oid AND pid <> pg_catalog.pg_backend_pid();\nSELECT 'DBEV_RESULT:sessions:' || pg_catalog.count(*) FROM pg_catalog.pg_stat_activity WHERE datid = :'db_oid'::pg_catalog.oid AND pid <> pg_catalog.pg_backend_pid();\n"
    )
}

/// Maintenance database, one serialized transaction: the database and its owner get the
/// member's names (by OID; a different object already holding the name is a collision) and the
/// owner the original credential.
pub(super) fn convert_rename_input() -> String {
    let open = txn_open();
    format!(
        "{CONVERT_VARIABLES}\\getenv tenant_verifier DBE_TENANT_VERIFIER\n{open}{CONVERT_GUARD}SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_database WHERE datname = :'orig_db' AND oid <> :'db_oid'::pg_catalog.oid) OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = :'orig_owner' AND oid <> :'owner_oid'::pg_catalog.oid) AS collision \\gset\n\\if :collision\nROLLBACK;\n\\echo 'DBEV_RESULT:convert:collision'\n\\quit\n\\endif\nSELECT pg_catalog.format('ALTER DATABASE %I RENAME TO %I', d.datname, :'orig_db') FROM pg_catalog.pg_database d WHERE d.oid = :'db_oid'::pg_catalog.oid AND d.datname <> :'orig_db' \\gexec\nSELECT pg_catalog.format('ALTER ROLE %I RENAME TO %I', r.rolname, :'orig_owner') FROM pg_catalog.pg_roles r WHERE r.oid = :'owner_oid'::pg_catalog.oid AND r.rolname <> :'orig_owner' \\gexec\nSELECT pg_catalog.format('ALTER ROLE %I PASSWORD %L', r.rolname, :'tenant_verifier') FROM pg_catalog.pg_roles r WHERE r.oid = :'owner_oid'::pg_catalog.oid \\gexec\nCOMMIT;\n\\echo 'DBEV_RESULT:convert:renamed'\n"
    )
}

/// In the (renamed) application database: whatever the group's roles own or were granted there
/// goes to the tenant role or is revoked.
pub(super) fn convert_cleanup_input() -> String {
    let open = txn_open();
    format!(
        "{CONVERT_VARIABLES}{open}{CONVERT_GUARD}SELECT pg_catalog.format('REASSIGN OWNED BY %I TO %I', r.rolname, :'orig_owner') FROM pg_catalog.pg_roles r WHERE pg_catalog.shobj_description(r.oid, 'pg_authid') = :'proxy_marker' OR pg_catalog.left(COALESCE(pg_catalog.shobj_description(r.oid, 'pg_authid'), ''), pg_catalog.length(:'link_prefix')) = :'link_prefix' \\gexec\nSELECT pg_catalog.format('DROP OWNED BY %I', r.rolname) FROM pg_catalog.pg_roles r WHERE pg_catalog.shobj_description(r.oid, 'pg_authid') = :'proxy_marker' OR pg_catalog.left(COALESCE(pg_catalog.shobj_description(r.oid, 'pg_authid'), ''), pg_catalog.length(:'link_prefix')) = :'link_prefix' \\gexec\nCOMMIT;\n\\echo 'DBEV_RESULT:convert:cleaned'\n"
    )
}

/// Maintenance database: the group's roles go, then the maintenance credential becomes the
/// member's own, in a transaction of its own, last.
pub(super) fn convert_finish_input() -> String {
    let open = txn_open();
    format!(
        "{CONVERT_VARIABLES}\\getenv admin_verifier DBE_ADMIN_VERIFIER\n{open}{CONVERT_GUARD}COMMIT;\n{restore}{open}{CONVERT_GUARD}SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE usename IN (SELECT r.rolname FROM pg_catalog.pg_roles r WHERE pg_catalog.shobj_description(r.oid, 'pg_authid') = :'proxy_marker' OR pg_catalog.left(COALESCE(pg_catalog.shobj_description(r.oid, 'pg_authid'), ''), pg_catalog.length(:'link_prefix')) = :'link_prefix');\nSELECT pg_catalog.format('DROP ROLE %I', r.rolname) FROM pg_catalog.pg_roles r WHERE pg_catalog.shobj_description(r.oid, 'pg_authid') = :'proxy_marker' OR pg_catalog.left(COALESCE(pg_catalog.shobj_description(r.oid, 'pg_authid'), ''), pg_catalog.length(:'link_prefix')) = :'link_prefix' \\gexec\nCOMMIT;\nBEGIN READ WRITE;\nSET LOCAL log_statement = 'none';\nSET LOCAL log_min_error_statement = 'panic';\nSELECT pg_catalog.format('ALTER ROLE dbe_admin PASSWORD %L', :'admin_verifier') \\gexec\nCOMMIT;\n\\echo 'DBEV_RESULT:convert:done'\n",
        restore = super::wal_sql::RESTORE_CAP,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_input_passes_values_through_variables_and_qualifies_catalogs() {
        for input in [
            emptiness_input(),
            capacity_input(),
            unlogged_input(),
            link_state_input(),
            install_link_input(),
            drop_slot_input(),
            drop_link_role_input(),
            slots_input(),
            sender_input(),
            barrier_input(),
            standby_status_input(),
            promote_input(),
            clear_recovery_input(),
            convert_drain_input(),
            convert_rename_input(),
            convert_cleanup_input(),
            convert_finish_input(),
        ] {
            assert!(
                !input.contains("dbev_rr_") && !input.contains("px_"),
                "{input}"
            );
            for table in [
                "pg_roles",
                "pg_database",
                "pg_class",
                "pg_auth_members",
                "pg_stat_activity",
                "pg_replication_slots",
                "pg_stat_replication",
                "pg_stat_wal_receiver",
                "pg_hba_file_rules",
                "pg_control_system",
                "pg_control_checkpoint",
                "pg_prepared_xacts",
            ] {
                for (index, _) in input.match_indices(table) {
                    // `pg_database_owner` is a role's name, not the catalog.
                    if input[index + table.len()..].starts_with('_') {
                        continue;
                    }
                    assert!(
                        input[..index].ends_with("pg_catalog."),
                        "{table} is unqualified in {input}"
                    );
                }
            }
        }
    }

    #[test]
    fn every_changing_stage_serializes_and_guards_before_it_changes() {
        for input in [
            install_link_input(),
            drop_link_role_input(),
            convert_rename_input(),
            convert_cleanup_input(),
            convert_finish_input(),
        ] {
            let find = |needle: &str| input.find(needle).unwrap_or(usize::MAX);
            let lock = find("pg_advisory_xact_lock");
            let guard = find("DBEV_RESULT:target:mismatch");
            assert!(find("BEGIN READ WRITE;") < lock && lock < guard, "{input}");
            for statement in [
                "CREATE ROLE",
                "ALTER ROLE",
                "DROP ROLE",
                "ALTER DATABASE",
                "REASSIGN OWNED",
            ] {
                assert!(
                    find(statement) > guard || find(statement) == usize::MAX,
                    "{statement} precedes the guard in {input}"
                );
            }
        }
        // The maintenance credential changes last and in a transaction of its own.
        let finish = convert_finish_input();
        assert!(finish.find("DROP ROLE") < finish.find("dbe_admin PASSWORD"));
        assert!(finish.rfind("BEGIN READ WRITE") > finish.find("DROP ROLE"));
    }

    #[test]
    fn a_link_role_is_dropped_only_by_marker_and_a_standby_is_never_changed() {
        let drop = drop_link_role_input();
        assert!(drop.contains("cur_marker' <> :'link_marker'"));
        assert!(drop.contains("link_remove:standby"));
        assert!(install_link_input().contains("link:standby"));
        assert!(barrier_input().contains("barrier:standby"));
    }

    #[test]
    fn a_new_role_is_committed_together_with_its_slot_after_verifying_retention() {
        let input = install_link_input();
        let create_role = input.find("CREATE ROLE").expect("create role");
        let create_slot = input
            .find("pg_create_physical_replication_slot")
            .expect("reserve WAL");
        assert!(input.find("AS bounded").expect("cap readback") < create_role);
        assert!(input.find("AS slot_changed").expect("slot recheck") < create_role);
        assert!(create_role < create_slot);
        assert!(!input[create_role..create_slot].contains("COMMIT;"));
    }

    #[test]
    fn history_uses_the_canonical_hex_prefix_of_the_current_wal_filename() {
        let sql = standby_status_input();
        assert!(sql.contains("pg_catalog.substr(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_lsn()), 1, 8) AS timeline_hex"));
        assert!(sql.contains("'pg_wal/' || :'timeline_hex' || '.history'"));
    }

    #[test]
    fn no_verdict_kind_collides_with_the_runtime_log_redactor() {
        for input in [
            capacity_input(),
            link_state_input(),
            install_link_input(),
            barrier_input(),
            standby_status_input(),
            promote_input(),
            clear_recovery_input(),
            convert_finish_input(),
            emptiness_input(),
        ] {
            for line in input.lines() {
                for part in line.split(super::super::sql::RESULT_PREFIX).skip(1) {
                    let kind = part.split(':').next().unwrap_or_default();
                    assert!(super::super::sql::kind_is_not_redacted(kind), "{kind}");
                }
            }
        }
    }
}
