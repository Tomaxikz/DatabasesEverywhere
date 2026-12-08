//! psql input about a link's slot and the primary's WAL retention: capacity and what a
//! survey of the cluster finds, installing a link (role, slot and, where the daemon takes it
//! over, the retention limit), dropping a slot with its ownership read in the same session,
//! and handing the retention limit back.

use super::{
    link_sql::LINK_VARIABLES,
    sql::{STAGE_VARIABLES, TARGET_GUARD, txn_open},
};

/// The serving primary's capacity for another link, read-only, in the maintenance database:
/// database bytes, whether `wal_level` allows replication, free senders and slots, prepared
/// transactions, the effective WAL retention limit (MB, -1 when unlimited), whether the daemon
/// manages that limit, and the total number of slots.
pub(super) fn capacity_input() -> String {
    format!(
        r#"{STAGE_VARIABLES}BEGIN READ ONLY;
{TARGET_GUARD}SELECT 'DBEV_RESULT:capacity:' || pg_catalog.concat_ws(':',
    COALESCE((SELECT pg_catalog.sum(pg_catalog.pg_database_size(oid)) FROM pg_catalog.pg_database), 0),
    (pg_catalog.current_setting('wal_level') IN ('replica', 'logical'))::pg_catalog.text,
    pg_catalog.current_setting('max_wal_senders')::pg_catalog.int8 - (SELECT pg_catalog.count(*) FROM pg_catalog.pg_stat_replication),
    pg_catalog.current_setting('max_replication_slots')::pg_catalog.int8 - (SELECT pg_catalog.count(*) FROM pg_catalog.pg_replication_slots),
    (SELECT pg_catalog.count(*) FROM pg_catalog.pg_prepared_xacts),
    (SELECT setting FROM pg_catalog.pg_settings WHERE name = 'max_slot_wal_keep_size'),
    EXISTS (SELECT 1 FROM pg_catalog.pg_file_settings WHERE name = 'dbev.walcap')::pg_catalog.text,
    (SELECT pg_catalog.count(*) FROM pg_catalog.pg_replication_slots));
COMMIT;
"#
    )
}

/// The databases that take connections, as connection strings, and how many retained databases
/// cannot be looked at (a line break in a name, or connections disabled on anything but a
/// verified stock `template0`), which makes a survey incomplete.
pub(super) fn databases_input() -> String {
    r#"SELECT 'DBEV_RESULT:db:dbname=''' || pg_catalog.replace(pg_catalog.replace(datname, '\', '\\'), '''', '\''') || '''' FROM pg_catalog.pg_database WHERE datallowconn AND datname !~ '[\n\r]' ORDER BY datname;
SELECT 'DBEV_RESULT:db_unlisted:' || pg_catalog.count(*) FROM pg_catalog.pg_database WHERE (datallowconn AND datname ~ '[\n\r]') OR (NOT datallowconn AND NOT (oid = 4 AND datname = 'template0' AND datistemplate AND datconnlimit = -1 AND pg_catalog.pg_get_userbyid(datdba) = 'dbe_admin' AND datacl::pg_catalog.text IS NOT DISTINCT FROM '{=c/dbe_admin,dbe_admin=CTc/dbe_admin}'));
"#
    .to_string()
}

/// One database, read-only: the unlogged relations a standby could not have.
pub(super) fn unlogged_input() -> String {
    "SELECT 'DBEV_RESULT:unlogged:' || pg_catalog.count(*) FROM pg_catalog.pg_class WHERE relpersistence = 'u' AND relkind IN ('r', 'p', 'm', 'S');\n".to_string()
}

/// Maintenance database: the link role is created or adopted (by marker) and made exactly a
/// restricted replication login with the client-computed verifier alongside the slot, after
/// verifying a finite retention limit. The installation refuses a slot the daemon cannot show it owns (any slot of the name
/// without the marked role, or one that is not a physical slot) and replaces only a lost one
/// of its own. The retention limit is taken over only when it is unlimited and no slot of
/// another owner would be exposed by a limit; what was there is recorded first, and the
/// effective value is read back after the reload. Prints `link:ok`, `link:foreign`,
/// `link:slot_foreign`, `link:walcap_slots` or `link:standby`, and `walcap:kept|applied|pending`.
pub(super) fn install_link_input() -> String {
    let open = txn_open();
    format!(
        r#"{STAGE_VARIABLES}{LINK_VARIABLES}\getenv link_verifier DBE_LINK_VERIFIER
\getenv keep_mb DBE_LINK_KEEP_MB
{open}{TARGET_GUARD}SELECT pg_catalog.pg_is_in_recovery() AS standby \gset
\if :standby
ROLLBACK;
\echo 'DBEV_RESULT:link:standby'
\quit
\endif
SELECT COALESCE((SELECT r.oid::pg_catalog.text FROM pg_catalog.pg_roles r WHERE r.rolname = :'link'), '') AS cur_oid, COALESCE((SELECT pg_catalog.shobj_description(r.oid, 'pg_authid') FROM pg_catalog.pg_roles r WHERE r.rolname = :'link'), '') AS cur_marker \gset
SELECT (:'cur_oid' <> '') AS role_exists, (:'cur_oid' <> '' AND :'cur_marker' <> :'link_marker') AS foreign_role \gset
\if :foreign_role
ROLLBACK;
\echo 'DBEV_RESULT:link:foreign'
\quit
\endif
SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_replication_slots WHERE slot_name = :'slot') AS slot_exists, COALESCE((SELECT slot_type = 'physical' AND NOT temporary FROM pg_catalog.pg_replication_slots WHERE slot_name = :'slot'), true) AS slot_physical \gset
SELECT (:'slot_exists'::pg_catalog.bool AND (NOT :'role_exists'::pg_catalog.bool OR NOT :'slot_physical'::pg_catalog.bool)) AS slot_foreign \gset
\if :slot_foreign
ROLLBACK;
\echo 'DBEV_RESULT:link:slot_foreign'
\quit
\endif
SELECT setting::pg_catalog.int8 AS cap_now, source AS cap_source,
       COALESCE(sourcefile = pg_catalog.current_setting('data_directory') || '/postgresql.auto.conf', false) AS cap_auto
FROM pg_catalog.pg_settings WHERE name = 'max_slot_wal_keep_size' \gset
SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_file_settings WHERE name = 'dbev.walcap') AS cap_noted,
       COALESCE((SELECT setting FROM pg_catalog.pg_file_settings WHERE name = 'dbev.walcap'
                 AND sourcefile = pg_catalog.current_setting('data_directory') || '/postgresql.auto.conf'
                 ORDER BY seqno DESC LIMIT 1), '') AS cap_note,
       COALESCE((SELECT setting FROM pg_catalog.pg_file_settings WHERE name = 'max_slot_wal_keep_size'
                 AND sourcefile = pg_catalog.current_setting('data_directory') || '/postgresql.auto.conf'
                 ORDER BY seqno DESC LIMIT 1), '') AS cap_auto_value,
       COALESCE((SELECT setting FROM pg_catalog.pg_file_settings
                 WHERE name = 'max_slot_wal_keep_size' AND applied ORDER BY seqno DESC LIMIT 1), '-1') AS cap_on_disk \gset
-- Only reload the exact override that the interrupted install already wrote. An administrator
-- may have replaced it since; neither the proposed budget nor its original source is rewritten.
SELECT COALESCE(pg_catalog.substring(:'cap_note', '^v2:prior=-1:file=(?:auto|other):installed=([0-9]+)$'), '') AS noted_mb \gset
SELECT (:'noted_mb' <> '' AND :'cap_auto_value' = :'noted_mb' || 'MB' AND :'cap_on_disk' = :'cap_auto_value') AS can_reload \gset
SELECT (:cap_now = -1 AND NOT :'cap_noted'::pg_catalog.bool) AS cap_take,
       (:cap_now = -1 AND (
           :'cap_source' NOT IN ('default', 'configuration file')
           OR (NOT :'can_reload'::pg_catalog.bool AND (:'cap_noted'::pg_catalog.bool OR :'cap_on_disk' <> '-1'))
           OR EXISTS (SELECT 1 FROM pg_catalog.pg_replication_slots WHERE slot_name <> :'slot')
       ) OR (:cap_now <> -1 AND :'cap_source' = 'configuration file' AND :'cap_on_disk' = '-1')) AS cap_exposes \gset
\if :cap_exposes
ROLLBACK;
\echo 'DBEV_RESULT:link:walcap_slots'
\quit
\endif
COMMIT;
SELECT pg_catalog.format('ALTER SYSTEM SET dbev.walcap = %L', 'v2:prior=' || :'cap_now' || ':file=' || CASE WHEN :'cap_auto'::pg_catalog.bool THEN 'auto' ELSE 'other' END || ':installed=' || :'keep_mb') WHERE :'cap_take'::pg_catalog.bool AND NOT :'cap_noted'::pg_catalog.bool \gexec
SELECT pg_catalog.format('ALTER SYSTEM SET max_slot_wal_keep_size = %L', :'keep_mb' || 'MB')
WHERE :'cap_take'::pg_catalog.bool
  AND COALESCE((SELECT setting FROM pg_catalog.pg_file_settings WHERE name = 'max_slot_wal_keep_size'
                AND sourcefile = pg_catalog.current_setting('data_directory') || '/postgresql.auto.conf'
                ORDER BY seqno DESC LIMIT 1), '') = :'cap_auto_value' \gexec
SELECT pg_catalog.pg_reload_conf() WHERE :cap_now = -1;
SELECT pg_catalog.pg_sleep(1) WHERE :cap_now = -1;
{open}{TARGET_GUARD}SELECT setting::pg_catalog.int8 AS cap_effective FROM pg_catalog.pg_settings WHERE name = 'max_slot_wal_keep_size' \gset
SELECT (:cap_effective >= 0 AND
        (NOT :'cap_take'::pg_catalog.bool OR :cap_effective = :'keep_mb'::pg_catalog.int8) AND
        (:cap_now <> -1 OR NOT :'can_reload'::pg_catalog.bool OR :'cap_effective' = :'noted_mb')) AS bounded \gset
\if :bounded
\else
ROLLBACK;
\echo 'DBEV_RESULT:walcap:pending'
\echo 'DBEV_RESULT:link:ok'
\quit
\endif
-- Commit a new ownership marker only after creating its slot. A slot left by an
-- interrupted transaction without that marker is never adopted on a retry.
SELECT COALESCE((SELECT r.oid::pg_catalog.text FROM pg_catalog.pg_roles r WHERE r.rolname = :'link'), '') AS checked_oid,
       COALESCE((SELECT pg_catalog.shobj_description(r.oid, 'pg_authid') FROM pg_catalog.pg_roles r WHERE r.rolname = :'link'), '') AS checked_marker,
       EXISTS (SELECT 1 FROM pg_catalog.pg_replication_slots WHERE slot_name = :'slot') AS slot_now,
       EXISTS (SELECT 1 FROM pg_catalog.pg_replication_slots WHERE slot_name = :'slot' AND (slot_type <> 'physical' OR temporary)) AS wrong_slot \gset
SELECT (:'checked_oid' <> :'cur_oid' OR :'checked_marker' <> :'cur_marker') AS role_changed,
       (:'wrong_slot'::pg_catalog.bool OR (:'slot_now'::pg_catalog.bool AND NOT :'slot_exists'::pg_catalog.bool)) AS slot_changed \gset
SELECT (:'role_changed'::pg_catalog.bool OR :'slot_changed'::pg_catalog.bool) AS changed \gset
\if :changed
ROLLBACK;
\if :cap_take
{RESTORE_CAP}\endif
\if :role_changed
\echo 'DBEV_RESULT:link:foreign'
\else
\echo 'DBEV_RESULT:link:slot_foreign'
\endif
\quit
\endif
SELECT pg_catalog.format('CREATE ROLE %I', :'link') WHERE NOT :'role_exists'::pg_catalog.bool \gexec
SELECT r.oid::pg_catalog.text AS link_oid FROM pg_catalog.pg_roles r WHERE r.rolname = :'link' \gset
SELECT pg_catalog.format('ALTER ROLE %I LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS CONNECTION LIMIT 4 VALID UNTIL ''infinity'' PASSWORD %L', r.rolname, :'link_verifier') FROM pg_catalog.pg_roles r WHERE r.oid = :'link_oid'::pg_catalog.oid \gexec
SELECT pg_catalog.format('COMMENT ON ROLE %I IS %L', r.rolname, :'link_marker') FROM pg_catalog.pg_roles r WHERE r.oid = :'link_oid'::pg_catalog.oid \gexec
SELECT pg_catalog.format('REVOKE %I FROM %I GRANTED BY %I', pg_catalog.pg_get_userbyid(m.roleid), pg_catalog.pg_get_userbyid(m.member), pg_catalog.pg_get_userbyid(m.grantor)) FROM pg_catalog.pg_auth_members m WHERE m.member = :'link_oid'::pg_catalog.oid OR m.roleid = :'link_oid'::pg_catalog.oid \gexec
SELECT pg_catalog.format('ALTER ROLE %I RESET ALL', r.rolname) FROM pg_catalog.pg_roles r WHERE r.oid = :'link_oid'::pg_catalog.oid \gexec
SELECT pg_catalog.format('ALTER ROLE %I IN DATABASE %I RESET ALL', r.rolname, d.datname) FROM pg_catalog.pg_db_role_setting s JOIN pg_catalog.pg_database d ON d.oid = s.setdatabase JOIN pg_catalog.pg_roles r ON r.oid = s.setrole WHERE s.setrole = :'link_oid'::pg_catalog.oid \gexec
SELECT pg_catalog.pg_drop_replication_slot(slot_name) FROM pg_catalog.pg_replication_slots
WHERE slot_name = :'slot' AND wal_status = 'lost' AND NOT active;
SELECT pg_catalog.pg_create_physical_replication_slot(:'slot', true)
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_replication_slots WHERE slot_name = :'slot');
COMMIT;
SELECT 'DBEV_RESULT:walcap:' || CASE WHEN :cap_now = -1 THEN 'applied' ELSE 'kept' END;
\echo 'DBEV_RESULT:link:ok'
"#
    )
}

/// One transaction: the slot is dropped only if the link role carries this link's marker (read
/// in the same session) and the slot is a physical one; the link's walsenders are ended first.
/// Prints `slot:gone`, `slot:busy`, `slot:unowned`, or `link_remove:foreign` for a role of the
/// name that is not the daemon's.
pub(super) fn drop_slot_input() -> String {
    let open = txn_open();
    format!(
        r#"{STAGE_VARIABLES}{LINK_VARIABLES}{open}{TARGET_GUARD}SELECT pg_catalog.pg_is_in_recovery() AS standby \gset
\if :standby
ROLLBACK;
\echo 'DBEV_RESULT:link_remove:standby'
\quit
\endif
SELECT COALESCE((SELECT r.oid::pg_catalog.text FROM pg_catalog.pg_roles r WHERE r.rolname = :'link'), '') AS cur_oid, COALESCE((SELECT pg_catalog.shobj_description(r.oid, 'pg_authid') FROM pg_catalog.pg_roles r WHERE r.rolname = :'link'), '') AS cur_marker \gset
SELECT (:'cur_oid' <> '' AND :'cur_marker' <> :'link_marker') AS foreign_role, (:'cur_oid' <> '') AS role_exists, EXISTS (SELECT 1 FROM pg_catalog.pg_replication_slots WHERE slot_name = :'slot') AS slot_exists, COALESCE((SELECT slot_type = 'physical' AND NOT temporary FROM pg_catalog.pg_replication_slots WHERE slot_name = :'slot'), false) AS slot_physical \gset
\if :foreign_role
ROLLBACK;
\echo 'DBEV_RESULT:link_remove:foreign'
\quit
\endif
SELECT (:'slot_exists'::pg_catalog.bool AND NOT (:'role_exists'::pg_catalog.bool AND :'slot_physical'::pg_catalog.bool)) AS unowned \gset
\if :unowned
ROLLBACK;
\echo 'DBEV_RESULT:slot:unowned'
\quit
\endif
SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE usename = :'link' AND backend_type = 'walsender';
SELECT pg_catalog.pg_drop_replication_slot(slot_name) FROM pg_catalog.pg_replication_slots WHERE slot_name = :'slot' AND NOT active;
SELECT 'DBEV_RESULT:slot:' || CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_replication_slots WHERE slot_name = :'slot') THEN 'busy' ELSE 'gone' END;
COMMIT;
"#
    )
}

/// Checks the cluster before handing back an override on the serving primary.
pub(super) fn restore_cap_input() -> String {
    format!(
        r#"{STAGE_VARIABLES}BEGIN READ ONLY;
{TARGET_GUARD}COMMIT;
SELECT pg_catalog.pg_is_in_recovery() AS standby \gset
\if :standby
\echo 'DBEV_RESULT:walcap:standby'
\quit
\endif
{RESTORE_CAP}"#
    )
}

/// Used on the primary and on a promoted copy of its configuration. Inspect the file itself:
/// its contents can already differ from what the running server has reloaded.
pub(super) const RESTORE_CAP: &str = r#"SELECT COALESCE((SELECT setting FROM pg_catalog.pg_file_settings
                 WHERE name = 'dbev.walcap' AND sourcefile = pg_catalog.current_setting('data_directory') || '/postgresql.auto.conf'
                 ORDER BY seqno DESC LIMIT 1), '') AS note \gset
SELECT (:'note' <> '') AS noted \gset
\if :noted
SELECT pg_catalog.regexp_match(:'note', '^v2:prior=-1:file=(auto|other):installed=([0-9]+)$') AS parts \gset
\if :{?parts}
SELECT (:'parts'::pg_catalog.text[])[1] AS prior_file, (:'parts'::pg_catalog.text[])[2] AS installed \gset
SELECT COALESCE((SELECT setting FROM pg_catalog.pg_file_settings
                 WHERE name = 'max_slot_wal_keep_size'
                   AND sourcefile = pg_catalog.current_setting('data_directory') || '/postgresql.auto.conf'
                 ORDER BY seqno DESC LIMIT 1) = :'installed' || 'MB', false) AS ours \gset
\if :ours
SELECT CASE WHEN :'prior_file' = 'auto' THEN 'ALTER SYSTEM SET max_slot_wal_keep_size = ''-1'''
            ELSE 'ALTER SYSTEM RESET max_slot_wal_keep_size' END \gexec
SELECT pg_catalog.pg_reload_conf();
SELECT pg_catalog.pg_sleep(1);
SELECT CASE WHEN :'prior_file' = 'auto' THEN setting = '-1'
            ELSE sourcefile IS DISTINCT FROM pg_catalog.current_setting('data_directory') || '/postgresql.auto.conf' END AS restored
FROM pg_catalog.pg_settings WHERE name = 'max_slot_wal_keep_size' \gset
\if :restored
\else
\echo 'DBEV_RESULT:walcap:pending'
\quit
\endif
\endif
\else
SELECT :'note' LIKE 'v1:prior=-1:%' AS legacy \gset
\if :legacy
-- The old marker did not record the source of the override. Retain the current file setting.
\else
\echo 'DBEV_RESULT:walcap:pending'
\quit
\endif
\endif
ALTER SYSTEM RESET dbev.walcap;
SELECT pg_catalog.pg_reload_conf();
SELECT pg_catalog.pg_sleep(1);
SELECT COALESCE(pg_catalog.current_setting('dbev.walcap', true), '') = '' AS cleared \gset
\if :cleared
\echo 'DBEV_RESULT:walcap:restored'
\else
\echo 'DBEV_RESULT:walcap:pending'
\quit
\endif
\else
\echo 'DBEV_RESULT:walcap:none'
\endif
"#;
