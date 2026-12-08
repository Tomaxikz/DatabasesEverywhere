//! psql input for the proxy login. Every value reaches the SQL through `\getenv` and a
//! psql variable, never through string formatting, and each input reports its verdict as
//! `DBEV_RESULT:` lines that `verdict` reads back.
//!
//! Every changing stage is ONE transaction in ONE session. It first takes the cluster-wide
//! maintenance serialization (a reserved advisory lock, then `SHARE ROW EXCLUSIVE` on the shared
//! catalogs `pg_authid` and `pg_database`, which conflicts with every `CREATE`, `ALTER` and
//! `DROP` of a role or database), then re-reads inside that transaction the cluster's system
//! identifier, the application database's OID, that the owner role's OID is still that
//! database's `datdba`, and (where a managed role exists) the managed role's OID and marker;
//! only then does it change anything, and it addresses roles by the OID it verified, naming
//! them from that OID in the same transaction. A stage that finds anything different rolls
//! back, prints `target:mismatch` and ends its session; the outer script stops at once.

pub(super) const RESULT_PREFIX: &str = "DBEV_RESULT:";

/// The reserved advisory-lock key of replica maintenance ("dbevrep1"). Advisory locks are
/// scoped to one database; the catalog locks below are what excludes the other databases.
const MAINTENANCE_LOCK: i64 = 0x6462_6576_7265_7031;

pub(super) const IDENTITY_VARIABLES: &str = "\\getenv login DBE_LOGIN\n\\getenv owner DBE_OWNER\n\\getenv db DBE_DATABASE\n\\getenv marker DBE_MARKER\n";

/// The same, plus the OID of the managed role the stage is bound to (empty when unknown).
pub(super) const STAGE_VARIABLES: &str = "\\getenv login DBE_LOGIN\n\\getenv owner DBE_OWNER\n\\getenv db DBE_DATABASE\n\\getenv marker DBE_MARKER\n\\getenv role_oid DBE_ROLE_OID\n";

/// Sets `foreign_role` and `role_missing` for the login: a role is the proxy's own only if
/// it carries the proxy's marker. Every catalog reference is schema-qualified.
const CLASSIFY: &str = "SELECT NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = :'login') AS role_missing,\n       EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = :'login'\n               AND COALESCE(pg_catalog.shobj_description(r.oid, 'pg_authid'), '') <> :'marker') AS foreign_role \\gset\n";

/// Opens the changing transaction: read-write whatever the database defaults say, nothing
/// logged, and the cluster-wide maintenance serialization taken before anything is read.
pub(super) fn txn_open() -> String {
    format!(
        "BEGIN READ WRITE;\nSET LOCAL log_statement = 'none';\nSET LOCAL log_min_duration_statement = -1;\nSET LOCAL log_min_error_statement = 'panic';\nSELECT pg_catalog.pg_advisory_xact_lock({MAINTENANCE_LOCK});\nLOCK TABLE pg_catalog.pg_authid IN SHARE ROW EXCLUSIVE MODE;\nLOCK TABLE pg_catalog.pg_database IN SHARE ROW EXCLUSIVE MODE;\n"
    )
}

/// Inside the transaction and after its locks: the cluster, the application database and its
/// owner are the recorded ones, and the role is still that database's `datdba`.
pub(super) const TARGET_GUARD: &str = "\\getenv expected_sysid DBE_EXPECT_SYSID\n\\getenv expected_db_oid DBE_EXPECT_DB_OID\n\\getenv expected_owner_oid DBE_EXPECT_OWNER_OID\nSELECT COALESCE((SELECT system_identifier::pg_catalog.text FROM pg_catalog.pg_control_system()) = :'expected_sysid' AND EXISTS (SELECT 1 FROM pg_catalog.pg_database d WHERE d.oid = :'expected_db_oid'::pg_catalog.oid AND d.datname = :'db' AND d.datdba = :'expected_owner_oid'::pg_catalog.oid) AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.oid = :'expected_owner_oid'::pg_catalog.oid AND r.rolname = :'owner'), false) AS target_ok \\gset\n\\if :target_ok\n\\else\nROLLBACK;\n\\echo DBEV_RESULT:target:mismatch\n\\quit\n\\endif\n";

/// Binds the stage to the managed role by the OID in `role_oid`, naming it from that OID in this
/// transaction. A role that is gone ends the stage with `<kind>:<gone>`, one without the marker
/// with `<kind>:foreign`; neither is touched.
fn role_by_oid(kind: &str, gone: &str) -> String {
    format!(
        "SELECT COALESCE((SELECT r.rolname FROM pg_catalog.pg_roles r WHERE r.oid = NULLIF(:'role_oid', '')::pg_catalog.oid), '') AS role_name, COALESCE((SELECT pg_catalog.shobj_description(r.oid, 'pg_authid') FROM pg_catalog.pg_roles r WHERE r.oid = NULLIF(:'role_oid', '')::pg_catalog.oid), '') AS role_marker \\gset\nSELECT (:'role_name' = '') AS role_gone, (:'role_name' <> '' AND :'role_marker' <> :'marker') AS role_foreign \\gset\n\\if :role_gone\nROLLBACK;\n\\echo DBEV_RESULT:{kind}:{gone}\n\\quit\n\\endif\n\\if :role_foreign\nROLLBACK;\n\\echo DBEV_RESULT:{kind}:foreign\n\\quit\n\\endif\n"
    )
}

pub(super) fn inspect_input() -> String {
    "\\getenv expected_db DBE_DATABASE\nSELECT 'DBEV_RESULT:inspect:' || pg_catalog.json_build_object(\n  'system_identifier', (SELECT system_identifier::pg_catalog.text FROM pg_catalog.pg_control_system()),\n  'database', d.datname,\n  'database_oid', d.oid::pg_catalog.int8,\n  'owner', r.rolname,\n  'owner_oid', r.oid::pg_catalog.int8,\n  'owner_restricted', NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls),\n  'owner_memberships', (SELECT pg_catalog.count(*) FROM pg_catalog.pg_auth_members WHERE member = r.oid),\n  'maintenance_trusted', COALESCE((SELECT pg_catalog.bool_and(m.rolsuper) FROM pg_catalog.pg_database md JOIN pg_catalog.pg_roles m ON m.oid = md.datdba WHERE md.datname = 'postgres'), false),\n  'other_databases', (SELECT COALESCE(pg_catalog.json_agg(datname ORDER BY datname), '[]'::pg_catalog.json) FROM pg_catalog.pg_database WHERE datname NOT IN ('postgres', 'template0', 'template1', d.datname)),\n  'tablespaces', (SELECT COALESCE(pg_catalog.json_agg(spcname ORDER BY spcname), '[]'::pg_catalog.json) FROM pg_catalog.pg_tablespace WHERE spcname NOT IN ('pg_default', 'pg_global'))\n)::pg_catalog.text\nFROM pg_catalog.pg_database d JOIN pg_catalog.pg_roles r ON r.oid = d.datdba WHERE d.datname = :'expected_db';\n".to_string()
}

pub(super) fn login_state_input() -> String {
    format!(
        "{IDENTITY_VARIABLES}{CLASSIFY}\\if :role_missing\n\\echo DBEV_RESULT:state:missing\n\\elif :foreign_role\n\\echo DBEV_RESULT:state:foreign\n\\else\n\\echo DBEV_RESULT:state:managed\n\\endif\n"
    )
}

/// Maintenance database, one transaction: create or adopt the marked role and make it exactly
/// the restricted login. Every grant to or from the role is revoked whoever made it, the one
/// allowed grant (the tenant role) is made again, and every stored setting is cleared before
/// the session role is set, so an adopted role cannot carry privileges the marker does not
/// vouch for. After the role exists every statement names it from its OID. The password is a
/// client-computed SCRAM verifier, so no cleartext reaches the server. Prints
/// `install:continue`, `role:<oid>` and `mode:created` or `mode:adopted`.
pub(super) fn install_input() -> String {
    let open = txn_open();
    format!(
        "{STAGE_VARIABLES}\\getenv proxy_verifier DBE_PROXY_VERIFIER\n{open}{TARGET_GUARD}SELECT COALESCE((SELECT r.oid::pg_catalog.text FROM pg_catalog.pg_roles r WHERE r.rolname = :'login'), '') AS cur_oid, COALESCE((SELECT pg_catalog.shobj_description(r.oid, 'pg_authid') FROM pg_catalog.pg_roles r WHERE r.rolname = :'login'), '') AS cur_marker \\gset\nSELECT (:'cur_oid' <> '') AS role_exists, (:'cur_oid' <> '' AND :'cur_marker' <> :'marker') AS foreign_role \\gset\n\\if :foreign_role\nROLLBACK;\n\\echo DBEV_RESULT:install:foreign\n\\quit\n\\endif\nSELECT pg_catalog.format('CREATE ROLE %I', :'login') WHERE NOT :'role_exists'::pg_catalog.bool \\gexec\nSELECT r.oid::pg_catalog.text AS role_oid FROM pg_catalog.pg_roles r WHERE r.rolname = :'login' \\gset\nSELECT pg_catalog.format('ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT CONNECTION LIMIT -1 VALID UNTIL ''infinity'' PASSWORD %L', r.rolname, :'proxy_verifier') FROM pg_catalog.pg_roles r WHERE r.oid = :'role_oid'::pg_catalog.oid \\gexec\nSELECT pg_catalog.format('COMMENT ON ROLE %I IS %L', r.rolname, :'marker') FROM pg_catalog.pg_roles r WHERE r.oid = :'role_oid'::pg_catalog.oid \\gexec\nSELECT pg_catalog.format('REVOKE %I FROM %I GRANTED BY %I', pg_catalog.pg_get_userbyid(m.roleid), pg_catalog.pg_get_userbyid(m.member), pg_catalog.pg_get_userbyid(m.grantor)) FROM pg_catalog.pg_auth_members m WHERE m.member = :'role_oid'::pg_catalog.oid OR m.roleid = :'role_oid'::pg_catalog.oid \\gexec\nSELECT pg_catalog.format('GRANT %I TO %I', o.rolname, r.rolname) FROM pg_catalog.pg_roles r, pg_catalog.pg_roles o WHERE r.oid = :'role_oid'::pg_catalog.oid AND o.oid = :'expected_owner_oid'::pg_catalog.oid \\gexec\nSELECT pg_catalog.format('ALTER ROLE %I RESET ALL', r.rolname) FROM pg_catalog.pg_roles r WHERE r.oid = :'role_oid'::pg_catalog.oid \\gexec\nSELECT pg_catalog.format('ALTER ROLE %I IN DATABASE %I RESET ALL', r.rolname, d.datname) FROM pg_catalog.pg_db_role_setting s JOIN pg_catalog.pg_database d ON d.oid = s.setdatabase JOIN pg_catalog.pg_roles r ON r.oid = s.setrole WHERE s.setrole = :'role_oid'::pg_catalog.oid \\gexec\nSELECT pg_catalog.format('ALTER ROLE %I IN DATABASE %I SET role TO %I', r.rolname, d.datname, o.rolname) FROM pg_catalog.pg_roles r, pg_catalog.pg_database d, pg_catalog.pg_roles o WHERE r.oid = :'role_oid'::pg_catalog.oid AND d.oid = :'expected_db_oid'::pg_catalog.oid AND o.oid = :'expected_owner_oid'::pg_catalog.oid \\gexec\nCOMMIT;\n\\echo DBEV_RESULT:install:continue\nSELECT 'DBEV_RESULT:role:' || :'role_oid';\n\\if :role_exists\n\\echo DBEV_RESULT:mode:adopted\n\\else\n\\echo DBEV_RESULT:mode:created\n\\endif\n"
    )
}

/// Application database, for an adopted role: whatever it owns or was granted there goes to
/// the tenant role or is revoked, by the role's OID, in one read-write transaction under the
/// same serialization.
pub(super) fn install_cleanup_input() -> String {
    let open = txn_open();
    let bind = role_by_oid("install", "gone");
    format!(
        "{STAGE_VARIABLES}{open}{TARGET_GUARD}{bind}REASSIGN OWNED BY :\"role_name\" TO :\"owner\";\nDROP OWNED BY :\"role_name\";\nCOMMIT;\n"
    )
}

/// Maintenance database, read-only: the login is the role that was installed and holds exactly
/// what the proxy needs. Prints `verify:ok:<role oid>` or `verify:failed:<problems>`. An empty
/// `DBE_ROLE_OID` accepts any role identity. Its stored settings must be exactly the one session
/// role of the application database, compared element by element.
pub(super) fn verify_input() -> String {
    format!(
        "{STAGE_VARIABLES}\\getenv expected_role_oid DBE_ROLE_OID\n\\getenv expected_sysid DBE_EXPECT_SYSID\n\\getenv expected_db_oid DBE_EXPECT_DB_OID\n\\getenv expected_owner_oid DBE_EXPECT_OWNER_OID\nSELECT COALESCE((SELECT system_identifier::pg_catalog.text FROM pg_catalog.pg_control_system()) = :'expected_sysid' AND EXISTS (SELECT 1 FROM pg_catalog.pg_database d WHERE d.oid = :'expected_db_oid'::pg_catalog.oid AND d.datname = :'db' AND d.datdba = :'expected_owner_oid'::pg_catalog.oid), false) AS target_ok \\gset\n\\if :target_ok\n\\else\n\\echo DBEV_RESULT:target:mismatch\n\\quit\n\\endif\nSELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = :'login') AS present \\gset\n\\if :present\n\\else\n\\echo DBEV_RESULT:verify:failed:missing\n\\quit\n\\endif\nSELECT 'DBEV_RESULT:verify:' || CASE WHEN p.problems = '' THEN 'ok:' || r.oid::pg_catalog.text ELSE 'failed:' || p.problems END\nFROM pg_catalog.pg_roles r\nCROSS JOIN LATERAL (SELECT pg_catalog.array_to_string(ARRAY[\n  CASE WHEN :'expected_role_oid' <> '' AND r.oid::pg_catalog.text <> :'expected_role_oid' THEN 'replaced' END,\n  CASE WHEN COALESCE(pg_catalog.shobj_description(r.oid, 'pg_authid'), '') <> :'marker' THEN 'marker' END,\n  CASE WHEN r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls OR NOT r.rolcanlogin OR NOT r.rolinherit OR r.rolconnlimit <> -1 OR (r.rolvaliduntil IS NOT NULL AND r.rolvaliduntil <> 'infinity'::pg_catalog.timestamptz) THEN 'attributes' END,\n  CASE WHEN (SELECT pg_catalog.count(*) FROM pg_catalog.pg_auth_members m WHERE m.member = r.oid) <> 1 OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member = r.oid AND m.roleid = :'expected_owner_oid'::pg_catalog.oid AND m.inherit_option AND m.set_option AND NOT m.admin_option) THEN 'memberships' END,\n  CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.roleid = r.oid) THEN 'members' END,\n  CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_shdepend d WHERE d.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass AND d.refobjid = r.oid AND d.deptype IN ('o', 'a')) THEN 'objects' END,\n  CASE WHEN (SELECT pg_catalog.count(*) FROM pg_catalog.pg_db_role_setting s WHERE s.setrole = r.oid) <> 1 OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_db_role_setting s WHERE s.setrole = r.oid AND s.setdatabase = :'expected_db_oid'::pg_catalog.oid AND s.setconfig = ARRAY['role=' || :'owner']::pg_catalog.text[]) THEN 'settings' END\n], ',') AS problems) p\nWHERE r.rolname = :'login';\n"
    )
}

/// Changes the managed role's password. The role is the one with the recorded OID, still bearing
/// the marker, found and changed in the same serialized transaction.
pub(super) fn set_password_input() -> String {
    let open = txn_open();
    let bind = role_by_oid("rotate", "missing");
    format!(
        "{STAGE_VARIABLES}\\getenv proxy_verifier DBE_PROXY_VERIFIER\n{open}{TARGET_GUARD}{bind}SELECT pg_catalog.format('ALTER ROLE %I PASSWORD %L', :'role_name', :'proxy_verifier') \\gexec\nCOMMIT;\n\\echo DBEV_RESULT:rotate:ok\n"
    )
}

/// Restores the authoritative tenant credential on the owner role, named from its OID in the
/// transaction that verified it is still the application database's owner.
pub(super) fn restore_original_input() -> String {
    let open = txn_open();
    format!(
        "{STAGE_VARIABLES}\\getenv tenant_verifier DBE_TENANT_VERIFIER\n{open}{TARGET_GUARD}SELECT pg_catalog.format('ALTER ROLE %I PASSWORD %L', :'owner', :'tenant_verifier') \\gexec\nCOMMIT;\n\\echo DBEV_RESULT:restore:ok\n"
    )
}

/// Removal, stage 1, maintenance database and read-only: finds the managed role (by the recorded
/// OID when there is one, by name and marker otherwise) and prints its OID, which every later
/// stage is bound to. Prints `remove:ok` when it is gone and `remove:foreign` for another role.
pub(super) fn remove_classify_input() -> String {
    let bind = role_by_oid("remove", "ok");
    format!(
        "{STAGE_VARIABLES}\\getenv expected_sysid DBE_EXPECT_SYSID\n\\getenv expected_db_oid DBE_EXPECT_DB_OID\n\\getenv expected_owner_oid DBE_EXPECT_OWNER_OID\nBEGIN READ ONLY;\n{TARGET_GUARD}SELECT CASE WHEN :'role_oid' <> '' THEN :'role_oid' ELSE COALESCE((SELECT r.oid::pg_catalog.text FROM pg_catalog.pg_roles r WHERE r.rolname = :'login'), '') END AS role_oid \\gset\n{bind}COMMIT;\n\\echo DBEV_RESULT:remove:continue\nSELECT 'DBEV_RESULT:role:' || :'role_oid';\n"
    )
}

/// Removal, stage 2, application database: the FULL tenant-local cleanup, `REASSIGN OWNED` and
/// `DROP OWNED` both, rolled back, so a database that cannot be cleaned (not connectable, a
/// failing statement, a lock) is found out while the login still works.
pub(super) fn remove_preflight_input() -> String {
    let open = txn_open();
    let bind = role_by_oid("remove", "ok");
    format!(
        "{STAGE_VARIABLES}{open}{TARGET_GUARD}{bind}REASSIGN OWNED BY :\"role_name\" TO :\"owner\";\nDROP OWNED BY :\"role_name\";\nROLLBACK;\n\\echo DBEV_RESULT:preflight:ok\n\\echo DBEV_RESULT:remove:continue\n"
    )
}

/// Removal, stage 3: closes the login first so nothing reconnects, and ends its sessions. Runs in
/// the maintenance database on the bound role. A role left `NOLOGIN` by an interrupted removal
/// is finished by the next removal, and re-attaching installs `LOGIN` again.
pub(super) fn remove_prepare_input() -> String {
    let open = txn_open();
    let bind = role_by_oid("remove", "ok");
    format!(
        "{STAGE_VARIABLES}{open}{TARGET_GUARD}{bind}SELECT pg_catalog.format('ALTER ROLE %I NOLOGIN', :'role_name') \\gexec\nSELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE usename = :'role_name' AND pid <> pg_catalog.pg_backend_pid();\nCOMMIT;\n\\echo DBEV_RESULT:remove:continue\n"
    )
}

/// Removal, stage 4, application database: hands everything the role owns to the tenant role.
pub(super) fn remove_reassign_input() -> String {
    let open = txn_open();
    let bind = role_by_oid("remove", "ok");
    format!(
        "{STAGE_VARIABLES}{open}{TARGET_GUARD}{bind}REASSIGN OWNED BY :\"role_name\" TO :\"owner\";\nDROP OWNED BY :\"role_name\";\nCOMMIT;\n\\echo DBEV_RESULT:remove:continue\n"
    )
}

/// Removal, stage 5, maintenance database again: the bound role has nothing left to own.
pub(super) fn remove_drop_input() -> String {
    let open = txn_open();
    let bind = role_by_oid("remove", "ok");
    format!(
        "{STAGE_VARIABLES}{open}{TARGET_GUARD}{bind}DROP ROLE :\"role_name\";\nCOMMIT;\n\\echo DBEV_RESULT:remove:ok\n"
    )
}

/// Run as the proxy login itself. The ownership probe uses a temporary table, which cannot
/// collide with any application table whatever its name.
pub(super) fn probe_login_input() -> String {
    "SELECT 'DBEV_RESULT:identity:' || session_user || ':' || current_user;\nBEGIN;\nSET TRANSACTION READ WRITE;\nCREATE TEMPORARY TABLE dbev_proxy_probe (id integer) ON COMMIT DROP;\nSELECT 'DBEV_RESULT:owner:' || pg_catalog.pg_get_userbyid(relowner) FROM pg_catalog.pg_class WHERE oid = pg_catalog.to_regclass('pg_temp.dbev_proxy_probe');\nROLLBACK;\nRESET ROLE;\nSELECT 'DBEV_RESULT:reset:' || session_user || ':' || current_user || ':' || (SELECT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)::pg_catalog.text FROM pg_catalog.pg_roles WHERE rolname = session_user);\n".to_string()
}

/// Run as the tenant login.
pub(super) fn probe_original_input() -> String {
    "SELECT 'DBEV_RESULT:original:' || session_user || ':' || current_user;\n".to_string()
}

/// The last `DBEV_RESULT:` line starting with `kind:`, without the prefix and kind.
pub(super) fn verdict<'a>(stdout: &'a str, kind: &str) -> Option<&'a str> {
    let prefix = format!("{RESULT_PREFIX}{kind}:");
    stdout
        .lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix(prefix.as_str()))
}

/// The runtime's log redactor treats the word `password` followed by a colon as the start of
/// a secret, so no verdict kind may be called that.
#[cfg(test)]
pub(super) fn kind_is_not_redacted(kind: &str) -> bool {
    !["password", "passwd", "secret", "token"].contains(&kind)
}

/// The marker stored on a proxy's login so a role the daemon did not create is never touched.
pub(crate) fn ownership_marker(proxy_id: &str) -> String {
    format!("dbev-replica-proxy:{proxy_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts_read_the_last_matching_line_only() {
        let out =
            "noise\nDBEV_RESULT:state:foreign\nDBEV_RESULT:state:managed\nDBEV_RESULT:other:x\n";
        assert_eq!(verdict(out, "state"), Some("managed"));
        assert_eq!(verdict(out, "other"), Some("x"));
        assert_eq!(verdict(out, "missing"), None);
        // A value that merely contains the prefix mid-line is not a verdict.
        assert_eq!(verdict("x DBEV_RESULT:state:managed", "state"), None);
    }

    #[test]
    fn inputs_pass_every_value_through_psql_variables() {
        for input in [
            install_input(),
            set_password_input(),
            remove_classify_input(),
            login_state_input(),
            verify_input(),
        ] {
            assert!(input.contains("\\getenv login DBE_LOGIN"));
            assert!(input.contains(":'marker'"));
            assert!(!input.contains("pg_roles WHERE") || input.contains("pg_catalog.pg_roles"));
            assert!(!input.contains("px_"), "no literal identifier is embedded");
        }
        let install = install_input();
        assert!(install.contains("\\getenv proxy_verifier DBE_PROXY_VERIFIER"));
        assert!(install.contains("PASSWORD %L"));
        assert!(
            !install.contains("proxy_password"),
            "only a verifier is ever sent"
        );
        assert!(install.contains("SET LOCAL log_min_error_statement = 'panic'"));
        assert!(install.contains("SET LOCAL log_min_duration_statement = -1"));
        assert!(install.contains("NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"));
        assert!(install.contains("SET role TO %I"));
        // An adopted role is made exact: every grant to or from it goes, whoever made it,
        // and its stored settings are cleared before the one it needs is set.
        assert!(install.contains("REVOKE %I FROM %I GRANTED BY %I"));
        assert!(
            install
                .find("REVOKE %I")
                .lt(&install.find("GRANT %I TO %I"))
        );
        assert!(install.contains("VALID UNTIL ''infinity''"));
        assert!(install.find("RESET ALL").lt(&install.find("SET role TO")));
    }

    #[test]
    fn every_changing_stage_is_one_serialized_transaction_that_checks_before_it_changes() {
        for input in [
            install_input(),
            install_cleanup_input(),
            set_password_input(),
            restore_original_input(),
            remove_preflight_input(),
            remove_prepare_input(),
            remove_reassign_input(),
            remove_drop_input(),
        ] {
            let find = |needle: &str| input.find(needle).unwrap_or(usize::MAX);
            // One transaction, read-write, whatever the database defaults say.
            assert_eq!(input.matches("BEGIN READ WRITE;").count(), 1, "{input}");
            // Serialized against every role and database DDL of the cluster before anything is read.
            let lock = find("pg_advisory_xact_lock");
            let authid = find("LOCK TABLE pg_catalog.pg_authid IN SHARE ROW EXCLUSIVE MODE");
            let database = find("LOCK TABLE pg_catalog.pg_database IN SHARE ROW EXCLUSIVE MODE");
            let guard = find("DBEV_RESULT:target:mismatch");
            assert!(find("BEGIN READ WRITE;") < lock && lock < authid && authid < database);
            assert!(database < guard, "the guard reads inside the lock: {input}");
            // The guard checks the owner is still the database's owner and the OIDs, not names alone.
            assert!(input.contains("d.datdba = :'expected_owner_oid'"));
            assert!(input.contains("d.oid = :'expected_db_oid'"));
            for statement in [
                "ALTER ROLE",
                "DROP ROLE",
                "REASSIGN OWNED",
                "CREATE ROLE",
                "GRANT ",
                "NOLOGIN",
            ] {
                assert!(
                    find(statement) > guard || find(statement) == usize::MAX,
                    "{statement} precedes the guard in {input}"
                );
            }
            // Roles are addressed by the verified OID or by names derived from it inside the
            // transaction, never by the name the caller supplied.
            assert!(!input.contains("ALTER ROLE :\"login\""));
            assert!(!input.contains("DROP ROLE :\"login\""));
            assert!(!input.contains("REASSIGN OWNED BY :\"login\""));
            assert!(input.matches("COMMIT;").count() + input.matches("ROLLBACK;").count() >= 1);
        }
        // Read-only stages still guard before they report.
        for input in [verify_input(), remove_classify_input()] {
            assert!(input.contains("DBEV_RESULT:target:mismatch"), "{input}");
        }
        // Rotation binds to the recorded role identity before it writes the verifier.
        let rotate = set_password_input();
        assert!(rotate.find("role_foreign") < rotate.find("PASSWORD %L"));
        assert!(rotate.contains("NULLIF(:'role_oid', '')"));
    }

    #[test]
    fn removal_proves_the_full_local_cleanup_possible_before_closing_the_login() {
        let prepare = remove_prepare_input();
        assert!(prepare.contains("NOLOGIN"));
        assert!(prepare.find("NOLOGIN") < prepare.find("pg_terminate_backend"));
        // The dry run is the whole cleanup, rolled back, and never closes anything.
        let preflight = remove_preflight_input();
        assert!(preflight.contains("BEGIN READ WRITE"));
        assert!(preflight.contains("REASSIGN OWNED") && preflight.contains("DROP OWNED"));
        assert!(preflight.find("DROP OWNED") < preflight.rfind("ROLLBACK"));
        assert!(!preflight.contains("COMMIT") && !preflight.contains("NOLOGIN"));
        assert!(!preflight.contains("DROP ROLE"));
        let real = remove_reassign_input();
        assert!(real.contains("BEGIN READ WRITE"));
        assert!(real.find("REASSIGN OWNED") < real.find("DROP OWNED"));
        assert!(remove_drop_input().contains("DROP ROLE"));
        // Every stage after the first is bound to the OID the first found.
        for input in [prepare, preflight, real, remove_drop_input()] {
            assert!(input.contains("NULLIF(:'role_oid', '')"));
        }
    }

    #[test]
    fn every_catalog_reference_is_schema_qualified() {
        for input in [
            inspect_input(),
            login_state_input(),
            install_input(),
            verify_input(),
            set_password_input(),
            restore_original_input(),
            remove_classify_input(),
            remove_prepare_input(),
            remove_preflight_input(),
            install_cleanup_input(),
            probe_login_input(),
        ] {
            for table in [
                "pg_roles",
                "pg_database",
                "pg_class",
                "pg_auth_members",
                "pg_stat_activity",
                "pg_tablespace",
                "pg_shdepend",
                "pg_db_role_setting",
                "pg_control_system",
            ] {
                for (index, _) in input.match_indices(table) {
                    assert!(
                        input[..index].ends_with("pg_catalog."),
                        "{table} is unqualified in {input}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_probe_uses_a_temporary_table_that_rolls_back() {
        let probe = probe_login_input();
        // A database whose default is read-only must not make the daemon's own check fail.
        assert!(probe.find("SET TRANSACTION READ WRITE") < probe.find("CREATE TEMPORARY"));
        assert!(probe.contains("CREATE TEMPORARY TABLE"));
        assert!(probe.contains("ROLLBACK"));
    }

    #[test]
    fn no_verdict_kind_collides_with_the_runtime_log_redactor() {
        for input in [
            install_input(),
            verify_input(),
            set_password_input(),
            restore_original_input(),
            remove_classify_input(),
            remove_preflight_input(),
            remove_prepare_input(),
            remove_drop_input(),
            login_state_input(),
            probe_login_input(),
            probe_original_input(),
            inspect_input(),
        ] {
            for line in input.lines() {
                for part in line.split(RESULT_PREFIX).skip(1) {
                    let kind = part.split(':').next().unwrap_or_default();
                    assert!(kind_is_not_redacted(kind), "{kind}");
                }
            }
        }
    }

    #[test]
    fn the_marker_names_the_proxy() {
        assert_eq!(ownership_marker("abc"), "dbev-replica-proxy:abc");
    }
}
