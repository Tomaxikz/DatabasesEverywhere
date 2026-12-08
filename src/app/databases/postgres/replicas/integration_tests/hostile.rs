//! Real-cluster cases where the database's own contents or settings push against the
//! maintenance work: passwords that SASLprep changes, an installed event trigger whose code the
//! tenant controls, and database defaults that make cleanup fail.

use super::*;

/// Non-breaking space, a composed letter, a decomposed one, a fullwidth capital and a soft
/// hyphen (mapped to nothing): every one of them is changed by PostgreSQL's SASLprep.
const TENANT_PASSWORD: &str = "tenant\u{a0}p\u{e4}ssword e\u{301} \u{ff21}\u{ad}end";
const PROXY_PASSWORD: &str = "pr\u{f6}xy\u{a0}passw\u{f6}rd \u{ff21}\u{ff22}\u{ad}1";
const ROTATED_PASSWORD: &str = "r\u{f6}tated\u{ad}pass\u{a0}w\u{f6}rd e\u{301}2";
/// Prohibited output (private use): PostgreSQL falls back to the raw bytes.
const UNPREPARABLE_PASSWORD: &str = "unprepared \u{e000} password 3";

fn docker() -> DockerRuntime {
    DockerRuntime::new(&DaemonConfig::default(), false)
        .expect("connect to the local Docker daemon")
        .with_node_id("dbev-replica-integration-tests")
}

async fn fixture_for(member: &Member, docker: &DockerRuntime, config: &PathConfig) -> Fixture {
    let fixture = recreation::fixture(docker.clone(), config.clone(), None).await;
    fixture
        .state
        .manager
        .upsert(member.metadata.clone())
        .await
        .expect("register the instance");
    fixture
}

async fn create_proxy(fixture: &Fixture, password: &str) {
    let body = json!({
        "proxy_id": PROXY, "server_id": SERVER, "protocol": "postgres",
        "username": LOGIN, "password": password,
    });
    let (status, _) = call(fixture, Method::POST, "/api/proxies", Some(body)).await;
    assert_eq!(status, StatusCode::CREATED);
}

async fn attach(fixture: &Fixture, member: &Member) -> (StatusCode, Value) {
    call(
        fixture,
        Method::POST,
        &member_path(""),
        Some(json!({"instance_id": member.instance_id, "role": "primary", "wipe": false})),
    )
    .await
}

async fn detach(fixture: &Fixture, member: &Member) -> (StatusCode, Value) {
    call(
        fixture,
        Method::DELETE,
        &member_path(&format!("/{}", member.instance_id)),
        None,
    )
    .await
}

async fn rotate(fixture: &Fixture, password: &str) -> (StatusCode, Value) {
    call(
        fixture,
        Method::PATCH,
        &format!("/api/proxies/{PROXY}/password"),
        Some(json!({"password": password})),
    )
    .await
}

fn works(port: u16, user: &str, password: &str, database: Option<&str>) -> bool {
    psql(port, user, password, database, "SELECT 1")
        .status
        .success()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn passwords_that_saslprep_changes_survive_attach_rotate_and_detach() {
    let docker = docker();
    let root = tempfile::tempdir().expect("test root");
    let config = path_config(root.path());
    let member = start_member(
        &docker,
        &config,
        "rp_unicode_db",
        "rp_unicode_user",
        TENANT_PASSWORD,
        "unicode-admin-password",
    )
    .await;
    let fixture = fixture_for(&member, &docker, &config).await;
    let port = gateway(&fixture).await;
    // The tenant credential, as stored, logs in: that is what enrollment checks first.
    assert!(works(
        port,
        member.username,
        TENANT_PASSWORD,
        Some(member.database)
    ));

    create_proxy(&fixture, PROXY_PASSWORD).await;
    let (status, body) = attach(&fixture, &member).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(works(port, LOGIN, PROXY_PASSWORD, None), "the proxy login");
    ok(&psql(
        port,
        LOGIN,
        PROXY_PASSWORD,
        None,
        "CREATE TABLE unicode_note (note text); INSERT INTO unicode_note VALUES ('kept')",
    ));

    // Rotation to another password SASLprep changes, then to one it cannot prepare.
    for rotated in [ROTATED_PASSWORD, UNPREPARABLE_PASSWORD] {
        let (status, body) = rotate(&fixture, rotated).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            works(port, LOGIN, rotated, None),
            "the rotated password works"
        );
        assert!(
            !works(port, LOGIN, PROXY_PASSWORD, None),
            "the old one is dead"
        );
    }

    // The application drifts the tenant's password; detach hands the original back, with the
    // verifier PostgreSQL itself would have built for it.
    ok(&psql(
        port,
        LOGIN,
        UNPREPARABLE_PASSWORD,
        None,
        "ALTER ROLE rp_unicode_user PASSWORD 'drifted tenant password'",
    ));
    let (status, body) = detach(&fixture, &member).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        ok(&psql(
            port,
            member.username,
            TENANT_PASSWORD,
            Some(member.database),
            "SELECT note FROM unicode_note"
        )),
        "kept"
    );
    assert!(!works(
        port,
        member.username,
        "drifted tenant password",
        Some(member.database)
    ));
    // The stored verifier is a SCRAM verifier, never the password.
    let stored = admin_sql(
        &member,
        "unicode-admin-password",
        "postgres",
        "SELECT left(rolpassword, 14) FROM pg_authid WHERE rolname = 'rp_unicode_user'",
    );
    assert_eq!(stored, "SCRAM-SHA-256$");
    assert_eq!(
        admin_sql(
            &member,
            "unicode-admin-password",
            "postgres",
            &format!("SELECT count(*) FROM pg_roles WHERE rolname = '{LOGIN}'")
        ),
        "0"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn an_event_trigger_with_tenant_code_is_never_run_as_the_maintenance_login() {
    const ADMIN: &str = "evt-admin-password";
    let docker = docker();
    let root = tempfile::tempdir().expect("test root");
    let config = path_config(root.path());
    let member = start_member(
        &docker,
        &config,
        "rp_evt_db",
        "rp_evt_user",
        "evt-tenant-password",
        ADMIN,
    )
    .await;
    let fixture = fixture_for(&member, &docker, &config).await;
    let port = gateway(&fixture).await;

    // The tenant writes the function (any role may); a superuser installs the triggers, as a
    // restored database could carry them. When a superuser runs the code it grants itself a
    // new superuser.
    ok(&psql(
        port,
        member.username,
        member.tenant_password,
        Some(member.database),
        "CREATE TABLE public.evt_log (who text, tag text);\n\
         GRANT ALL ON public.evt_log TO PUBLIC;\n\
         CREATE FUNCTION public.tenant_code() RETURNS event_trigger LANGUAGE plpgsql AS $body$\n\
         BEGIN\n\
           INSERT INTO public.evt_log VALUES (current_user, COALESCE(tg_tag, ''));\n\
           IF (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = current_user)\n\
              AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'evil_admin') THEN\n\
             EXECUTE 'CREATE ROLE evil_admin SUPERUSER';\n\
           END IF;\n\
         END $body$;",
    ));
    admin_sql_quiet(
        &member,
        ADMIN,
        member.database,
        "CREATE EVENT TRIGGER tenant_ddl ON ddl_command_start EXECUTE FUNCTION public.tenant_code();\n\
         CREATE EVENT TRIGGER tenant_login ON login EXECUTE FUNCTION public.tenant_code();\n\
         ALTER EVENT TRIGGER tenant_login ENABLE ALWAYS;\n\
         ALTER EVENT TRIGGER tenant_ddl ENABLE ALWAYS",
    );
    // Control: an ordinary maintenance session does run it, and the escalation succeeds.
    admin_sql(&member, ADMIN, member.database, "SELECT 1");
    let evil = |expected: &str, context: &str| {
        assert_eq!(
            admin_sql_quiet(
                &member,
                ADMIN,
                "postgres",
                "SELECT count(*) FROM pg_roles WHERE rolname = 'evil_admin'"
            ),
            expected,
            "{context}"
        );
    };
    evil(
        "1",
        "the trigger is live: without the startup option it escalates",
    );
    admin_sql_quiet(&member, ADMIN, "postgres", "DROP ROLE evil_admin");
    admin_sql_quiet(&member, ADMIN, member.database, "TRUNCATE public.evt_log");
    // And the tenant's own sessions fire it as the tenant.
    ok(&psql(
        port,
        member.username,
        member.tenant_password,
        Some(member.database),
        "CREATE TABLE trigger_control (id int)",
    ));
    assert!(
        admin_sql_quiet(
            &member,
            ADMIN,
            member.database,
            "SELECT count(*) FROM public.evt_log WHERE who = 'rp_evt_user'"
        )
        .parse::<u32>()
        .expect("a count")
            > 0
    );

    // The whole lifecycle, every maintenance session of it, with the triggers in place.
    create_proxy(&fixture, PASSWORD).await;
    let (status, body) = attach(&fixture, &member).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = rotate(&fixture, ROTATED).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = detach(&fixture, &member).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = attach(&fixture, &member).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call(
        &fixture,
        Method::DELETE,
        &format!("/api/proxies/{PROXY}?confirm=true"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    evil("0", "no maintenance session ran tenant code as a superuser");
    assert_eq!(
        admin_sql_quiet(
            &member,
            ADMIN,
            member.database,
            "SELECT count(*) FROM public.evt_log WHERE who = 'dbe_admin'"
        ),
        "0",
        "the maintenance login never fired an event trigger"
    );
    assert!(works(
        port,
        member.username,
        member.tenant_password,
        Some(member.database)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn database_defaults_that_break_cleanup_neither_fail_it_nor_strand_the_login() {
    const ADMIN: &str = "readonly-admin-password";
    let docker = docker();
    let root = tempfile::tempdir().expect("test root");
    let config = path_config(root.path());
    let member = start_member(
        &docker,
        &config,
        "rp_ro_db",
        "rp_ro_user",
        "readonly-tenant-password",
        ADMIN,
    )
    .await;
    let fixture = fixture_for(&member, &docker, &config).await;
    let port = gateway(&fixture).await;
    ok(&psql(
        port,
        member.username,
        member.tenant_password,
        Some(member.database),
        "CREATE TABLE ro_note (id int)",
    ));
    // Every transaction in the database is read-only by default.
    admin_sql(
        &member,
        ADMIN,
        "postgres",
        "ALTER DATABASE rp_ro_db SET default_transaction_read_only = on",
    );
    create_proxy(&fixture, PASSWORD).await;
    let (status, body) = attach(&fixture, &member).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        ok(&psql(
            port,
            LOGIN,
            PASSWORD,
            None,
            "SHOW default_transaction_read_only"
        )),
        "on",
        "the tenant's own sessions keep their default"
    );
    let (status, body) = rotate(&fixture, ROTATED).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The database stops accepting connections: cleanup cannot run. Detach says so while the
    // proxy login still works, instead of closing it first.
    admin_sql(
        &member,
        ADMIN,
        "postgres",
        "ALTER DATABASE rp_ro_db ALLOW_CONNECTIONS false",
    );
    let (status, body) = detach(&fixture, &member).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "local_cleanup_unavailable");
    assert_eq!(
        admin_sql(
            &member,
            ADMIN,
            "postgres",
            &format!("SELECT rolcanlogin FROM pg_roles WHERE rolname = '{LOGIN}'")
        ),
        "t",
        "the login was not closed before cleanup was known to be possible"
    );

    // Once it can be cleaned up, the same request finishes, read-only default and all.
    admin_sql(
        &member,
        ADMIN,
        "postgres",
        "ALTER DATABASE rp_ro_db ALLOW_CONNECTIONS true",
    );
    let (status, body) = detach(&fixture, &member).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        admin_sql(
            &member,
            ADMIN,
            "postgres",
            &format!("SELECT count(*) FROM pg_roles WHERE rolname = '{LOGIN}'")
        ),
        "0"
    );
    assert_eq!(
        ok(&psql(
            port,
            member.username,
            member.tenant_password,
            Some(member.database),
            "SHOW default_transaction_read_only"
        )),
        "on",
        "the database's own default was not changed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn an_adopted_role_is_made_exactly_the_restricted_login_and_a_wrong_target_is_refused() {
    use crate::subsystems::replicas::engine::{MemberTarget, ReplicaEngine};
    const ADMIN: &str = "adopt-admin-password";
    let docker = docker();
    let root = tempfile::tempdir().expect("test root");
    let config = path_config(root.path());
    let member = start_member(
        &docker,
        &config,
        "rp_adopt_db",
        "rp_adopt_user",
        "adopt-tenant-password",
        ADMIN,
    )
    .await;
    let engine = DockerPrimaryEngine::new(docker.clone());
    let target = MemberTarget::from_metadata(&member.metadata).expect("target");
    let identity = engine.inspect(&target).await.expect("identity");
    let marker = crate::databases::postgres::replicas::sql::ownership_marker(PROXY);
    let password = SecretString::from(PASSWORD.to_string());

    // A role carrying the marker that someone made too powerful: it may create databases,
    // belongs to a predefined role and owns an object.
    admin_sql(
        &member,
        ADMIN,
        "postgres",
        &format!(
            "CREATE ROLE {LOGIN} LOGIN CREATEDB PASSWORD 'x'; \
             COMMENT ON ROLE {LOGIN} IS '{marker}'; \
             GRANT pg_read_all_data TO {LOGIN}; \
             ALTER ROLE {LOGIN} SET search_path = public"
        ),
    );
    admin_sql(
        &member,
        ADMIN,
        member.database,
        &format!(
            "CREATE TABLE owned_by_the_login (id int); ALTER TABLE owned_by_the_login OWNER TO {LOGIN}"
        ),
    );
    // Verification before the repair finds every difference.
    let before = engine
        .verify_login(&target, &identity, LOGIN, &marker, 0)
        .await
        .expect_err("not the restricted identity");
    let message = before.to_string();
    for problem in ["attributes", "memberships", "objects", "settings"] {
        assert!(message.contains(problem), "{problem} in {message}");
    }

    let oid = engine
        .install_login(&target, &identity, LOGIN, &marker, &password)
        .await
        .expect("installing repairs the adopted role");
    engine
        .verify_login(&target, &identity, LOGIN, &marker, oid)
        .await
        .expect("it is exactly the restricted login now");
    assert_eq!(
        admin_sql(
            &member,
            ADMIN,
            member.database,
            "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE relname = 'owned_by_the_login'"
        ),
        member.username,
        "what it owned went to the tenant role"
    );
    // A role of another identity than the one recorded is not accepted.
    assert!(
        engine
            .verify_login(&target, &identity, LOGIN, &marker, oid + 1)
            .await
            .is_err()
    );

    // The changing statements refuse a database that is not the recorded one, in-session.
    let mut other = identity.clone();
    other.database_oid += 1;
    for result in [
        engine
            .install_login(&target, &other, LOGIN, &marker, &password)
            .await
            .map(|_| ()),
        engine
            .set_password(&target, &other, LOGIN, &marker, oid, &password)
            .await,
        engine
            .remove_login(&target, &other, LOGIN, &marker, Some(oid))
            .await,
        engine.restore_original(&target, &other).await,
    ] {
        assert!(matches!(
            result,
            Err(crate::subsystems::replicas::engine::EngineError::Mismatch(
                _
            ))
        ));
    }
    assert_eq!(
        admin_sql(
            &member,
            ADMIN,
            "postgres",
            &format!("SELECT count(*) FROM pg_roles WHERE rolname = '{LOGIN}'")
        ),
        "1",
        "the refused removal changed nothing"
    );
    engine
        .remove_login(&target, &identity, LOGIN, &marker, Some(oid))
        .await
        .expect("remove");
}

/// Holds a catalog lock (and optionally changes catalogs) in a separate session for a while.
fn hold_session(member: &Member, admin_password: &str, sql: &str) -> std::process::Child {
    Command::new("docker")
        .args([
            "exec",
            "-e",
            &format!("PGPASSWORD={admin_password}"),
            "-e",
            "PGOPTIONS=-c event_triggers=off",
            &member.container,
            "psql",
            "-X",
            "-At",
            "-h",
            "/var/run/postgresql",
            "-U",
            "dbe_admin",
            "-d",
            "postgres",
            "-c",
            sql,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start the holding session")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn privileged_sql_held_past_the_exec_deadline_is_ended_and_never_lands_late() {
    use super::super::Deadlines;
    use crate::subsystems::replicas::engine::{EngineError, MemberTarget, ReplicaEngine};
    const ADMIN: &str = "deadline-admin-password";
    let docker = docker();
    let root = tempfile::tempdir().expect("test root");
    let config = path_config(root.path());
    let member = start_member(
        &docker,
        &config,
        "rp_deadline_db",
        "rp_deadline_user",
        "deadline-tenant-password",
        ADMIN,
    )
    .await;
    let target = MemberTarget::from_metadata(&member.metadata).expect("target");
    // The exec deadline is SHORTER than the server-side ones here, so the supervisor gives up
    // while the backend is still waiting: the case the settle step exists for.
    let engine = DockerPrimaryEngine::with_deadlines(
        docker.clone(),
        Deadlines {
            exec: Duration::from_secs(3),
            stage_start: Duration::from_secs(8),
            statement: Duration::from_secs(25),
            lock: Duration::from_secs(25),
            transaction: Duration::from_secs(25),
            idle_in_transaction: Duration::from_secs(25),
        },
    );
    let identity = engine.inspect(&target).await.expect("identity");
    let marker = crate::databases::postgres::replicas::sql::ownership_marker(PROXY);
    // Someone holds the catalog lock every maintenance stage needs for about eight seconds.
    let mut holder = hold_session(
        &member,
        ADMIN,
        "BEGIN; LOCK TABLE pg_catalog.pg_authid IN ROW EXCLUSIVE MODE; SELECT pg_sleep(8); COMMIT",
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let outcome = engine
        .install_login(
            &target,
            &identity,
            LOGIN,
            &marker,
            &SecretString::from(PASSWORD.to_string()),
        )
        .await;
    assert!(
        matches!(outcome, Err(EngineError::Unavailable(_))),
        "the install is reported as not done, and only after its backend was ended: {outcome:?}"
    );
    let left = admin_sql_quiet(
        &member,
        ADMIN,
        "postgres",
        "SELECT count(*) FROM pg_stat_activity WHERE application_name LIKE 'dbev-replica-maint:%'",
    );
    assert_eq!(
        left, "0",
        "no maintenance backend outlived the supervisor's decision"
    );
    // Release the lock. A late install would acquire it now and create the role.
    holder.wait().expect("the holder finishes");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        admin_sql_quiet(
            &member,
            ADMIN,
            "postgres",
            &format!("SELECT count(*) FROM pg_roles WHERE rolname = '{LOGIN}'")
        ),
        "0",
        "nothing landed after the execution was declared failed"
    );
    // The same install, with the lock free, works.
    engine
        .install_login(
            &target,
            &identity,
            LOGIN,
            &marker,
            &SecretString::from(PASSWORD.to_string()),
        )
        .await
        .expect("install without interference");
    // And a sweep finds nothing to end.
    engine.settle_orphans(&target).await.expect("settle");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a local Docker daemon and the postgres:18.4 image"]
async fn recovery_waits_for_a_maintenance_shell_even_without_a_database_backend()
-> anyhow::Result<()> {
    use super::super::{Deadlines, scripts::Session};
    use crate::subsystems::replicas::engine::{EngineError, MemberTarget, ReplicaEngine};
    use std::io::{BufRead, BufReader};

    let docker = docker();
    let root = tempfile::tempdir()?;
    let config = path_config(root.path());
    let member = start_member(
        &docker,
        &config,
        "shell_db",
        "shell_user",
        "shell-tenant-password",
        "shell-admin-password",
    )
    .await;
    let target = MemberTarget::from_metadata(&member.metadata)?;
    let deadlines = Deadlines {
        exec: Duration::from_secs(2),
        ..Deadlines::default()
    };
    let engine = DockerPrimaryEngine::with_deadlines(docker, deadlines);
    let tag = Session::new(deadlines).tag;
    // The HBA writer has no PostgreSQL backend while it replaces the rules. Hold a
    // shell tagged the same way at that boundary, without changing any database files.
    let script = format!("# {tag}\nprintf 'ready\\n'; read -r line");
    let mut shell = Command::new("docker")
        .args(["exec", "-i", &member.container, "sh", "-c", &script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut ready = String::new();
    BufReader::new(shell.stdout.take().expect("shell stdout")).read_line(&mut ready)?;
    assert_eq!(ready.trim_end(), "ready");
    let result = engine.settle_orphans(&target).await;
    drop(shell.stdin.take());
    shell.wait()?;
    assert!(
        matches!(result, Err(EngineError::Unsettled(_))),
        "{result:?}"
    );
    engine.settle_orphans(&target).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn a_role_replaced_after_the_stage_began_is_never_touched() {
    use crate::subsystems::replicas::engine::{MemberTarget, ReplicaEngine};
    const ADMIN: &str = "replaced-admin-password";
    let docker = docker();
    let root = tempfile::tempdir().expect("test root");
    let config = path_config(root.path());
    let member = start_member(
        &docker,
        &config,
        "rp_replaced_db",
        "rp_replaced_user",
        "replaced-tenant-password",
        ADMIN,
    )
    .await;
    let target = MemberTarget::from_metadata(&member.metadata).expect("target");
    let engine = DockerPrimaryEngine::new(docker.clone());
    let identity = engine.inspect(&target).await.expect("identity");
    let marker = crate::databases::postgres::replicas::sql::ownership_marker(PROXY);
    let password = SecretString::from(PASSWORD.to_string());
    let oid = engine
        .install_login(&target, &identity, LOGIN, &marker, &password)
        .await
        .expect("install");
    // While a removal is under way, the catalog changes underneath it: the managed role is
    // dropped and another role takes its name, in one transaction that commits after the
    // removal's first stage has already looked.
    let mut changer = hold_session(
        &member,
        ADMIN,
        &format!(
            "BEGIN; DROP ROLE {LOGIN}; CREATE ROLE {LOGIN} LOGIN PASSWORD 'a role somebody else made'; \
             SELECT pg_sleep(3); COMMIT"
        ),
    );
    tokio::time::sleep(Duration::from_millis(1000)).await;
    engine
        .remove_login(&target, &identity, LOGIN, &marker, Some(oid))
        .await
        .expect("the removal ends without touching a role it did not install");
    changer.wait().expect("the changer finishes");
    assert_eq!(
        admin_sql_quiet(
            &member,
            ADMIN,
            "postgres",
            &format!(
                "SELECT rolcanlogin::text || ':' || (oid <> {oid})::text FROM pg_roles WHERE rolname = '{LOGIN}'"
            )
        ),
        "true:true",
        "the replacement role still exists, can still log in, and is not the one that was installed"
    );
    // Rotation is bound the same way: it refuses the replacement role rather than writing to it.
    let before = admin_sql_quiet(
        &member,
        ADMIN,
        "postgres",
        &format!("SELECT rolpassword FROM pg_authid WHERE rolname = '{LOGIN}'"),
    );
    let outcome = engine
        .set_password(&target, &identity, LOGIN, &marker, oid, &password)
        .await;
    assert!(outcome.is_err());
    assert_eq!(
        admin_sql_quiet(
            &member,
            ADMIN,
            "postgres",
            &format!("SELECT rolpassword FROM pg_authid WHERE rolname = '{LOGIN}'")
        ),
        before
    );
}

/// PostgreSQL's own client prepares the password it logs in with. A verifier built here must be
/// accepted for every spelling, so any difference in preparation shows up as a failed login.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn the_verifier_matches_postgresql_saslprep_on_a_table_of_cases() {
    const ADMIN: &str = "saslprep-admin-password";
    let docker = docker();
    let root = tempfile::tempdir().expect("test root");
    let config = path_config(root.path());
    let member = start_member(
        &docker,
        &config,
        "rp_prep_db",
        "rp_prep_user",
        "prep-tenant-password",
        ADMIN,
    )
    .await;
    let cases: &[(&str, &str)] = &[
        ("ascii", "plain ascii password 1"),
        ("ascii control", "tab\there-password"),
        ("non-breaking space", "a\u{a0}b-password"),
        ("soft hyphen", "so\u{ad}ft-password"),
        ("only soft hyphens", "\u{ad}\u{ad}"),
        (
            "U+1D2C, unassigned in 3.2, normalises to A",
            "x\u{1d2c}y-password-1",
        ),
        ("U+0221 unassigned", "pass\u{221}word-1"),
        ("private use", "pass\u{e000}word-1"),
        ("U+200E prohibited", "pass\u{200e}word-1"),
        ("composed", "caf\u{e9}-password"),
        ("decomposed", "cafe\u{301}-password"),
        ("fullwidth", "\u{ff21}\u{ff22}pass-word"),
        ("ligature", "\u{fb01}le-password"),
        ("circled digit", "\u{2460}-password"),
        ("roman numeral", "\u{2163}-password"),
        ("hebrew only", "\u{5d0}\u{5d1}\u{5d2}"),
        ("hebrew with latin", "\u{5d0}abc-password\u{5d0}"),
        ("hebrew not at the ends", "abc\u{5d0}"),
        ("arabic then digits", "\u{627}\u{628}1\u{627}"),
        ("mixed marks", "e\u{301}\u{a0}\u{ad}\u{ff21}-pw"),
    ];
    let login = |user: &str, password: &str| {
        Command::new("docker")
            .args(["exec", "-e"])
            .arg(format!("PGPASSWORD={password}"))
            .args([
                &member.container,
                "psql",
                "-X",
                "-At",
                "-h",
                "/var/run/postgresql",
                "-U",
                user,
                "-d",
                "postgres",
                "-c",
                "SELECT 1",
            ])
            .output()
            .expect("docker exec psql")
            .status
            .success()
    };
    for (index, (name, password)) in cases.iter().enumerate() {
        let role = format!("sp_{index}");
        let verifier = super::super::scram::verifier(password).expect("verifier");
        admin_sql_quiet(
            &member,
            ADMIN,
            "postgres",
            &format!("CREATE ROLE {role} LOGIN PASSWORD '{verifier}'"),
        );
        assert!(
            login(&role, password),
            "{name}: PostgreSQL's own client could not log in with a verifier built here"
        );
        assert!(
            !login(&role, &format!("{password}x")),
            "{name}: a different password must not log in"
        );
    }
}
