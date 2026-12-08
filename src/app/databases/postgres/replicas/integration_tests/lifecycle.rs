//! The proxy lifecycle against two real PostgreSQL containers.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn a_proxy_serves_its_primary_and_gives_it_back_with_the_original_credentials() {
    let docker = DockerRuntime::new(&DaemonConfig::default(), false)
        .expect("connect to the local Docker daemon")
        .with_node_id("dbev-replica-integration-tests");
    let root = tempfile::tempdir().expect("test root");
    let config = path_config(root.path());
    let primary = start_member(
        &docker,
        &config,
        "rp_primary_db",
        "rp_primary_user",
        "primary-tenant-password",
        "primary-admin-password",
    )
    .await;
    let candidate = start_member(
        &docker,
        &config,
        "rp_other_db",
        "rp_other_user",
        "other-tenant-password",
        "other-admin-password",
    )
    .await;

    let fixture = recreation::fixture(docker.clone(), config, None).await;
    for member in [&primary, &candidate] {
        fixture
            .state
            .manager
            .upsert(member.metadata.clone())
            .await
            .expect("register the instance");
    }
    let port = gateway(&fixture).await;
    let members = member_path("");
    let primary_path = member_path(&format!("/{}", primary.instance_id));

    // Before the proxy exists both databases serve their own logins.
    assert_eq!(
        ok(&psql(
            port,
            primary.username,
            primary.tenant_password,
            Some(primary.database),
            "SELECT 1"
        )),
        "1"
    );
    ok(&psql(
        port,
        primary.username,
        primary.tenant_password,
        Some(primary.database),
        "CREATE TABLE before_proxy (id int primary key, note text); INSERT INTO before_proxy VALUES (1, 'written directly')",
    ));

    // Create the proxy: the login routes nowhere until a primary is attached.
    let body = json!({
        "proxy_id": PROXY, "server_id": SERVER, "protocol": "postgres",
        "username": LOGIN, "password": PASSWORD,
    });
    let (status, _) = call(&fixture, Method::POST, "/api/proxies", Some(body)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(failed(&psql(port, LOGIN, PASSWORD, None, "SELECT 1")));

    // An application table with the name an older probe used must not matter.
    ok(&psql(
        port,
        primary.username,
        primary.tenant_password,
        Some(primary.database),
        "CREATE TABLE dbev_proxy_probe (id int); INSERT INTO dbev_proxy_probe VALUES (1)",
    ));
    // Server-side statement logging at its most verbose, to check no password reaches it.
    for statement in [
        "ALTER SYSTEM SET log_min_duration_statement = 0",
        "ALTER SYSTEM SET log_statement = 'all'",
        "SELECT pg_reload_conf()",
    ] {
        admin_sql(&primary, "primary-admin-password", "postgres", statement);
    }
    // Attach the primary.
    let (status, response) = call(
        &fixture,
        Method::POST,
        &members,
        Some(json!({"instance_id": primary.instance_id, "role": "primary", "wipe": false})),
    )
    .await;
    assert_eq!((status, response), (StatusCode::OK, json!({})));

    // Read and write through the gateway with the proxy login, whichever database it names.
    assert_eq!(
        ok(&psql(
            port,
            LOGIN,
            PASSWORD,
            None,
            "SELECT note FROM before_proxy WHERE id = 1"
        )),
        "written directly"
    );
    assert_eq!(
        ok(&psql(
            port,
            LOGIN,
            PASSWORD,
            Some(LOGIN),
            "SELECT current_database()"
        )),
        primary.database
    );
    assert_eq!(
        ok(&psql(
            port,
            LOGIN,
            PASSWORD,
            Some(primary.database),
            "SELECT session_user || ':' || current_user"
        )),
        format!("{LOGIN}:{}", primary.username)
    );
    ok(&psql(
        port,
        LOGIN,
        PASSWORD,
        None,
        "CREATE TABLE via_proxy (id serial primary key, note text); INSERT INTO via_proxy (note) VALUES ('written through the proxy')",
    ));
    assert_eq!(
        ok(&psql(
            port,
            LOGIN,
            PASSWORD,
            None,
            "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE relname = 'via_proxy'"
        )),
        primary.username,
        "objects created through the proxy belong to the tenant role"
    );
    // Another database name, a wrong password and the privileged catalog are refused.
    assert!(failed(&psql(
        port,
        LOGIN,
        PASSWORD,
        Some("postgres"),
        "SELECT 1"
    )));
    assert!(failed(&psql(
        port,
        LOGIN,
        "not the password",
        None,
        "SELECT 1"
    )));
    assert!(failed(&psql(
        port,
        LOGIN,
        PASSWORD,
        None,
        "CREATE ROLE intruder LOGIN"
    )));
    assert!(failed(&psql(
        port,
        LOGIN,
        PASSWORD,
        None,
        "SELECT * FROM pg_authid"
    )));
    assert!(failed(&psql(
        port,
        LOGIN,
        PASSWORD,
        None,
        "ALTER ROLE rp_other_user PASSWORD 'x'"
    )));
    let flags = admin_sql(
        &primary,
        "primary-admin-password",
        "postgres",
        &format!(
            "SELECT concat(rolsuper::int, rolcreatedb::int, rolcreaterole::int, rolreplication::int, rolbypassrls::int) FROM pg_roles WHERE rolname = '{LOGIN}'"
        ),
    );
    assert_eq!(flags, "00000");

    // The member's own endpoint is refused while it is enrolled.
    assert!(failed(&psql(
        port,
        primary.username,
        primary.tenant_password,
        Some(primary.database),
        "SELECT 1"
    )));
    // Operations that would change the member on its own are refused.
    let (status, response) = call(
        &fixture,
        Method::PATCH,
        &format!("/api/instances/{}/password", primary.instance_id),
        Some(json!({"password": "a new tenant password for the member"})),
    )
    .await;
    assert_eq!(
        (status, response["code"].as_str()),
        (StatusCode::CONFLICT, Some("detach_required"))
    );

    // The other, un-enrolled database keeps serving its own login while the primary is
    // enrolled.
    assert_eq!(
        ok(&psql(
            port,
            candidate.username,
            candidate.tenant_password,
            Some(candidate.database),
            "SELECT 1"
        )),
        "1"
    );
    // A database that is not a member cannot be promoted.
    let (status, response) = call(
        &fixture,
        Method::POST,
        &member_path(&format!("/{}/primary", candidate.instance_id)),
        Some(json!({})),
    )
    .await;
    assert_eq!(
        (status, response["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );
    // Repeating the primary attach and the primary call verifies and succeeds.
    let (status, _) = call(
        &fixture,
        Method::POST,
        &members,
        Some(json!({"instance_id": primary.instance_id, "role": "primary", "wipe": false})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &fixture,
        Method::POST,
        &format!("{primary_path}/primary"),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Password rotation: open sessions end, the old password dies, the new one works.
    let sleeper =
        std::thread::spawn(move || psql(port, LOGIN, PASSWORD, None, "SELECT pg_sleep(60)"));
    // Deterministic readiness: wait until the server reports the proxied session running.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let running = admin_sql(
            &primary,
            "primary-admin-password",
            "postgres",
            &format!(
                "SELECT count(*) FROM pg_stat_activity WHERE usename = '{LOGIN}' AND state = 'active' AND query LIKE '%pg_sleep(60)%'"
            ),
        );
        if running == "1" {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the proxied session never started"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (status, response) = call(
        &fixture,
        Method::PATCH,
        &format!("/api/proxies/{PROXY}/password"),
        Some(json!({"password": ROTATED})),
    )
    .await;
    assert_eq!((status, response), (StatusCode::OK, json!({})));
    let slept = sleeper.join().expect("sleeper thread");
    assert!(
        failed(&slept),
        "the open proxy session was closed by the rotation"
    );
    assert!(
        failed(&psql(port, LOGIN, PASSWORD, None, "SELECT 1")),
        "the old password fails"
    );
    assert_eq!(
        ok(&psql(
            port,
            LOGIN,
            ROTATED,
            None,
            "SELECT count(*) FROM via_proxy"
        )),
        "1"
    );

    // The application changes the tenant's own password through its proxy session. The
    // panel's credential is the authoritative one, and detach must restore it.
    ok(&psql(
        port,
        LOGIN,
        ROTATED,
        None,
        "ALTER ROLE rp_primary_user PASSWORD 'a drifted tenant password'",
    ));
    assert!(failed(&psql(
        port,
        primary.username,
        primary.tenant_password,
        Some(primary.database),
        "SELECT 1"
    )));
    // Detach: the original credentials work again with everything written through the proxy.
    let (status, response) = call(&fixture, Method::DELETE, &primary_path, None).await;
    assert_eq!((status, response), (StatusCode::OK, json!({})));
    assert_eq!(
        ok(&psql(
            port,
            primary.username,
            primary.tenant_password,
            Some(primary.database),
            "SELECT (SELECT note FROM before_proxy WHERE id = 1) || ' / ' || (SELECT note FROM via_proxy LIMIT 1)",
        )),
        "written directly / written through the proxy"
    );
    ok(&psql(
        port,
        primary.username,
        primary.tenant_password,
        Some(primary.database),
        "INSERT INTO via_proxy (note) VALUES ('after detach')",
    ));
    assert!(
        failed(&psql(
            port,
            primary.username,
            "a drifted tenant password",
            Some(primary.database),
            "SELECT 1"
        )),
        "the drifted password no longer works: the panel credential was restored"
    );
    assert!(
        failed(&psql(port, LOGIN, ROTATED, None, "SELECT 1")),
        "the proxy login no longer routes"
    );
    assert_eq!(
        admin_sql(
            &primary,
            "primary-admin-password",
            "postgres",
            &format!("SELECT count(*) FROM pg_roles WHERE rolname = '{LOGIN}'")
        ),
        "0",
        "the proxy login is gone from the cluster"
    );
    let (status, _) = call(&fixture, Method::GET, &members, None).await;
    assert_eq!(status, StatusCode::OK);

    // Re-attach, then delete the proxy: the member is standalone and the proxy is gone.
    let (status, _) = call(
        &fixture,
        Method::POST,
        &members,
        Some(json!({"instance_id": primary.instance_id, "role": "primary", "wipe": false})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        ok(&psql(
            port,
            LOGIN,
            ROTATED,
            None,
            "SELECT count(*) FROM via_proxy"
        )),
        "2"
    );
    let (status, response) = call(
        &fixture,
        Method::DELETE,
        &format!("/api/proxies/{PROXY}?confirm=true"),
        None,
    )
    .await;
    assert_eq!((status, response), (StatusCode::OK, json!({})));
    assert_eq!(
        ok(&psql(
            port,
            primary.username,
            primary.tenant_password,
            Some(primary.database),
            "SELECT count(*) FROM via_proxy"
        )),
        "2"
    );
    assert!(failed(&psql(port, LOGIN, ROTATED, None, "SELECT 1")));
    let (status, _) = call(
        &fixture,
        Method::DELETE,
        &format!("/api/proxies/{PROXY}?confirm=true"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // No cleartext password reached the server's logs, though every statement was logged.
    let logs = Command::new("docker")
        .args(["logs", &primary.container])
        .output()
        .expect("docker logs");
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&logs.stdout),
        String::from_utf8_lossy(&logs.stderr)
    );
    assert!(
        logs.contains("duration:") && logs.contains("ALTER ROLE"),
        "statement logging was on, so the check below means something"
    );
    // (The drifted password is excluded: the test itself sent it as cleartext SQL.)
    for secret in [PASSWORD, ROTATED, primary.tenant_password] {
        assert!(
            !logs.contains(secret),
            "a cleartext password reached the server log"
        );
    }
}
