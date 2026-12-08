//! Physical replicas against real PostgreSQL 18.4 containers: three independently provisioned
//! dedicated instances with different database names, tenant passwords and maintenance
//! passwords, driven through the daemon's own handlers, its worker and a real gateway.

use super::*;
use crate::subsystems::replicas::worker;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub(super) struct Group {
    pub(super) fixture: Fixture,
    pub(super) port: u16,
    pub(super) members: Vec<Member>,
    pub(super) _root: tempfile::TempDir,
}

pub(super) const NAMES: [(&str, &str, &str, &str); 3] = [
    (
        "rg_alpha_db",
        "rg_alpha_user",
        "alpha-tenant-password-1",
        "alpha-admin-password-1",
    ),
    (
        "rg_bravo_db",
        "rg_bravo_user",
        "bravo-tenant-password-2",
        "bravo-admin-password-2",
    ),
    (
        "rg_charlie_db",
        "rg_charlie_user",
        "charlie-tenant-password-3",
        "charlie-admin-password-3",
    ),
];

pub(super) async fn group(count: usize) -> Group {
    group_with_recreation_fault(count, None).await
}

async fn group_with_recreation_fault(count: usize, fault: Option<Arc<AtomicBool>>) -> Group {
    let docker = DockerRuntime::new(&DaemonConfig::default(), false)
        .expect("connect to the local Docker daemon")
        .with_node_id("dbev-replica-integration-tests");
    let root = tempfile::tempdir().expect("test root");
    let config = path_config(root.path());
    let mut members = Vec::new();
    for (database, username, tenant, admin) in NAMES.iter().take(count) {
        members.push(start_member(&docker, &config, database, username, tenant, admin).await);
    }
    let fixture = recreation::fixture(docker, config, fault).await;
    for member in &members {
        fixture
            .state
            .manager
            .upsert(member.metadata.clone())
            .await
            .expect("register the instance");
    }
    let port = gateway(&fixture).await;
    Group {
        fixture,
        port,
        members,
        _root: root,
    }
}

impl Group {
    pub(super) async fn create_proxy_and_attach(&self) {
        let body = json!({
            "proxy_id": PROXY, "server_id": SERVER, "protocol": "postgres",
            "username": LOGIN, "password": PASSWORD,
        });
        let (status, _) = call(&self.fixture, Method::POST, "/api/proxies", Some(body)).await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, response) = call(
            &self.fixture,
            Method::POST,
            &member_path(""),
            Some(json!({"instance_id": self.members[0].instance_id, "role": "primary", "wipe": false})),
        )
        .await;
        assert_eq!((status, response), (StatusCode::OK, json!({})));
    }

    pub(super) async fn add_replica(&self, index: usize, wipe: bool) -> (StatusCode, Value) {
        call(
            &self.fixture,
            Method::POST,
            &member_path(""),
            Some(json!({"instance_id": self.members[index].instance_id, "role": "replica", "wipe": wipe})),
        )
        .await
    }

    pub(super) async fn remove_replica(&self, index: usize) -> (StatusCode, Value) {
        call(
            &self.fixture,
            Method::DELETE,
            &member_path(&format!("/{}", self.members[index].instance_id)),
            None,
        )
        .await
    }

    pub(super) async fn settle(&self) {
        worker::wait_idle(&self.fixture.state, PROXY).await;
    }

    pub(super) async fn states(&self) -> Value {
        let (status, body) = call(&self.fixture, Method::GET, &member_path(""), None).await;
        assert_eq!(status, StatusCode::OK);
        body
    }

    /// A query run through the proxy.
    pub(super) fn via_proxy(&self, sql: &str) -> String {
        ok(&psql(self.port, LOGIN, PASSWORD, None, sql))
    }

    /// A query run inside a member's container as the cluster's maintenance login.
    pub(super) fn on_cluster(
        &self,
        index: usize,
        admin_password: &str,
        database: &str,
        sql: &str,
    ) -> String {
        admin_sql(&self.members[index], admin_password, database, sql)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn absent_join_and_leave_containers_are_rebuilt_from_the_recorded_image_and_project() {
    let fault = Arc::new(AtomicBool::new(false));
    let group = group_with_recreation_fault(2, Some(fault.clone())).await;
    group.create_proxy_and_attach().await;
    group.via_proxy("CREATE TABLE t (note text); INSERT INTO t VALUES ('preserved')");
    let state = &group.fixture.state;
    let member = &group.members[1].instance_id;
    let original = state
        .replica_engine
        .container_identity(member)
        .await
        .expect("inspect")
        .expect("container");
    assert_eq!(original.project_id.as_deref(), Some(SERVER));
    assert!(original.image_id.starts_with("sha256:"));

    fault.store(true, Ordering::Release);
    assert_eq!(group.add_replica(1, true).await.0, StatusCode::ACCEPTED);
    group.settle().await;
    assert!(
        state
            .replica_engine
            .container_identity(member)
            .await
            .expect("inspect absent join target")
            .is_none()
    );
    fault.store(false, Ordering::Release);
    crate::subsystems::replicas::recover_groups(state).await;
    group.settle().await;
    let states = group.states().await;
    assert_eq!(states["members"][1]["state"], "ready", "{states}");
    assert_eq!(
        state
            .replica_engine
            .container_identity(member)
            .await
            .expect("inspect rebuilt standby"),
        Some(original.clone())
    );
    assert_eq!(
        group.on_cluster(1, NAMES[0].3, NAMES[0].0, "SELECT note FROM t"),
        "preserved"
    );

    fault.store(true, Ordering::Release);
    assert!(!group.remove_replica(1).await.0.is_success());
    assert!(
        state
            .replica_engine
            .container_identity(member)
            .await
            .expect("inspect absent leave target")
            .is_none()
    );
    fault.store(false, Ordering::Release);
    crate::subsystems::replicas::recover_groups(state).await;
    group.settle().await;
    assert_eq!(
        state
            .replica_engine
            .container_identity(member)
            .await
            .expect("inspect standalone container"),
        Some(original)
    );
    assert_standalone(&group, 1, "t");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn a_replica_is_seeded_follows_the_primary_and_cannot_reach_it_any_other_way() {
    let group = group(3).await;
    group.create_proxy_and_attach().await;
    let alpha_admin = NAMES[0].3;
    // Real data on the primary: tables, an index, a sequence, a large object.
    group.via_proxy("CREATE TABLE orders (id serial primary key, note text, amount numeric); CREATE INDEX orders_note ON orders (note); INSERT INTO orders (note, amount) SELECT 'order ' || g, g FROM generate_series(1, 2000) g");
    group.via_proxy("SELECT lo_from_bytea(0, 'a large object'::bytea)");

    // A target that already holds data is refused without wipe, and left exactly as it was.
    ok(&psql(
        group.port,
        NAMES[1].1,
        NAMES[1].2,
        Some(NAMES[1].0),
        "CREATE TABLE precious (id int); INSERT INTO precious VALUES (42)",
    ));
    let (status, body) = group.add_replica(1, false).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("wipe_required")),
        "{body}"
    );
    assert_eq!(
        ok(&psql(
            group.port,
            NAMES[1].1,
            NAMES[1].2,
            Some(NAMES[1].0),
            "SELECT id FROM precious"
        )),
        "42"
    );
    assert!(
        group
            .fixture
            .state
            .replicas
            .member(&group.members[1].instance_id)
            .await
            .expect("read")
            .is_none()
    );

    // With wipe it is seeded and catches up.
    let (status, body) = group.add_replica(1, true).await;
    assert_eq!((status, body), (StatusCode::ACCEPTED, json!({})));
    group.settle().await;
    let states = group.states().await;
    assert_eq!(states["members"][1]["state"], "ready", "{states}");

    // The standby carries the primary's data (and its cluster's names), and writes through the
    // proxy reach it.
    assert_eq!(
        group.on_cluster(1, alpha_admin, "rg_alpha_db", "SELECT count(*) FROM orders"),
        "2000"
    );
    assert_eq!(
        group.on_cluster(1, alpha_admin, "postgres", "SELECT pg_is_in_recovery()"),
        "t"
    );
    group.via_proxy("INSERT INTO orders (note, amount) VALUES ('after the copy', 1)");
    let primary_lsn = group.on_cluster(
        0,
        alpha_admin,
        "postgres",
        "SELECT pg_current_wal_flush_lsn()",
    );
    let mut caught_up = String::new();
    for _ in 0..50 {
        caught_up = group.on_cluster(
            1,
            alpha_admin,
            "postgres",
            &format!("SELECT pg_last_wal_replay_lsn() >= '{primary_lsn}'::pg_lsn"),
        );
        if caught_up == "t" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(caught_up, "t");
    assert_eq!(
        group.on_cluster(1, alpha_admin, "rg_alpha_db", "SELECT count(*) FROM orders"),
        "2001"
    );
    assert_eq!(
        group.on_cluster(
            1,
            alpha_admin,
            "rg_alpha_db",
            "SELECT count(*) FROM pg_largeobject_metadata"
        ),
        "1"
    );
    // The old data of the replica is gone only because the standby committed.
    let replica_data = InstancePaths::new(
        &path_config(group._root.path()),
        &group.members[1].instance_id,
    )
    .expect("paths")
    .data;
    let leftovers: Vec<String> = std::fs::read_dir(&replica_data)
        .expect("data root")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .filter(|name| name.starts_with(".dbev-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

/// A psql run inside a member's container against its upstream socket, with a conninfo.
fn through_upstream(member: &Member, password: &str, conninfo: &str, command: &str) -> Output {
    Command::new("docker")
        .args([
            "exec",
            "-e",
            &format!("PGPASSWORD={password}"),
            "-e",
            "PGCONNECT_TIMEOUT=5",
        ])
        .args([
            &member.container,
            "psql",
            "-X",
            "-At",
            "-v",
            "ON_ERROR_STOP=1",
            conninfo,
            "-c",
            command,
        ])
        .stderr(Stdio::piped())
        .output()
        .expect("docker exec psql")
}

fn refused_with(output: &Output, words: &str) -> bool {
    !output.status.success() && String::from_utf8_lossy(&output.stderr).contains(words)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn a_replica_cannot_open_an_ordinary_session_or_touch_another_members_slot() {
    use crate::subsystems::replicas::physical::LinkNames;
    let group = group(3).await;
    group.create_proxy_and_attach().await;
    group.via_proxy("CREATE TABLE t (id int)");
    for index in [1, 2] {
        let (status, _) = group.add_replica(index, true).await;
        assert_eq!(status, StatusCode::ACCEPTED);
    }
    group.settle().await;
    let states = group.states().await;
    assert_eq!(states["members"][1]["state"], "ready", "{states}");
    assert_eq!(states["members"][2]["state"], "ready", "{states}");
    let replicas = &group.fixture.state.replicas;
    let (second, third) = (&group.members[1], &group.members[2]);
    let own = LinkNames::for_member(&second.instance_id);
    let other = LinkNames::for_member(&third.instance_id);
    let secret = {
        use secrecy::ExposeSecret;
        replicas
            .replication_secret(PROXY, &second.instance_id)
            .await
            .expect("the link secret")
            .expose_secret()
            .to_string()
    };
    let upstream = "host=/run/dbev-upstream";
    // An ordinary SQL session, with the member's own role, is refused by the relay.
    let sql = format!("{upstream} user={} dbname=postgres", own.role);
    assert!(refused_with(
        &through_upstream(second, &secret, &sql, "SELECT 1"),
        "replication"
    ));
    // So is the maintenance role, with any password, and a logical-decoding session.
    let admin = format!("{upstream} user=dbe_admin dbname=postgres replication=true");
    assert!(refused_with(
        &through_upstream(second, NAMES[0].3, &admin, "IDENTIFY_SYSTEM"),
        "role"
    ));
    let logical = format!(
        "{upstream} user={} dbname=postgres replication=database",
        own.role
    );
    assert!(refused_with(
        &through_upstream(second, &secret, &logical, "SELECT 1"),
        "physical"
    ));
    // A physical session of its own role works, and only with its own slot.
    let physical = format!(
        "{upstream} user={} dbname=replication replication=true",
        own.role
    );
    assert!(
        through_upstream(second, &secret, &physical, "IDENTIFY_SYSTEM")
            .status
            .success()
    );
    for command in [
        format!("READ_REPLICATION_SLOT {}", other.slot),
        format!("READ_REPLICATION_SLOT {}", own.slot),
        "SHOW primary_conninfo".to_string(),
        format!("DROP_REPLICATION_SLOT {}", other.slot),
        format!("DROP_REPLICATION_SLOT {}", own.slot),
        "CREATE_REPLICATION_SLOT intruder PHYSICAL".to_string(),
        "SELECT 1".to_string(),
    ] {
        let output = through_upstream(second, &secret, &physical, &command);
        assert!(!output.status.success(), "{command} was accepted");
    }
    // Both slots are still on the primary, and nothing else is.
    let slots = group.on_cluster(
        0,
        NAMES[0].3,
        "postgres",
        "SELECT string_agg(slot_name, ',' ORDER BY slot_name) FROM pg_replication_slots",
    );
    let mut expected = [own.slot.clone(), other.slot.clone()];
    expected.sort();
    assert_eq!(slots, expected.join(","));
    // The relay lives in a directory the daemon owns, shown to the member read-only; nothing of
    // it is in the directories the database's user can write.
    let mounts = |member: &Member| {
        let output = Command::new("docker")
            .args([
                "inspect",
                "--format",
                "{{range .Mounts}}{{.Destination}}={{.RW}};{{end}}",
                &member.container,
            ])
            .output()
            .expect("docker inspect");
        String::from_utf8_lossy(&output.stdout).to_string()
    };
    assert!(
        mounts(second).contains("/run/dbev-upstream=false;"),
        "{}",
        mounts(second)
    );
    let write = Command::new("docker")
        .args([
            "exec",
            &second.container,
            "sh",
            "-c",
            "touch /run/dbev-upstream/planted",
        ])
        .output()
        .expect("docker exec");
    assert!(
        !write.status.success(),
        "the relay directory is writable from the member"
    );
    let tenant_dir = InstancePaths::new(&path_config(group._root.path()), &second.instance_id)
        .expect("instance paths")
        .sockets;
    let sockets: Vec<String> = std::fs::read_dir(&tenant_dir)
        .expect("the member's socket directory")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .collect();
    assert!(
        sockets.iter().any(|name| name.starts_with(".s.PGSQL")),
        "{sockets:?}"
    );
    assert!(
        !sockets
            .iter()
            .any(|name| name == "upstream" || name == "pgpass"),
        "{sockets:?}"
    );
    // Leaving the group takes the mount away with the relay.
    let (status, _) = group.remove_replica(1).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !mounts(second).contains("/run/dbev-upstream"),
        "{}",
        mounts(second)
    );
}

async fn wait_until(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..100 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("timed out waiting for {what}");
}

async fn wait_until_async<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..100 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("timed out waiting for {what}");
}

/// A member removed from the group answers to its own panel credentials again, and its own
/// maintenance login, and is writable on its own.
fn assert_standalone(group: &Group, index: usize, table: &str) {
    let (database, username, tenant, admin) = NAMES[index];
    assert_eq!(
        ok(&psql(
            group.port,
            username,
            tenant,
            Some(database),
            &format!("SELECT count(*) > 0 FROM {table}")
        )),
        "t",
        "{username} keeps the data"
    );
    ok(&psql(
        group.port,
        username,
        tenant,
        Some(database),
        &format!("INSERT INTO {table} (note) VALUES ('standalone {index}')"),
    ));
    assert_eq!(
        ok(&psql(
            group.port,
            username,
            tenant,
            Some(database),
            "SELECT current_database() || ':' || session_user"
        )),
        format!("{database}:{username}")
    );
    assert_eq!(
        group.on_cluster(index, admin, database, "SELECT pg_is_in_recovery()"),
        "f"
    );
    assert_eq!(
        group.on_cluster(
            index,
            admin,
            "postgres",
            "SELECT count(*) FROM pg_roles WHERE rolname LIKE 'dbev_rr_%' OR rolname LIKE 'px_%'"
        ),
        "0"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn a_group_switches_over_rejoins_and_every_member_leaves_with_its_own_credentials() {
    let group = group(3).await;
    let (status, system) = call(&group.fixture, Method::GET, "/api/system", None).await;
    assert_eq!(
        (status, &system["replica_proxies"]),
        (StatusCode::OK, &json!(true))
    );
    group.create_proxy_and_attach().await;
    let cluster_admin = NAMES[0].3;
    group.via_proxy("CREATE TABLE t (id serial primary key, note text); INSERT INTO t (note) SELECT 'row ' || g FROM generate_series(1, 500) g");
    for index in [1, 2] {
        assert_eq!(group.add_replica(index, true).await.0, StatusCode::ACCEPTED);
    }
    group.settle().await;
    let states = group.states().await;
    assert_eq!(states["members"][1]["state"], "ready", "{states}");
    assert_eq!(states["members"][2]["state"], "ready", "{states}");

    // A client holds a session open through the proxy while the switchover happens.
    let mut client = Command::new("psql")
        .env("PGPASSWORD", PASSWORD)
        .args(["-X", "-At", "-h", "127.0.0.1", "-p"])
        .arg(group.port.to_string())
        .args(["-U", LOGIN, "-c", "SELECT pg_sleep(120)"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start a long client session");
    group.via_proxy("INSERT INTO t (note) VALUES ('acknowledged before the switchover')");
    let (status, body) = call(
        &group.fixture,
        Method::POST,
        &member_path(&format!("/{}/primary", group.members[1].instance_id)),
        Some(json!({})),
    )
    .await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    // The session through the old primary was ended; the same endpoint reaches the new one.
    wait_until("the held client session to end", || {
        client.try_wait().expect("poll the client").is_some()
    })
    .await;
    assert_eq!(
        group.via_proxy("SELECT count(*) FROM t WHERE note = 'acknowledged before the switchover'"),
        "1"
    );
    group.via_proxy("INSERT INTO t (note) VALUES ('written to the new primary')");
    assert_eq!(
        group.on_cluster(1, cluster_admin, "postgres", "SELECT pg_is_in_recovery()"),
        "f"
    );

    // The old primary and the third member are rebuilt from the new one and rejoin.
    group.settle().await;
    let states = group.states().await;
    for member in states["members"].as_array().expect("members") {
        assert_eq!(member["state"], "ready", "{states}");
    }
    let new_lsn = group.on_cluster(
        1,
        cluster_admin,
        "postgres",
        "SELECT pg_current_wal_flush_lsn()",
    );
    for index in [0, 2] {
        wait_until("a follower to replay", || {
            group.on_cluster(
                index,
                cluster_admin,
                "postgres",
                &format!(
                    "SELECT pg_is_in_recovery() AND pg_last_wal_replay_lsn() >= '{new_lsn}'::pg_lsn"
                ),
            ) == "t"
        })
        .await;
        assert_eq!(
            group.on_cluster(
                index,
                cluster_admin,
                "rg_alpha_db",
                "SELECT count(*) FROM t"
            ),
            "502"
        );
    }

    // Each member leaves with its own credentials: the former primary and the other follower
    // first, then the new primary last.
    for index in [0, 2] {
        let (status, body) = call(
            &group.fixture,
            Method::DELETE,
            &member_path(&format!("/{}", group.members[index].instance_id)),
            None,
        )
        .await;
        assert_eq!(
            (status, body),
            (StatusCode::OK, json!({})),
            "detach {index}"
        );
        assert_standalone(&group, index, "t");
    }
    // Their slots and roles are gone from the serving primary.
    assert_eq!(
        group.on_cluster(
            1,
            cluster_admin,
            "postgres",
            "SELECT count(*) FROM pg_replication_slots"
        ),
        "0"
    );
    assert_eq!(
        group.on_cluster(
            1,
            cluster_admin,
            "postgres",
            "SELECT count(*) FROM pg_roles WHERE rolname LIKE 'dbev_rr_%'"
        ),
        "0"
    );
    assert_eq!(group.via_proxy("SELECT count(*) > 0 FROM t"), "t");
    let (status, body) = call(
        &group.fixture,
        Method::DELETE,
        &member_path(&format!("/{}", group.members[1].instance_id)),
        None,
    )
    .await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    assert_standalone(&group, 1, "t");
    // Three independent writers, each with its own rows.
    let counts: Vec<String> = (0..3)
        .map(|index| {
            let (database, username, tenant, _) = NAMES[index];
            ok(&psql(
                group.port,
                username,
                tenant,
                Some(database),
                "SELECT count(*) FROM t WHERE note LIKE 'standalone %'",
            ))
        })
        .collect();
    assert_eq!(counts, ["1", "1", "1"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn deleting_a_populated_proxy_leaves_every_member_independently_writable() {
    let group = group(3).await;
    group.create_proxy_and_attach().await;
    group.via_proxy("CREATE TABLE t (id serial primary key, note text); INSERT INTO t (note) SELECT 'row ' || g FROM generate_series(1, 300) g");
    for index in [1, 2] {
        assert_eq!(group.add_replica(index, true).await.0, StatusCode::ACCEPTED);
    }
    group.settle().await;
    let (status, body) = call(
        &group.fixture,
        Method::DELETE,
        &format!("/api/proxies/{PROXY}?confirm=true"),
        None,
    )
    .await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    assert!(
        group
            .fixture
            .state
            .replicas
            .proxy(PROXY)
            .await
            .expect("read")
            .is_none()
    );
    for index in 0..3 {
        assert_standalone(&group, index, "t");
    }
    assert!(failed(&psql(group.port, LOGIN, PASSWORD, None, "SELECT 1")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn a_restart_during_the_copy_resumes_it_and_a_restart_afterwards_reopens_the_relays() {
    let group = group(2).await;
    group.create_proxy_and_attach().await;
    group.via_proxy("CREATE TABLE t (id serial primary key, note text); INSERT INTO t (note) SELECT repeat('x', 200) || g FROM generate_series(1, 20000) g");
    assert_eq!(group.add_replica(1, true).await.0, StatusCode::ACCEPTED);
    // The daemon dies while the base backup runs: its helper is killed with the supervisor.
    let replicas = &group.fixture.state.replicas;
    let mut caught = false;
    for _ in 0..500 {
        if let Some(op) = replicas.open_operation(PROXY).await.expect("read")
            && op.step == "copying"
        {
            caught = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let op = replicas
        .open_operation(PROXY)
        .await
        .expect("read")
        .expect("an operation");
    worker::stop_operation(&group.fixture.state, PROXY, &op.op_id).await;
    let interrupted_at = replicas
        .operation(&op.op_id)
        .await
        .expect("read")
        .expect("op")
        .step;
    assert!(
        caught,
        "the copy was never observed running; it stopped at {interrupted_at}"
    );
    // On restart it resumes from its journal and finishes.
    crate::subsystems::replicas::recover_groups(&group.fixture.state).await;
    group.settle().await;
    let states = group.states().await;
    assert_eq!(states["members"][1]["state"], "ready", "{states}");
    assert_eq!(
        group.on_cluster(1, NAMES[0].3, "rg_alpha_db", "SELECT count(*) FROM t"),
        "20000"
    );

    // A restart after that: relays are gone from memory and the standby is stopped.
    let engine = &group.fixture.state.replica_engine;
    engine
        .relay_close(&group.members[1].instance_id)
        .await
        .expect("close the relay");
    engine
        .stop(&group.members[1].instance_id)
        .await
        .expect("stop the standby");
    group.fixture.store.withdraw_proxy_route(LOGIN).await;
    crate::subsystems::replicas::recover_groups(&group.fixture.state).await;
    group.via_proxy("INSERT INTO t (note) VALUES ('after the restart')");
    let lsn = group.on_cluster(
        0,
        NAMES[0].3,
        "postgres",
        "SELECT pg_current_wal_flush_lsn()",
    );
    wait_until("the standby to follow again", || {
        group.on_cluster(
            1,
            NAMES[0].3,
            "postgres",
            &format!("SELECT pg_is_in_recovery() AND pg_last_wal_replay_lsn() >= '{lsn}'::pg_lsn"),
        ) == "t"
    })
    .await;
    assert_eq!(group.states().await["members"][1]["state"], "ready");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn a_populated_extra_template_or_a_comment_is_never_discarded_as_empty() {
    let group = group(3).await;
    group.create_proxy_and_attach().await;
    let admin = NAMES[1].3;
    // A populated template database next to the application database.
    group.on_cluster(1, admin, "postgres", "CREATE DATABASE precious_template");
    group.on_cluster(
        1,
        admin,
        "precious_template",
        "CREATE TABLE keep (id int); INSERT INTO keep VALUES (7)",
    );
    group.on_cluster(
        1,
        admin,
        "postgres",
        "UPDATE pg_database SET datistemplate = true WHERE datname = 'precious_template'",
    );
    for wipe in [false, true] {
        let (status, body) = group.add_replica(1, wipe).await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::CONFLICT, Some("incompatible_cluster")),
            "wipe {wipe}: {body}"
        );
    }
    assert_eq!(
        group.on_cluster(1, admin, "precious_template", "SELECT id FROM keep"),
        "7"
    );
    assert!(
        group
            .fixture
            .state
            .replicas
            .member(&group.members[1].instance_id)
            .await
            .expect("read")
            .is_none()
    );
    group.on_cluster(
        1,
        admin,
        "postgres",
        "UPDATE pg_database SET datistemplate = false WHERE datname = 'precious_template'",
    );
    group.on_cluster(1, admin, "postgres", "DROP DATABASE precious_template");
    // A comment on an existing object is a change a schema-only inventory of relations misses.
    group.on_cluster(1, admin, NAMES[1].0, "COMMENT ON SCHEMA public IS 'mine'");
    let (status, body) = group.add_replica(1, false).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("wipe_required")),
        "{body}"
    );
    assert_eq!(
        group.on_cluster(
            1,
            admin,
            NAMES[1].0,
            "SELECT obj_description('public'::regnamespace)"
        ),
        "mine"
    );
    // A role the cluster holds beyond its own is data too.
    group.on_cluster(
        1,
        admin,
        NAMES[1].0,
        "COMMENT ON SCHEMA public IS 'standard public schema'",
    );
    group.on_cluster(1, admin, "postgres", "CREATE ROLE somebody_else LOGIN");
    let (status, body) = group.add_replica(1, false).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("wipe_required")),
        "{body}"
    );
    group.on_cluster(1, admin, "postgres", "DROP ROLE somebody_else");
    // Configuration is data too: each of these is the only difference from a fresh database, and
    // each is refused without `wipe` and left as it is.
    let owner = NAMES[1].1;
    let app = NAMES[1].0;
    for (database, change, revert) in [
        (
            "postgres",
            format!("ALTER DATABASE {app} CONNECTION LIMIT 4"),
            format!("ALTER DATABASE {app} CONNECTION LIMIT -1"),
        ),
        (
            "postgres",
            format!("ALTER ROLE {owner} SET work_mem = '8MB'"),
            format!("ALTER ROLE {owner} RESET work_mem"),
        ),
        (
            app,
            "GRANT CREATE ON SCHEMA public TO PUBLIC".to_string(),
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC".to_string(),
        ),
        (
            "postgres",
            format!("COMMENT ON DATABASE {app} IS 'precious'"),
            format!("COMMENT ON DATABASE {app} IS NULL"),
        ),
        (
            "postgres",
            "COMMENT ON DATABASE postgres IS 'changed'".to_string(),
            "COMMENT ON DATABASE postgres IS 'default administrative connection database'"
                .to_string(),
        ),
        (
            "postgres",
            format!("GRANT TEMPORARY ON DATABASE {app} TO PUBLIC"),
            format!("REVOKE TEMPORARY ON DATABASE {app} FROM PUBLIC"),
        ),
        (
            "postgres",
            format!("ALTER DATABASE {app} SET work_mem = '1MB'"),
            format!("ALTER DATABASE {app} RESET work_mem"),
        ),
        (
            "postgres",
            "COMMENT ON ROLE dbe_replication IS 'mine'".to_string(),
            "COMMENT ON ROLE dbe_replication IS 'dbe-managed-replication-v1'".to_string(),
        ),
    ] {
        group.on_cluster(1, admin, database, &change);
        let (status, body) = group.add_replica(1, false).await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::CONFLICT, Some("wipe_required")),
            "{change}: {body}"
        );
        group.on_cluster(1, admin, database, &revert);
    }
    group.on_cluster(2, NAMES[2].3, NAMES[2].0, "DROP SCHEMA public");
    let (status, body) = group.add_replica(2, false).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("wipe_required")),
        "{body}"
    );
    // A fresh target is still empty: nothing the inventory counts is a false positive.
    let (status, body) = group.add_replica(1, false).await;
    assert_eq!((status, body), (StatusCode::ACCEPTED, json!({})));
    group.settle().await;
    assert_eq!(group.states().await["members"][1]["state"], "ready");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn a_foreign_slot_is_refused_and_unlogged_data_stops_a_switchover() {
    use crate::subsystems::replicas::physical::LinkNames;
    let group = group(2).await;
    group.create_proxy_and_attach().await;
    let admin = NAMES[0].3;
    let slot = LinkNames::for_member(&group.members[1].instance_id).slot;
    group.on_cluster(
        0,
        admin,
        "postgres",
        &format!("SELECT pg_create_physical_replication_slot('{slot}')"),
    );
    let (status, body) = group.add_replica(1, true).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("slot_in_use")),
        "{body}"
    );
    assert_eq!(
        group.on_cluster(
            0,
            admin,
            "postgres",
            &format!("SELECT count(*) FROM pg_replication_slots WHERE slot_name = '{slot}'")
        ),
        "1"
    );
    group.on_cluster(
        0,
        admin,
        "postgres",
        &format!("SELECT pg_drop_replication_slot('{slot}')"),
    );
    assert_eq!(group.add_replica(1, true).await.0, StatusCode::ACCEPTED);
    group.settle().await;
    // Every slot's retention is capped, so a follower that is gone cannot fill the disk; the
    // daemon recorded what it replaced.
    let cap = |group: &Group| {
        group.on_cluster(
            0,
            admin,
            "postgres",
            "SELECT setting || '|' || coalesce(current_setting('dbev.walcap', true), '') FROM pg_settings WHERE name = 'max_slot_wal_keep_size'",
        )
    };
    let capped = cap(&group);
    assert!(
        !capped.starts_with("-1|") && capped.contains("v2:prior=-1:file=other:installed="),
        "{capped}"
    );
    // Unlogged data stops a switchover, and the primary keeps serving.
    group.via_proxy("CREATE UNLOGGED TABLE scratch (id int)");
    let (status, body) = call(
        &group.fixture,
        Method::POST,
        &member_path(&format!("/{}/primary", group.members[1].instance_id)),
        Some(json!({})),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("unlogged_data_unsupported")),
        "{body}"
    );
    assert_eq!(group.via_proxy("SELECT count(*) FROM scratch"), "0");
    group.via_proxy("DROP TABLE scratch");
    // Unlogged data in another database of the cluster is data a standby would not have, and
    // stops the switchover as well.
    group.on_cluster(
        0,
        admin,
        "postgres",
        "CREATE UNLOGGED TABLE elsewhere (id int); INSERT INTO elsewhere VALUES (1)",
    );
    let (status, body) = call(
        &group.fixture,
        Method::POST,
        &member_path(&format!("/{}/primary", group.members[1].instance_id)),
        Some(json!({})),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("unlogged_data_unsupported")),
        "{body}"
    );
    assert_eq!(
        group.on_cluster(0, admin, "postgres", "SELECT count(*) FROM elsewhere"),
        "1"
    );
    let (status, body) = group.remove_replica(1).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("unlogged_data_unsupported")),
        "{body}"
    );
    assert_eq!(group.via_proxy("SELECT 1"), "1");
    assert_eq!(
        group.on_cluster(0, admin, "postgres", "SELECT id FROM elsewhere"),
        "1"
    );
    group.on_cluster(0, admin, "postgres", "DROP TABLE elsewhere");
    let (status, _) = call(
        &group.fixture,
        Method::POST,
        &member_path(&format!("/{}/primary", group.members[1].instance_id)),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn the_retention_limit_is_recorded_restored_or_never_touched() {
    let group = group(3).await;
    group.create_proxy_and_attach().await;
    let admin = NAMES[0].3;
    let read = |group: &Group| {
        group.on_cluster(
            0,
            admin,
            "postgres",
            "SELECT setting || '|' || coalesce(current_setting('dbev.walcap', true), '') FROM pg_settings WHERE name = 'max_slot_wal_keep_size'",
        )
    };
    // Another owner's slot on an unlimited primary: a limit would expose it, so the member is
    // refused and the cluster's setting is not changed.
    group.on_cluster(
        0,
        admin,
        "postgres",
        "SELECT pg_create_physical_replication_slot('dbev_s_aaaaaaaaaaaa4aaa8aaaaaaaaaaaaaaa')",
    );
    let (status, body) = group.add_replica(1, true).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("wal_retention_unsafe")),
        "{body}"
    );
    assert_eq!(read(&group), "-1|");
    group.on_cluster(
        0,
        admin,
        "postgres",
        "SELECT pg_drop_replication_slot('dbev_s_aaaaaaaaaaaa4aaa8aaaaaaaaaaaaaaa')",
    );
    // Explicit unlimited in postgresql.auto.conf must survive giving the override back.
    group.on_cluster(
        0,
        admin,
        "postgres",
        "ALTER SYSTEM SET max_slot_wal_keep_size = '-1'",
    );
    group.on_cluster(0, admin, "postgres", "SELECT pg_reload_conf()");
    wait_until("the explicit unlimited setting to apply", || {
        group.on_cluster(0, admin, "postgres",
            "SELECT sourcefile LIKE '%/postgresql.auto.conf' FROM pg_settings WHERE name = 'max_slot_wal_keep_size'") == "t"
    }).await;
    // The daemon takes the limit over only now, and records what it replaced.
    assert_eq!(group.add_replica(1, true).await.0, StatusCode::ACCEPTED);
    group.settle().await;
    assert_eq!(group.add_replica(2, true).await.0, StatusCode::ACCEPTED);
    group.settle().await;
    let taken = read(&group);
    assert!(
        !taken.starts_with("-1|") && taken.contains("v2:prior=-1:file=auto:installed="),
        "{taken}"
    );
    // It stays while any managed link remains and is handed back after the last one.
    let (status, _) = group.remove_replica(1).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read(&group), taken);
    assert_eq!(
        group.on_cluster(1, NAMES[1].3, "postgres",
            "SELECT setting FROM pg_file_settings WHERE name = 'max_slot_wal_keep_size' AND applied AND sourcefile LIKE '%/postgresql.auto.conf'"),
        "-1",
        "the detached copy restores the original ALTER SYSTEM setting too"
    );
    let (status, _) = group.remove_replica(2).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read(&group), "-1|");
    assert_eq!(
        group.on_cluster(0, admin, "postgres",
            "SELECT setting FROM pg_file_settings WHERE name = 'max_slot_wal_keep_size' AND applied AND sourcefile LIKE '%/postgresql.auto.conf'"),
        "-1"
    );
    // A limit its owner set is never changed, and nothing is recorded or restored. (A member
    // that left is a copy of the cluster and cannot join it again: a fresh group is used.)
    drop(group);
    let group = self::group(2).await;
    group.create_proxy_and_attach().await;
    group.on_cluster(
        0,
        admin,
        "postgres",
        "ALTER SYSTEM SET max_slot_wal_keep_size = '3GB'",
    );
    group.on_cluster(0, admin, "postgres", "SELECT pg_reload_conf()");
    wait_until("the owner's limit to apply", || read(&group) == "3072|").await;
    let (status, body) = group.add_replica(1, true).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    group.settle().await;
    assert_eq!(read(&group), "3072|");
    let (status, _) = group.remove_replica(1).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read(&group), "3072|");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn an_interrupted_wal_cap_is_reloaded_or_the_unbounded_link_is_rolled_back() {
    use crate::subsystems::replicas::physical::{LinkNames, link_marker};
    let group = group(2).await;
    group.create_proxy_and_attach().await;
    let admin = |sql: &str| group.on_cluster(0, NAMES[0].3, "postgres", sql);
    let id = &group.members[1].instance_id;
    let link = LinkNames::for_member(id);
    let receipt = "ALTER SYSTEM SET dbev.walcap = 'v2:prior=-1:file=other:installed=512'";

    // A previous version reserved the slot first. An administrator then changed the pending cap.
    admin(&format!(
        "CREATE ROLE {} LOGIN REPLICATION NOINHERIT",
        link.role
    ));
    admin(&format!(
        "COMMENT ON ROLE {} IS '{}'",
        link.role,
        link_marker(PROXY, id)
    ));
    admin(&format!(
        "SELECT pg_create_physical_replication_slot('{}', true)",
        link.slot
    ));
    admin(receipt);
    admin("ALTER SYSTEM SET max_slot_wal_keep_size = '7GB'");
    assert_eq!(group.add_replica(1, true).await.0, StatusCode::ACCEPTED);
    group.settle().await;
    assert!(
        group
            .fixture
            .state
            .replicas
            .member(id)
            .await
            .expect("membership")
            .is_none()
    );
    assert_eq!(admin("SELECT count(*) FROM pg_replication_slots"), "0");
    assert_eq!(admin("SHOW max_slot_wal_keep_size"), "7GB");
    assert_eq!(
        admin("SELECT count(*) FROM pg_file_settings WHERE name='dbev.walcap'"),
        "0"
    );

    // A crash after both writes but before reload must use the recorded budget on retry.
    admin("ALTER SYSTEM RESET max_slot_wal_keep_size");
    admin("SELECT pg_reload_conf()");
    wait_until("unlimited retention to take effect", || {
        admin("SHOW max_slot_wal_keep_size") == "-1"
    })
    .await;
    admin(receipt);
    admin("ALTER SYSTEM SET max_slot_wal_keep_size = '512MB'");
    assert_eq!(group.add_replica(1, true).await.0, StatusCode::ACCEPTED);
    group.settle().await;
    assert_eq!(group.states().await["members"][1]["state"], "ready");
    assert_eq!(admin("SHOW max_slot_wal_keep_size"), "512MB");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn the_cut_flushes_async_commits_and_refuses_an_uninspectable_template() {
    use crate::subsystems::replicas::{engine::MemberTarget, physical::Lsn};
    let group = group(1).await;
    let admin = |sql: &str| group.on_cluster(0, NAMES[0].3, "postgres", sql);
    let engine = &group.fixture.state.replica_engine;
    let target = MemberTarget::from_metadata(&group.members[0].metadata).expect("target");
    let cluster = engine.inspect(&target).await.expect("identity");
    admin("ALTER DATABASE postgres SET synchronous_commit = off");
    assert_eq!(admin("SHOW synchronous_commit"), "off");
    let previous = admin("SELECT pg_logical_emit_message(true, 'test', 'previous commit')");
    let barrier = engine.barrier(&target, &cluster).await.expect("barrier");
    assert!(barrier.lsn >= Lsn::parse(&previous).expect("record position"));
    assert_eq!(
        admin(&format!(
            "SELECT pg_current_wal_flush_lsn() >= '{}'::pg_lsn",
            barrier.lsn
        )),
        "t"
    );

    engine
        .capacity(&target, &cluster)
        .await
        .expect("stock template0");
    admin("UPDATE pg_database SET datacl = NULL WHERE datname = 'template0'");
    assert!(engine.capacity(&target, &cluster).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn a_follower_whose_slot_lost_its_wal_is_reseeded_by_repeating_the_add() {
    let group = group(2).await;
    group.create_proxy_and_attach().await;
    let admin = NAMES[0].3;
    group.via_proxy("CREATE TABLE t (id serial primary key, note text)");
    assert_eq!(group.add_replica(1, true).await.0, StatusCode::ACCEPTED);
    group.settle().await;
    // The follower goes away while the primary keeps writing past what a slot may retain.
    group.on_cluster(
        0,
        admin,
        "postgres",
        "ALTER SYSTEM SET max_slot_wal_keep_size = '16MB'",
    );
    group.on_cluster(0, admin, "postgres", "SELECT pg_reload_conf()");
    group
        .fixture
        .state
        .replica_engine
        .stop(&group.members[1].instance_id)
        .await
        .expect("stop the follower");
    let slot =
        crate::subsystems::replicas::physical::LinkNames::for_member(&group.members[1].instance_id)
            .slot;
    for round in 0..8 {
        group.via_proxy(&format!("INSERT INTO t (note) SELECT repeat('w', 500) || g FROM generate_series(1, 30000) g /* {round} */"));
        group.on_cluster(0, admin, "postgres", "SELECT pg_switch_wal()");
        group.on_cluster(0, admin, "postgres", "CHECKPOINT");
        if group.on_cluster(
            0,
            admin,
            "postgres",
            &format!("SELECT wal_status FROM pg_replication_slots WHERE slot_name = '{slot}'"),
        ) == "lost"
        {
            break;
        }
    }
    assert_eq!(
        group.on_cluster(
            0,
            admin,
            "postgres",
            &format!("SELECT wal_status FROM pg_replication_slots WHERE slot_name = '{slot}'")
        ),
        "lost"
    );
    // Nothing has recorded the failure: the listing and the retry both read the database. The
    // follower runs again and finds the WAL it needs is gone.
    group
        .fixture
        .state
        .docker
        .start(Protocol::Postgres, &group.members[1].instance_id)
        .await
        .expect("start the follower");
    wait_until_async("the follower to be seen as failed", || async {
        group.states().await["members"][1]["state"] == "failed"
    })
    .await;
    let states = group.states().await;
    assert_eq!(states["members"][1]["state"], "failed", "{states}");
    let (status, body) = group.add_replica(1, false).await;
    assert_eq!((status, body), (StatusCode::ACCEPTED, json!({})));
    group.settle().await;
    let states = group.states().await;
    assert_eq!(states["members"][1]["state"], "ready", "{states}");
    assert_eq!(
        group.on_cluster(1, admin, NAMES[0].0, "SELECT count(*) FROM t"),
        group.via_proxy("SELECT count(*) FROM t")
    );
}
