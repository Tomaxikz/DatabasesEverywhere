//! Boot recovery of interrupted attaches and detaches against a real cluster.

use super::*;

/// A daemon that dies between the steps of an attach or a detach leaves the database ahead of
/// the journal. Boot recovery must finish each against the real cluster.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local Docker daemon, the postgres:18.4 image and psql"]
async fn interrupted_attach_and_detach_resume_against_a_real_cluster() {
    use crate::{
        storage::repositories::{Expect, NewOperation, OpKind, PrimaryReservation},
        subsystems::replicas::{engine::ReplicaEngine, recover_groups},
    };
    let docker = DockerRuntime::new(&DaemonConfig::default(), false)
        .expect("connect to the local Docker daemon")
        .with_node_id("dbev-replica-integration-tests");
    let root = tempfile::tempdir().expect("test root");
    let config = path_config(root.path());
    let member = start_member(
        &docker,
        &config,
        "rp_restart_db",
        "rp_restart_user",
        "restart-tenant-password",
        "restart-admin-password",
    )
    .await;
    let fixture = recreation::fixture(docker.clone(), config, None).await;
    fixture
        .state
        .manager
        .upsert(member.metadata.clone())
        .await
        .expect("register the instance");
    let port = gateway(&fixture).await;
    let body = json!({
        "proxy_id": PROXY, "server_id": SERVER, "protocol": "postgres",
        "username": LOGIN, "password": PASSWORD,
    });
    let (status, _) = call(&fixture, Method::POST, "/api/proxies", Some(body)).await;
    assert_eq!(status, StatusCode::CREATED);

    // Mid-attach: reserved, the role already created, the journal not told, and the member's
    // own route still installed: recovery has to fence it itself.
    let replicas = &fixture.state.replicas;
    let metadata = fixture
        .state
        .instances
        .get(&member.instance_id)
        .await
        .expect("instance");

    let plan =
        serde_json::json!({"v": 1, "login": LOGIN, "instance_id": member.instance_id}).to_string();
    let attach_op = "aaaaaaaa-0000-4000-8000-000000000001";
    let target = crate::subsystems::replicas::engine::MemberTarget::from_metadata(&metadata)
        .expect("member target");
    let engine = DockerPrimaryEngine::new(docker.clone());
    let identity = engine.inspect(&target).await.expect("inspect the cluster");
    let identity_json = identity.to_json();
    replicas
        .reserve_primary(&PrimaryReservation {
            operation: NewOperation {
                op_id: attach_op,
                proxy_id: PROXY,
                instance_id: Some(&member.instance_id),
                kind: OpKind::AttachPrimary,
                actor: "panel",
                plan_json: &plan,
                pending_secret: None,
                expect: Expect {
                    epoch: 1,
                    primary: None,
                },
            },
            original_json: &serde_json::json!({"v": 1, "generation": metadata.created_at, "database": metadata.database.name, "username": metadata.database.username})
                .to_string(),
            cluster_json: &identity_json,
            expected_updated_at: &metadata.updated_at,
        })
        .await
        .expect("reserve");
    let marker = crate::databases::postgres::replicas::sql::ownership_marker(PROXY);
    engine
        .install_login(
            &target,
            &identity,
            LOGIN,
            &marker,
            &SecretString::from(PASSWORD.to_string()),
        )
        .await
        .expect("create the role ahead of the journal");
    assert!(
        failed(&psql(port, LOGIN, PASSWORD, None, "SELECT 1")),
        "the proxy does not route before recovery"
    );
    assert_eq!(
        ok(&psql(
            port,
            member.username,
            member.tenant_password,
            Some(member.database),
            "SELECT 1"
        )),
        "1",
        "the direct route is still installed when the daemon comes back"
    );

    let summary = recover_groups(&fixture.state).await;
    assert_eq!(summary.resumed, 1);
    assert_eq!(
        ok(&psql(port, LOGIN, PASSWORD, None, "SELECT current_user")),
        member.username
    );
    assert!(failed(&psql(
        port,
        member.username,
        member.tenant_password,
        Some(member.database),
        "SELECT 1"
    )));

    // Mid-detach: the journal says the sessions are closed and the role is already gone.
    let detach_op = "bbbbbbbb-0000-4000-8000-000000000002";
    replicas
        .begin_operation(&NewOperation {
            op_id: detach_op,
            proxy_id: PROXY,
            instance_id: Some(&member.instance_id),
            kind: OpKind::Detach,
            actor: "panel",
            plan_json: &plan,
            pending_secret: None,
            expect: Expect {
                epoch: 1,
                primary: Some(&member.instance_id),
            },
        })
        .await
        .expect("begin the detach");
    let op = replicas
        .operation(detach_op)
        .await
        .expect("read")
        .expect("op");
    replicas
        .advance_operation(&op, "sessions_drained", None)
        .await
        .expect("advance");
    engine
        .remove_login(&target, &identity, LOGIN, &marker, None)
        .await
        .expect("remove the role ahead of the journal");
    let summary = recover_groups(&fixture.state).await;
    assert_eq!(summary.resumed, 1);
    assert_eq!(
        ok(&psql(
            port,
            member.username,
            member.tenant_password,
            Some(member.database),
            "SELECT 1"
        )),
        "1",
        "the original credentials work after the interrupted detach finished"
    );
    assert!(failed(&psql(port, LOGIN, PASSWORD, None, "SELECT 1")));
    assert!(replicas.members(PROXY).await.expect("members").is_empty());
    assert!(replicas.open_operation(PROXY).await.expect("op").is_none());

    // Mid-attach again, but a role of the proxy's name that the daemon did not create already
    // exists: the attach cannot finish, rolls back, leaves that role alone and restores the
    // member's own endpoint.
    admin_sql(
        &member,
        "restart-admin-password",
        member.database,
        &format!("CREATE ROLE {LOGIN} LOGIN PASSWORD 'someone elses password'"),
    );
    let metadata = fixture
        .state
        .instances
        .get(&member.instance_id)
        .await
        .expect("instance");
    let rollback_op = "cccccccc-0000-4000-8000-000000000003";
    replicas
        .reserve_primary(&PrimaryReservation {
            operation: NewOperation {
                op_id: rollback_op,
                proxy_id: PROXY,
                instance_id: Some(&member.instance_id),
                kind: OpKind::AttachPrimary,
                actor: "panel",
                plan_json: &plan,
                pending_secret: None,
                expect: Expect {
                    epoch: 1,
                    primary: None,
                },
            },
            original_json: &serde_json::json!({"v": 1, "generation": metadata.created_at, "database": metadata.database.name, "username": metadata.database.username})
                .to_string(),
            cluster_json: &identity_json,
            expected_updated_at: &metadata.updated_at,
        })
        .await
        .expect("reserve again");
    assert_eq!(
        ok(&psql(
            port,
            member.username,
            member.tenant_password,
            Some(member.database),
            "SELECT 1"
        )),
        "1",
        "reserved, but the direct route is still installed until recovery fences it"
    );
    recover_groups(&fixture.state).await;
    let op = replicas
        .operation(rollback_op)
        .await
        .expect("read")
        .expect("op");
    assert_eq!(format!("{:?}", op.outcome), "RolledBack");
    assert!(replicas.members(PROXY).await.expect("members").is_empty());
    assert_eq!(
        ok(&psql(
            port,
            member.username,
            member.tenant_password,
            Some(member.database),
            "SELECT 1"
        )),
        "1",
        "the member is standalone again after the rollback"
    );
    assert_eq!(
        admin_sql(
            &member,
            "restart-admin-password",
            "postgres",
            &format!("SELECT count(*) FROM pg_roles WHERE rolname = '{LOGIN}'")
        ),
        "1",
        "the role the daemon did not create was left in place"
    );
    assert!(failed(&psql(port, LOGIN, PASSWORD, None, "SELECT 1")));
}
