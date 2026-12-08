//! Where the durable fence and the live route meet: the old route is already closed when a
//! reservation becomes visible, an abandoned request cannot leave a fenced journal with a
//! working endpoint, a commit whose outcome is unknown keeps everything closed, and requests
//! queued behind a paused one act on what it left, across two physical clusters. Barriers, not
//! sleeps, hold each operation at its exact point.

use std::{sync::Arc, time::Duration};

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use super::{
    crash_tests::NEW_PASSWORD,
    fake_engine::{Login, cluster},
    lifecycle_tests::{Rig, member_metadata, rig},
    tests::{LOGIN, PRIMARY, PROXY, REPLICA, member_path},
};
use crate::{
    gateway::{
        listeners::run_postgres_listener, protocols::qdrant::QdrantRouteKey,
        resolver::RouteResolver, security::GatewayConnectionLimiter,
    },
    server::proxy_routes::ProxyResolution,
    storage::repositories::{CommitFault, CommitGate},
    subsystems::monitoring::resources::ResourceCache,
};

pub(super) const SECOND_DATABASE: &str = "second_db";
pub(super) const SECOND_OWNER: &str = "second_user";

/// Waits for a condition that another task will bring about.
pub(super) async fn until<F, Fut>(mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..1000 {
        if check().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    false
}

/// A second member on a physical cluster of its own.
pub(super) async fn second_cluster(rig: &Rig) -> anyhow::Result<()> {
    let mut other = member_metadata(REPLICA);
    other.database.name = SECOND_DATABASE.to_string();
    other.database.username = SECOND_OWNER.to_string();
    rig.fixture.state.manager.upsert(other).await?;
    let mut identity = cluster();
    identity.system_identifier = "7500000000000000002".to_string();
    identity.database = SECOND_DATABASE.to_string();
    identity.database_oid = 20_000;
    identity.owner = SECOND_OWNER.to_string();
    identity.owner_oid = 20_001;
    rig.engine.add_cluster(REPLICA, identity);
    Ok(())
}

pub(super) async fn second_serves_directly(rig: &Rig) -> bool {
    matches!(
        rig.fixture
            .store
            .resolve_postgres(SECOND_OWNER, Some(SECOND_DATABASE))
            .await,
        crate::server::state::DatabaseRouteResolution::Found { .. }
    )
}

pub(super) async fn request(rig: &Rig, action: &str) -> (StatusCode, Value) {
    match action {
        "detach" => {
            rig.fixture
                .call(Method::DELETE, &member_path(&format!("/{PRIMARY}")), None)
                .await
        }
        "delete" => {
            rig.fixture
                .call(
                    Method::DELETE,
                    &format!("/api/proxies/{PROXY}?confirm=true"),
                    None,
                )
                .await
        }
        _ => {
            rig.fixture
                .call(
                    Method::PATCH,
                    &format!("/api/proxies/{PROXY}/password"),
                    Some(json!({"password": NEW_PASSWORD})),
                )
                .await
        }
    }
}

/// A real gateway listener over the rig's route store.
async fn listener(rig: &Rig) -> u16 {
    let socket = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the gateway");
    let port = socket.local_addr().expect("gateway address").port();
    let supervisor = &rig.fixture.state.gateway_supervisor;
    supervisor.begin(1);
    supervisor.mark_ready();
    let resolver = RouteResolver::new(
        rig.fixture.store.clone(),
        ResourceCache::default(),
        QdrantRouteKey::new(b"fencing-tests"),
        supervisor.tenant_sessions(),
    );
    tokio::spawn(run_postgres_listener(
        socket,
        "127.0.0.1:0",
        resolver,
        None,
        GatewayConnectionLimiter::new(1000),
        supervisor.subscribe_shutdown(),
        supervisor.connection_tracker(),
    ));
    port
}

fn startup_packet(user: &str) -> Vec<u8> {
    let mut bytes = vec![0, 0, 0, 0];
    bytes.extend_from_slice(&196_608_i32.to_be_bytes());
    for (key, value) in [("user", user), ("database", "app_db")] {
        bytes.extend_from_slice(key.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
    }
    bytes.push(0);
    let len = u32::try_from(bytes.len()).expect("small packet");
    bytes[..4].copy_from_slice(&len.to_be_bytes());
    bytes
}

/// Connects to the listener as the proxy login and reports whether the gateway answered with
/// its authentication error, which only a closed route produces. A route that is open dials a
/// backend that does not exist in these tests and the connection ends without a byte.
async fn closed_by_the_gateway(port: u16) -> bool {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect to the gateway");
    stream
        .write_all(&startup_packet(LOGIN))
        .await
        .expect("send the startup packet");
    let mut first = [0_u8; 1];
    matches!(
        tokio::time::timeout(Duration::from_secs(5), stream.read(&mut first)).await,
        Ok(Ok(1)) if first[0] == b'E'
    )
}

#[tokio::test]
async fn the_old_route_is_closed_while_the_commit_of_a_removal_or_rotation_is_paused()
-> anyhow::Result<()> {
    for action in ["detach", "delete", "rotate"] {
        let rig = Arc::new(rig().await?);
        rig.attached().await?;
        assert!(matches!(
            rig.proxy_resolution().await,
            ProxyResolution::Found(_)
        ));
        let gate = CommitGate::new();
        let (reached, release) = gate.handles();
        *rig.fixture.state.replicas.commit_gate.lock() = Some(gate);
        let pending = tokio::spawn({
            let rig = Arc::clone(&rig);
            async move { request(&rig, action).await }
        });
        reached.notified().await;
        // The durable fence has landed and anything reading storage sees it...
        assert!(rig.open_operation().await?.is_some(), "{action}");
        assert!(
            rig.fixture
                .state
                .replicas
                .proxy(PROXY)
                .await?
                .expect("proxy")
                .fenced
        );
        // ...and the route that served until a moment ago was closed before that.
        assert!(
            matches!(rig.proxy_resolution().await, ProxyResolution::Closed),
            "{action}: the old route is still open while its fence is visible"
        );
        release.notify_one();
        let (status, body) = pending.await?;
        assert_eq!(status, StatusCode::OK, "{action}: {body}");
    }
    Ok(())
}

#[tokio::test]
async fn the_direct_route_is_closed_while_the_attach_reservation_commit_is_paused()
-> anyhow::Result<()> {
    let rig = Arc::new(rig().await?);
    rig.instance(PRIMARY).await?;
    rig.create_proxy().await;
    assert!(rig.direct_resolves().await);
    let gate = CommitGate::new();
    let (reached, release) = gate.handles();
    *rig.fixture.state.replicas.commit_gate.lock() = Some(gate);
    let pending = tokio::spawn({
        let rig = Arc::clone(&rig);
        async move { rig.attach(PRIMARY).await }
    });
    reached.notified().await;
    assert!(rig.fixture.state.replicas.member(PRIMARY).await?.is_some());
    assert!(
        !rig.direct_resolves().await,
        "the member's own route was open when its reservation became visible"
    );
    release.notify_one();
    let (status, body) = pending.await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(())
}

#[tokio::test]
async fn a_canceled_removal_or_rotation_between_commit_and_driver_still_ends_closed_and_completes()
-> anyhow::Result<()> {
    for action in ["detach", "delete", "rotate"] {
        let rig = Arc::new(rig().await?);
        rig.attached().await?;
        let port = listener(&rig).await;
        assert!(
            !closed_by_the_gateway(port).await,
            "{action}: before the request the proxy route is open"
        );
        let gate = CommitGate::new();
        let (reached, release) = gate.handles();
        *rig.fixture.state.replicas.commit_gate.lock() = Some(gate);
        let pending = tokio::spawn({
            let rig = Arc::clone(&rig);
            async move { request(&rig, action).await }
        });
        reached.notified().await;
        // The client gives up exactly between the durable commit and the driver.
        pending.abort();
        assert!(pending.await.is_err());
        assert!(
            closed_by_the_gateway(port).await,
            "{action}: a live listener still served the proxy login after the fence committed"
        );
        release.notify_one();
        // The operation was admitted before its first write, so it finishes without its client.
        let finished = until(|| async {
            // Done in storage first, then the route is handed back or opened in memory.
            let journal_done = rig.open_operation().await.ok().flatten().is_none();
            journal_done
                && match action {
                    "rotate" => matches!(rig.proxy_resolution().await, ProxyResolution::Found(_)),
                    _ => rig.direct_resolves().await,
                }
        })
        .await;
        assert!(finished, "{action}: nobody drove the fenced journal");
        let replicas = &rig.fixture.state.replicas;
        match action {
            "detach" => {
                assert!(replicas.members(PROXY).await?.is_empty());
                assert!(rig.direct_resolves().await);
                assert_eq!(rig.engine.login(), Login::Missing);
                assert!(closed_by_the_gateway(port).await);
            }
            "delete" => {
                assert!(replicas.proxy(PROXY).await?.is_none());
                assert!(rig.direct_resolves().await);
                assert_eq!(rig.engine.login(), Login::Missing);
            }
            _ => {
                assert!(matches!(
                    rig.proxy_resolution().await,
                    ProxyResolution::Found(_)
                ));
                assert!(replicas.proxy_password_matches(PROXY, NEW_PASSWORD).await?);
                assert_eq!(rig.engine.login(), Login::Managed(NEW_PASSWORD.to_string()));
                assert!(!closed_by_the_gateway(port).await);
            }
        }
    }
    Ok(())
}

/// The router admitted the request, then shutdown began: the supervisor is refused before the
/// first durable write, so nothing was reserved, fenced or closed.
#[tokio::test]
async fn a_shutdown_that_refuses_the_supervisor_changes_nothing_and_leaves_service_as_it_was()
-> anyhow::Result<()> {
    // Rotation: held at its liveness check, which comes before admission.
    let rig = Arc::new(rig().await?);
    rig.attached().await?;
    let (reached, release) = rig.engine.pause_at("is_running");
    let pending = tokio::spawn({
        let rig = Arc::clone(&rig);
        async move { request(&rig, "rotate").await }
    });
    reached.notified().await;
    rig.fixture.state.daemon_shutdown.trigger();
    release.notify_one();
    let (status, _) = pending.await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(rig.open_operation().await?.is_none());
    assert!(
        !rig.fixture
            .state
            .replicas
            .proxy(PROXY)
            .await?
            .expect("proxy")
            .fenced
    );
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(_)
    ));

    // Attach: the same, and the member's own route is still serving.
    let rig = Arc::new(rig_for_attach().await?);
    let (reached, release) = rig.engine.pause_at("is_running");
    let pending = tokio::spawn({
        let rig = Arc::clone(&rig);
        async move { rig.attach(PRIMARY).await }
    });
    reached.notified().await;
    rig.fixture.state.daemon_shutdown.trigger();
    release.notify_one();
    let (status, _) = pending.await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(rig.fixture.state.replicas.member(PRIMARY).await?.is_none());
    assert!(rig.direct_resolves().await);
    Ok(())
}

#[tokio::test]
async fn a_definitely_failed_reservation_puts_service_back_exactly_as_it_was() -> anyhow::Result<()>
{
    for action in ["detach", "delete", "rotate"] {
        let rig = rig().await?;
        rig.attached().await?;
        let before = rig
            .fixture
            .store
            .proxy_route(LOGIN)
            .await
            .expect("the route is open");
        let revision = match rig.fixture.store.resolve_proxy_login(LOGIN, None).await {
            ProxyResolution::Found(target) => target.proxy_revision,
            other => anyhow::bail!("{action}: not open: {other:?}"),
        };
        // The reservation's transaction fails for certain: the journal table refuses inserts.
        sqlx::query(
            "CREATE TRIGGER refuse_journal BEFORE INSERT ON replica_operations \
             BEGIN SELECT RAISE(ABORT, 'journal unavailable'); END",
        )
        .execute(&rig.fixture.pool)
        .await?;
        let (status, _) = request(&rig, action).await;
        assert_ne!(status, StatusCode::OK, "{action}");
        sqlx::query("DROP TRIGGER refuse_journal")
            .execute(&rig.fixture.pool)
            .await?;
        // Nothing changed durably, and the route is the very one that was serving.
        assert!(rig.open_operation().await?.is_none(), "{action}");
        assert!(
            !rig.fixture
                .state
                .replicas
                .proxy(PROXY)
                .await?
                .expect("proxy")
                .fenced
        );
        assert_eq!(rig.fixture.store.proxy_route(LOGIN).await, Some(before));
        match rig.fixture.store.resolve_proxy_login(LOGIN, None).await {
            ProxyResolution::Found(target) => assert_eq!(
                target.proxy_revision, revision,
                "{action}: a handshake in flight is not invalidated by a refused request"
            ),
            other => anyhow::bail!("{action}: not restored: {other:?}"),
        }
        assert_eq!(rig.engine.calls("remove_login"), 0, "{action}");
        // The same request succeeds once the journal works again.
        let (status, body) = request(&rig, action).await;
        assert_eq!(status, StatusCode::OK, "{action}: {body}");
    }
    Ok(())
}

#[tokio::test]
async fn a_failed_attach_reservation_restores_the_members_own_route() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.instance(PRIMARY).await?;
    rig.create_proxy().await;
    sqlx::query(
        "CREATE TRIGGER refuse_journal BEFORE INSERT ON replica_operations \
         BEGIN SELECT RAISE(ABORT, 'journal unavailable'); END",
    )
    .execute(&rig.fixture.pool)
    .await?;
    let (status, _) = rig.attach(PRIMARY).await;
    assert_ne!(status, StatusCode::OK);
    assert!(rig.direct_resolves().await, "the direct route was put back");
    assert!(rig.fixture.state.replicas.member(PRIMARY).await?.is_none());
    assert!(
        rig.fixture
            .state
            .replicas
            .ownership()
            .owner_of(PRIMARY)?
            .is_none()
    );
    sqlx::query("DROP TRIGGER refuse_journal")
        .execute(&rig.fixture.pool)
        .await?;
    let (status, body) = rig.attach(PRIMARY).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(())
}

/// A commit that landed, then reported an error, with a reload that fails too: nothing may
/// guess. The gateway keeps reading closed routes and the touched identities stay owned until
/// the background worker has reloaded storage and decided, with no manual reload and no repeated
/// request.
#[tokio::test]
async fn a_commit_that_landed_but_errored_is_resolved_in_the_background_and_stays_closed_until_then()
-> anyhow::Result<()> {
    let block_reloads = |rig: &Rig| {
        rig.fixture
            .state
            .replicas
            .reload_failures
            .store(100_000, std::sync::atomic::Ordering::SeqCst);
    };
    let allow_reloads = |rig: &Rig| {
        rig.fixture
            .state
            .replicas
            .reload_failures
            .store(0, std::sync::atomic::Ordering::SeqCst);
    };
    // Detach: the proxy route was serving, the journal row lands, the answer is an error.
    let rig = rig().await?;
    rig.attached().await?;
    block_reloads(&rig);
    *rig.fixture.state.replicas.commit_fault.lock() = Some(CommitFault { reload_fails: true });
    let (status, _) = request(&rig, "detach").await;
    assert_ne!(status, StatusCode::OK);
    let replicas = &rig.fixture.state.replicas;
    assert!(replicas.open_operation(PROXY).await?.is_some(), "it landed");
    assert!(
        replicas.ownership().owner_of(PRIMARY).is_err(),
        "the reload failed, so the index is not trusted"
    );
    assert!(
        matches!(rig.proxy_resolution().await, ProxyResolution::Closed),
        "a gateway read in that interval finds the route that had been serving closed"
    );
    assert!(!rig.direct_resolves().await);
    // Storage can be read again. Nobody reloads and nobody repeats the request.
    allow_reloads(&rig);
    let resolved = until(|| async {
        rig.open_operation().await.ok().flatten().is_none() && rig.direct_resolves().await
    })
    .await;
    assert!(
        resolved,
        "the interrupted detach was finished in the background"
    );
    assert!(replicas.ownership().owner_of(PRIMARY).is_ok());
    assert!(replicas.members(PROXY).await?.is_empty());
    assert_eq!(rig.engine.login(), Login::Missing);

    // Attach: the reservation lands, the answer is an error; the member's own route, which
    // was serving, is closed and the instance counts as owned until the worker decides.
    let rig = rig_for_attach().await?;
    block_reloads(&rig);
    *rig.fixture.state.replicas.commit_fault.lock() = Some(CommitFault { reload_fails: true });
    let (status, _) = rig.attach(PRIMARY).await;
    assert_ne!(status, StatusCode::OK);
    let replicas = &rig.fixture.state.replicas;
    assert!(replicas.member(PRIMARY).await?.is_some(), "it landed");
    assert!(replicas.ownership().owner_of(PRIMARY).is_err());
    assert!(
        replicas.ownership().is_owned(PRIMARY),
        "an unresolved write keeps the instance owned"
    );
    assert!(!rig.direct_resolves().await);
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    allow_reloads(&rig);
    let served =
        until(|| async { matches!(rig.proxy_resolution().await, ProxyResolution::Found(_)) }).await;
    assert!(
        served,
        "the landed attachment was driven to its end in the background"
    );
    assert!(!rig.direct_resolves().await);
    assert!(rig.open_operation().await?.is_none());
    Ok(())
}

/// The same uncertainty when the write did NOT land: what was closed for it is given back, from
/// storage's own answer, without a restart.
#[tokio::test]
async fn an_ambiguous_commit_that_did_not_land_gives_back_what_was_closed_for_it()
-> anyhow::Result<()> {
    let set_reloads = |rig: &Rig, failures: usize| {
        rig.fixture
            .state
            .replicas
            .reload_failures
            .store(failures, std::sync::atomic::Ordering::SeqCst);
    };
    // Detach that did not land: the serving proxy route comes back as it was.
    let rig = rig().await?;
    rig.attached().await?;
    set_reloads(&rig, 100_000);
    *rig.fixture.state.replicas.commit_fault.lock() = Some(CommitFault { reload_fails: true });
    let (status, _) = request(&rig, "detach").await;
    assert_ne!(status, StatusCode::OK);
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    // Storage turns out to have rolled it back after all.
    sqlx::query("DELETE FROM replica_operations WHERE kind = 'detach'")
        .execute(&rig.fixture.pool)
        .await?;
    sqlx::query("UPDATE replica_proxies SET fenced = 0")
        .execute(&rig.fixture.pool)
        .await?;
    set_reloads(&rig, 0);
    let restored =
        until(|| async { matches!(rig.proxy_resolution().await, ProxyResolution::Found(_)) }).await;
    assert!(restored, "the route that was serving was restored");
    assert!(!rig.direct_resolves().await);

    // Attach that did not land: the member's own route comes back.
    let rig = rig_for_attach().await?;
    set_reloads(&rig, 100_000);
    *rig.fixture.state.replicas.commit_fault.lock() = Some(CommitFault { reload_fails: true });
    let (status, _) = rig.attach(PRIMARY).await;
    assert_ne!(status, StatusCode::OK);
    assert!(!rig.direct_resolves().await);
    sqlx::query("DELETE FROM replica_members")
        .execute(&rig.fixture.pool)
        .await?;
    sqlx::query("DELETE FROM replica_operations")
        .execute(&rig.fixture.pool)
        .await?;
    sqlx::query("UPDATE replica_proxies SET fenced = 0, cluster_json = NULL")
        .execute(&rig.fixture.pool)
        .await?;
    set_reloads(&rig, 0);
    let restored = until(|| async { rig.direct_resolves().await }).await;
    assert!(restored, "the member's own route was restored");
    Ok(())
}

async fn rig_for_attach() -> anyhow::Result<Rig> {
    let rig = rig().await?;
    rig.instance(PRIMARY).await?;
    rig.create_proxy().await;
    Ok(rig)
}

#[tokio::test]
async fn requests_queued_behind_a_paused_detach_act_on_what_it_left_across_two_clusters()
-> anyhow::Result<()> {
    let rig = Arc::new(rig().await?);
    rig.attached().await?;
    second_cluster(&rig).await?;
    let topology = format!("replica-proxy:{PROXY}");
    let (reached, release) = rig.engine.pause_at("remove_login");
    let spawn = |action: &'static str| {
        let rig = Arc::clone(&rig);
        tokio::spawn(async move {
            match action {
                "attach" => rig.attach(REPLICA).await,
                other => request(&rig, other).await,
            }
        })
    };
    let detach = spawn("detach");
    reached.notified().await;
    // Each request is queued behind the paused detach, in this order, before it is released.
    let attach = spawn("attach");
    assert!(until(|| async { rig.fixture.state.instance_locks.contenders(&topology) == 2 }).await);
    let rotate = spawn("rotate");
    assert!(until(|| async { rig.fixture.state.instance_locks.contenders(&topology) == 3 }).await);
    let delete = spawn("delete");
    assert!(until(|| async { rig.fixture.state.instance_locks.contenders(&topology) == 4 }).await);
    release.notify_one();
    let results = [
        ("detach", detach.await?),
        ("attach", attach.await?),
        ("rotate", rotate.await?),
        ("delete", delete.await?),
    ];
    // The attach found the proxy empty (the detach had finished), the rotation went to the
    // database through the new primary, and the delete took that primary back.
    for (name, (status, body)) in &results {
        assert_eq!(*status, StatusCode::OK, "{name}: {body}");
    }
    assert!(rig.fixture.state.replicas.proxy(PROXY).await?.is_none());
    assert!(rig.open_operation().await?.is_none());
    // Both physical clusters are clean, and each member serves its own endpoint again.
    assert_eq!(rig.engine.login_of(PRIMARY), Login::Missing);
    assert_eq!(rig.engine.login_of(REPLICA), Login::Missing);
    assert!(rig.engine.original_ok_of(PRIMARY) && rig.engine.original_ok_of(REPLICA));
    assert!(rig.direct_resolves().await);
    assert!(second_serves_directly(&rig).await);
    // The proxy is gone, and so is its reserved login.
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::NotProxy
    ));
    // Every change reached the cluster it was meant for, and only that one.
    assert_eq!(rig.engine.calls_on(PRIMARY, "install_login"), 1);
    assert_eq!(rig.engine.calls_on(PRIMARY, "set_password"), 0);
    assert_eq!(rig.engine.calls_on(REPLICA, "install_login"), 1);
    assert_eq!(rig.engine.calls_on(REPLICA, "set_password"), 1);
    assert_eq!(rig.engine.calls_on(REPLICA, "remove_login"), 1);
    Ok(())
}

#[tokio::test]
async fn a_rotation_and_a_delete_queued_behind_a_paused_attach_act_on_the_attached_primary()
-> anyhow::Result<()> {
    let rig = Arc::new(rig().await?);
    rig.instance(PRIMARY).await?;
    rig.create_proxy().await;
    let topology = format!("replica-proxy:{PROXY}");
    let (reached, release) = rig.engine.pause_at("install_login");
    let attach = tokio::spawn({
        let rig = Arc::clone(&rig);
        async move { rig.attach(PRIMARY).await }
    });
    reached.notified().await;
    // The rotation arrives while the proxy still has no primary in storage's eyes; it can
    // only be decided after the attach, and must not be acknowledged without reaching the
    // database.
    let rotate = tokio::spawn({
        let rig = Arc::clone(&rig);
        async move { request(&rig, "rotate").await }
    });
    assert!(until(|| async { rig.fixture.state.instance_locks.contenders(&topology) == 2 }).await);
    let delete = tokio::spawn({
        let rig = Arc::clone(&rig);
        async move { request(&rig, "delete").await }
    });
    assert!(until(|| async { rig.fixture.state.instance_locks.contenders(&topology) == 3 }).await);
    release.notify_one();
    for (name, (status, body)) in [
        ("attach", attach.await?),
        ("rotate", rotate.await?),
        ("delete", delete.await?),
    ] {
        assert_eq!(status, StatusCode::OK, "{name}: {body}");
    }
    assert_eq!(
        rig.engine.calls_on(PRIMARY, "set_password"),
        1,
        "the rotation reached the database"
    );
    assert_eq!(rig.engine.login_of(PRIMARY), Login::Missing);
    assert!(rig.fixture.state.replicas.proxy(PROXY).await?.is_none());
    assert!(rig.direct_resolves().await);
    Ok(())
}

/// A rotation of a proxy that has no member, paused after it observed that and before it writes,
/// with an attach arriving at that moment. The attach cannot slip in under the observation: it
/// queues on the topology lock, installs the login with the NEW password once the rotation has
/// stored it, and both are acknowledged for a password the database really accepts.
#[tokio::test]
async fn an_empty_rotation_paused_before_its_write_cannot_be_overtaken_by_an_attach()
-> anyhow::Result<()> {
    let rig = Arc::new(rig().await?);
    rig.instance(PRIMARY).await?;
    rig.create_proxy().await;
    let topology = format!("replica-proxy:{PROXY}");
    let gate = CommitGate::new();
    let (reached, release) = gate.handles();
    *rig.fixture.state.replicas.rotate_gate.lock() = Some(gate);
    let rotate = tokio::spawn({
        let rig = Arc::clone(&rig);
        async move { request(&rig, "rotate").await }
    });
    reached.notified().await;
    let attach = tokio::spawn({
        let rig = Arc::clone(&rig);
        async move { rig.attach(PRIMARY).await }
    });
    assert!(until(|| async { rig.fixture.state.instance_locks.contenders(&topology) == 2 }).await);
    assert!(
        rig.fixture.state.replicas.member(PRIMARY).await?.is_none(),
        "the attach has not started: the rotation still holds the proxy"
    );
    release.notify_one();
    let (rotated, attached) = (rotate.await?, attach.await?);
    assert_eq!(rotated.0, StatusCode::OK, "{rotated:?}");
    assert_eq!(attached.0, StatusCode::OK, "{attached:?}");
    assert!(
        rig.fixture
            .state
            .replicas
            .proxy_password_matches(PROXY, NEW_PASSWORD)
            .await?
    );
    assert_eq!(rig.engine.login(), Login::Managed(NEW_PASSWORD.to_string()));
    assert_eq!(rig.engine.calls("install_login"), 1);
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(_)
    ));
    Ok(())
}
