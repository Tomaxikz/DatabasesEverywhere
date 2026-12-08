//! Concurrency, cancellation, identity binding and failure ordering of the replica
//! operations, with deterministic barriers instead of sleeps where a race matters.

use std::sync::Arc;

use axum::http::{Method, StatusCode};
use parking_lot::Mutex;

use super::{
    boot::recover_groups,
    crash_tests::{assert_attached, operation, staged_attach},
    fake_engine::cluster,
    lifecycle_tests::rig,
    recovery,
    tests::{PRIMARY, PROXY, member_path},
};
use crate::{
    server::proxy_routes::ProxyResolution,
    storage::repositories::{MemberState, OpKind},
};

async fn eventually<F, Fut>(mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..300 {
        if check().await {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    false
}

#[tokio::test]
async fn a_client_that_gives_up_right_after_the_reservation_commit_still_gets_a_served_primary()
-> anyhow::Result<()> {
    let rig = Arc::new(rig().await?);
    rig.instance(PRIMARY).await?;
    rig.create_proxy().await;
    let gate = crate::storage::repositories::CommitGate::new();
    let (reached, release) = gate.handles();
    *rig.fixture.state.replicas.commit_gate.lock() = Some(gate);
    let request = tokio::spawn({
        let rig = Arc::clone(&rig);
        async move { rig.attach(PRIMARY).await }
    });
    reached.notified().await;
    // SQLite has the member; the request is abandoned before anything else happened.
    assert!(rig.fixture.state.replicas.member(PRIMARY).await?.is_some());
    request.abort();
    assert!(request.await.is_err());
    release.notify_one();
    let served =
        eventually(|| async { matches!(rig.proxy_resolution().await, ProxyResolution::Found(_)) })
            .await;
    assert!(
        served,
        "the attachment ran to completion without its client"
    );
    assert!(!rig.direct_resolves().await);
    assert!(rig.open_operation().await?.is_none());
    assert_eq!(
        rig.fixture.state.replicas.ownership().owner_of(PRIMARY)?,
        Some(PROXY.to_string())
    );
    Ok(())
}

#[tokio::test]
async fn recovery_fences_the_direct_route_before_any_database_work() -> anyhow::Result<()> {
    let rig = rig().await?;
    let op_id = staged_attach(&rig, "reserved", false).await?;
    assert!(
        rig.direct_resolves().await,
        "the direct route is still installed"
    );
    let seen: Arc<Mutex<Vec<(String, bool)>>> = Arc::default();
    {
        let store = rig.fixture.store.clone();
        let seen = Arc::clone(&seen);
        rig.engine.0.lock().on_call = Some(Arc::new(move |method| {
            let fenced = futures::executor::block_on(store.routes_fenced(PRIMARY));
            seen.lock().push((method.to_string(), fenced));
        }));
    }
    let summary = recover_groups(&rig.fixture.state).await;
    assert_eq!(summary.resumed, 1);
    let calls = seen.lock().clone();
    assert!(!calls.is_empty());
    for (method, fenced) in calls {
        assert!(
            fenced,
            "{method} ran while the direct route was still serving"
        );
    }
    assert_attached(&rig, &op_id).await
}

#[tokio::test]
async fn a_drain_timeout_is_a_retryable_failure_that_keeps_the_route_fenced() -> anyhow::Result<()>
{
    let rig = rig().await?;
    rig.attached().await?;
    // A session that ignores cancellation and never ends.
    let sessions = rig.fixture.state.gateway_supervisor.tenant_sessions();
    let stuck = sessions.open(PRIMARY);
    let uri = member_path(&format!("/{PRIMARY}"));
    let (status, _) = rig.fixture.call(Method::DELETE, &uri, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    assert_eq!(
        rig.open_operation().await?.map(|(kind, _)| kind),
        Some(OpKind::Detach)
    );
    assert_eq!(
        rig.engine.calls("remove_login"),
        0,
        "the login stayed in place"
    );
    drop(stuck);
    let (status, _) = rig.fixture.call(Method::DELETE, &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(rig.direct_resolves().await);
    Ok(())
}

#[tokio::test]
async fn a_rollback_that_cannot_verify_the_original_login_stays_retryable_and_fenced()
-> anyhow::Result<()> {
    let rig = rig().await?;
    let op_id = staged_attach(&rig, "role_installed", false).await?;
    {
        let mut engine = rig.engine.0.lock();
        engine.original_ok = false;
        engine.restore_works = false;
    }
    let uri = member_path(&format!("/{PRIMARY}"));
    let (status, _) = rig.fixture.call(Method::DELETE, &uri, None).await;
    assert_ne!(
        status,
        StatusCode::OK,
        "no success while neither route works"
    );
    // Still owned, still journaled, still fenced: nothing was released.
    assert_eq!(
        format!("{:?}", operation(&rig, &op_id).await?.outcome),
        "Blocked"
    );
    assert!(rig.fixture.state.replicas.member(PRIMARY).await?.is_some());
    assert!(
        rig.fixture
            .state
            .replicas
            .ownership()
            .owner_of(PRIMARY)?
            .is_some()
    );
    assert!(!rig.direct_resolves().await);
    // Once the credential can be verified, the same request completes the rollback.
    rig.engine.0.lock().restore_works = true;
    let (status, _) = rig.fixture.call(Method::DELETE, &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        format!("{:?}", operation(&rig, &op_id).await?.outcome),
        "RolledBack"
    );
    assert!(rig.direct_resolves().await);
    Ok(())
}

#[tokio::test]
async fn detach_restores_the_original_credential_the_application_changed() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    // The application changed the tenant's password through its proxy session.
    rig.engine.0.lock().original_ok = false;
    let (status, _) = rig
        .fixture
        .call(Method::DELETE, &member_path(&format!("/{PRIMARY}")), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rig.engine.calls("restore_original"), 1);
    assert!(rig.engine.0.lock().original_ok);
    assert!(rig.direct_resolves().await);

    // If restoring does not work, the detach does not release the member.
    let rig = self::rig().await?;
    rig.attached().await?;
    {
        let mut engine = rig.engine.0.lock();
        engine.original_ok = false;
        engine.restore_works = false;
    }
    let uri = member_path(&format!("/{PRIMARY}"));
    let (status, _) = rig.fixture.call(Method::DELETE, &uri, None).await;
    assert_ne!(status, StatusCode::OK);
    assert!(rig.fixture.state.replicas.member(PRIMARY).await?.is_some());
    assert!(!rig.direct_resolves().await);
    rig.engine.0.lock().restore_works = true;
    let (status, _) = rig.fixture.call(Method::DELETE, &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(rig.direct_resolves().await);
    Ok(())
}

#[tokio::test]
async fn an_enabled_primary_that_stops_withdraws_its_route_and_reopens_only_after_verification()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    rig.engine.set_running(false);
    recovery::member_event(&rig.fixture.state, PRIMARY).await;
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    let member = rig
        .fixture
        .state
        .replicas
        .member(PRIMARY)
        .await?
        .expect("member");
    assert_eq!(member.state, MemberState::NotRunning);

    // It comes back as a different cluster: the route stays closed and the state says why.
    rig.engine.set_running(true);
    let mut replaced = cluster();
    replaced.database_oid = 99_999;
    rig.engine.0.lock().inspect = Ok(replaced);
    recovery::member_event(&rig.fixture.state, PRIMARY).await;
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    let member = rig
        .fixture
        .state
        .replicas
        .member(PRIMARY)
        .await?
        .expect("member");
    assert_eq!(member.state, MemberState::Failed);

    // The same cluster again: verified, reopened, ready.
    rig.engine.0.lock().inspect = Ok(cluster());
    recovery::member_event(&rig.fixture.state, PRIMARY).await;
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(_)
    ));
    let member = rig
        .fixture
        .state
        .replicas
        .member(PRIMARY)
        .await?
        .expect("member");
    assert_eq!((member.state, member.message), (MemberState::Ready, None));
    Ok(())
}

#[tokio::test]
async fn an_unwritable_member_state_is_retried_until_it_lands() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    // The disk watchdog stopped the container, and the state write fails: its table is
    // briefly unavailable.
    rig.engine.set_running(false);
    sqlx::query("ALTER TABLE replica_members RENAME TO replica_members_away")
        .execute(&rig.fixture.pool)
        .await?;
    recovery::note_member_stopped(
        &rig.fixture.state,
        PRIMARY,
        "Stopped because its disk limit was reached.",
    )
    .await;
    sqlx::query("ALTER TABLE replica_members_away RENAME TO replica_members")
        .execute(&rig.fixture.pool)
        .await?;
    let landed = eventually(|| async {
        rig.fixture
            .state
            .replicas
            .member(PRIMARY)
            .await
            .ok()
            .flatten()
            .is_some_and(|member| member.state == MemberState::NotRunning)
    })
    .await;
    assert!(landed, "the dropped write was retried, not forgotten");
    Ok(())
}

#[tokio::test]
async fn an_enabled_node_without_proxies_reads_no_replica_tables_at_boot() -> anyhow::Result<()> {
    let rig = rig().await?;
    // Break every replica table: any query against one would fail loudly.
    for statement in [
        "ALTER TABLE replica_operations RENAME TO replica_operations_away",
        "ALTER TABLE replica_members RENAME TO replica_members_away",
        "ALTER TABLE replica_proxies RENAME TO replica_proxies_away",
    ] {
        sqlx::query(statement).execute(&rig.fixture.pool).await?;
    }
    let summary = recover_groups(&rig.fixture.state).await;
    assert_eq!(summary, super::boot::GroupRecovery::default());
    Ok(())
}
