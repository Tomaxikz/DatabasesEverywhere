//! Container events for enrolled members through the production dispatcher, the coalesced
//! status writes that follow them, and the boot replay's handling of an unreadable journal row.

use std::sync::Arc;

use super::{
    boot::recover_groups,
    crash_tests::{assert_attached, operation, original_json, staged_attach},
    fake_engine::{Login, cluster},
    fencing_tests::until,
    lifecycle_tests::rig,
    operations::Plan,
    recovery::{self, EventOutcome},
    tests::{LOGIN, PRIMARY, PROXY},
};
use crate::{
    daemon::reconcile_container_state,
    server::proxy_routes::ProxyResolution,
    storage::repositories::{Expect, MemberState, NewOperation, OpKind, PrimaryReservation},
};

async fn state_of(rig: &super::lifecycle_tests::Rig) -> anyhow::Result<MemberState> {
    Ok(rig
        .fixture
        .state
        .replicas
        .member(PRIMARY)
        .await?
        .expect("member")
        .state)
}

#[tokio::test]
async fn an_enrolled_members_events_reach_its_group_through_the_dispatcher() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    let state = &rig.fixture.state;
    rig.engine.set_running(false);
    reconcile_container_state(state, PRIMARY, None).await?;
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    assert_eq!(state_of(&rig).await?, MemberState::NotRunning);
    assert!(
        !rig.direct_resolves().await,
        "the dispatcher never opens it directly"
    );

    rig.engine.set_running(true);
    reconcile_container_state(state, PRIMARY, None).await?;
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(_)
    ));
    assert_eq!(state_of(&rig).await?, MemberState::Ready);
    assert!(!rig.direct_resolves().await);
    Ok(())
}

#[tokio::test]
async fn an_event_that_waited_for_the_instance_lock_while_the_member_was_enrolled_is_handled_by_the_group()
-> anyhow::Result<()> {
    let rig = Arc::new(rig().await?);
    rig.instance(PRIMARY).await?;
    rig.create_proxy().await;
    let state = rig.fixture.state.clone();
    // The event sees an ordinary instance and waits for its lock, which something holds.
    let held = state.instance_locks.lock(PRIMARY).await;
    let event = tokio::spawn({
        let state = state.clone();
        async move { reconcile_container_state(&state, PRIMARY, None).await }
    });
    assert!(until(|| async { state.instance_locks.contenders(PRIMARY) == 2 }).await);
    // While it waits, the instance is enrolled and its attachment completes.
    let metadata = state.instances.get(PRIMARY).await.expect("instance");
    let op = state
        .replicas
        .reserve_primary(&PrimaryReservation {
            operation: NewOperation {
                op_id: "aaaaaaaa-0000-4000-8000-000000000001",
                proxy_id: PROXY,
                instance_id: Some(PRIMARY),
                kind: OpKind::AttachPrimary,
                actor: "panel",
                plan_json: &Plan::new(LOGIN, PRIMARY).to_json(),
                pending_secret: None,
                expect: Expect {
                    epoch: 1,
                    primary: None,
                },
            },
            original_json: &original_json(&metadata.created_at),
            cluster_json: &cluster().to_json(),
            expected_updated_at: &metadata.updated_at,
        })
        .await?;
    let mut op = op;
    super::attach::run(&state, &mut op).await.expect("attach");
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(_)
    ));
    // The container stops and the lock is released: the event is not dropped as "owned,
    // not my business"; it is dispatched again to the group, which closes the route.
    rig.engine.set_running(false);
    drop(held);
    event.await??;
    assert!(
        matches!(rig.proxy_resolution().await, ProxyResolution::Closed),
        "the enabled member lost its event"
    );
    assert_eq!(state_of(&rig).await?, MemberState::NotRunning);
    Ok(())
}

#[tokio::test]
async fn an_event_for_an_old_owner_never_touches_a_replacement_membership() -> anyhow::Result<()> {
    let rig = Arc::new(rig().await?);
    rig.attached().await?;
    let state = rig.fixture.state.clone();
    let topology = format!("replica-proxy:{PROXY}");
    let held = state.instance_locks.lock(&topology).await;
    rig.engine.set_running(false);
    let event = tokio::spawn({
        let state = state.clone();
        async move { recovery::member_event(&state, PRIMARY).await }
    });
    assert!(until(|| async { state.instance_locks.contenders(&topology) == 2 }).await);
    // While the event waits, the instance leaves the group and joins another.
    let ownership = state.replicas.ownership();
    ownership.remove_member(PRIMARY);
    ownership.insert_member(PRIMARY, "7a2e5c1b-1b2c-4d3e-8f4a-5b6c7d8e9f03");
    drop(held);
    assert_eq!(event.await?, EventOutcome::NotOwned);
    assert_eq!(
        state_of(&rig).await?,
        MemberState::Ready,
        "the old owner's event wrote nothing against the new membership"
    );
    Ok(())
}

#[tokio::test]
async fn a_failed_ready_write_withdraws_instead_of_publishing_and_a_retry_lands_the_failure()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    let state = &rig.fixture.state;
    rig.fixture.store.withdraw_proxy_route(LOGIN).await;
    sqlx::query(
        "CREATE TRIGGER refuse_state BEFORE UPDATE OF state ON replica_members \
         BEGIN SELECT RAISE(ABORT, 'state unavailable'); END",
    )
    .execute(&rig.fixture.pool)
    .await?;
    reconcile_container_state(state, PRIMARY, None).await?;
    assert!(
        matches!(rig.proxy_resolution().await, ProxyResolution::Closed),
        "Ready could not be recorded, so the route did not open"
    );
    assert_eq!(
        state_of(&rig).await?,
        MemberState::Ready,
        "storage is as it was"
    );
    // The failure is reported as soon as storage accepts it, by the one worker.
    assert!(state.replicas.ownership().pending_state(PRIMARY).is_some());
    sqlx::query("DROP TRIGGER refuse_state")
        .execute(&rig.fixture.pool)
        .await?;
    assert!(until(|| async { state_of(&rig).await.ok() == Some(MemberState::Failed) }).await);
    assert!(until(|| async { state.replicas.ownership().pending_state(PRIMARY).is_none() }).await);
    // The next verified event publishes, after recording Ready.
    reconcile_container_state(state, PRIMARY, None).await?;
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(_)
    ));
    assert_eq!(state_of(&rig).await?, MemberState::Ready);
    Ok(())
}

#[tokio::test]
async fn an_activation_that_does_not_verify_leaves_the_route_withdrawn() -> anyhow::Result<()> {
    // A different cluster.
    let rig = rig().await?;
    rig.attached().await?;
    let mut replaced = cluster();
    replaced.system_identifier = "7599999999999999999".to_string();
    rig.engine.0.lock().inspect = Ok(replaced);
    reconcile_container_state(&rig.fixture.state, PRIMARY, None).await?;
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    assert_eq!(state_of(&rig).await?, MemberState::Failed);
    // A reverted password.
    let rig = self::rig().await?;
    rig.attached().await?;
    rig.engine
        .set_login(Login::Managed("a password from before".to_string()));
    reconcile_container_state(&rig.fixture.state, PRIMARY, None).await?;
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    assert_eq!(state_of(&rig).await?, MemberState::Failed);
    Ok(())
}

#[tokio::test]
async fn failing_state_writes_coalesce_into_one_worker_and_one_pending_write_per_member()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    let state = &rig.fixture.state;
    rig.engine.set_running(false);
    sqlx::query("ALTER TABLE replica_members RENAME TO replica_members_away")
        .execute(&rig.fixture.pool)
        .await?;
    for round in 0..50 {
        recovery::note_member_stopped(state, PRIMARY, &format!("stopped, round {round}")).await;
    }
    let ownership = state.replicas.ownership();
    assert_eq!(ownership.pending_states().len(), 1);
    assert_eq!(
        ownership
            .pending_state(PRIMARY)
            .map(|pending| pending.message),
        Some("stopped, round 49".to_string()),
        "the newest observation replaced the older ones"
    );
    assert_eq!(ownership.state_workers_started(), 1);
    sqlx::query("ALTER TABLE replica_members_away RENAME TO replica_members")
        .execute(&rig.fixture.pool)
        .await?;
    assert!(until(|| async { state_of(&rig).await.ok() == Some(MemberState::NotRunning) }).await);
    assert!(until(|| async { ownership.pending_states().is_empty() }).await);
    assert_eq!(
        ownership.state_workers_started(),
        1,
        "still the same worker"
    );
    Ok(())
}

#[tokio::test]
async fn a_stale_stop_note_never_overwrites_a_later_verified_ready() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    let state = &rig.fixture.state;
    rig.engine.set_running(false);
    sqlx::query("ALTER TABLE replica_members RENAME TO replica_members_away")
        .execute(&rig.fixture.pool)
        .await?;
    recovery::note_member_stopped(state, PRIMARY, "stopped").await;
    // The database is back and verified before the note could be written.
    rig.engine.set_running(true);
    sqlx::query("ALTER TABLE replica_members_away RENAME TO replica_members")
        .execute(&rig.fixture.pool)
        .await?;
    reconcile_container_state(state, PRIMARY, None).await?;
    assert_eq!(state_of(&rig).await?, MemberState::Ready);
    assert!(until(|| async { state.replicas.ownership().pending_states().is_empty() }).await);
    assert_eq!(
        state_of(&rig).await?,
        MemberState::Ready,
        "the earlier observation did not land afterwards"
    );
    Ok(())
}

#[tokio::test]
async fn a_pending_write_never_reaches_a_re_enrolled_or_replaced_membership() -> anyhow::Result<()>
{
    let rig = rig().await?;
    rig.attached().await?;
    let state = &rig.fixture.state;
    let ownership = state.replicas.ownership();
    let stale = ownership.queue_state(PRIMARY, PROXY, MemberState::Failed, "old membership");
    let pending = ownership.pending_state(PRIMARY).expect("pending");
    assert_eq!(pending.seq, stale);
    // Detached and enrolled again under the same instance id.
    let (status, _) = super::fencing_tests::request(&rig, "detach").await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert!(
        ownership.pending_state(PRIMARY).is_none(),
        "the membership ended"
    );
    let (status, _) = rig.attach(PRIMARY).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert!(
        recovery::retry_state(state, PRIMARY, &pending).await,
        "a write from an earlier membership is finished without being applied"
    );
    assert_eq!(state_of(&rig).await?, MemberState::Ready);
    // A pending write naming another proxy is dropped without a write.
    let other = ownership.queue_state(
        PRIMARY,
        "7a2e5c1b-1b2c-4d3e-8f4a-5b6c7d8e9f03",
        MemberState::Failed,
        "x",
    );
    let pending = ownership.pending_state(PRIMARY).expect("pending");
    assert_eq!(pending.seq, other);
    assert!(recovery::retry_state(state, PRIMARY, &pending).await);
    assert_eq!(state_of(&rig).await?, MemberState::Ready);
    assert!(ownership.pending_state(PRIMARY).is_none());
    Ok(())
}

#[tokio::test]
async fn a_journal_row_that_cannot_be_read_at_boot_is_retried_then_counted_with_its_id()
-> anyhow::Result<()> {
    // A transient read error is retried and the operation still resumes.
    let rig = rig().await?;
    let op_id = staged_attach(&rig, "role_installed", false).await?;
    rig.fixture
        .state
        .replicas
        .operation_read_faults
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let summary = recover_groups(&rig.fixture.state).await;
    assert_eq!((summary.resumed, summary.failed), (1, 0));
    assert!(summary.unreadable_operations.is_empty());
    assert_attached(&rig, &op_id).await?;

    // A row that stays unreadable is not "no work": it is counted, named and stays open.
    let rig = self::rig().await?;
    let op_id = staged_attach(&rig, "role_installed", false).await?;
    rig.fixture
        .state
        .replicas
        .operation_read_faults
        .store(3, std::sync::atomic::Ordering::SeqCst);
    let summary = recover_groups(&rig.fixture.state).await;
    assert_eq!((summary.resumed, summary.failed), (0, 1));
    assert_eq!(summary.unreadable_operations.as_slice(), [op_id.as_str()]);
    assert_eq!(
        format!("{:?}", operation(&rig, &op_id).await?.outcome),
        "Running",
        "it stays fenced and open"
    );
    // The next start (or the panel's retry) finishes it.
    let summary = recover_groups(&rig.fixture.state).await;
    assert_eq!(summary.resumed, 1);
    assert_attached(&rig, &op_id).await?;
    Ok(())
}

/// The worker is released exactly once per claim. While it sits between its last pass and its
/// release, a new failure must not start a second worker, and the work queued in that interval is
/// still done by the same claim holder afterwards.
#[tokio::test]
async fn the_worker_is_released_once_and_work_queued_while_it_exits_is_not_stranded()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    let state = &rig.fixture.state;
    let ownership = state.replicas.ownership();
    rig.engine.set_running(false);
    let away = |away: bool| {
        let statement: &'static str = if away {
            "ALTER TABLE replica_members RENAME TO replica_members_away"
        } else {
            "ALTER TABLE replica_members_away RENAME TO replica_members"
        };
        let pool = rig.fixture.pool.clone();
        async move { sqlx::query(statement).execute(&pool).await }
    };
    away(true).await?;
    recovery::note_member_stopped(state, PRIMARY, "first").await;
    let (reached, release) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    *ownership.worker_exit_gate.lock() = Some((Arc::clone(&reached), Arc::clone(&release)));
    away(false).await?;
    // The worker lands the first write, finds nothing left, and stops at the gate, holding its claim.
    reached.notified().await;
    assert_eq!(state_of(&rig).await?, MemberState::NotRunning);
    assert!(ownership.pending_states().is_empty());
    // A second failure arrives in exactly that interval.
    away(true).await?;
    recovery::note_member_stopped(state, PRIMARY, "second").await;
    assert_eq!(
        ownership.state_workers_started(),
        1,
        "no second worker while the first still holds the claim"
    );
    release.notify_one();
    away(false).await?;
    let landed = until(|| async {
        state
            .replicas
            .member(PRIMARY)
            .await
            .ok()
            .flatten()
            .and_then(|member| member.message)
            .as_deref()
            == Some("second")
    })
    .await;
    assert!(
        landed,
        "the work queued while the worker was leaving was done"
    );
    assert_eq!(ownership.workers_peak(), 1, "never two workers at once");
    assert!(until(|| async { !ownership.has_background_work() }).await);
    Ok(())
}

/// A transient failure to read the group during a container event leaves nothing closed forever:
/// the event is queued and the worker reopens a healthy group without another event.
#[tokio::test]
async fn an_event_whose_group_could_not_be_read_is_retried_until_the_group_reopens()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    let state = &rig.fixture.state;
    sqlx::query("ALTER TABLE replica_proxies RENAME TO replica_proxies_away")
        .execute(&rig.fixture.pool)
        .await?;
    reconcile_container_state(state, PRIMARY, None).await?;
    assert!(
        matches!(rig.proxy_resolution().await, ProxyResolution::Closed),
        "withdrawn while the group cannot be read"
    );
    assert_eq!(state.replicas.ownership().pending_events(), [PRIMARY]);
    sqlx::query("ALTER TABLE replica_proxies_away RENAME TO replica_proxies")
        .execute(&rig.fixture.pool)
        .await?;
    // No further event, no request: the queued one is handled and the route reopens.
    let reopened =
        until(|| async { matches!(rig.proxy_resolution().await, ProxyResolution::Found(_)) }).await;
    assert!(reopened);
    assert_eq!(state_of(&rig).await?, MemberState::Ready);
    assert!(until(|| async { !state.replicas.ownership().has_background_work() }).await);
    Ok(())
}
