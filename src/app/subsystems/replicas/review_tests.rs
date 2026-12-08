//! Regression tests for the final review's findings, each of which fails without its fix.

use axum::http::{Method, StatusCode};
use serde_json::json;

use super::{
    boot::recover_groups,
    detach_replica::promote_copy,
    group_tests::THIRD,
    lifecycle_tests::{Rig, rig},
    physical::{Barrier, LinkNames, Lsn},
    tests::{PRIMARY, PROXY, REPLICA, member_path},
};
use crate::{
    server::proxy_routes::ProxyResolution,
    storage::repositories::{MemberRole, MemberState},
};

const THIRD_SYSID: &str = "7500000000000000003";

async fn serving(rig: &Rig, id: &str) -> bool {
    matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(target) if target.instance_id == id
    )
}

/// 2: unlogged data created by a session open at admission, after the check and before the
/// drain, is found with the proxy fenced and the writers gone, and the switchover is put back.
#[tokio::test]
async fn unlogged_data_created_after_admission_stops_a_switchover_before_its_barrier()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    let (reached, release) = rig.engine.pause_at("drain_clients");
    let call = rig.promote(REPLICA);
    let race = async {
        reached.notified().await;
        rig.engine
            .with_cluster(PRIMARY, |cluster| cluster.unlogged = 1);
        release.notify_one();
    };
    let ((status, body), ()) = tokio::join!(call, race);
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "unlogged_data_unsupported");
    assert!(serving(&rig, PRIMARY).await);
    assert_eq!(rig.state_of(PRIMARY).await?.0, MemberRole::Primary);
    assert!(
        rig.engine
            .with_cluster(PRIMARY, |c| c.running && !c.in_recovery)
    );
    assert!(rig.open_operation().await?.is_none());
    Ok(())
}

#[tokio::test]
async fn detach_checks_the_drained_source_and_reopens_it_on_refusal() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    let (draining, resume) = rig.engine.pause_at("drain_clients");
    let race = async {
        draining.notified().await;
        assert!(!serving(&rig, PRIMARY).await);
        rig.engine.with_cluster(PRIMARY, |c| c.unlogged = 1);
        resume.notify_one();
    };
    let ((status, body), ()) = tokio::join!(rig.delete_member(REPLICA), race);
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "unlogged_data_unsupported");
    assert!(serving(&rig, PRIMARY).await);
    assert!(rig.open_operation().await?.is_none());
    assert_eq!(rig.state_of(REPLICA).await?.0, MemberRole::Replica);
    rig.engine.with_cluster(PRIMARY, |c| {
        c.unlogged = 0;
        c.prepared = 1;
    });
    let (status, body) = rig.delete_member(REPLICA).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "prepared_transactions_present");
    assert!(serving(&rig, PRIMARY).await);
    rig.engine.with_cluster(PRIMARY, |c| c.prepared = 0);
    assert_eq!(rig.delete_member(REPLICA).await.0, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn detach_keeps_the_source_fenced_until_the_stream_is_closed_on_retry() -> anyhow::Result<()>
{
    let rig = rig().await?;
    rig.ready_group(false).await?;
    rig.engine.fail("relay_close", false);
    let (status, _) = rig.delete_member(REPLICA).await;
    assert_ne!(status, StatusCode::OK);
    let op = rig
        .fixture
        .state
        .replicas
        .open_operation(PROXY)
        .await?
        .expect("open detach");
    assert_eq!(op.step, "replay_verified");
    assert!(!serving(&rig, PRIMARY).await);
    super::recovery::member_event(&rig.fixture.state, PRIMARY).await;
    assert!(!serving(&rig, PRIMARY).await);
    recover_groups(&rig.fixture.state).await;
    assert!(serving(&rig, PRIMARY).await);
    assert!(rig.open_operation().await?.is_none());
    rig.assert_own(REPLICA, false);
    Ok(())
}

/// 3: replay on another timeline of the same cluster is not replay of the barrier; a writable
/// copy only counts as an interrupted promotion on the barrier's successor timeline.
#[tokio::test]
async fn replay_evidence_is_bound_to_the_barriers_timeline() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    rig.engine
        .with_cluster(REPLICA, |cluster| cluster.pin_timeline = Some(9));
    rig.engine.write_row(PRIMARY, "later");
    let (status, body) = rig.delete_member(REPLICA).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("replica_not_caught_up"))
    );
    assert_eq!(rig.state_of(REPLICA).await?.0, MemberRole::Replica);
    rig.engine
        .with_cluster(REPLICA, |cluster| cluster.pin_timeline = None);

    // Resuming after the copy is already writable: it must be the barrier's promotion, which
    // its timeline history shows (parent and fork position), not just a later timeline.
    let barrier = Barrier {
        system_identifier: super::seed_tests::SYSID.to_string(),
        timeline: 1,
        lsn: Lsn(100),
    };
    let op = crate::storage::repositories::OperationRecord {
        op_id: "aaaaaaaa-0000-4000-8000-000000000001".to_string(),
        proxy_id: PROXY.to_string(),
        instance_id: Some(REPLICA.to_string()),
        kind: crate::storage::repositories::OpKind::Detach,
        step: "promote_intent".to_string(),
        seq: 0,
        actor: "t".to_string(),
        outcome: crate::storage::repositories::OpOutcome::Running,
    };
    let cluster = super::topology::cluster_of(&rig.fixture.state, PROXY)
        .await
        .map_err(|error| anyhow::anyhow!("{}", error.api))?;
    let link = LinkNames::for_member(REPLICA);
    let resume = |timeline: u32, fork: Option<(u32, u64)>| {
        rig.engine.with_cluster(REPLICA, |c| {
            c.in_recovery = false;
            c.timeline = timeline;
            c.fork = fork;
        });
        promote_copy(&rig.fixture.state, &op, &cluster, &link, &barrier)
    };
    // Still on the barrier's timeline, or on a later one with no history to show for it.
    assert!(resume(1, None).await.is_err());
    assert!(resume(2, None).await.is_err());
    // It forked from the right timeline but before the barrier, then advanced on its own.
    assert!(resume(2, Some((1, 50))).await.is_err());
    // It forked after the barrier from another timeline.
    assert!(resume(2, Some((7, 150))).await.is_err());
    // A later timeline than the barrier's direct successor.
    assert!(resume(3, Some((2, 150))).await.is_err());
    // The barrier's own promotion: parent timeline 1, forked at or after the barrier.
    assert!(resume(2, Some((1, 100))).await.is_ok());
    assert!(resume(2, Some((1, 4000))).await.is_ok());
    // Timeline numbers may skip when another child already exists.
    assert!(resume(10, Some((1, 4000))).await.is_ok());
    // A copy still recovering on a divergent timeline is not promoted at all.
    rig.engine.with_cluster(REPLICA, |c| {
        c.in_recovery = true;
        c.recovery = Some(("x".into(), "y".into()));
        c.pin_timeline = Some(5);
    });
    assert!(
        promote_copy(&rig.fixture.state, &op, &cluster, &link, &barrier)
            .await
            .is_err()
    );
    assert!(rig.engine.with_cluster(REPLICA, |c| c.in_recovery));
    Ok(())
}

/// 5: a queued target that stopped while it waited is started under the fence and inspected
/// again before anything is replaced.
#[tokio::test]
async fn a_queued_target_that_stopped_is_inspected_again_before_it_is_replaced()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    rig.add_candidate(THIRD, THIRD_SYSID).await?;
    let (reached, release) = rig.engine.pause_at("copy_stage");
    assert_eq!(rig.add_replica(REPLICA, true).await.0, StatusCode::ACCEPTED);
    reached.notified().await;
    assert_eq!(rig.add_replica(THIRD, false).await.0, StatusCode::ACCEPTED);
    // While it waits it acquires data and stops.
    rig.engine.with_cluster(THIRD, |cluster| {
        cluster.holds = vec!["relations".to_string()];
        cluster.running = false;
    });
    release.notify_one();
    rig.settle().await;
    assert!(rig.fixture.state.replicas.member(THIRD).await?.is_none());
    rig.assert_own(THIRD, true);
    assert!(rig.resolves_directly(THIRD).await);
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Ready);
    Ok(())
}

/// 6: a committed replica whose cleanup failed is finished and then detached; nothing is rolled
/// back, and it leaves with the primary's data under its own name.
#[tokio::test]
async fn deleting_a_committed_replica_finishes_its_cleanup_and_detaches_it() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    let engine = rig.engine.clone();
    let hook_engine = engine.clone();
    engine.0.lock().on_call = Some(std::sync::Arc::new(move |method: &str| {
        if method == "delete_old" {
            hook_engine.die_at(0, false);
        }
    }));
    assert_eq!(rig.add_replica(REPLICA, true).await.0, StatusCode::ACCEPTED);
    rig.settle().await;
    engine.0.lock().on_call = None;
    engine.revive();
    let open = rig
        .fixture
        .state
        .replicas
        .open_operation(PROXY)
        .await?
        .expect("blocked at committed");
    assert_eq!(open.step, "committed");
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Ready);
    let (status, body) = rig.delete_member(REPLICA).await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    rig.assert_own(REPLICA, false);
    assert!(
        rig.engine.rows(REPLICA).contains(&"row-2".to_string()),
        "the primary's data is kept"
    );
    rig.engine.dirs_of(REPLICA, |dirs| {
        assert!(dirs.old.is_none() && dirs.failed.is_none())
    });
    assert!(rig.open_operation().await?.is_none());
    Ok(())
}

/// 7: cancelling a queued rebuild keeps its member until it is converted; only an addition that
/// never started is released outright. Decided from the persisted plan, in one transaction.
#[tokio::test]
async fn cancelling_a_queued_rebuild_keeps_the_member_and_an_addition_releases_it()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(true).await?;
    let replicas = &rig.fixture.state.replicas;
    let members = replicas.member_details(PROXY).await?;
    let roster: Vec<(String, String)> = members
        .iter()
        .map(|m| {
            (
                m.instance_id.clone(),
                if m.primary { "primary" } else { "replica" }.to_string(),
            )
        })
        .collect();
    let epoch = replicas.proxy(PROXY).await?.expect("proxy").epoch;
    // A running operation keeps the others queued.
    let blocker = replicas
        .begin_group_operation(&crate::storage::repositories::GroupOperation {
            op_id: "bbbbbbbb-0000-4000-8000-000000000001",
            proxy_id: PROXY,
            instance_id: REPLICA,
            kind: crate::storage::repositories::OpKind::Seed,
            actor: "t",
            plan_json: &super::seed::SeedPlan::new(super::seed::SeedKind::Rebuild, "x", REPLICA)
                .to_json(),
            wipe: false,
            expected_epoch: epoch,
            expected_members: &roster,
            fence_proxy: false,
            queueable: true,
        })
        .await?;
    assert_eq!(
        blocker.outcome,
        crate::storage::repositories::OpOutcome::Running
    );
    let queue = |op_id: &'static str, kind| {
        let plan = super::seed::SeedPlan::new(kind, "x", THIRD).to_json();
        let (roster, replicas) = (roster.clone(), replicas.clone());
        async move {
            replicas
                .begin_group_operation(&crate::storage::repositories::GroupOperation {
                    op_id,
                    proxy_id: PROXY,
                    instance_id: THIRD,
                    kind: crate::storage::repositories::OpKind::Seed,
                    actor: "t",
                    plan_json: &plan,
                    wipe: false,
                    expected_epoch: epoch,
                    expected_members: &roster,
                    fence_proxy: false,
                    queueable: true,
                })
                .await
        }
    };
    let rebuild = queue(
        "cccccccc-0000-4000-8000-000000000001",
        super::seed::SeedKind::Rebuild,
    )
    .await?;
    assert_eq!(
        rebuild.outcome,
        crate::storage::repositories::OpOutcome::Queued
    );
    assert!(
        !replicas.cancel_queued(&rebuild).await?,
        "a rebuild is not released"
    );
    assert!(replicas.member(THIRD).await?.is_some());
    let addition = queue(
        "dddddddd-0000-4000-8000-000000000001",
        super::seed::SeedKind::Add,
    )
    .await?;
    assert!(
        replicas.cancel_queued(&addition).await?,
        "an addition that never started is"
    );
    assert!(replicas.member(THIRD).await?.is_none());
    Ok(())
}

/// 8: a lost slot is reported failed, an explicit retry reseeds the follower, and every slot's
/// WAL retention is capped.
#[tokio::test]
async fn a_failed_follower_is_reseeded_by_an_explicit_retry_and_slots_are_capped()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    assert!(rig.engine.with_cluster(PRIMARY, |c| c.wal_keep_mb > 0));
    let slot = LinkNames::for_member(REPLICA).slot;
    rig.engine.with_cluster(PRIMARY, |c| {
        c.lost_slots.insert(slot.clone());
    });
    rig.engine.write_row(PRIMARY, "after the loss");
    recover_groups(&rig.fixture.state).await;
    let (_, body) = rig.fixture.call(Method::GET, &member_path(""), None).await;
    assert_eq!(body["members"][1]["state"], "failed", "{body}");
    // Detach refuses a follower that cannot reach a barrier; the retry reseeds it.
    let (status, body) = rig.add_replica(REPLICA, false).await;
    assert_eq!((status, body), (StatusCode::ACCEPTED, json!({})));
    rig.settle().await;
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Ready);
    assert!(rig.engine.with_cluster(PRIMARY, |c| c.lost_slots.is_empty()
        && c.slots.contains_key(&slot)));
    assert!(
        rig.engine
            .rows(REPLICA)
            .contains(&"after the loss".to_string())
    );
    Ok(())
}

/// 9: a slot of the member's name that the daemon did not create is refused at admission, and
/// no cleanup path touches it.
#[tokio::test]
async fn a_slot_the_daemon_did_not_create_is_refused_and_never_dropped() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    let slot = LinkNames::for_member(REPLICA).slot;
    rig.engine.with_cluster(PRIMARY, |c| {
        c.slots.insert(slot.clone(), false);
    });
    let (status, body) = rig.add_replica(REPLICA, true).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("slot_in_use"))
    );
    assert!(
        rig.engine
            .with_cluster(PRIMARY, |c| c.slots.contains_key(&slot))
    );
    assert!(rig.fixture.state.replicas.member(REPLICA).await?.is_none());
    recover_groups(&rig.fixture.state).await;
    assert!(
        rig.engine
            .with_cluster(PRIMARY, |c| c.slots.contains_key(&slot)),
        "the sweep leaves it"
    );
    Ok(())
}

/// 10: a restart of the primary while a follower is being seeded does not leave the proxy
/// unrouted.
#[tokio::test]
async fn a_primary_event_during_a_follower_seed_keeps_the_proxy_routed() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    let (reached, release) = rig.engine.pause_at("copy_stage");
    assert_eq!(rig.add_replica(REPLICA, true).await.0, StatusCode::ACCEPTED);
    reached.notified().await;
    super::recovery::member_event(&rig.fixture.state, PRIMARY).await;
    assert!(serving(&rig, PRIMARY).await);
    release.notify_one();
    rig.settle().await;
    assert!(serving(&rig, PRIMARY).await);
    Ok(())
}

/// 12: a request that is dropped while its target is fenced leaves neither a stranded fence nor
/// a half-made reservation: the owned task finishes what it started.
#[tokio::test]
async fn a_dropped_admission_request_does_not_strand_the_targets_fence() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    let (reached, release) = rig.engine.pause_at("emptiness");
    {
        let call = rig.add_replica(REPLICA, true);
        tokio::select! {
            _ = call => {}
            // The request future is dropped here, with the target fenced and inspected.
            () = reached.notified() => {}
        }
    }
    release.notify_one();
    rig.settle().await;
    // The task that owned the work finished it: the replica is a member.
    for _ in 0..200 {
        if rig.fixture.state.replicas.member(REPLICA).await?.is_some() {
            break;
        }
        tokio::task::yield_now().await;
    }
    rig.settle().await;
    let member = rig.fixture.state.replicas.member(REPLICA).await?;
    assert!(
        member.is_some() || rig.resolves_directly(REPLICA).await,
        "neither a member nor served"
    );
    Ok(())
}

/// 13: a reservation that committed with an uncertain answer is found by reconciliation and its
/// seed is dispatched to the worker, not logged as an error.
#[tokio::test]
async fn an_ambiguous_seed_reservation_is_resumed_by_reconciliation() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    *rig.fixture.state.replicas.commit_fault.lock() =
        Some(crate::storage::repositories::CommitFault {
            reload_fails: false,
        });
    let (status, _) = rig.add_replica(REPLICA, true).await;
    assert_ne!(status, StatusCode::ACCEPTED);
    for _ in 0..500 {
        if !rig.fixture.state.replicas.ownership().has_background_work() {
            break;
        }
        tokio::task::yield_now().await;
    }
    rig.settle().await;
    for _ in 0..500 {
        if rig
            .fixture
            .state
            .replicas
            .member(REPLICA)
            .await?
            .is_some_and(|m| m.state == MemberState::Ready)
        {
            break;
        }
        tokio::task::yield_now().await;
        rig.settle().await;
    }
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Ready);
    assert_eq!(rig.engine.rows(REPLICA), rig.engine.rows(PRIMARY));
    Ok(())
}

/// 14: an instance that keeps changing owners while its event is dispatched has the event queued
/// when the attempts run out, and the queued event is dispatched as a whole, so once the
/// ownership has ended the instance is reconciled as an ordinary database.
#[tokio::test]
async fn a_queued_event_for_an_instance_that_is_no_longer_owned_is_reconciled() -> anyhow::Result<()>
{
    let rig = rig().await?;
    rig.instance(PRIMARY).await?;
    // An ordinary database that should be stopped but is recorded running: only the ordinary
    // reconciliation notices and corrects that.
    let mut metadata = rig
        .fixture
        .state
        .instances
        .get(PRIMARY)
        .await
        .expect("instance");
    metadata.desired_state = crate::server::metadata::DesiredInstanceState::Stopped;
    rig.fixture.state.manager.upsert(metadata).await?;
    let ownership = rig.fixture.state.replicas.ownership();
    // The index cannot say who owns it: the dispatcher cannot settle on one and gives up after
    // its attempts, which is the producer of the queued event. The worker is held, so the event
    // can only be seen where it was queued.
    ownership.mark_uncertain(&[PRIMARY.to_string()], &[]);
    assert!(ownership.claim_state_worker());
    crate::daemon::reconcile_container_state(&rig.fixture.state, PRIMARY, None).await?;
    assert_eq!(ownership.pending_events(), vec![PRIMARY.to_string()]);
    // Ownership is settled (nothing owns it), and the worker is let go: the consumer runs the
    // whole dispatcher.
    rig.fixture.state.replicas.reload().await?;
    ownership.release_state_worker();
    super::reconcile::ensure_worker(&rig.fixture.state);
    for _ in 0..1000 {
        let status = rig
            .fixture
            .state
            .instances
            .get(PRIMARY)
            .await
            .expect("instance")
            .status;
        if status != crate::server::metadata::InstanceStatus::Running {
            break;
        }
        tokio::task::yield_now().await;
    }
    let status = rig
        .fixture
        .state
        .instances
        .get(PRIMARY)
        .await
        .expect("instance")
        .status;
    assert_ne!(status, crate::server::metadata::InstanceStatus::Running);
    Ok(())
}

/// 15: the last free slot being used by an interrupted source preparation does not make the
/// retry unreplayable.
#[tokio::test]
async fn using_the_last_slot_does_not_make_source_preparation_unreplayable() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    rig.engine.with_cluster(PRIMARY, |c| c.max_links = (3, 1));
    // The link is installed, the answer is lost, the journal does not move.
    rig.engine.fail("install_link", true);
    assert_eq!(rig.add_replica(REPLICA, true).await.0, StatusCode::ACCEPTED);
    rig.settle().await;
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Ready);
    Ok(())
}

/// 16: removing a stopped replica starts it, catches it up and converts it; it is not refused as
/// stopped.
#[tokio::test]
async fn a_stopped_replica_is_started_and_detached() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    rig.engine.with_cluster(REPLICA, |c| c.running = false);
    let (status, body) = rig.delete_member(REPLICA).await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    rig.assert_own(REPLICA, false);
    Ok(())
}
