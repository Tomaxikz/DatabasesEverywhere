//! A follower with a lost slot is rebuilt from the live condition and only then; the WAL limit
//! the daemon takes over is bounded, recorded and handed back; a slot the daemon cannot show
//! it owns is never adopted, replaced or dropped. Each test fails without its fix.

use axum::http::{Method, StatusCode};
use serde_json::json;

use super::{
    lifecycle_tests::{Rig, rig},
    operations::StepError,
    physical::{LinkNames, link_marker},
    seed::{SeedKind, SeedPlan},
    tests::{PRIMARY, PROXY, REPLICA, member_path},
};
use crate::storage::repositories::{GroupOperation, MemberState, OpKind};

const SENTINEL: &str = "written only here";

async fn lose_slot(rig: &Rig) {
    let slot = LinkNames::for_member(REPLICA).slot;
    // A slot that lost its WAL has no walsender: it is no longer active.
    rig.engine.with_cluster(PRIMARY, |c| {
        c.slots.insert(slot.clone(), false);
        c.lost_slots.insert(slot);
    });
}

async fn listed_state(rig: &Rig) -> String {
    let (_, body) = rig.fixture.call(Method::GET, &member_path(""), None).await;
    body["members"]
        .as_array()
        .and_then(|members| {
            members
                .iter()
                .find(|member| member["instance_id"] == REPLICA)
        })
        .and_then(|member| member["state"].as_str())
        .unwrap_or("missing")
        .to_string()
}

/// Accepts a repair without starting anything to drive it.
async fn begin_repair(rig: &Rig) -> anyhow::Result<()> {
    let state = &rig.fixture.state;
    let proxy = state
        .replicas
        .proxy(PROXY)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no proxy"))?;
    let members = state.replicas.member_details(PROXY).await?;
    let plan = SeedPlan::new(SeedKind::Repair, &proxy.username, REPLICA).to_json();
    state
        .replicas
        .begin_group_operation(&GroupOperation {
            op_id: "bbbbbbbb-0000-4000-8000-000000000001",
            proxy_id: PROXY,
            instance_id: REPLICA,
            kind: OpKind::Seed,
            actor: "test",
            plan_json: &plan,
            wipe: false,
            expected_epoch: proxy.epoch,
            expected_members: &super::topology::roster(&members),
            fence_proxy: false,
            queueable: true,
        })
        .await?;
    Ok(())
}

#[tokio::test]
async fn repair_admission_waits_for_a_concurrent_progress_write() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    let mut progress = rig.fixture.pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query("UPDATE replica_members SET message = 'catching up' WHERE instance_id = ?1")
        .bind(REPLICA)
        .execute(&mut *progress)
        .await?;
    let admit = begin_repair(&rig);
    tokio::pin!(admit);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut admit)
            .await
            .is_err()
    );
    progress.commit().await?;
    tokio::time::timeout(std::time::Duration::from_secs(3), admit).await??;
    Ok(())
}

#[tokio::test]
async fn deleting_a_replica_retries_its_accepted_repair_before_detach() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    lose_slot(&rig).await;
    rig.engine.write_row(PRIMARY, SENTINEL);
    begin_repair(&rig).await?;
    rig.engine.die_at(0, false);
    let (status, body) = rig.delete_member(REPLICA).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "rebuild_pending");
    assert!(rig.fixture.state.replicas.member(REPLICA).await?.is_some());
    assert!(!rig.resolves_directly(REPLICA).await);

    rig.engine.revive();
    let (status, body) = rig.delete_member(REPLICA).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(rig.engine.rows(REPLICA).contains(&SENTINEL.to_owned()));
    rig.assert_own(REPLICA, false);
    assert!(rig.resolves_directly(REPLICA).await);
    Ok(())
}

#[tokio::test]
async fn deletion_reuses_a_rolled_back_repairs_approval_only_for_the_identical_standby()
-> anyhow::Result<()> {
    for changed in [false, true] {
        let rig = rig().await?;
        rig.ready_group(false).await?;
        lose_slot(&rig).await;
        rig.engine.write_row(PRIMARY, SENTINEL);
        let (copying, _release) = rig.engine.pause_at("copy_stage");
        assert_eq!(
            rig.add_replica(REPLICA, false).await.0,
            StatusCode::ACCEPTED
        );
        copying.notified().await;
        let state = &rig.fixture.state;
        let repair = state
            .replicas
            .open_operation(PROXY)
            .await?
            .expect("copying");
        super::worker::stop_operation(state, PROXY, &repair.op_id).await;
        sqlx::query("UPDATE replica_operations SET plan_json = json_set(plan_json, '$.rollback', 'aborted') WHERE op_id = ?1")
            .bind(&repair.op_id).execute(&rig.fixture.pool).await?;
        let copies = rig.engine.calls("copy_stage");
        if changed {
            rig.engine
                .with_cluster(REPLICA, |c| c.rows.push("changed while stopped".to_owned()));
        }
        let (status, body) = rig.delete_member(REPLICA).await;
        if changed {
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert_eq!(rig.engine.calls("copy_stage"), copies);
            assert!(
                rig.engine
                    .rows(REPLICA)
                    .contains(&"changed while stopped".to_owned())
            );
            assert!(state.replicas.member(REPLICA).await?.is_some());
        } else {
            assert_eq!(status, StatusCode::OK, "{body}");
            rig.assert_own(REPLICA, false);
            assert!(rig.engine.rows(REPLICA).contains(&SENTINEL.to_owned()));
        }
    }
    Ok(())
}

#[tokio::test]
async fn deleting_a_proxy_restores_a_fresh_copy_and_finishes_a_queued_repair() -> anyhow::Result<()>
{
    use super::group_tests::THIRD;
    let rig = rig().await?;
    rig.ready_group(false).await?;
    rig.add_candidate(THIRD, "7500000000000000003").await?;
    let (copying, _release) = rig.engine.pause_at("copy_stage");
    assert_eq!(rig.add_replica(THIRD, true).await.0, StatusCode::ACCEPTED);
    copying.notified().await;
    lose_slot(&rig).await;
    begin_repair(&rig).await?;
    rig.engine.write_row(PRIMARY, SENTINEL);
    let (status, body) = rig
        .fixture
        .call(
            Method::DELETE,
            &format!("/api/proxies/{PROXY}?confirm=true"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    rig.assert_own(THIRD, true);
    rig.assert_own(REPLICA, false);
    assert!(rig.engine.rows(REPLICA).contains(&SENTINEL.to_owned()));
    assert!(rig.fixture.state.replicas.proxy(PROXY).await?.is_none());
    Ok(())
}

#[tokio::test]
async fn deleting_a_queued_switchover_member_finishes_the_enrolled_rebuilds() -> anyhow::Result<()>
{
    let rig = rig().await?;
    rig.ready_group(true).await?;
    let (copying, _release) = rig.engine.pause_at("copy_stage");
    assert_eq!(rig.promote(REPLICA).await.0, StatusCode::OK);
    copying.notified().await;
    let state = &rig.fixture.state;
    let active = state
        .replicas
        .open_operation(PROXY)
        .await?
        .expect("running rebuild");
    let queue = state.replicas.queued_operations(PROXY).await?;
    assert_eq!(queue.len(), 1);
    let target = super::operations::instance_of(&queue[0]);
    super::worker::stop_operation(state, PROXY, &active.op_id).await;
    rig.engine.write_row(REPLICA, SENTINEL);
    let (status, body) = rig.delete_member(target).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(rig.engine.rows(target).contains(&SENTINEL.to_owned()));
    assert!(state.replicas.member(target).await?.is_none());
    assert!(rig.resolves_directly(target).await);
    Ok(())
}

#[tokio::test]
async fn deletion_cannot_use_an_enrolled_rebuild_to_overwrite_a_different_cluster()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    begin_repair(&rig).await?;
    // The operation a switchover accepts only authorizes rebuilding the existing cluster.
    sqlx::query("UPDATE replica_operations SET plan_json = json_set(plan_json, '$.kind', 'rebuild') WHERE outcome = 'running'")
        .execute(&rig.fixture.pool).await?;
    rig.engine.with_cluster(REPLICA, |c| {
        c.inspect
            .as_mut()
            .expect("replica identity")
            .system_identifier = "7999999999999999999".into();
        c.rows.push(SENTINEL.to_owned());
    });
    let stops = rig.engine.calls("stop");
    let (status, body) = rig.delete_member(REPLICA).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(rig.engine.calls("stop"), stops);
    assert!(rig.engine.rows(REPLICA).contains(&SENTINEL.to_owned()));
    assert!(rig.fixture.state.replicas.member(REPLICA).await?.is_some());
    assert!(!rig.resolves_directly(REPLICA).await);
    Ok(())
}

/// B: the listing and the retry read the same live condition. A lost slot is failed in the
/// listing and rebuilt by the retry even though nothing recorded the failure first.
#[tokio::test]
async fn the_listing_and_the_retry_read_the_same_live_condition() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Ready);
    lose_slot(&rig).await;
    rig.engine.write_row(PRIMARY, "after the loss");
    assert_eq!(listed_state(&rig).await, "failed");
    let (status, body) = rig.add_replica(REPLICA, false).await;
    assert_eq!((status, body), (StatusCode::ACCEPTED, json!({})));
    rig.settle().await;
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Ready);
    assert_eq!(listed_state(&rig).await, "ready");
    assert!(
        rig.engine
            .rows(REPLICA)
            .contains(&"after the loss".to_string())
    );
    Ok(())
}

/// B: a recorded failure that the database no longer shows is not a reason to stop and recopy a
/// healthy follower.
#[tokio::test]
async fn a_stale_recorded_failure_never_replaces_a_healthy_follower() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    rig.fixture
        .state
        .replicas
        .set_member_state(REPLICA, PROXY, MemberState::Failed, Some("stale"))
        .await?;
    let stops = rig.engine.calls("stop");
    let (status, _) = rig.add_replica(REPLICA, false).await;
    assert!(status == StatusCode::OK || status == StatusCode::ACCEPTED);
    rig.settle().await;
    assert!(rig.open_operation().await?.is_none());
    assert_eq!(rig.engine.calls("stop"), stops, "the follower was stopped");
    assert_eq!(
        rig.engine.calls("copy_stage"),
        1,
        "the follower was copied again"
    );
    assert!(rig.engine.with_cluster(REPLICA, |c| c.running));
    assert_eq!(listed_state(&rig).await, "ready");
    Ok(())
}

/// B: a writable copy and another cluster, both still recorded as members and both with the
/// slot gone, are not replaced by a retry without `wipe`; nothing is stopped or overwritten.
#[tokio::test]
async fn a_writable_or_foreign_copy_is_never_replaced_by_a_retry() -> anyhow::Result<()> {
    for writable in [true, false] {
        let rig = rig().await?;
        rig.ready_group(false).await?;
        lose_slot(&rig).await;
        rig.engine.with_cluster(REPLICA, |c| {
            c.rows.push(SENTINEL.to_string());
            if writable {
                c.in_recovery = false;
            } else if let Ok(identity) = &mut c.inspect {
                identity.system_identifier = "7999999999999999999".to_string();
            }
        });
        let (status, body) = rig.add_replica(REPLICA, false).await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::CONFLICT, Some("repair_not_eligible")),
            "writable: {writable}, {body}"
        );
        rig.settle().await;
        assert!(rig.open_operation().await?.is_none());
        assert!(rig.engine.rows(REPLICA).contains(&SENTINEL.to_string()));
        assert!(rig.engine.with_cluster(REPLICA, |c| c.running));
        assert_eq!(
            rig.state_of(REPLICA).await?.0,
            crate::storage::repositories::MemberRole::Replica
        );
    }
    Ok(())
}

/// B: the repair decides again under the fence when it runs, whatever admitted it: a repair
/// queued for a follower that is healthy, writable or another cluster ends without touching it.
#[tokio::test]
async fn a_queued_repair_decides_again_under_the_fence() -> anyhow::Result<()> {
    for case in ["healthy", "writable", "foreign", "unowned_slot"] {
        let rig = rig().await?;
        rig.ready_group(false).await?;
        if case != "healthy" {
            lose_slot(&rig).await;
        }
        rig.engine.with_cluster(REPLICA, |c| {
            c.rows.push(SENTINEL.to_string());
            match case {
                "writable" => c.in_recovery = false,
                "foreign" => {
                    if let Ok(identity) = &mut c.inspect {
                        identity.system_identifier = "7999999999999999999".to_string();
                    }
                }
                _ => {}
            }
        });
        if case == "unowned_slot" {
            let role = LinkNames::for_member(REPLICA).role;
            rig.engine.with_cluster(PRIMARY, |c| c.roles.remove(&role));
        }
        let stops = rig.engine.calls("stop");
        begin_repair(&rig).await?;
        // Simulate a crash after a previous live reading was persisted, before the stop.
        sqlx::query("UPDATE replica_operations SET plan_json = json_set(plan_json, '$.eligible', json('true')) WHERE outcome = 'running'")
            .execute(&rig.fixture.pool).await?;
        super::worker::ensure(&rig.fixture.state, PROXY, false);
        rig.settle().await;
        let expected = if case == "healthy" {
            MemberState::Ready
        } else {
            MemberState::Failed
        };
        assert_eq!(rig.state_of(REPLICA).await?.1, expected, "{case}");
        assert!(rig.open_operation().await?.is_none(), "{case}");
        assert_eq!(rig.engine.calls("stop"), stops, "{case}");
        assert!(rig.engine.with_cluster(REPLICA, |c| c.running), "{case}");
        assert_eq!(
            rig.engine.calls("copy_stage"),
            1,
            "only the original seed copied: {case}"
        );
    }
    Ok(())
}

/// 15: a lost slot of the daemon's own is replaced, which needs no additional slot: with every
/// slot allocated the repair still goes ahead.
#[tokio::test]
async fn a_lost_slot_is_replaced_when_every_slot_is_allocated() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    rig.engine.with_cluster(PRIMARY, |c| c.max_links = (3, 1));
    assert_eq!(rig.add_replica(REPLICA, true).await.0, StatusCode::ACCEPTED);
    rig.settle().await;
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Ready);
    lose_slot(&rig).await;
    let (status, body) = rig.add_replica(REPLICA, false).await;
    assert_eq!((status, body), (StatusCode::ACCEPTED, json!({})));
    rig.settle().await;
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Ready);
    Ok(())
}

/// 15: an existing role reserves no sender connections, so a copy still needs them.
#[tokio::test]
async fn an_existing_role_does_not_excuse_missing_senders() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    let marker = link_marker(PROXY, REPLICA);
    let names = LinkNames::for_member(REPLICA);
    rig.engine.with_cluster(PRIMARY, |c| {
        c.roles.insert(
            names.role.clone(),
            super::fake_engine::LinkRole {
                secret: "x".to_string(),
                marker: marker.clone(),
            },
        );
        c.max_links = (2, 10);
    });
    let (status, body) = rig.add_replica(REPLICA, true).await;
    assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE, "{body}");
    Ok(())
}

/// 9: every slot of the member's name without the daemon's marked role is refused and left
/// where it is, whether it is healthy, lost or not a physical slot.
#[tokio::test]
async fn no_unowned_slot_is_adopted_replaced_or_dropped() -> anyhow::Result<()> {
    for lost in [false, true] {
        let rig = rig().await?;
        rig.group().await?;
        let slot = LinkNames::for_member(REPLICA).slot;
        rig.engine.with_cluster(PRIMARY, |c| {
            c.slots.insert(slot.clone(), false);
            if lost {
                c.lost_slots.insert(slot.clone());
            }
        });
        let (status, body) = rig.add_replica(REPLICA, true).await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::CONFLICT, Some("slot_in_use")),
            "lost: {lost}"
        );
        assert!(
            rig.engine
                .with_cluster(PRIMARY, |c| c.slots.contains_key(&slot))
        );
    }
    // Even under the daemon's own role, a slot that is not a physical one is not touched.
    let rig = rig().await?;
    rig.group().await?;
    let names = LinkNames::for_member(REPLICA);
    let marker = link_marker(PROXY, REPLICA);
    rig.engine.with_cluster(PRIMARY, |c| {
        c.roles.insert(
            names.role.clone(),
            super::fake_engine::LinkRole {
                secret: "x".to_string(),
                marker: marker.clone(),
            },
        );
        c.slots.insert(names.slot.clone(), false);
        c.wrong_slots.insert(names.slot.clone());
    });
    let (status, body) = rig.add_replica(REPLICA, true).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("slot_in_use"))
    );
    assert!(
        rig.engine
            .with_cluster(PRIMARY, |c| c.slots.contains_key(&names.slot))
    );
    Ok(())
}

/// C: a primary that keeps unlimited WAL for slots that are not the daemon's is not given a
/// limit; the member is refused and nothing is installed.
#[tokio::test]
async fn an_unlimited_primary_with_foreign_slots_is_not_limited() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    rig.engine.with_cluster(PRIMARY, |c| c.foreign_slots = 1);
    let (status, body) = rig.add_replica(REPLICA, true).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("wal_retention_unsafe")),
        "{body}"
    );
    assert!(rig.engine.with_cluster(PRIMARY, |c| c.wal_keep_mb == -1
        && c.wal_note.is_none()
        && c.roles.is_empty()
        && c.slots.is_empty()));
    Ok(())
}

#[tokio::test]
async fn an_incomplete_limit_returns_the_target_and_discards_only_its_owned_slot()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    let (installing, resume) = rig.engine.pause_at("install_link");
    assert_eq!(rig.add_replica(REPLICA, true).await.0, StatusCode::ACCEPTED);
    installing.notified().await;
    let link = LinkNames::for_member(REPLICA);
    rig.engine.with_cluster(PRIMARY, |c| {
        c.wal_note = Some(-1);
        c.wal_installed = 512;
        c.roles.insert(
            link.role.clone(),
            super::fake_engine::LinkRole {
                marker: link_marker(PROXY, REPLICA),
                secret: "original".to_owned(),
            },
        );
        c.slots.insert(link.slot.clone(), false);
        c.foreign_slots = 1;
    });
    resume.notify_one();
    rig.settle().await;
    assert!(rig.fixture.state.replicas.member(REPLICA).await?.is_none());
    assert!(rig.resolves_directly(REPLICA).await);
    rig.engine.with_cluster(PRIMARY, |c| {
        assert_eq!(c.foreign_slots, 1);
        assert!(c.slots.is_empty() && c.roles.is_empty() && c.wal_note.is_none());
        assert_eq!(c.wal_keep_mb, -1);
    });
    Ok(())
}

/// C: a limit someone set is never touched, and nothing is recorded or restored.
#[tokio::test]
async fn a_limit_the_owner_set_is_left_alone() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    rig.engine.with_cluster(PRIMARY, |c| {
        c.wal_keep_mb = 100_000;
        c.foreign_slots = 2;
    });
    rig.add_replica(REPLICA, true).await;
    rig.settle().await;
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Ready);
    assert!(
        rig.engine
            .with_cluster(PRIMARY, |c| c.wal_keep_mb == 100_000
                && c.wal_note.is_none())
    );
    let (status, _) = rig.delete_member(REPLICA).await;
    assert_eq!(status, StatusCode::OK);
    rig.settle().await;
    assert!(
        rig.engine
            .with_cluster(PRIMARY, |c| c.wal_keep_mb == 100_000)
    );
    Ok(())
}

/// C: a limit the daemon took over is recorded with what it replaced and handed back only
/// after the last managed link goes.
#[tokio::test]
async fn the_limit_the_daemon_set_is_restored_after_the_last_link() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(true).await?;
    assert!(
        rig.engine
            .with_cluster(PRIMARY, |c| c.wal_keep_mb > 0 && c.wal_note == Some(-1))
    );
    let (status, _) = rig.delete_member(super::group_tests::THIRD).await;
    assert_eq!(status, StatusCode::OK);
    rig.settle().await;
    assert!(
        rig.engine
            .with_cluster(PRIMARY, |c| c.wal_keep_mb > 0 && c.wal_note == Some(-1)),
        "one follower is still linked"
    );
    let (status, _) = rig.delete_member(REPLICA).await;
    assert_eq!(status, StatusCode::OK);
    rig.settle().await;
    assert!(
        rig.engine
            .with_cluster(PRIMARY, |c| c.wal_keep_mb == -1 && c.wal_note.is_none())
    );
    Ok(())
}

/// C: when the primary's free space cannot hold the smallest bound, the member is refused
/// rather than given a bound larger than the space.
#[tokio::test]
async fn a_primary_without_room_for_the_bound_refuses_the_member() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    rig.engine.with_cluster(PRIMARY, |c| c.headroom = 600 << 20);
    let (status, body) = rig.add_replica(REPLICA, true).await;
    assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE, "{body}");
    assert!(
        rig.engine
            .with_cluster(PRIMARY, |c| c.wal_keep_mb == -1 && c.roles.is_empty())
    );
    Ok(())
}

/// The policy itself.
#[test]
fn the_retention_policy_refuses_instead_of_changing_what_it_does_not_own() {
    use super::physical::{Capacity, LinkState, RoleState, SlotState};
    let existing = LinkState {
        role: RoleState::Missing,
        slot: SlotState::Missing,
        hba_current: false,
    };
    let capacity = |keep, foreign| Capacity {
        database_bytes: 0,
        wal_level_ok: true,
        free_senders: 3,
        free_slots: 3,
        prepared_transactions: 0,
        unlogged_relations: 0,
        wal_keep_mb: keep,
        wal_cap_managed: false,
        slot_count: foreign,
    };
    assert!(super::seed::wal_keep_for(&capacity(-1, 0), &existing, 8 << 30).is_ok());
    assert_eq!(
        super::seed::wal_keep_for(&capacity(-1, 0), &existing, 1 << 40),
        Ok(64 << 30)
    );
    assert_eq!(
        super::seed::wal_keep_for(&capacity(-1, 1), &existing, 8 << 30).map_err(|r| r.0),
        Err("wal_retention_unsafe")
    );
    assert_eq!(
        super::seed::wal_keep_for(&capacity(-1, 0), &existing, 1 << 29).map_err(|r| r.0),
        Err("replica_capacity_insufficient")
    );
    assert!(super::seed::wal_keep_for(&capacity(2048, 5), &existing, 0).is_ok());
    let _ = StepError::mismatch("");
}

/// 10: a container event that arrives while a replica's detach is open and cannot read that
/// operation's plan is retried, never answered as handled with the primary's route withdrawn.
#[tokio::test]
async fn an_event_that_cannot_read_a_detach_plan_is_retried_not_dropped() -> anyhow::Result<()> {
    use super::recovery::{EventOutcome, member_event};
    let rig = rig().await?;
    rig.ready_group(false).await?;
    rig.engine.fail("remove_link", false);
    let (status, _) = rig.delete_member(REPLICA).await;
    assert_ne!(status, StatusCode::OK);
    assert!(
        matches!(rig.open_operation().await?, Some((OpKind::Detach, _))),
        "the detach is open"
    );
    rig.fixture
        .state
        .replicas
        .plan_read_faults
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let outcome = member_event(&rig.fixture.state, PRIMARY).await;
    assert_eq!(outcome, EventOutcome::Retry);
    // The queued retry reads the plan and puts the primary's route back.
    for _ in 0..200 {
        if matches!(
            rig.proxy_resolution().await,
            crate::server::proxy_routes::ProxyResolution::Found(ref target) if target.instance_id == PRIMARY
        ) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(matches!(
        rig.proxy_resolution().await,
        crate::server::proxy_routes::ProxyResolution::Found(target) if target.instance_id == PRIMARY
    ));
    Ok(())
}

/// 13: an accepted operation is never left without a driver: a worker whose first read of its
/// queue fails keeps trying instead of exiting.
#[tokio::test]
async fn a_worker_whose_queue_read_fails_keeps_trying() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    lose_slot(&rig).await;
    begin_repair(&rig).await?;
    rig.fixture
        .state
        .replicas
        .queue_read_faults
        .store(3, std::sync::atomic::Ordering::SeqCst);
    super::worker::ensure(&rig.fixture.state, PROXY, false);
    rig.settle().await;
    assert!(
        rig.open_operation().await?.is_none(),
        "the operation was driven to its end"
    );
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Ready);
    Ok(())
}

/// 13: a request that arrives while the worker is deciding it is idle is kept for it, and taken
/// by it only when it leaves, under the same lock; it is not lost to a worker that was exiting.
#[tokio::test]
async fn a_request_made_to_a_worker_that_is_leaving_is_not_lost() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    let state = &rig.fixture.state;
    let hold = tokio::spawn(std::future::pending::<()>());
    state.replicas.workers.lock().insert(
        PROXY.to_string(),
        crate::storage::repositories::WorkerSlot {
            id: 7,
            handle: hold,
            wake: None,
            done: tokio::sync::watch::channel(false).1,
        },
    );
    // The worker has read an empty queue and is about to leave.
    super::worker::ensure(state, PROXY, true);
    assert_eq!(super::worker::retire_for_test(state, PROXY, 7), Some(true));
    assert_eq!(super::worker::retire_for_test(state, PROXY, 7), None);
    assert!(!state.replicas.workers.lock().contains_key(PROXY));
    Ok(())
}

/// 14: an event that keeps putting itself back because its group cannot be read is unfinished
/// work for the worker's pass, which makes it back off rather than repeat at once.
#[tokio::test]
async fn a_requeued_event_counts_as_unfinished_work_for_the_backoff() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    rig.engine.fail("remove_link", false);
    let (status, _) = rig.delete_member(REPLICA).await;
    assert_ne!(status, StatusCode::OK);
    let state = &rig.fixture.state;
    state
        .replicas
        .plan_read_faults
        .store(100, std::sync::atomic::Ordering::SeqCst);
    state.replicas.ownership().queue_event(PRIMARY);
    assert!(
        super::reconcile::pass(state).await,
        "the pass reports unfinished work"
    );
    assert!(
        state
            .replicas
            .ownership()
            .pending_events()
            .contains(&PRIMARY.to_string())
    );
    state
        .replicas
        .plan_read_faults
        .store(0, std::sync::atomic::Ordering::SeqCst);
    assert!(!super::reconcile::pass(state).await);
    assert!(state.replicas.ownership().pending_events().is_empty());
    Ok(())
}

/// 12: waiting for a worker leaves its registration in place, so a request made meanwhile is
/// recorded against it and no second driver is started beside the one that owns a step.
#[tokio::test]
async fn waiting_for_a_worker_never_lets_a_second_driver_start() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    let (reached, release) = rig.engine.pause_at("copy_stage");
    assert_eq!(rig.add_replica(REPLICA, true).await.0, StatusCode::ACCEPTED);
    reached.notified().await;
    let state = rig.fixture.state.clone();
    let id_of = |state: &crate::routes::http::router::AppState| {
        state.replicas.workers.lock().get(PROXY).map(|slot| slot.id)
    };
    let driver = id_of(&state);
    assert!(driver.is_some());
    let waiter = {
        let state = state.clone();
        tokio::spawn(async move { super::worker::wait_idle(&state, PROXY).await })
    };
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    super::worker::ensure(&state, PROXY, false);
    assert_eq!(id_of(&state), driver, "a second worker was registered");
    release.notify_one();
    waiter.await?;
    rig.settle().await;
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Ready);
    assert_eq!(rig.engine.calls("copy_stage"), 1);
    Ok(())
}

#[tokio::test]
async fn a_stopped_repair_target_needs_more_than_a_previous_live_reading() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    lose_slot(&rig).await;
    begin_repair(&rig).await?;
    sqlx::query("UPDATE replica_operations SET plan_json = json_set(plan_json, '$.eligible', json('true')) WHERE outcome = 'running'")
        .execute(&rig.fixture.pool).await?;
    rig.engine.with_cluster(REPLICA, |c| c.running = false);
    super::worker::ensure(&rig.fixture.state, PROXY, false);
    rig.settle().await;
    let op = rig
        .fixture
        .state
        .replicas
        .open_operation(PROXY)
        .await?
        .expect("blocked repair");
    assert_eq!(op.outcome, crate::storage::repositories::OpOutcome::Blocked);
    assert_eq!(op.step, "reserved");
    assert_eq!(rig.engine.calls("copy_stage"), 1);
    Ok(())
}

#[tokio::test]
async fn a_repair_runs_after_a_dropped_request_or_an_ambiguous_commit() -> anyhow::Result<()> {
    use crate::storage::repositories::{CommitFault, CommitGate};
    use std::time::Duration;

    for ambiguous in [false, true] {
        let rig = rig().await?;
        rig.ready_group(false).await?;
        lose_slot(&rig).await;
        let replicas = &rig.fixture.state.replicas;
        if ambiguous {
            *replicas.commit_fault.lock() = Some(CommitFault::default());
            assert_ne!(
                rig.add_replica(REPLICA, false).await.0,
                StatusCode::ACCEPTED
            );
        } else {
            let gate = CommitGate::new();
            let (reached, release) = gate.handles();
            *replicas.commit_gate.lock() = Some(gate);
            tokio::select! {
                result = rig.add_replica(REPLICA, false) => panic!("request ended before commit: {result:?}"),
                () = reached.notified() => {}
            }
            release.notify_one();
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while rig.engine.calls("copy_stage") < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            rig.settle().await;
        })
        .await?;
        assert!(replicas.open_operation(PROXY).await?.is_none());
        assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Ready);
    }
    Ok(())
}

#[tokio::test]
async fn malformed_detach_plans_never_dispatch_to_either_driver() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    begin_repair(&rig).await?;
    sqlx::query("UPDATE replica_operations SET kind = 'detach' WHERE outcome = 'running'")
        .execute(&rig.fixture.pool)
        .await?;
    let state = &rig.fixture.state;
    let op = state.replicas.open_operation(PROXY).await?.expect("detach");
    for plan in [
        json!({"v":1}),
        json!({"v":1,"login":super::tests::LOGIN,"instance_id":REPLICA}),
        json!({"v":1,"login":super::tests::LOGIN,"instance_id":REPLICA,"replica_detach":"true"}),
        json!({"v":1,"login":super::tests::LOGIN,"instance_id":REPLICA,"replica_detach":false}),
        json!({"v":1,"login":super::tests::LOGIN,"instance_id":PRIMARY,"replica_detach":true}),
    ] {
        sqlx::query("UPDATE replica_operations SET plan_json = ?1 WHERE op_id = ?2")
            .bind(plan.to_string())
            .bind(&op.op_id)
            .execute(&rig.fixture.pool)
            .await?;
        assert!(
            super::boot::leaves_primary_serving(state, &op)
                .await
                .is_err(),
            "{plan}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn enrollment_requires_a_container_image_before_reserving_either_role() -> anyhow::Result<()>
{
    let rig = rig().await?;
    rig.instance(PRIMARY).await?;
    rig.create_proxy().await;
    rig.engine.with_cluster(PRIMARY, |c| c.container = false);
    assert_eq!(rig.attach(PRIMARY).await.0, StatusCode::SERVICE_UNAVAILABLE);
    assert!(rig.fixture.state.replicas.member(PRIMARY).await?.is_none());

    let rig = self::rig().await?;
    rig.group().await?;
    rig.engine.with_cluster(REPLICA, |c| c.container = false);
    assert_eq!(
        rig.add_replica(REPLICA, true).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(rig.fixture.state.replicas.member(REPLICA).await?.is_none());
    assert!(rig.resolves_directly(REPLICA).await);
    Ok(())
}

#[tokio::test]
async fn boot_and_events_leave_a_copy_target_stopped_and_its_progress_intact() -> anyhow::Result<()>
{
    let rig = rig().await?;
    rig.group().await?;
    let (reached, release) = rig.engine.pause_at("copy_stage");
    assert_eq!(rig.add_replica(REPLICA, true).await.0, StatusCode::ACCEPTED);
    reached.notified().await;
    let state = &rig.fixture.state;
    let before = rig.engine.calls("start");
    let _topology = super::operations::lock_proxy(state, PROXY).await;
    super::replica_activate::activate_replicas(state, PROXY, PRIMARY)
        .await
        .map_err(|error| anyhow::anyhow!("{}", error.api))?;
    drop(_topology);
    super::recovery::member_event(state, REPLICA).await;
    assert_eq!(rig.engine.calls("start"), before);
    assert!(!rig.engine.with_cluster(REPLICA, |c| c.running));
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Syncing);
    release.notify_one();
    rig.settle().await;
    Ok(())
}

#[tokio::test]
async fn a_rolled_back_seed_resumes_only_its_released_handoff() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    let (copying, _release) = rig.engine.pause_at("copy_stage");
    assert_eq!(rig.add_replica(REPLICA, true).await.0, StatusCode::ACCEPTED);
    copying.notified().await;
    sqlx::query("CREATE TRIGGER pause_seed_handoff BEFORE UPDATE ON replica_operations WHEN OLD.step = 'released' AND NEW.outcome = 'rolled_back' BEGIN SELECT RAISE(ABORT, 'pause handoff'); END")
        .execute(&rig.fixture.pool).await?;
    assert_ne!(rig.delete_member(REPLICA).await.0, StatusCode::OK);
    rig.settle().await;
    let state = &rig.fixture.state;
    assert!(state.replicas.member(REPLICA).await?.is_none());
    assert!(state.replicas.handoff_claim(REPLICA).await?.is_some());
    let restores = rig.engine.calls("restore_old");
    sqlx::query("DROP TRIGGER pause_seed_handoff")
        .execute(&rig.fixture.pool)
        .await?;
    super::worker::ensure(state, PROXY, true);
    rig.settle().await;
    assert!(state.replicas.handoff_claim(REPLICA).await?.is_none());
    assert!(state.replicas.open_operation(PROXY).await?.is_none());
    assert_eq!(rig.engine.calls("restore_old"), restores);
    assert!(rig.resolves_directly(REPLICA).await);
    Ok(())
}
