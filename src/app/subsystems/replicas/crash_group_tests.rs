//! The group operations driven through every engine call with the runtime dying there: before
//! the call's effect, and after the effect with the answer lost. Whatever the point, once the
//! runtime is back and boot recovery has run, the group is consistent: finished, or put back,
//! with no data lost and nothing left half-installed.

use axum::http::StatusCode;

use super::{
    boot::recover_groups,
    lifecycle_tests::{Rig, rig},
    seed_tests::OWN_SYSID,
    tests::{PRIMARY, PROXY, REPLICA},
};
use crate::{
    server::proxy_routes::ProxyResolution,
    storage::repositories::{MemberRole, MemberState, OpOutcome},
};

fn data(rig: &Rig, id: &str) -> Vec<String> {
    rig.engine
        .rows(id)
        .into_iter()
        .filter(|row| row != "__barrier")
        .collect()
}

async fn recover(rig: &Rig) {
    rig.engine.revive();
    recover_groups(&rig.fixture.state).await;
    rig.settle().await;
}

/// How many engine calls an operation makes when nothing goes wrong.
async fn calls_of<F, Fut>(setup: F, operation: impl Fn(Rig) -> Fut) -> anyhow::Result<usize>
where
    F: AsyncFn() -> anyhow::Result<Rig>,
    Fut: std::future::Future<Output = Rig>,
{
    let rig = setup().await?;
    rig.engine.die_at(usize::MAX, false);
    let rig = operation(rig).await;
    Ok(rig.engine.call_count())
}

#[tokio::test]
async fn an_addition_converges_whenever_the_runtime_dies() -> anyhow::Result<()> {
    let setup = async || -> anyhow::Result<Rig> {
        let rig = rig().await?;
        rig.group().await?;
        Ok(rig)
    };
    let total = calls_of(setup, |rig| async move {
        assert_eq!(rig.add_replica(REPLICA, true).await.0, StatusCode::ACCEPTED);
        rig.settle().await;
        rig
    })
    .await?;
    assert!(total > 20, "{total}");
    for after_effect in [false, true] {
        for at in 1..=total {
            let rig = setup().await?;
            rig.engine.die_at(at, after_effect);
            let _ = rig.add_replica(REPLICA, true).await;
            rig.settle().await;
            recover(&rig).await;
            let context = format!("died at call {at} (after effect: {after_effect})");
            match rig.fixture.state.replicas.member(REPLICA).await? {
                Some(member) => {
                    let op = rig.fixture.state.replicas.open_operations().await?;
                    assert_eq!(member.role, MemberRole::Replica, "{context}");
                    assert_eq!(
                        member.state,
                        MemberState::Ready,
                        "{context}: {member:?} {op:?}"
                    );
                    assert_eq!(member.state, MemberState::Ready, "{context}");
                    assert_eq!(data(&rig, REPLICA), data(&rig, PRIMARY), "{context}");
                    assert!(
                        rig.engine
                            .with_cluster(REPLICA, |c| c.in_recovery && c.running),
                        "{context}"
                    );
                    rig.engine.dirs_of(REPLICA, |dirs| {
                        assert!(
                            dirs.stage.is_none() && dirs.old.is_none() && dirs.failed.is_none(),
                            "{context}"
                        );
                    });
                    assert!(rig.open_operation().await?.is_none(), "{context}");
                }
                None => {
                    // Never accepted: its own database, untouched and serving.
                    rig.assert_own(REPLICA, true);
                    assert_eq!(
                        rig.engine.with_cluster(REPLICA, |c| c
                            .inspect
                            .clone()
                            .expect("id")
                            .system_identifier),
                        OWN_SYSID,
                        "{context}"
                    );
                    assert!(rig.resolves_directly(REPLICA).await, "{context}");
                }
            }
            assert!(
                matches!(rig.proxy_resolution().await, ProxyResolution::Found(_)),
                "{context}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_late_seed_restarts_its_standby_and_relay_after_recovery() -> anyhow::Result<()> {
    for (step, next) in [
        ("standby_started", "replay_verified"),
        ("replay_verified", "committed"),
    ] {
        let rig = rig().await?;
        rig.group().await?;
        let pool = &rig.fixture.pool;
        sqlx::query("CREATE TABLE stop_before(step TEXT PRIMARY KEY)")
            .execute(pool)
            .await?;
        sqlx::query("INSERT INTO stop_before VALUES (?)")
            .bind(next)
            .execute(pool)
            .await?;
        sqlx::query(
            "CREATE TRIGGER interrupt_seed BEFORE UPDATE OF step ON replica_operations
             WHEN NEW.kind = 'seed' AND NEW.step IN (SELECT step FROM stop_before)
             BEGIN SELECT RAISE(ABORT, 'interrupted'); END",
        )
        .execute(pool)
        .await?;
        assert_eq!(rig.add_replica(REPLICA, true).await.0, StatusCode::ACCEPTED);
        rig.settle().await;
        let journal = &rig.fixture.state.replicas;
        let op = journal.open_operation(PROXY).await?.expect("blocked seed");
        assert_eq!(op.step, step);
        assert_eq!(op.outcome, OpOutcome::Blocked);

        rig.engine.with_cluster(REPLICA, |cluster| {
            assert!(cluster.running && cluster.relay.is_some(), "{step}");
            cluster.running = false;
            cluster.relay = None;
        });
        rig.engine
            .write_row(PRIMARY, "written while the standby was down");
        assert_ne!(data(&rig, REPLICA), data(&rig, PRIMARY), "{step}");
        sqlx::query("DROP TRIGGER interrupt_seed")
            .execute(pool)
            .await?;
        recover(&rig).await;

        assert!(journal.open_operation(PROXY).await?.is_none(), "{step}");
        assert_eq!(
            rig.state_of(REPLICA).await?,
            (MemberRole::Replica, MemberState::Ready),
            "{step}"
        );
        rig.engine.with_cluster(REPLICA, |cluster| {
            assert!(cluster.running && cluster.in_recovery, "{step}");
            assert_eq!(
                cluster.relay.as_ref().map(|(id, _)| id.as_str()),
                Some(PRIMARY),
                "{step}"
            );
        });
        assert_eq!(data(&rig, REPLICA), data(&rig, PRIMARY), "{step}");
    }
    Ok(())
}

#[tokio::test]
async fn promotion_rollback_resumes_after_the_old_primary_restarted() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    let pool = &rig.fixture.pool;
    sqlx::query(
        "CREATE TRIGGER interrupt_promotion BEFORE UPDATE OF step ON replica_operations
         WHEN NEW.kind = 'promote' AND NEW.step IN ('promote_intent', 'rolled_back')
         BEGIN SELECT RAISE(ABORT, 'interrupted'); END",
    )
    .execute(pool)
    .await?;
    assert!(!rig.promote(REPLICA).await.0.is_success());

    let journal = &rig.fixture.state.replicas;
    let op = journal
        .open_operation(PROXY)
        .await?
        .expect("pending rollback");
    assert_eq!(op.step, "old_stopped");
    assert_eq!(op.outcome, OpOutcome::Blocked);
    let plan = journal.plan(&op.op_id).await?.expect("promotion plan");
    assert!(serde_json::from_str::<serde_json::Value>(&plan)?["rollback"].is_string());
    assert_eq!(rig.engine.calls_on(PRIMARY, "park_as_standby"), 1);
    assert_eq!(rig.engine.calls_on(PRIMARY, "unpark"), 1);
    assert!(
        rig.engine
            .with_cluster(PRIMARY, |c| c.running && !c.in_recovery)
    );
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));

    sqlx::query("DROP TRIGGER interrupt_promotion")
        .execute(pool)
        .await?;
    recover(&rig).await;
    let finished = journal
        .operation(&op.op_id)
        .await?
        .expect("finished promotion");
    assert_eq!(finished.outcome, OpOutcome::RolledBack);
    assert!(journal.open_operation(PROXY).await?.is_none());
    assert_eq!(rig.engine.calls_on(REPLICA, "promote"), 0);
    assert!(
        rig.engine
            .with_cluster(PRIMARY, |c| c.running && !c.in_recovery)
    );
    assert!(
        rig.engine
            .with_cluster(REPLICA, |c| c.running && c.in_recovery)
    );
    assert!(
        matches!(rig.proxy_resolution().await, ProxyResolution::Found(target) if target.instance_id == PRIMARY)
    );
    Ok(())
}

#[tokio::test]
async fn a_removal_converges_whenever_the_runtime_dies() -> anyhow::Result<()> {
    let setup = async || -> anyhow::Result<Rig> {
        let rig = rig().await?;
        rig.ready_group(false).await?;
        Ok(rig)
    };
    let total = calls_of(setup, |rig| async move {
        assert_eq!(rig.delete_member(REPLICA).await.0, StatusCode::OK);
        rig
    })
    .await?;
    assert!(total > 15, "{total}");
    for after_effect in [false, true] {
        for at in 1..=total {
            let rig = setup().await?;
            rig.engine.write_row(PRIMARY, "acknowledged");
            rig.engine.die_at(at, after_effect);
            let _ = rig.delete_member(REPLICA).await;
            recover(&rig).await;
            let context = format!("died at call {at} (after effect: {after_effect})");
            // Whatever state it was left in, repeating the request finishes it.
            let (status, body) = rig.delete_member(REPLICA).await;
            assert!(
                matches!(status, StatusCode::OK | StatusCode::NOT_FOUND),
                "{context}: {status} {body}"
            );
            rig.assert_own(REPLICA, false);
            assert!(
                rig.engine
                    .rows(REPLICA)
                    .contains(&"acknowledged".to_string()),
                "{context}"
            );
            assert!(
                rig.fixture.state.replicas.member(REPLICA).await?.is_none(),
                "{context}"
            );
            assert!(rig.resolves_directly(REPLICA).await, "{context}");
            assert!(
                rig.engine
                    .with_cluster(PRIMARY, |c| c.slots.is_empty() && c.roles.is_empty()),
                "{context}"
            );
            assert!(rig.open_operation().await?.is_none(), "{context}");
            assert!(
                matches!(rig.proxy_resolution().await, ProxyResolution::Found(_)),
                "{context}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_switchover_converges_whenever_the_runtime_dies() -> anyhow::Result<()> {
    let setup = async || -> anyhow::Result<Rig> {
        let rig = rig().await?;
        rig.ready_group(true).await?;
        rig.engine.write_row(PRIMARY, "acknowledged");
        Ok(rig)
    };
    let total = calls_of(setup, |rig| async move {
        assert_eq!(rig.promote(REPLICA).await.0, StatusCode::OK);
        rig
    })
    .await?;
    assert!(total > 15, "{total}");
    for after_effect in [false, true] {
        for at in 1..=total {
            let rig = setup().await?;
            rig.engine.die_at(at, after_effect);
            let _ = rig.promote(REPLICA).await;
            recover(&rig).await;
            let context = format!("died at call {at} (after effect: {after_effect})");
            let members = rig.fixture.state.replicas.members(PROXY).await?;
            let primaries: Vec<_> = members
                .iter()
                .filter(|m| m.role == MemberRole::Primary)
                .collect();
            assert_eq!(primaries.len(), 1, "{context}");
            let primary = primaries[0].instance_id.clone();
            assert!(primary == PRIMARY || primary == REPLICA, "{context}");
            // One writable primary with the acknowledged rows, serving the proxy.
            assert!(
                rig.engine
                    .with_cluster(&primary, |c| c.running && !c.in_recovery),
                "{context}"
            );
            assert!(
                rig.engine
                    .rows(&primary)
                    .contains(&"acknowledged".to_string()),
                "{context}"
            );
            assert!(
                matches!(rig.proxy_resolution().await, ProxyResolution::Found(t) if t.instance_id == primary),
                "{context}"
            );
            // Every other member is a standby of it, or being rebuilt, and none is writable.
            for member in members.iter().filter(|m| m.instance_id != primary) {
                assert!(
                    !rig.engine
                        .with_cluster(&member.instance_id, |c| c.running && !c.in_recovery),
                    "{context}: {} is a second writer",
                    member.instance_id
                );
            }
            assert!(rig.open_operation().await?.is_none(), "{context}");
            assert_eq!(members.len(), 3, "{context}");
            for member in &members {
                assert_eq!(
                    member.state,
                    MemberState::Ready,
                    "{context}: {}",
                    member.instance_id
                );
            }
        }
    }
    Ok(())
}
