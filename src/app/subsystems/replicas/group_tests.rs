//! Detaching, promoting, aborting and deleting groups with replicas, and the journal's
//! recovery after the runtime dies at every engine call, against the scripted database.

use axum::http::{Method, StatusCode};
use serde_json::json;

use super::{
    boot::recover_groups,
    fake_engine::Login,
    lifecycle_tests::{Rig, rig},
    physical::LinkNames,
    seed_tests::OWN_SYSID,
    tests::{PRIMARY, PROXY, REPLICA, member_path},
    worker,
};
use crate::{
    server::{proxy_routes::ProxyResolution, state::DatabaseRouteResolution},
    storage::repositories::{MemberRole, MemberState},
};

pub(super) const THIRD: &str = "33333333-3333-4333-8333-333333333333";
const THIRD_SYSID: &str = "7500000000000000003";

impl Rig {
    pub(super) async fn ready_group(&self, with_third: bool) -> anyhow::Result<()> {
        self.group().await?;
        assert_eq!(
            self.add_replica(REPLICA, true).await.0,
            StatusCode::ACCEPTED
        );
        if with_third {
            self.add_candidate(THIRD, THIRD_SYSID).await?;
            assert_eq!(self.add_replica(THIRD, true).await.0, StatusCode::ACCEPTED);
        }
        self.settle().await;
        assert_eq!(self.state_of(REPLICA).await?.1, MemberState::Ready);
        Ok(())
    }

    pub(super) async fn delete_member(&self, id: &str) -> (StatusCode, serde_json::Value) {
        self.fixture
            .call(Method::DELETE, &member_path(&format!("/{id}")), None)
            .await
    }

    pub(super) async fn promote(&self, id: &str) -> (StatusCode, serde_json::Value) {
        self.fixture
            .call(
                Method::POST,
                &member_path(&format!("/{id}/primary")),
                Some(json!({})),
            )
            .await
    }

    pub(super) async fn resolves_directly(&self, id: &str) -> bool {
        let short = &id[..8];
        matches!(
            self.fixture
                .store
                .resolve_postgres(&format!("user_{short}"), Some(&format!("db_{short}")))
                .await,
            DatabaseRouteResolution::Found { .. }
        )
    }

    pub(super) fn assert_own(&self, id: &str, own_rows: bool) {
        let short = &id[..8];
        self.engine.with_cluster(id, |cluster| {
            let identity = cluster.inspect.clone().expect("an identity");
            assert_eq!(identity.database, format!("db_{short}"));
            assert_eq!(identity.owner, format!("user_{short}"));
            assert_eq!(
                cluster.admin.as_deref(),
                Some(format!("admin-of-{short}").as_str())
            );
            assert!(cluster.original_ok && !cluster.in_recovery && cluster.running);
            assert!(cluster.roles.is_empty() && cluster.slots.is_empty());
            assert_eq!(cluster.login, Login::Missing);
            if own_rows {
                assert_eq!(cluster.rows, vec![format!("own-{id}")]);
            }
        });
    }
}

#[tokio::test]
async fn a_replica_leaves_as_its_own_database_with_its_own_credentials() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    rig.engine.write_row(PRIMARY, "later");
    let (status, body) = rig.delete_member(REPLICA).await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    // Its own names and credentials, the primary's data up to the detach, and no trace of the
    // group on either side.
    rig.assert_own(REPLICA, false);
    assert!(rig.engine.rows(REPLICA).contains(&"later".to_string()));
    rig.engine.with_cluster(PRIMARY, |cluster| {
        assert!(cluster.roles.is_empty() && cluster.slots.is_empty() && cluster.hba.is_empty());
        assert!(cluster.relay.is_none());
    });
    assert_eq!(rig.engine.with_cluster(REPLICA, |c| c.relay.clone()), None);
    assert!(rig.fixture.state.replicas.member(REPLICA).await?.is_none());
    assert!(rig.resolves_directly(REPLICA).await);
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(_)
    ));
    assert!(rig.open_operation().await?.is_none());
    // Repeating the request is a plain not-found, not a second detach.
    assert_eq!(rig.delete_member(REPLICA).await.0, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn a_replica_that_cannot_catch_up_is_not_detached_and_nothing_changes() -> anyhow::Result<()>
{
    let rig = rig().await?;
    rig.ready_group(false).await?;
    rig.engine
        .with_cluster(REPLICA, |cluster| cluster.hold_stream = true);
    rig.engine.write_row(PRIMARY, "not yet replicated");
    let (status, body) = rig.delete_member(REPLICA).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("replica_not_caught_up"))
    );
    assert_eq!(rig.state_of(REPLICA).await?.0, MemberRole::Replica);
    let link = LinkNames::for_member(REPLICA);
    rig.engine.with_cluster(PRIMARY, |cluster| {
        assert!(cluster.roles.contains_key(&link.role) && cluster.slots.contains_key(&link.slot));
    });
    assert!(rig.open_operation().await?.is_none());
    rig.engine
        .with_cluster(REPLICA, |cluster| cluster.hold_stream = false);
    assert_eq!(rig.delete_member(REPLICA).await.0, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn a_planned_switchover_moves_the_proxy_and_rebuilds_the_rest() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(true).await?;
    rig.engine.write_row(PRIMARY, "acknowledged");
    let epoch = rig
        .fixture
        .state
        .replicas
        .proxy(PROXY)
        .await?
        .expect("proxy")
        .epoch;
    let (status, body) = rig.promote(REPLICA).await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    // The proxy follows the new primary at a new epoch, and acknowledged rows are on it.
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(target) if target.instance_id == REPLICA
    ));
    assert_eq!(
        rig.fixture
            .state
            .replicas
            .proxy(PROXY)
            .await?
            .expect("proxy")
            .epoch,
        epoch + 1
    );
    assert!(
        rig.engine
            .rows(REPLICA)
            .contains(&"acknowledged".to_string())
    );
    assert!(
        !rig.engine
            .with_cluster(REPLICA, |cluster| cluster.in_recovery)
    );
    // The former primary is stopped and cannot restart as a writer until it is rebuilt.
    assert_eq!(
        rig.state_of(REPLICA).await?,
        (MemberRole::Primary, MemberState::Ready)
    );
    assert_eq!(rig.state_of(PRIMARY).await?.0, MemberRole::Replica);
    rig.settle().await;
    for id in [PRIMARY, THIRD] {
        assert_eq!(
            rig.state_of(id).await?,
            (MemberRole::Replica, MemberState::Ready),
            "{id}"
        );
        assert!(rig.engine.with_cluster(id, |cluster| cluster.in_recovery));
        let data = |id: &str| -> Vec<String> {
            rig.engine
                .rows(id)
                .into_iter()
                .filter(|row| row != "__barrier")
                .collect()
        };
        assert_eq!(data(id), data(REPLICA));
    }
    // Slots and roles of the new topology live on the new primary only.
    rig.engine.with_cluster(REPLICA, |cluster| {
        assert_eq!(cluster.slots.len(), 2);
        assert!(
            !cluster
                .roles
                .contains_key(&LinkNames::for_member(REPLICA).role)
        );
    });
    assert!(rig.open_operation().await?.is_none());
    Ok(())
}

#[tokio::test]
async fn a_switchover_that_cannot_start_leaves_the_old_primary_serving() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    let before = rig
        .fixture
        .state
        .replicas
        .proxy(PROXY)
        .await?
        .expect("proxy")
        .epoch;
    // A replica that is not following is refused up front.
    rig.engine
        .with_cluster(REPLICA, |cluster| cluster.hold_stream = true);
    rig.engine
        .with_cluster(REPLICA, |cluster| cluster.relay = None);
    let (status, body) = rig.promote(REPLICA).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("replica_not_ready"))
    );
    rig.engine.with_cluster(REPLICA, |cluster| {
        cluster.hold_stream = false;
        cluster.relay = Some((PRIMARY.to_string(), LinkNames::for_member(REPLICA).role));
    });
    // Prepared transactions on the primary refuse it too.
    rig.engine
        .with_cluster(PRIMARY, |cluster| cluster.prepared = 1);
    let (status, body) = rig.promote(REPLICA).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("prepared_transactions_present"))
    );
    rig.engine
        .with_cluster(PRIMARY, |cluster| cluster.prepared = 0);
    // A failure after the route was closed but before the decision to promote puts it back.
    rig.engine.fail("barrier", false);
    let (status, _) = rig.promote(REPLICA).await;
    assert_ne!(status, StatusCode::OK);
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(target) if target.instance_id == PRIMARY
    ));
    assert_eq!(
        rig.state_of(PRIMARY).await?,
        (MemberRole::Primary, MemberState::Ready)
    );
    assert!(
        rig.engine
            .with_cluster(PRIMARY, |c| c.running && !c.in_recovery)
    );
    assert_eq!(
        rig.fixture
            .state
            .replicas
            .proxy(PROXY)
            .await?
            .expect("proxy")
            .epoch,
        before
    );
    assert!(rig.open_operation().await?.is_none());
    // And the same request then succeeds.
    assert_eq!(rig.promote(REPLICA).await.0, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn a_promoted_primary_resumes_detach_after_its_conversion_commits_ahead_of_the_journal()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    assert_eq!(rig.promote(REPLICA).await.0, StatusCode::OK);
    rig.settle().await;
    assert_eq!(rig.delete_member(PRIMARY).await.0, StatusCode::OK);
    let pool = &rig.fixture.pool;
    sqlx::query("CREATE TRIGGER interrupt_conversion BEFORE UPDATE OF step ON replica_operations WHEN NEW.step = 'identity_converted' BEGIN SELECT RAISE(ABORT, 'interrupted'); END")
        .execute(pool).await?;
    assert!(!rig.delete_member(REPLICA).await.0.is_success());
    let (_, step) = rig.open_operation().await?.expect("pending primary detach");
    assert_eq!(step, "sessions_drained");
    rig.assert_own(REPLICA, false);
    assert!(!rig.resolves_directly(REPLICA).await);
    sqlx::query("DROP TRIGGER interrupt_conversion")
        .execute(pool)
        .await?;

    let conversions = rig.engine.calls("convert_identity");
    let recorded = rig.engine.with_cluster(REPLICA, |cluster| {
        let identity = cluster.inspect.as_mut().expect("converted identity");
        std::mem::replace(&mut identity.system_identifier, OWN_SYSID.to_string())
    });
    let (status, body) = rig.delete_member(REPLICA).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("identity_mismatch"))
    );
    assert!(!rig.resolves_directly(REPLICA).await);
    rig.engine.with_cluster(REPLICA, |cluster| {
        cluster
            .inspect
            .as_mut()
            .expect("converted identity")
            .system_identifier = recorded;
    });

    recover_groups(&rig.fixture.state).await;
    rig.settle().await;
    assert!(rig.open_operation().await?.is_none());
    assert_eq!(rig.engine.calls("convert_identity"), conversions);
    assert!(rig.resolves_directly(REPLICA).await);
    rig.assert_own(REPLICA, false);
    Ok(())
}

#[tokio::test]
async fn deleting_a_proxy_returns_every_member_as_its_own_database() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(true).await?;
    let (status, body) = rig
        .fixture
        .call(
            Method::DELETE,
            &format!("/api/proxies/{PROXY}?confirm=true"),
            None,
        )
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    assert!(rig.fixture.state.replicas.proxy(PROXY).await?.is_none());
    for id in [REPLICA, THIRD] {
        rig.assert_own(id, false);
        assert!(rig.resolves_directly(id).await, "{id}");
    }
    assert_eq!(rig.engine.login_of(PRIMARY), Login::Missing);
    assert!(
        rig.engine
            .with_cluster(PRIMARY, |c| c.roles.is_empty() && c.slots.is_empty())
    );
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::NotProxy | ProxyResolution::Closed
    ));
    Ok(())
}

#[tokio::test]
async fn removing_a_replica_that_is_still_being_copied_restores_its_own_data() -> anyhow::Result<()>
{
    let rig = rig().await?;
    rig.group().await?;
    let (reached, _release) = rig.engine.pause_at("copy_stage");
    assert_eq!(rig.add_replica(REPLICA, true).await.0, StatusCode::ACCEPTED);
    reached.notified().await;
    let (status, body) = rig.delete_member(REPLICA).await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    // Its own cluster, its own rows, running, its route back, and no slot left on the primary.
    rig.assert_own(REPLICA, true);
    assert_eq!(
        rig.engine.with_cluster(REPLICA, |c| c
            .inspect
            .clone()
            .expect("id")
            .system_identifier),
        OWN_SYSID
    );
    rig.engine.dirs_of(REPLICA, |dirs| {
        assert!(dirs.stage.is_none() && dirs.old.is_none())
    });
    assert!(
        rig.engine
            .with_cluster(PRIMARY, |c| c.slots.is_empty() && c.roles.is_empty())
    );
    assert!(rig.fixture.state.replicas.member(REPLICA).await?.is_none());
    assert!(rig.resolves_directly(REPLICA).await);
    assert!(rig.open_operation().await?.is_none());
    Ok(())
}

#[tokio::test]
async fn accepted_additions_wait_in_a_durable_queue_and_run_in_order() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    rig.add_candidate(THIRD, THIRD_SYSID).await?;
    let (reached, release) = rig.engine.pause_at("copy_stage");
    assert_eq!(rig.add_replica(REPLICA, true).await.0, StatusCode::ACCEPTED);
    reached.notified().await;
    assert_eq!(rig.add_replica(THIRD, true).await.0, StatusCode::ACCEPTED);
    let queued = rig.fixture.state.replicas.queued_operations(PROXY).await?;
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].instance_id.as_deref(), Some(THIRD));
    // The queued member's own database is untouched and still fenced from clients.
    assert!(rig.engine.with_cluster(THIRD, |c| c.running));
    assert!(!rig.resolves_directly(THIRD).await);
    release.notify_one();
    rig.settle().await;
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Ready);
    assert_eq!(rig.state_of(THIRD).await?.1, MemberState::Ready);
    Ok(())
}

#[tokio::test]
async fn deleting_a_queued_addition_leaves_the_active_copy_running() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    rig.add_candidate(THIRD, THIRD_SYSID).await?;
    let (copying, resume) = rig.engine.pause_at("copy_stage");
    assert_eq!(rig.add_replica(REPLICA, true).await.0, StatusCode::ACCEPTED);
    copying.notified().await;
    assert_eq!(rig.add_replica(THIRD, true).await.0, StatusCode::ACCEPTED);
    assert_eq!(rig.delete_member(THIRD).await.0, StatusCode::OK);
    rig.assert_own(THIRD, true);
    assert!(rig.resolves_directly(THIRD).await);
    let active = rig
        .fixture
        .state
        .replicas
        .open_operation(PROXY)
        .await?
        .expect("active copy");
    assert_eq!(active.instance_id.as_deref(), Some(REPLICA));
    resume.notify_one();
    rig.settle().await;
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Ready);
    Ok(())
}

#[tokio::test]
async fn deleting_a_proxy_cancels_the_active_addition_before_detaching_ready_members()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    rig.add_candidate(THIRD, THIRD_SYSID).await?;
    let (copying, _resume) = rig.engine.pause_at("copy_stage");
    assert_eq!(rig.add_replica(THIRD, true).await.0, StatusCode::ACCEPTED);
    copying.notified().await;
    let (status, body) = rig
        .fixture
        .call(
            Method::DELETE,
            &format!("/api/proxies/{PROXY}?confirm=true"),
            None,
        )
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    rig.assert_own(THIRD, true);
    rig.assert_own(REPLICA, false);
    assert!(rig.fixture.state.replicas.proxy(PROXY).await?.is_none());
    Ok(())
}

#[tokio::test]
async fn a_leaked_slot_is_found_and_dropped_when_the_group_is_recovered() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    let stray = LinkNames::for_member(THIRD);
    rig.engine.with_cluster(PRIMARY, |cluster| {
        cluster.slots.insert(stray.slot.clone(), false);
        cluster.roles.insert(
            stray.role.clone(),
            super::fake_engine::LinkRole {
                secret: "x".to_string(),
                marker: super::physical::link_marker(PROXY, THIRD),
            },
        );
    });
    recover_groups(&rig.fixture.state).await;
    worker::wait_idle(&rig.fixture.state, PROXY).await;
    rig.engine.with_cluster(PRIMARY, |cluster| {
        assert!(!cluster.slots.contains_key(&stray.slot));
        assert!(!cluster.roles.contains_key(&stray.role));
        assert!(
            cluster
                .slots
                .contains_key(&LinkNames::for_member(REPLICA).slot)
        );
    });
    Ok(())
}

#[tokio::test]
async fn a_replicas_container_events_update_its_reported_state() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.ready_group(false).await?;
    rig.engine
        .with_cluster(REPLICA, |cluster| cluster.running = false);
    super::recovery::member_event(&rig.fixture.state, REPLICA).await;
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::NotRunning);
    rig.engine
        .with_cluster(REPLICA, |cluster| cluster.running = true);
    super::recovery::member_event(&rig.fixture.state, REPLICA).await;
    assert_eq!(rig.state_of(REPLICA).await?.1, MemberState::Ready);
    // A stream that is cut shows as waiting to connect; one that lags past the threshold as
    // catching up, with how far; a writable standby as failed.
    let listed = |index: usize| {
        let rig = &rig;
        async move {
            let (_, body) = rig.fixture.call(Method::GET, &member_path(""), None).await;
            (
                body["members"][index]["state"].clone(),
                body["members"][index]["message"].clone(),
            )
        }
    };
    rig.engine
        .with_cluster(REPLICA, |cluster| cluster.relay = None);
    assert_eq!(listed(1).await.0, "syncing");
    rig.engine.with_cluster(REPLICA, |cluster| {
        cluster.relay = Some((PRIMARY.to_string(), LinkNames::for_member(REPLICA).role));
        cluster.hold_stream = true;
    });
    rig.engine.with_cluster(PRIMARY, |cluster| {
        cluster
            .rows
            .extend((0..(super::status::READY_LAG_BYTES + 5)).map(|n| format!("r{n}")));
    });
    let (state, message) = listed(1).await;
    assert_eq!(state, "syncing");
    assert!(
        message.as_str().is_some_and(|m| m.contains("behind")),
        "{message}"
    );
    rig.engine
        .with_cluster(REPLICA, |cluster| cluster.in_recovery = false);
    assert_eq!(listed(1).await.0, "failed");
    Ok(())
}
