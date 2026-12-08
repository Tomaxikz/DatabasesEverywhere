//! Adding a replica through the real handlers and the worker, against the scripted database
//! that models each member as its own physical cluster.

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{
    fake_engine::Login,
    lifecycle_tests::{Rig, rig},
    physical::LinkNames,
    tests::{PASSWORD, PRIMARY, PROXY, REPLICA, member_path},
    worker,
};
use crate::{
    databases::postgres::replicas::identity::ClusterIdentity,
    storage::repositories::{MemberRole, MemberState},
};

pub(super) const SYSID: &str = "7500000000000000001";
pub(super) const OWN_SYSID: &str = "7500000000000000002";

pub(super) fn own_identity(sysid: &str) -> ClusterIdentity {
    ClusterIdentity {
        v: 1,
        system_identifier: sysid.to_string(),
        database: "app_db".to_string(),
        database_oid: 16_500,
        owner: "app_user".to_string(),
        owner_oid: 16_501,
    }
}

impl Rig {
    /// A group whose primary is attached and holds rows, and a replica candidate that is its
    /// own physical cluster.
    pub(super) async fn group(&self) -> anyhow::Result<()> {
        self.attached().await?;
        self.engine.with_cluster(PRIMARY, |cluster| {
            cluster.admin = Some("admin-secret-for-tests".to_string());
            cluster.rows = vec!["row-1".to_string(), "row-2".to_string()];
        });
        self.add_candidate(REPLICA, OWN_SYSID).await
    }

    pub(super) async fn add_candidate(&self, id: &str, sysid: &str) -> anyhow::Result<()> {
        let short = &id[..8];
        let mut metadata = super::lifecycle_tests::member_metadata(id);
        metadata.database.name = format!("db_{short}");
        metadata.database.username = format!("user_{short}");
        metadata.postgres_admin_password = Some(format!("admin-of-{short}"));
        metadata.tenant_password = Some(format!("tenant-of-{short}"));
        self.fixture.state.manager.upsert(metadata).await?;
        let mut identity = own_identity(sysid);
        identity.database = format!("db_{short}");
        identity.owner = format!("user_{short}");
        self.engine.add_cluster(id, identity);
        self.engine.with_cluster(id, |cluster| {
            cluster.admin = Some(format!("admin-of-{short}"));
            cluster.rows = vec![format!("own-{id}")];
        });
        Ok(())
    }

    pub(super) async fn add_replica(&self, id: &str, wipe: bool) -> (StatusCode, Value) {
        self.fixture
            .call(
                Method::POST,
                &member_path(""),
                Some(json!({"instance_id": id, "role": "replica", "wipe": wipe})),
            )
            .await
    }

    pub(super) async fn settle(&self) {
        worker::wait_idle(&self.fixture.state, PROXY).await;
    }

    pub(super) async fn state_of(&self, id: &str) -> anyhow::Result<(MemberRole, MemberState)> {
        let member = self
            .fixture
            .state
            .replicas
            .member(id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("{id} is not a member"))?;
        Ok((member.role, member.state))
    }
}

#[tokio::test]
async fn a_replica_is_seeded_from_the_primary_and_becomes_ready() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    let (status, body) = rig.add_replica(REPLICA, true).await;
    assert_eq!((status, body), (StatusCode::ACCEPTED, json!({})));
    rig.settle().await;

    assert_eq!(
        rig.state_of(REPLICA).await?,
        (MemberRole::Replica, MemberState::Ready)
    );
    // The standby is a clone of the primary's cluster, following it.
    let (identity, in_recovery, rows) = rig.engine.with_cluster(REPLICA, |cluster| {
        (
            cluster.inspect.clone(),
            cluster.in_recovery,
            cluster.rows.clone(),
        )
    });
    assert_eq!(identity?.system_identifier, SYSID);
    assert!(in_recovery);
    assert_eq!(rows, rig.engine.rows(PRIMARY));
    // The primary holds exactly this member's role and slot, and the relay is open.
    let link = LinkNames::for_member(REPLICA);
    rig.engine.with_cluster(PRIMARY, |cluster| {
        assert!(cluster.roles.contains_key(&link.role));
        assert!(cluster.slots.contains_key(&link.slot));
        assert_eq!(cluster.hba, std::slice::from_ref(&link.role));
    });
    assert_eq!(
        rig.engine
            .with_cluster(REPLICA, |cluster| cluster.relay.clone()),
        Some((PRIMARY.to_string(), link.role.clone()))
    );
    // The saved directory is gone only because the standby committed.
    rig.engine.dirs_of(REPLICA, |dirs| {
        assert!(dirs.old.is_none() && dirs.stage.is_none() && dirs.failed.is_none());
    });
    // The proxy keeps serving the primary throughout.
    assert!(matches!(
        rig.proxy_resolution().await,
        crate::server::proxy_routes::ProxyResolution::Found(_)
    ));
    assert!(rig.open_operation().await?.is_none());
    assert_eq!(
        rig.engine.login_of(PRIMARY),
        Login::Managed(PASSWORD.to_string())
    );
    let events = rig.events().await?;
    assert!(events.contains(&"seed_started".to_string()));
    assert!(events.contains(&"seed_committed".to_string()));
    assert!(events.contains(&"seed_done".to_string()));
    Ok(())
}

#[tokio::test]
async fn a_target_holding_data_is_refused_unchanged_unless_wipe_is_given() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.group().await?;
    rig.engine.with_cluster(REPLICA, |cluster| {
        cluster.holds = vec!["relations".to_string()]
    });
    let before = rig.engine.rows(REPLICA);
    let (status, body) = rig.add_replica(REPLICA, false).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "wipe_required");
    // Nothing changed: still its own cluster, running, not a member, its route as it was.
    assert!(rig.fixture.state.replicas.member(REPLICA).await?.is_none());
    assert_eq!(rig.engine.rows(REPLICA), before);
    assert!(rig.engine.with_cluster(REPLICA, |cluster| cluster.running));
    assert_eq!(
        rig.engine
            .with_cluster(REPLICA, |cluster| cluster.inspect.clone())?
            .system_identifier,
        OWN_SYSID
    );
    // An inspection that cannot finish is not "empty".
    rig.engine.fail("emptiness", false);
    let (status, body) = rig.add_replica(REPLICA, true).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("contents_unverified"))
    );
    // With wipe the same target is replaced.
    let (status, _) = rig.add_replica(REPLICA, true).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    rig.settle().await;
    assert_eq!(rig.engine.rows(REPLICA), rig.engine.rows(PRIMARY));
    Ok(())
}
