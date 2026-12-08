//! What the service knows about a group's members beyond their rows: whether a member's data
//! is still its own or a clone of the group's cluster (which changes whose names and
//! maintenance credential its database answers to), and the locks that order work across
//! several members of one group.
//!
//! Lock order, everywhere: node-wide creation, then the proxy's topology lock, then instance
//! locks in ascending instance-id order (`lock_members`). Work that holds only an instance
//! lock never waits for a topology lock. Long-running steps (a base backup, a catch-up wait)
//! hold no lock at all: they re-verify under the locks before and after.

use serde::{Deserialize, Serialize};
use tokio::sync::OwnedMutexGuard;

use super::{engine::MemberTarget, operations::StepError};
use crate::{
    databases::postgres::replicas::identity::ClusterIdentity,
    routes::http::router::AppState,
    storage::repositories::{MemberDetail, Roster},
};

/// Whose data a member's data directory holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Phase {
    /// The member's own database, never replaced.
    #[default]
    Original,
    /// A copy of the group's cluster: its database and owner carry the cluster's names and its
    /// maintenance role the cluster's credential.
    Cloned,
    /// A copy that has been turned back into the member's own database (its names, its
    /// credentials) and is waiting to be released; it keeps the cluster's OIDs and identifier.
    Converted,
}

/// The member's engine record: the managed role's identity and where its data came from.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub(crate) struct MemberEngine {
    pub(crate) v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) role_oid: Option<u32>,
    #[serde(default)]
    pub(crate) phase: Phase,
}

impl Default for MemberEngine {
    fn default() -> Self {
        Self {
            v: 1,
            role_oid: None,
            phase: Phase::Original,
        }
    }
}

impl MemberEngine {
    /// A record of another version or one that does not parse is not read as this one.
    pub(crate) fn parse(record: Option<&str>) -> Option<Self> {
        let parsed: Self = serde_json::from_str(record?).ok()?;
        (parsed.v == 1).then_some(parsed)
    }

    /// The record as stored: absent means the member's own database, untouched; one that is
    /// there and cannot be read is an error, never "untouched".
    pub(super) fn read(record: Option<&str>) -> Result<Self, StepError> {
        match record {
            // Older reservations stored this literal before the first engine step.
            None | Some("{}") => Ok(Self::default()),
            Some(json) => Self::parse(Some(json)).ok_or_else(|| {
                StepError::mismatch(
                    "The member's engine record is unreadable or of another version; the operation is blocked.",
                )
            }),
        }
    }

    pub(crate) fn to_json(self) -> String {
        serde_json::to_string(&Self { v: 1, ..self }).unwrap_or_default()
    }
}

/// Everything about one member a step needs: the database as it answers today.
pub(super) struct Effective {
    pub(super) target: MemberTarget,
    pub(super) engine: MemberEngine,
}

/// The member as the engine must address it. A clone answers to the cluster's names and
/// maintenance credential until it has been converted back to its own.
pub(super) async fn effective(
    state: &AppState,
    proxy_id: &str,
    instance_id: &str,
) -> Result<Effective, StepError> {
    let metadata = state.instances.get(instance_id).await.ok_or_else(|| {
        StepError::refused("member_missing", "The member database no longer exists.")
    })?;
    let mut target = MemberTarget::from_metadata(&metadata)?;
    let engine = MemberEngine::read(state.replicas.member_engine(instance_id).await?.as_deref())?;
    if engine.phase == Phase::Cloned {
        let cluster = cluster_of(state, proxy_id).await?;
        let admin = state
            .replicas
            .cluster_admin(proxy_id)
            .await?
            .ok_or_else(|| {
                StepError::mismatch(
                    "The cluster's maintenance credential is not recorded; the operation is blocked.",
                )
            })?;
        target.database = cluster.database;
        target.owner = cluster.owner;
        target.admin_password = admin;
    }
    Ok(Effective { target, engine })
}

/// What a converted member's cluster looks like: the group's identifier and OIDs, the member's
/// own names.
pub(super) fn converted_identity(
    cluster: &ClusterIdentity,
    database: &str,
    owner: &str,
) -> ClusterIdentity {
    ClusterIdentity {
        database: database.to_string(),
        owner: owner.to_string(),
        ..cluster.clone()
    }
}

/// The identity the group's cluster was recorded with.
pub(super) async fn cluster_of(
    state: &AppState,
    proxy_id: &str,
) -> Result<ClusterIdentity, StepError> {
    state
        .replicas
        .proxy_cluster(proxy_id)
        .await?
        .as_deref()
        .and_then(ClusterIdentity::from_json)
        .ok_or_else(|| {
            StepError::mismatch(
                "The identity recorded for this proxy's database is missing or unreadable; the operation is blocked.",
            )
        })
}

pub(super) fn roster(members: &[MemberDetail]) -> Roster {
    members
        .iter()
        .map(|member| {
            (
                member.instance_id.clone(),
                if member.primary { "primary" } else { "replica" }.to_string(),
            )
        })
        .collect()
}

/// Takes the instance locks of several members in ascending instance-id order, once each.
pub(super) async fn lock_members(state: &AppState, ids: &[&str]) -> Vec<OwnedMutexGuard<()>> {
    let mut sorted: Vec<&str> = ids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut guards = Vec::with_capacity(sorted.len());
    for id in sorted {
        guards.push(state.instance_locks.lock(id).await);
    }
    guards
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_engine_record_is_versioned_evidence() {
        assert_eq!(
            MemberEngine::read(Some("{}"))
                .expect("legacy reservation")
                .phase,
            Phase::Original
        );
        for invalid in [r#"{"role_oid":5}"#, r#"{"v":2}"#, "broken"] {
            assert!(MemberEngine::read(Some(invalid)).is_err());
        }
        assert!(MemberEngine::parse(None).is_none());
        assert!(MemberEngine::parse(Some("{}")).is_none());
        assert!(MemberEngine::parse(Some(r#"{"v":2,"role_oid":5}"#)).is_none());
        let parsed = MemberEngine::parse(Some(r#"{"v":1,"role_oid":5}"#)).expect("a record");
        assert_eq!((parsed.role_oid, parsed.phase), (Some(5), Phase::Original));
        let cloned = MemberEngine {
            v: 1,
            role_oid: Some(7),
            phase: Phase::Cloned,
        };
        let round = MemberEngine::parse(Some(&cloned.to_json())).expect("a record");
        assert_eq!((round.role_oid, round.phase), (Some(7), Phase::Cloned));
    }
}
