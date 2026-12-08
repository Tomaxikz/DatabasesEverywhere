//! Repair of a follower whose slot was lost: the one case where a failed member is replaced
//! by a fresh copy without the operator asking for its data to be wiped. It is decided from the
//! follower's live condition, by the same reading the listing uses, and decided again under the
//! group's locks when the repair runs.

use super::{
    operations::StepError,
    seed::original_of,
    status::{self, Failure},
};
use crate::routes::http::router::AppState;
use crate::storage::repositories::MemberRole;

/// What a retry of a follower may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Eligibility {
    /// A follower of this cluster, still recovering, whose slot is lost: it may be rebuilt.
    LostSlot,
    /// Nothing to repair: the follower is healthy or only catching up.
    Healthy,
    /// The database is stopped, so its condition cannot be read.
    NotRunning,
    /// The follower identity, recovery state or slot ownership does not permit a rebuild.
    Ineligible(Failure),
}

/// Reads the member's condition now. The member must still be a replica of this proxy, the
/// same generation of the database that was enrolled, running, and the cluster the proxy
/// enrolled.
pub(super) async fn eligibility(
    state: &AppState,
    proxy_id: &str,
    instance_id: &str,
) -> Result<Eligibility, StepError> {
    let stored = state
        .replicas
        .member(instance_id)
        .await?
        .ok_or_else(|| StepError::refused("not_a_member", "The database is not a member."))?;
    if stored.proxy_id != proxy_id || stored.role != MemberRole::Replica {
        return Err(StepError::refused(
            "not_a_member",
            "The database is not a replica of this proxy.",
        ));
    }
    let metadata = state.instances.get(instance_id).await.ok_or_else(|| {
        StepError::refused("member_missing", "The member database no longer exists.")
    })?;
    if original_of(state, instance_id).await?.generation != metadata.created_at {
        return Err(StepError::mismatch(
            "The database was replaced since it was enrolled; the operation is blocked.",
        ));
    }
    if !state.replica_engine.is_running(instance_id).await? {
        return Ok(Eligibility::NotRunning);
    }
    Ok(
        match status::failure_of(state, proxy_id, instance_id).await? {
            Some(Failure::LostSlot) => Eligibility::LostSlot,
            Some(failure) => Eligibility::Ineligible(failure),
            None => Eligibility::Healthy,
        },
    )
}

/// The refusal that answers a retry which may not replace the member.
pub(super) fn refusal(eligibility: Eligibility) -> Option<(&'static str, &'static str)> {
    match eligibility {
        Eligibility::LostSlot => None,
        Eligibility::Healthy => Some((
            "repair_not_needed",
            "The replica is following the primary; there is nothing to rebuild.",
        )),
        Eligibility::NotRunning => Some((
            "repair_not_eligible",
            "The replica's database is stopped; start it so its condition can be read.",
        )),
        Eligibility::Ineligible(Failure::UnownedSlot) => Some((
            "repair_not_eligible",
            "The lost replication slot does not belong to this proxy; the replica cannot be rebuilt from it.",
        )),
        Eligibility::Ineligible(_) => Some((
            "repair_not_eligible",
            "The replica is not a recovering follower of this cluster; remove it and add it again with wipe to replace its data.",
        )),
    }
}

/// The state a repair that did not go ahead leaves the member reporting: what the database
/// shows now. A healthy follower is recorded healthy, never failed.
pub(super) async fn record_abandoned(
    state: &AppState,
    op: &crate::storage::repositories::OperationRecord,
    instance_id: &str,
    found: Eligibility,
) -> Result<(), StepError> {
    use crate::storage::repositories::MemberState;
    let (member_state, message) = match found {
        Eligibility::Healthy | Eligibility::LostSlot => {
            let proxy = state.replicas.proxy(&op.proxy_id).await?.ok_or_else(|| {
                StepError::refused("proxy_missing", "The proxy no longer exists.")
            })?;
            let member = state.replicas.member(instance_id).await?.ok_or_else(|| {
                StepError::refused("not_a_member", "The database is not a member.")
            })?;
            status::probe_now(state, &proxy, &member).await?
        }
        Eligibility::NotRunning => (
            MemberState::NotRunning,
            Some("The replica's database is stopped.".to_string()),
        ),
        Eligibility::Ineligible(failure) => {
            (MemberState::Failed, Some(failure.message().to_string()))
        }
    };
    let recorded = state
        .replicas
        .set_member_state(instance_id, &op.proxy_id, member_state, message.as_deref())
        .await?;
    if recorded {
        Ok(())
    } else {
        Err(StepError::mismatch(
            "The replica changed owners during its repair.",
        ))
    }
}
