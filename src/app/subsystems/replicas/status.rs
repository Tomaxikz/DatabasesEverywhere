//! What `GET .../members` reports. A replica's state is read from the database when nothing
//! owns it: `syncing` while it is being built or catching up, `ready` once it streams within
//! the lag threshold, `failed` for evidence that it is not what it should be, `not_running` for
//! a stopped database. Reading never changes anything and is bounded in time.

use std::time::Duration;

use super::{
    operations::StepError,
    physical::Lsn,
    seed::{link_of, serving_of},
    topology,
};
use crate::{
    routes::http::router::AppState,
    storage::repositories::{MemberRecord, MemberRole, MemberState, ProxyRecord},
};

/// How far a streaming replica may trail the primary and still be `ready`.
pub(super) const READY_LAG_BYTES: u64 = 16 << 20;

#[cfg(not(test))]
const PROBE_BUDGET: Duration = Duration::from_secs(4);
#[cfg(test)]
const PROBE_BUDGET: Duration = Duration::from_secs(5);

/// The state and message a member reports now: always what the database says today, so a
/// listing and a retry read the same condition.
pub(super) async fn live_state(
    state: &AppState,
    proxy: &ProxyRecord,
    member: &MemberRecord,
) -> (MemberState, Option<String>) {
    observe(state, proxy, member).await
}

/// Why a running follower is not a follower the proxy can use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Failure {
    /// Another cluster, or one that is not the cluster this proxy enrolled.
    WrongCluster,
    /// It accepts writes: it is not following anything.
    Writable,
    /// It follows this cluster, but the primary no longer holds the WAL it needs.
    LostSlot,
    /// A slot of the expected name has lost WAL, but the proxy does not own it.
    UnownedSlot,
}

impl Failure {
    pub(super) fn message(self) -> &'static str {
        match self {
            Failure::WrongCluster => {
                "The replica's database is not the cluster this proxy enrolled."
            }
            Failure::Writable => "The replica is writable: it is not following the primary.",
            Failure::LostSlot => {
                "The primary no longer holds the WAL this replica needs; it must be rebuilt."
            }
            Failure::UnownedSlot => {
                "The replica's lost replication slot does not belong to this proxy."
            }
        }
    }
}

/// The one reading of a running follower's condition that the listing, a retry and the repair
/// itself all use: its identity, whether it is in recovery, and whether its slot is lost.
pub(super) async fn failure_of(
    state: &AppState,
    proxy_id: &str,
    instance_id: &str,
) -> Result<Option<Failure>, StepError> {
    let engine = &state.replica_engine;
    let cluster = topology::cluster_of(state, proxy_id).await?;
    let effective = topology::effective(state, proxy_id, instance_id).await?;
    let link = link_of(instance_id);
    let status = match engine
        .standby_status(&effective.target, &cluster, &link)
        .await
    {
        Ok(status) => status,
        Err(super::engine::EngineError::Mismatch(_)) => return Ok(Some(Failure::WrongCluster)),
        Err(error) => return Err(error.into()),
    };
    if !status.in_recovery {
        return Ok(Some(Failure::Writable));
    }
    if status.system_identifier != cluster.system_identifier {
        return Ok(Some(Failure::WrongCluster));
    }
    let (_, serving) = serving_of(state, proxy_id).await?;
    let slots = engine.slots(&serving.target).await?;
    if slots.iter().any(|slot| slot.name == link.slot && slot.lost) {
        // A matching slot name alone cannot authorize a rebuild. The guarded probe checks
        // the serving cluster and the proxy's role marker before any target is stopped.
        use super::physical::{RoleState, SlotState, link_marker};
        let current = engine
            .link_state(
                &serving.target,
                &cluster,
                &link,
                &link_marker(proxy_id, instance_id),
            )
            .await?;
        return Ok(match (current.slot, current.role) {
            (SlotState::Lost, RoleState::Managed) => Some(Failure::LostSlot),
            (SlotState::Lost | SlotState::WrongType, _) => Some(Failure::UnownedSlot),
            _ => None,
        });
    }
    Ok(None)
}

/// The database's own reading of a running follower, whoever owns the member: what a listing
/// reports when nothing is driving it.
pub(super) async fn probe_now(
    state: &AppState,
    proxy: &ProxyRecord,
    member: &MemberRecord,
) -> Result<(MemberState, Option<String>), StepError> {
    match tokio::time::timeout(PROBE_BUDGET, probe(state, proxy, member)).await {
        Ok(result) => result,
        Err(_) => Err(StepError::unknown(
            "the replica's status could not be read in time",
        )),
    }
}

/// What the replica reports now, whatever was recorded before.
pub(super) async fn observe(
    state: &AppState,
    proxy: &ProxyRecord,
    member: &MemberRecord,
) -> (MemberState, Option<String>) {
    let stored = (member.state, member.message.clone());
    if member.role != MemberRole::Replica {
        return stored;
    }
    // An unfinished operation owns the member's reported state and its message.
    let owned = match state.replicas.open_operation(&proxy.proxy_id).await {
        Ok(Some(op)) => op.instance_id.as_deref() == Some(member.instance_id.as_str()),
        Ok(None) => false,
        Err(_) => return stored,
    };
    let queued = match state.replicas.queued_operations(&proxy.proxy_id).await {
        Ok(ops) => ops
            .iter()
            .any(|op| op.instance_id.as_deref() == Some(member.instance_id.as_str())),
        Err(_) => return stored,
    };
    if owned || queued {
        return stored;
    }
    match tokio::time::timeout(PROBE_BUDGET, probe(state, proxy, member)).await {
        Ok(Ok(live)) => live,
        // A status that cannot be read never turns a replica `ready`; a replica reported
        // ready is shown as catching up until it can be read again.
        Ok(Err(_)) | Err(_) if member.state == MemberState::Ready => (
            MemberState::Syncing,
            Some("The replica's status could not be read right now.".to_string()),
        ),
        Ok(Err(_)) | Err(_) => stored,
    }
}

async fn probe(
    state: &AppState,
    proxy: &ProxyRecord,
    member: &MemberRecord,
) -> Result<(MemberState, Option<String>), StepError> {
    let engine = &state.replica_engine;
    let instance_id = &member.instance_id;
    if !engine.is_running(instance_id).await? {
        return Ok((
            MemberState::NotRunning,
            Some("The replica's database is stopped.".to_string()),
        ));
    }
    if let Some(failure) = failure_of(state, &proxy.proxy_id, instance_id).await? {
        return Ok((MemberState::Failed, Some(failure.message().to_string())));
    }
    let cluster = topology::cluster_of(state, &proxy.proxy_id).await?;
    let link = link_of(instance_id);
    let effective = topology::effective(state, &proxy.proxy_id, instance_id).await?;
    let status = engine
        .standby_status(&effective.target, &cluster, &link)
        .await?;
    let (_, serving) = serving_of(state, &proxy.proxy_id).await?;
    let sender = engine.sender_status(&serving.target, &link).await?;
    if !status.streaming || !sender.streaming {
        return Ok((
            MemberState::Syncing,
            Some("Waiting to connect to the primary.".to_string()),
        ));
    }
    let lag = match (sender.flush, Some(status.replay)) {
        (Some(Lsn(flush)), Some(Lsn(replay))) => flush.saturating_sub(replay),
        _ => 0,
    };
    if lag > READY_LAG_BYTES {
        return Ok((
            MemberState::Syncing,
            Some(format!(
                "Catching up: {} MiB behind the primary.",
                lag >> 20
            )),
        ));
    }
    Ok((MemberState::Ready, None))
}
