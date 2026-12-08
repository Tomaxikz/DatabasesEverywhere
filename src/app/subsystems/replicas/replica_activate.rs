//! Bringing a group's replicas back after the primary: at boot, and for a container event of
//! a replica. The primary is started and verified first; a replica follows it only through its
//! own relay, which is opened before the standby starts, and only if its link is still there.

use super::{
    operations::StepError,
    seed::{link_of, serving_of},
    status, topology,
};
use crate::{
    routes::http::router::AppState,
    storage::repositories::{MemberRole, MemberState},
};

/// Starts every replica of the proxy that no operation owns. A replica that cannot be brought
/// back stays reported as it is (`failed` or `not_running`) with what is wrong; none of them
/// ever stops the others or the primary from serving.
pub(super) async fn activate_replicas(
    state: &AppState,
    proxy_id: &str,
    primary_id: &str,
) -> Result<(), StepError> {
    let members = state.replicas.members(proxy_id).await?;
    let (open, queued) = (
        state.replicas.open_operation(proxy_id).await?,
        state.replicas.queued_operations(proxy_id).await?,
    );
    if open.is_none() && queued.is_empty() {
        let _guard = topology::lock_members(state, &[primary_id]).await;
        if let Err(error) = sweep_leaked_slots(state, proxy_id).await {
            tracing::warn!(%proxy_id, error = %error.api, "leaked replication slots could not be swept");
        }
    }
    for member in members.iter().filter(|m| m.role == MemberRole::Replica) {
        let ids = [primary_id, member.instance_id.as_str()];
        let _guards = topology::lock_members(state, &ids).await;
        // Decided under the member's lock, from storage read now: an operation that began since
        // owns the member (a copy may be writing into its stopped data), and a journal that
        // cannot be read is not "no operation".
        let (open, queued) = (
            state.replicas.open_operation(proxy_id).await?,
            state.replicas.queued_operations(proxy_id).await?,
        );
        let owned = open
            .as_ref()
            .is_some_and(|op| op.instance_id.as_deref() == Some(member.instance_id.as_str()))
            || queued
                .iter()
                .any(|op| op.instance_id.as_deref() == Some(member.instance_id.as_str()));
        if owned {
            continue;
        }
        if let Err(error) = activate_replica(state, proxy_id, &member.instance_id).await {
            tracing::warn!(%proxy_id, instance_id = %member.instance_id, error = %error.api, "a replica could not be brought back");
            let message = format!("The replica could not be restarted: {}", error.api);
            super::recovery::record_member_state(
                state,
                &member.instance_id,
                proxy_id,
                MemberState::Failed,
                &message,
            )
            .await;
        }
    }
    Ok(())
}

/// One replica: its link on the primary is verified, its relay opened, its database started and
/// its state recorded from what it reports. The caller holds the group's locks.
pub(super) async fn activate_replica(
    state: &AppState,
    proxy_id: &str,
    instance_id: &str,
) -> Result<(), StepError> {
    let engine = &state.replica_engine;
    let (_, serving) = serving_of(state, proxy_id).await?;
    let cluster = topology::cluster_of(state, proxy_id).await?;
    let link = link_of(instance_id);
    let marker = super::physical::link_marker(proxy_id, instance_id);
    let link_state = engine
        .link_state(&serving.target, &cluster, &link, &marker)
        .await?;
    if link_state.role != super::physical::RoleState::Managed
        || !matches!(
            link_state.slot,
            super::physical::SlotState::Present { .. } | super::physical::SlotState::Lost
        )
    {
        return Err(StepError::refused(
            "replica_not_following",
            "The replica's replication link is missing on the primary.",
        ));
    }
    super::seed::open_relay(state, proxy_id, instance_id, &serving.target.instance_id).await?;
    // A database stopped on purpose stays stopped; every other start goes through the one
    // function that keeps the instance's own disk enforcement and reconciles its container.
    let stopped_on_purpose = state
        .instances
        .get(instance_id)
        .await
        .is_some_and(|metadata| {
            metadata.desired_state == crate::server::metadata::DesiredInstanceState::Stopped
        });
    if !stopped_on_purpose {
        super::member_start::start_member(state, instance_id, None, false).await?;
    }
    let (Some(proxy), Some(member)) = (
        state.replicas.proxy(proxy_id).await?,
        state.replicas.member(instance_id).await?,
    ) else {
        return Ok(());
    };
    let (live, message) = status::observe(state, &proxy, &member).await;
    state
        .replicas
        .set_member_state(instance_id, proxy_id, live, message.as_deref())
        .await?;
    Ok(())
}

/// Drops every slot of the daemon's naming on the serving primary that no member of the group
/// owns: a leaked slot retains WAL for ever. The role of the same member goes with it, by its
/// marker, and only if it carries it.
pub(super) async fn sweep_leaked_slots(state: &AppState, proxy_id: &str) -> Result<(), StepError> {
    let engine = &state.replica_engine;
    let (_, serving) = serving_of(state, proxy_id).await?;
    let cluster = topology::cluster_of(state, proxy_id).await?;
    let owned = super::seed::replica_links(state, proxy_id).await?;
    for slot in engine.slots(&serving.target).await? {
        if owned.iter().any(|names| names.slot == slot.name) {
            continue;
        }
        let Some(hex) = slot.name.strip_prefix(super::physical::LINK_SLOT_PREFIX) else {
            continue;
        };
        let Ok(member) = uuid::Uuid::parse_str(hex) else {
            continue;
        };
        let member = member.hyphenated().to_string();
        let names = super::physical::LinkNames::for_member(&member);
        if names.slot != slot.name {
            continue;
        }
        tracing::warn!(%proxy_id, slot = %slot.name, "dropping a replication slot no member owns");
        // Only a slot whose role carries this proxy's marker is dropped; the engine checks that
        // before it touches a sender or the slot, and leaves anything else in place.
        match engine
            .remove_link(
                &serving.target,
                &cluster,
                &names,
                &super::physical::link_marker(proxy_id, &member),
                &owned,
            )
            .await
        {
            Ok(()) => {}
            Err(super::engine::EngineError::Rejected {
                code: "link_slot_unowned" | "link_role_foreign",
                ..
            }) => {
                tracing::warn!(%proxy_id, slot = %slot.name, "a replication slot that is not the daemon's was left in place");
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}
