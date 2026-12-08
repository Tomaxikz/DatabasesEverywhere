//! The standalone handoff: giving a released member its own routes back. A detach, a proxy
//! delete and an attachment's rollback first release the member durably (it is no longer owned
//! and its original credential has just been verified), but they stay open at the journal
//! step `released` until this has confirmed the outcome. The release leaves a durable,
//! generation-bound claim holding the evidence it rested on (the cluster identity recorded at
//! admission, the original-credential record); no other proxy can enroll the instance while it
//! is open, and only this claim's operation may lift the instance's fence.
//!
//! The outcomes, in one place:
//! - the instance is meant to serve (running, desired running, not blocked): the handoff checks
//!   that the target is still the recorded cluster and runtime generation, that the original
//!   credential logs in, and that the member's own route is published, and only then completes
//!   (`standalone_published`);
//! - the instance is deliberately not serving, shown by AFFIRMATIVE evidence (its disk limit has
//!   blocked it, or its desired state is stopped and it is stopped): nothing is published, the
//!   fence is lifted so its own start can publish it, and the handoff completes without
//!   publishing (`standalone_withheld_*`);
//! - anything else (a missing record, a failed, quarantined, booting or deleting instance, a
//!   stop nobody asked for, another engine, a replaced runtime): the handoff is not complete, the
//!   claim and the fence stay, and the request is answered `standalone_route_pending`.

use super::operations::{StepError, instance_of};
use crate::{
    databases::postgres::replicas::identity::ClusterIdentity,
    databases::protocol::Protocol,
    routes::http::router::AppState,
    server::{
        metadata::{DesiredInstanceState, InstanceMetadata, InstanceStatus},
        proxy_routes::StandaloneRoute,
    },
    storage::repositories::OperationRecord,
};

/// What the instance's recorded state says about whether it should serve.
#[derive(Debug, PartialEq, Eq)]
enum Intent {
    Serve,
    Withheld(&'static str),
    Unclear(&'static str),
}

fn intent(metadata: &InstanceMetadata) -> Intent {
    if metadata.protocol != Protocol::Postgres {
        return Intent::Unclear("the record is not a PostgreSQL database");
    }
    if metadata.disk_limit_blocked {
        return Intent::Withheld("disk_limit_blocked");
    }
    match (metadata.status, metadata.desired_state) {
        (InstanceStatus::Running, DesiredInstanceState::Running) => Intent::Serve,
        (InstanceStatus::Stopped, DesiredInstanceState::Stopped) => {
            Intent::Withheld("instance_stopped")
        }
        (InstanceStatus::Running, DesiredInstanceState::Stopped) => {
            Intent::Unclear("the instance is still stopping")
        }
        (InstanceStatus::Stopped, DesiredInstanceState::Running) => {
            Intent::Unclear("the instance stopped although it should be running")
        }
        _ => Intent::Unclear("the instance is failed, quarantined, booting or being removed"),
    }
}

/// What the audit trail records for each way a handoff can end.
pub(super) fn detail_code(route: StandaloneRoute) -> Option<String> {
    match route {
        StandaloneRoute::Published => Some("standalone_published".to_string()),
        StandaloneRoute::Withheld(reason) => Some(format!("standalone_withheld_{reason}")),
        StandaloneRoute::Pending(_) => None,
    }
}

fn pending(why: &str, op: &OperationRecord) -> StepError {
    tracing::warn!(op_id = %op.op_id, instance_id = instance_of(op), why, "a released member's handoff stays pending");
    StepError::handoff_pending(
        "The database was released from the proxy but its own endpoint is not confirmed serving; repeat the request to finish the handoff.",
    )
}

/// Completes the operation's handoff, or leaves it open. The caller holds the topology lock and
/// the member's instance lock.
pub(super) async fn finish(state: &AppState, op: &mut OperationRecord) -> Result<(), StepError> {
    let instance_id = instance_of(op).to_string();
    let claim = state
        .replicas
        .handoff_claim(&instance_id)
        .await?
        .filter(|claim| claim.op_id == op.op_id)
        .ok_or_else(|| {
            StepError::mismatch("The handoff claim of this operation is missing; it stays blocked.")
        })?;
    let Some(metadata) = state.instances.get(&instance_id).await else {
        return Err(pending("the instance record is not loaded", op));
    };
    if metadata.created_at != claim.generation {
        return Err(StepError::mismatch(
            "The database was replaced since it was released; its handoff is blocked.",
        ));
    }
    let route = match intent(&metadata) {
        Intent::Unclear(why) => return Err(pending(why, op)),
        Intent::Withheld(reason) => {
            // Lift the fence so the instance's own start publishes it; it publishes nothing now.
            if let StandaloneRoute::Pending(why) = state
                .instances
                .hand_back_routes(&instance_id, &claim.generation)
                .await
                && !matches!(why, "the route is not published")
            {
                return Err(pending(why, op));
            }
            StandaloneRoute::Withheld(reason)
        }
        Intent::Serve => {
            verify_target(state, &metadata, &claim.cluster_json).await?;
            match state
                .instances
                .hand_back_routes(&instance_id, &claim.generation)
                .await
            {
                StandaloneRoute::Published => StandaloneRoute::Published,
                StandaloneRoute::Pending(why) => return Err(pending(why, op)),
                StandaloneRoute::Withheld(_) => return Err(pending("unexpected", op)),
            }
        }
    };
    let detail =
        detail_code(route).ok_or_else(|| StepError::unknown("the handoff could not be decided"))?;
    state.replicas.complete_handoff(op, &detail).await?;
    Ok(())
}

/// For an instance that should serve: it is still the recorded cluster, and the original
/// credential logs in (restored first if a restored copy lost it).
async fn verify_target(
    state: &AppState,
    metadata: &InstanceMetadata,
    cluster_json: &str,
) -> Result<(), StepError> {
    let recorded = ClusterIdentity::from_json(cluster_json).ok_or_else(|| {
        StepError::mismatch("The identity recorded for the handoff is unreadable; it is blocked.")
    })?;
    let member = super::engine::MemberTarget::from_metadata(metadata)?;
    let engine = &state.replica_engine;
    let live = engine.inspect(&member).await?;
    if !live.same_target(&recorded) {
        return Err(StepError::mismatch(
            "The database is no longer the cluster it was released from; its handoff is blocked.",
        ));
    }
    if !engine.probe_original(&member).await? {
        engine.restore_original(&member, &recorded).await?;
        if !engine.probe_original(&member).await? {
            return Err(StepError::refused(
                "original_credentials_failed",
                "The database's original login could not authenticate on its own endpoint.",
            ));
        }
    }
    Ok(())
}
