//! `DELETE /api/proxies/{id}/members/{instance_id}` for a replica: whatever the replica is
//! doing (waiting in the queue, being copied, following, failed) it ends as an ordinary
//! standalone database with its own credentials, or the request says why it could not.

use super::{
    ReplicaAccess, detach_replica, exec,
    handlers::{in_progress, new_op_id, storage},
    model::EmptyResponse,
    operations::{StepError, instance_of},
    seed, seed_install,
    topology::{self, lock_members},
};
use crate::{
    routes::http::{
        response::{ApiError, ApiResponse, ApiResult},
        router::AppState,
    },
    storage::repositories::{
        GroupOperation, MemberRecord, OpKind, OpOutcome, OperationRecord, ProxyRecord,
    },
};

/// Removes the replica. The caller holds the proxy's topology lock and nothing else.
pub(super) async fn remove_replica(
    state: &AppState,
    access: &ReplicaAccess<true>,
    proxy: &ProxyRecord,
    member: &MemberRecord,
    topology_guard: tokio::sync::OwnedMutexGuard<()>,
) -> ApiResult<EmptyResponse> {
    let instance_id = member.instance_id.clone();
    let members = state
        .replicas
        .member_details(&proxy.proxy_id)
        .await
        .map_err(storage)?;
    let serving = members
        .iter()
        .find(|detail| detail.primary)
        .map(|detail| detail.instance_id.clone());
    let mut ids = vec![instance_id.as_str()];
    ids.extend(serving.as_deref());
    let guards = lock_members(state, &ids).await;
    let task_state = state.clone();
    let (proxy, actor) = (proxy.clone(), access.token_name().to_string());
    exec::owned(state, (topology_guard, guards), async move {
        remove_locked(&task_state, &proxy, &instance_id, &actor, false)
            .await
            .map_err(|error| error.api)
    })
    .await?;
    Ok(ApiResponse::ok(EmptyResponse {}))
}

/// Takes every replica out of the group before the proxy itself is deleted: the proxy's route
/// closes when the first detach reserves its cut. Queued work is cancelled first. The membership
/// itself is the cursor: a request repeated after an interruption finds only what is left.
/// Returns the topology lock so the caller can go on to delete the primary.
pub(super) async fn remove_all_replicas(
    state: &AppState,
    access: &ReplicaAccess<true>,
    proxy: &ProxyRecord,
    topology_guard: tokio::sync::OwnedMutexGuard<()>,
) -> Result<tokio::sync::OwnedMutexGuard<()>, ApiError> {
    let members = state
        .replicas
        .member_details(&proxy.proxy_id)
        .await
        .map_err(storage)?;
    let ids: Vec<&str> = members.iter().map(|m| m.instance_id.as_str()).collect();
    let guards = lock_members(state, &ids).await;
    let task_state = state.clone();
    let (proxy, actor) = (proxy.clone(), access.token_name().to_string());
    exec::owned(state, guards, async move {
        let open = task_state
            .replicas
            .open_operation(&proxy.proxy_id)
            .await
            .map_err(storage)?;
        if let Some(op) = &open
            && (!matches!(op.kind, OpKind::Seed | OpKind::Detach)
                || !members.iter().any(|m| {
                    !m.primary && Some(m.instance_id.as_str()) == op.instance_id.as_deref()
                }))
        {
            return Err(in_progress());
        }
        // Queued additions still have their original data. Cancel them before starting any
        // new detach, which requires an empty queue.
        for queued in task_state
            .replicas
            .queued_operations(&proxy.proxy_id)
            .await
            .map_err(storage)?
        {
            cancel_queued(&task_state, &queued)
                .await
                .map_err(|error| error.api)?;
        }
        let mut remaining = task_state
            .replicas
            .member_details(&proxy.proxy_id)
            .await
            .map_err(storage)?;
        if let Some(op) = &open {
            remaining.sort_by_key(|member| op.instance_id.as_deref() != Some(&member.instance_id));
        }
        for member in remaining.iter().filter(|member| !member.primary) {
            remove_locked(&task_state, &proxy, &member.instance_id, &actor, true)
                .await
                .map_err(|error| error.api)?;
        }
        Ok(topology_guard)
    })
    .await
}

pub(super) enum RemovalWork {
    Ready,
    FinishRebuild(OperationRecord),
    RestoreRebuild(OperationRecord),
    SettleAddition(OperationRecord),
}

/// Selects an enrolled seed that must finish before removal can take a replay barrier.
/// Called with the topology lock. Queued fresh additions only lose their reservation on
/// whole-proxy deletion; a member DELETE leaves other members' reservations alone.
pub(super) async fn work_before_removal(
    state: &AppState,
    proxy_id: &str,
    target: Option<&str>,
    open: Option<&OperationRecord>,
) -> Result<RemovalWork, StepError> {
    if open.is_some_and(|op| op.kind != OpKind::Seed) {
        return Ok(RemovalWork::Ready);
    }
    let relevant = |op: &OperationRecord| target.is_none() || op.instance_id.as_deref() == target;
    let mut queued_rebuild = None;
    for op in state
        .replicas
        .queued_operations(proxy_id)
        .await?
        .into_iter()
        .filter(relevant)
    {
        if seed::plan_of(state, &op).await?.kind != seed::SeedKind::Add {
            queued_rebuild.get_or_insert(op);
        } else if target.is_none() {
            let _member = state.instance_locks.lock(instance_of(&op)).await;
            cancel_queued(state, &op).await?;
        }
    }
    if let Some(op) = open {
        if !relevant(op) && queued_rebuild.is_none() {
            return Ok(RemovalWork::Ready);
        }
        let plan = seed::plan_of(state, op).await?;
        if plan.kind != seed::SeedKind::Add {
            if plan.rollback.is_some() {
                return Ok(RemovalWork::RestoreRebuild(op.clone()));
            }
            return Ok(RemovalWork::FinishRebuild(op.clone()));
        }
        if target.is_none() && queued_rebuild.is_some() {
            return Ok(RemovalWork::SettleAddition(op.clone()));
        }
        return Ok(RemovalWork::Ready);
    }
    Ok(queued_rebuild.map_or(RemovalWork::Ready, RemovalWork::FinishRebuild))
}

/// A previous removal or failed seed already committed to restoring the saved target.
/// Finish that intent first. Only the exact standby approved by this operation can reuse
/// its approval for a new copy; the worker will re-verify the source and build a new stage.
pub(super) async fn restore_approved_rebuild(
    state: &AppState,
    op: &mut OperationRecord,
) -> Result<(), StepError> {
    let instance_id = instance_of(op).to_owned();
    let (primary, _) = seed::serving_of(state, &op.proxy_id).await?;
    let _members = lock_members(state, &[&instance_id, &primary.instance_id]).await;
    let plan = seed::plan_of(state, op).await?;
    let fingerprint = plan.fingerprint.as_deref().filter(|fp| !fp.is_empty());
    if !plan.approved
        || fingerprint.is_none()
        || plan.kind == seed::SeedKind::Add
        || (plan.kind == seed::SeedKind::Repair && !plan.eligible)
    {
        return Err(StepError::mismatch(
            "The previous rebuild did not record approval for this data.",
        ));
    }
    let metadata = state
        .instances
        .snapshot(&instance_id)
        .await
        .ok_or_else(|| StepError::mismatch("The enrolled instance is missing."))?;
    super::operations::verify_generation(state, &instance_id, &metadata.created_at).await?;
    seed_install::rollback(state, op, &plan).await?;
    let engine = &state.replica_engine;
    let cluster = topology::cluster_of(state, &op.proxy_id).await?;
    let layout = engine.layout(&instance_id, &op.op_id).await?;
    if engine.is_running(&instance_id).await?
        || !layout.live.is_some_and(|live| {
            live.standby_signal
                && live.system_identifier.as_deref() == Some(cluster.system_identifier.as_str())
        })
        || Some(engine.fingerprint(&instance_id).await?.as_str()) != fingerprint
    {
        return Err(StepError::mismatch(
            "The restored database differs from the standby approved for this rebuild; its data was kept.",
        ));
    }
    // Rollback's last transaction marks the journal blocked and advances its sequence.
    let mut rolled_back = state
        .replicas
        .open_operation(&op.proxy_id)
        .await?
        .filter(|current| current.op_id == op.op_id && current.outcome == OpOutcome::Blocked)
        .ok_or_else(|| StepError::mismatch("The rolled-back seed is no longer current."))?;
    let mut retry = seed::SeedPlan::new(plan.kind, &plan.login, &instance_id);
    retry.approved = true;
    retry.eligible = plan.eligible;
    retry.fingerprint = plan.fingerprint;
    seed::save_plan(state, &mut rolled_back, "target_stopped", &retry, None).await
}

/// An active fresh addition precedes an enrolled rebuild during whole-proxy deletion.
/// Join the worker first, then roll back the addition or finish its committed cleanup.
pub(super) async fn settle_addition_before_rebuild(
    state: &AppState,
    addition: &mut OperationRecord,
) -> Result<(), StepError> {
    let (primary, _) = seed::serving_of(state, &addition.proxy_id).await?;
    let _members = lock_members(state, &[instance_of(addition), &primary.instance_id]).await;
    let plan = seed::plan_of(state, addition).await?;
    if plan.kind != seed::SeedKind::Add {
        return Err(StepError::mismatch(
            "The seed is no longer a fresh addition.",
        ));
    }
    if addition.step == crate::storage::repositories::PENDING_HANDOFF_STEP {
        super::handoff::finish(state, addition).await
    } else if super::operations::reached(&seed::SEED_STEPS, &addition.step, "committed") {
        seed_install::cleanup(state, addition, plan).await
    } else {
        seed_install::abort(state, addition).await
    }
}

/// Everything below holds the proxy's topology lock and the replica's and primary's locks.
async fn remove_locked(
    state: &AppState,
    proxy: &ProxyRecord,
    instance_id: &str,
    actor: &str,
    fence_proxy: bool,
) -> Result<(), StepError> {
    let open = state.replicas.open_operation(&proxy.proxy_id).await?;
    if let Some(op) = &open
        && op.instance_id.as_deref() != Some(instance_id)
    {
        let queued = state.replicas.queued_operations(&proxy.proxy_id).await?;
        if let Some(waiting) = queued
            .iter()
            .find(|queued| queued.instance_id.as_deref() == Some(instance_id))
        {
            cancel_queued(state, waiting).await?;
            return Ok(());
        }
        return Err(StepError {
            api: in_progress(),
            blocking: false,
        });
    }
    if let Some(mut op) = open {
        match op.kind {
            OpKind::Detach => {
                return detach_replica::run(state, &mut op)
                    .await
                    .map_err(|api| StepError {
                        api,
                        blocking: false,
                    });
            }
            OpKind::Seed
                if super::operations::reached(&seed::SEED_STEPS, &op.step, "committed") =>
            {
                // A committed replica is ready and following; only its cleanup is left, and that
                // moves forward. It is then detached like any other replica.
                let plan = seed::plan_of(state, &op).await?;
                seed_install::cleanup(state, &mut op, plan).await?;
            }
            OpKind::Seed => {
                let plan = seed::plan_of(state, &op).await?;
                if plan.kind != seed::SeedKind::Add {
                    return Err(StepError {
                        api: in_progress(),
                        blocking: false,
                    });
                }
                return seed_install::abort(state, &mut op).await;
            }
            _ => {
                return Err(StepError {
                    api: in_progress(),
                    blocking: false,
                });
            }
        }
    } else if let Some(queued) = state
        .replicas
        .queued_operations(&proxy.proxy_id)
        .await?
        .into_iter()
        .find(|op| op.instance_id.as_deref() == Some(instance_id) && op.kind == OpKind::Seed)
    {
        return cancel_queued(state, &queued).await;
    }
    // The membership may have changed with the closed operation.
    let members = state.replicas.member_details(&proxy.proxy_id).await?;
    let roster = topology::roster(&members);
    let op_id = new_op_id();
    let plan = detach_replica::DetachPlan::new(&proxy.username, instance_id).to_json();
    let mut op = state
        .replicas
        .begin_group_operation(&GroupOperation {
            op_id: &op_id,
            proxy_id: &proxy.proxy_id,
            instance_id,
            kind: OpKind::Detach,
            actor,
            plan_json: &plan,
            wipe: false,
            expected_epoch: proxy.epoch,
            expected_members: &roster,
            fence_proxy,
            queueable: false,
        })
        .await
        .map_err(|error| StepError {
            api: match error {
                crate::storage::repositories::RepositoryError::ReplicaOperationInProgress {
                    ..
                }
                | crate::storage::repositories::RepositoryError::ReplicaTopologyChanged {
                    ..
                } => in_progress(),
                other => storage(other),
            },
            blocking: false,
        })?;
    debug_assert_eq!(op.outcome, OpOutcome::Running);
    detach_replica::run(state, &mut op)
        .await
        .map_err(|api| StepError {
            api,
            blocking: false,
        })
}

/// Releases a queued fresh addition. The storage transaction rechecks the journal sequence
/// and kind before removing the reservation.
async fn cancel_queued(state: &AppState, op: &OperationRecord) -> Result<(), StepError> {
    if seed::plan_of(state, op).await?.kind != seed::SeedKind::Add {
        return Err(StepError {
            api: in_progress(),
            blocking: false,
        });
    }
    let instance_id = instance_of(op).to_string();
    let generation = state
        .instances
        .get(&instance_id)
        .await
        .map(|metadata| metadata.created_at.clone());
    if !state.replicas.cancel_queued(op).await? {
        return Err(StepError::mismatch("The queued addition was not released."));
    }
    if let Some(generation) = generation {
        // The member is no longer owned, so the generic paths publish it as they would any
        // other database; this lifts the pin the reservation put on its direct route.
        state
            .instances
            .hand_back_routes(&instance_id, &generation)
            .await;
    }
    Ok(())
}
