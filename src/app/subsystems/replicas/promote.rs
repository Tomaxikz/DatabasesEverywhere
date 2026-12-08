//! Planned switchover: a replica becomes the proxy's primary with no acknowledged write lost,
//! the old primary is fenced for good, and every other member is rebuilt from the new primary.
//! No lagging or unreachable target is ever promoted by force.
//!
//! | step | durable | resume |
//! |---|---|---|
//! | `reserved` | the operation; the proxy is fenced; its live route was taken first | close the route and end sessions |
//! | `group_fenced` | no client reaches the old primary through the gateway | end the tenant's and the proxy login's own sessions, refuse prepared transactions |
//! | `writers_drained` | the old primary has no application writer | write a barrier record and read its flush position |
//! | `barrier_saved` | that position on the old primary's history | wait for the target's replay of it |
//! | `target_replayed` | the target has everything the old primary acknowledged | stop the old primary, park it as a read-only standby, close every relay |
//! | `old_stopped` | the old primary is stopped, parked and cannot be restarted as a writer | record the decision to promote |
//! | `promote_intent` | the decision to promote; **rollback is no longer possible** | inspect the target: promote only if it still recovers |
//! | `target_writable` | the target is writable and follows nothing | commit the roles |
//! | `topology_committed` | roles swapped, proxy epoch moved, a rebuild queued for every other member | open the route to the new primary |
//! | `complete` | the proxy is unfenced and serving the new primary | start the rebuilds |
//!
//! Before `promote_intent` a failure puts the old primary back (the park is undone, it is
//! started and the route reopens): the target has only ever been a standby. From it on the
//! old writer stays stopped and the operation only moves forward.

use serde::{Deserialize, Serialize};

use super::{
    detach_replica::{promote_copy, wait_for_replay},
    handlers::in_progress,
    operations::{StepError, reached},
    physical::{Barrier, link_marker},
    routes, seed, serving, topology, worker,
};
use crate::{
    routes::http::{response::ApiError, router::AppState},
    storage::repositories::{OperationRecord, QueuedRebuild, StepWrite, Switchover},
};

pub(super) const PROMOTE_STEPS: [&str; 10] = [
    "reserved",
    "group_fenced",
    "writers_drained",
    "barrier_saved",
    "target_replayed",
    "old_stopped",
    "promote_intent",
    "target_writable",
    "topology_committed",
    "complete",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct PromotePlan {
    pub(super) v: u32,
    pub(super) promote: bool,
    pub(super) login: String,
    pub(super) target: String,
    pub(super) old_primary: String,
    #[serde(default)]
    pub(super) barrier: Option<Barrier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rollback: Option<String>,
}

impl PromotePlan {
    pub(super) fn new(login: &str, target: &str, old_primary: &str) -> Self {
        Self {
            v: 1,
            promote: true,
            login: login.to_string(),
            target: target.to_string(),
            old_primary: old_primary.to_string(),
            barrier: None,
            rollback: None,
        }
    }

    pub(super) fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

async fn plan_of(state: &AppState, op: &OperationRecord) -> Result<PromotePlan, StepError> {
    state
        .replicas
        .plan(&op.op_id)
        .await?
        .as_deref()
        .and_then(|json| serde_json::from_str::<PromotePlan>(json).ok())
        .filter(|plan| plan.v == 1 && plan.promote)
        .ok_or_else(|| StepError::mismatch("The operation's plan is missing or unreadable."))
}

async fn save(
    state: &AppState,
    op: &mut OperationRecord,
    step: &str,
    plan: &PromotePlan,
) -> Result<(), StepError> {
    let json = plan.to_json();
    op.seq = state
        .replicas
        .advance_with(
            op,
            step,
            &StepWrite {
                plan_json: Some(&json),
                ..StepWrite::default()
            },
        )
        .await?;
    op.step = step.to_string();
    Ok(())
}

async fn drive(state: &AppState, op: &mut OperationRecord) -> Result<(), StepError> {
    let mut plan = plan_of(state, op).await?;
    if let Some(reason) = plan.rollback.as_deref() {
        roll_back(state, op, &plan, reason).await?;
        return Ok(());
    }
    let engine = &state.replica_engine;
    let cluster = topology::cluster_of(state, &op.proxy_id).await?;
    let (old, target) = (plan.old_primary.clone(), plan.target.clone());
    // Never infer which member is the primary from the journal's step alone: the roles are
    // swapped in one transaction at `topology_committed`.
    let committed = reached(&PROMOTE_STEPS, &op.step, "topology_committed");

    if !committed {
        // The proxy route first, on admission and on every resume.
        state.instances.withdraw_proxy_routes_for(&old).await;
        let old_member = topology::effective(state, &op.proxy_id, &old).await?;
        if !reached(&PROMOTE_STEPS, &op.step, "group_fenced") {
            routes::close(state, &plan.login, &old).await?;
            save(state, op, "group_fenced", &plan).await?;
        }
        if !reached(&PROMOTE_STEPS, &op.step, "writers_drained") {
            super::member_start::start_member(state, &old, Some(&op.op_id), false).await?;
            super::operations::settle_target(state, &old_member.target).await?;
            let live = engine.inspect(&old_member.target).await?;
            if !live.same_target(&cluster) {
                return Err(StepError::mismatch(
                    "The primary is no longer the cluster this proxy enrolled; the operation is blocked.",
                ));
            }
            let roles = vec![cluster.owner.clone(), plan.login.clone()];
            engine
                .drain_clients(&old_member.target, &cluster, &roles)
                .await?;
            save(state, op, "writers_drained", &plan).await?;
        }
        if !reached(&PROMOTE_STEPS, &op.step, "barrier_saved") {
            // Checked again with the proxy fenced and the writers gone, immediately before the
            // barrier: a session that was open at admission may have created unlogged data or
            // prepared a transaction since, and a standby can have neither.
            super::cut::require_preservable(state, &old_member.target, &cluster).await?;
            let barrier = engine.barrier(&old_member.target, &cluster).await?;
            plan.barrier = Some(barrier);
            save(state, op, "barrier_saved", &plan).await?;
        }
        if !reached(&PROMOTE_STEPS, &op.step, "target_replayed") {
            let barrier = plan.barrier.clone().ok_or_else(|| {
                StepError::mismatch("The barrier was not recorded; the operation is blocked.")
            })?;
            let link = seed::link_of(&target);
            seed::open_relay(state, &op.proxy_id, &target, &old).await?;
            wait_for_replay(state, op, &barrier, &link).await?;
            save(state, op, "target_replayed", &plan).await?;
        }
        if !reached(&PROMOTE_STEPS, &op.step, "old_stopped") {
            if engine.is_running(&old).await? {
                engine.stop(&old).await?;
            }
            if engine.is_running(&old).await? {
                return Err(StepError::unknown("the old primary is still running"));
            }
            engine.park_as_standby(&old).await?;
            // The old primary's streams end with it.
            for member in state.replicas.member_details(&op.proxy_id).await? {
                if !member.primary {
                    engine.relay_close(&member.instance_id).await?;
                }
            }
            save(state, op, "old_stopped", &plan).await?;
        } else if op.step == "old_stopped" {
            // Older journals could start rolling back at old_stopped without recording it.
            if engine.is_running(&old).await? {
                return Err(StepError::refused(
                    "primary_running",
                    "The old primary is running again; the switchover must roll back.",
                ));
            }
            engine.park_as_standby(&old).await?;
        }
        if !reached(&PROMOTE_STEPS, &op.step, "promote_intent") {
            save(state, op, "promote_intent", &plan).await?;
        }
        if !reached(&PROMOTE_STEPS, &op.step, "target_writable") {
            let barrier = plan.barrier.clone().ok_or_else(|| {
                StepError::mismatch("The barrier was not recorded; the operation is blocked.")
            })?;
            promote_copy(state, op, &cluster, &seed::link_of(&target), &barrier).await?;
            // The new primary no longer follows anything, so the role that let it follow goes.
            let new_primary = topology::effective(state, &op.proxy_id, &target).await?;
            let mut remaining = seed::replica_links(state, &op.proxy_id).await?;
            remaining.retain(|names| names.role != seed::link_of(&target).role);
            engine
                .remove_link(
                    &new_primary.target,
                    &cluster,
                    &seed::link_of(&target),
                    &link_marker(&op.proxy_id, &target),
                    &remaining,
                )
                .await?;
            save(state, op, "target_writable", &plan).await?;
        }
        // The roles swap in one transaction, with a rebuild queued for every other member.
        let members = state.replicas.member_details(&op.proxy_id).await?;
        let rebuilds: Vec<QueuedRebuild> = members
            .iter()
            .filter(|member| member.instance_id != target)
            .map(|member| QueuedRebuild {
                instance_id: member.instance_id.clone(),
                op_id: uuid::Uuid::new_v4().hyphenated().to_string(),
                plan_json: seed::SeedPlan::new(
                    seed::SeedKind::Rebuild,
                    &plan.login,
                    &member.instance_id,
                )
                .to_json(),
            })
            .collect();
        let old_secret = seed::random_secret();
        state
            .replicas
            .commit_switchover(
                op,
                &Switchover {
                    new_primary: &target,
                    old_primary: &old,
                    rebuilds: &rebuilds,
                    old_primary_secret: secrecy::ExposeSecret::expose_secret(&old_secret),
                },
            )
            .await?;
        op.seq += 1;
        op.step = "topology_committed".to_string();
    }
    // Committed: only forward. The route opens to the new primary only after it is verified.
    serving::activate_primary(state, &op.proxy_id, &target, Some(&op.op_id)).await?;
    state.replicas.complete_promotion(op).await?;
    op.step = "complete".to_string();
    Ok(())
}

/// Puts the old primary back after a failure before the decision to promote: the park is
/// undone, it runs, the followers' relays reopen and the route returns.
async fn roll_back(
    state: &AppState,
    op: &mut OperationRecord,
    plan: &PromotePlan,
    reason: &str,
) -> Result<(), StepError> {
    let engine = &state.replica_engine;
    let old = &plan.old_primary;
    if !engine.is_running(old).await? {
        engine.unpark(old).await?;
    }
    state.instances.withdraw_proxy_routes_for(old).await;
    super::member_start::start_member(state, old, Some(&op.op_id), true).await?;
    let cluster = topology::cluster_of(state, &op.proxy_id).await?;
    let effective = topology::effective(state, &op.proxy_id, old).await?;
    let live = engine.inspect(&effective.target).await?;
    if !live.same_target(&cluster) {
        return Err(StepError::mismatch(
            "The old primary is not the cluster this proxy enrolled; it stays fenced.",
        ));
    }
    for member in state.replicas.member_details(&op.proxy_id).await? {
        if !member.primary {
            seed::open_relay(state, &op.proxy_id, &member.instance_id, old).await?;
        }
    }
    state.replicas.rollback_promotion(op, reason).await?;
    super::operations::bump(op, "rolled_back");
    serving::activate_primary(state, &op.proxy_id, old, None).await?;
    Ok(())
}

/// Runs the switchover from its journal. The caller holds the group's locks.
pub(super) async fn run(state: &AppState, op: &mut OperationRecord) -> Result<(), ApiError> {
    match drive(state, op).await {
        Ok(()) => {
            worker::ensure(state, &op.proxy_id, false);
            Ok(())
        }
        Err(error) => {
            let pre_intent = !reached(&PROMOTE_STEPS, &op.step, "promote_intent");
            if pre_intent && !error.blocking {
                // Nothing irreversible happened: the old primary serves again.
                let mut plan = plan_of(state, op).await.map_err(|e| e.api)?;
                if plan.rollback.is_some() {
                    return Err(error.api);
                }
                plan.rollback = Some(error.code().to_string());
                let step = op.step.clone();
                save(state, op, &step, &plan).await.map_err(|e| e.api)?;
                match roll_back(state, op, &plan, error.code()).await {
                    Ok(()) => return Err(error.api),
                    Err(blocked) => {
                        tracing::error!(op_id = %op.op_id, "a promotion could not be rolled back; the group stays fenced");
                        let message = format!("Promotion is blocked: {}", blocked.api);
                        let _ = state.replicas.block_operation(op, &message).await;
                        return Err(error.api);
                    }
                }
            }
            if !matches!(op.step.as_str(), "complete") {
                let message = format!("Promotion is blocked: {}", error.api);
                if let Err(storage) = state.replicas.block_operation(op, &message).await {
                    tracing::error!(op_id = %op.op_id, %storage, "could not record a blocked promotion");
                }
            }
            Err(error.api)
        }
    }
}

/// `POST .../members/{instance_id}/primary` for a replica. The caller holds the proxy's
/// topology lock and nothing else.
pub(super) async fn request(
    state: &AppState,
    access: &super::ReplicaAccess<true>,
    proxy: &crate::storage::repositories::ProxyRecord,
    member: &crate::storage::repositories::MemberRecord,
    topology_guard: tokio::sync::OwnedMutexGuard<()>,
) -> Result<(), ApiError> {
    use super::{
        admission,
        handlers::{new_op_id, settle_reservation, storage},
    };
    use crate::storage::repositories::{GroupOperation, MemberState, OpKind};

    let members = state
        .replicas
        .member_details(&proxy.proxy_id)
        .await
        .map_err(storage)?;
    let ids: Vec<&str> = members.iter().map(|m| m.instance_id.as_str()).collect();
    let guards = super::topology::lock_members(state, &ids).await;
    if let Some(mut op) = state
        .replicas
        .open_operation(&proxy.proxy_id)
        .await
        .map_err(storage)?
    {
        if op.kind != OpKind::Promote || op.instance_id.as_deref() != Some(&member.instance_id) {
            return Err(in_progress());
        }
        let task_state = state.clone();
        return super::exec::owned(state, (topology_guard, guards), async move {
            run(&task_state, &mut op).await?;
            if op.step == "rolled_back" {
                return Err(admission::conflict(
                    "promotion_rolled_back",
                    "The interrupted switchover was rolled back.",
                ));
            }
            Ok(())
        })
        .await;
    }
    if member.state != MemberState::Ready {
        return Err(admission::conflict(
            "replica_not_ready",
            "Only a replica that has caught up can become the primary.",
        ));
    }
    if !state
        .replicas
        .queued_operations(&proxy.proxy_id)
        .await
        .map_err(storage)?
        .is_empty()
    {
        return Err(in_progress());
    }
    let old = members
        .iter()
        .find(|detail| detail.primary)
        .map(|detail| detail.instance_id.clone())
        .ok_or_else(|| admission::conflict("primary_required", "The proxy has no primary."))?;
    // The primary must be serving and the target must be following it right now.
    serving::verify_primary(state, &proxy.proxy_id, &old).await?;
    let cluster = topology::cluster_of(state, &proxy.proxy_id)
        .await
        .map_err(|e| e.api)?;
    let engine = &state.replica_engine;
    let (_, serving_member) = seed::serving_of(state, &proxy.proxy_id)
        .await
        .map_err(|e| e.api)?;
    let capacity = engine
        .capacity(&serving_member.target, &cluster)
        .await
        .map_err(|e| StepError::from(e).api)?;
    if capacity.unlogged_relations > 0 {
        return Err(admission::conflict(
            "unlogged_data_unsupported",
            "The primary holds unlogged tables, whose contents a standby cannot have.",
        ));
    }
    if capacity.prepared_transactions > 0 {
        return Err(admission::conflict(
            "prepared_transactions_present",
            "Prepared transactions are open on the primary; resolve them first.",
        ));
    }
    let effective = topology::effective(state, &proxy.proxy_id, &member.instance_id)
        .await
        .map_err(|e| e.api)?;
    let status = engine
        .standby_status(
            &effective.target,
            &cluster,
            &seed::link_of(&member.instance_id),
        )
        .await
        .map_err(|e| StepError::from(e).api)?;
    if !status.in_recovery || !status.streaming {
        return Err(admission::conflict(
            "replica_not_ready",
            "The replica is not streaming from the primary right now.",
        ));
    }
    let roster = topology::roster(&members);
    let plan = PromotePlan::new(&proxy.username, &member.instance_id, &old).to_json();
    let task_state = state.clone();
    let (proxy, target, actor) = (
        proxy.clone(),
        member.instance_id.clone(),
        access.token_name().to_string(),
    );
    super::exec::owned(state, (topology_guard, guards), async move {
        // The live route goes first, then the durable fence, then the steps.
        let taken = task_state.instances.take_proxy_route(&proxy.username).await;
        let op_id = new_op_id();
        let reservation = task_state
            .replicas
            .begin_group_operation(&GroupOperation {
                op_id: &op_id,
                proxy_id: &proxy.proxy_id,
                instance_id: &target,
                kind: OpKind::Promote,
                actor: &actor,
                plan_json: &plan,
                wipe: false,
                expected_epoch: proxy.epoch,
                expected_members: &roster,
                fence_proxy: true,
                queueable: false,
            })
            .await;
        let mut op = settle_reservation(
            &task_state,
            &op_id,
            &proxy.proxy_id,
            &old,
            taken,
            reservation,
        )
        .await?;
        run(&task_state, &mut op).await
    })
    .await
}
