//! The second half of a seed: from a verified stage to a committed standby, and the rollback
//! that puts the member's own data back. See `seed` for the journal table.

use tokio_util::sync::CancellationToken;

use super::{
    handoff,
    operations::{StepError, bump, instance_of},
    physical::{DirInfo, Layout, link_marker},
    seed::{
        CATCHUP_WAIT, SeedKind, SeedPlan, link_of, lock_step, lsn_reached, original_of, plan_of,
        poll_interval, progress_message, replica_links, save_plan, serving_of,
    },
    topology::{self, MemberEngine, Phase},
};
use crate::{
    routes::http::router::AppState,
    storage::repositories::{OperationRecord, StepWrite},
};

fn marked(dir: Option<&DirInfo>, op: &OperationRecord) -> bool {
    dir.is_some_and(|dir| dir.marker.as_deref() == Some(op.op_id.as_str()))
}

/// `copy_verified → standby_configured`.
pub(super) async fn configure(
    state: &AppState,
    op: &mut OperationRecord,
    plan: SeedPlan,
) -> Result<(), StepError> {
    let instance_id = instance_of(op).to_string();
    let engine = &state.replica_engine;
    let layout = engine.layout(&instance_id, &op.op_id).await?;
    let cluster = topology::cluster_of(state, &op.proxy_id).await?;
    let installed = marked(layout.live.as_ref(), op) || marked(layout.old.as_ref(), op);
    if !installed {
        let stage_ok = layout.stage.as_ref().is_some_and(|stage| {
            stage.verified
                && stage.marker.as_deref() == Some(op.op_id.as_str())
                && stage.system_identifier.as_deref() == Some(cluster.system_identifier.as_str())
        });
        if !stage_ok {
            return Err(StepError::unknown(
                "the stage is not a verified copy of the cluster",
            ));
        }
        let secret = state
            .replicas
            .replication_secret(&op.proxy_id, &instance_id)
            .await?;
        engine
            .configure_standby(&instance_id, &op.op_id, &link_of(&instance_id), &secret)
            .await?;
    }
    save_plan(
        state,
        op,
        "standby_configured",
        &plan,
        Some("Replacing the data with the standby"),
    )
    .await
}

/// `standby_configured → old_saved`: the live directory moves aside, if it is still exactly
/// what was approved. Anything else leaves both directories where they are and rolls back.
pub(super) async fn save_old(
    state: &AppState,
    op: &mut OperationRecord,
    mut plan: SeedPlan,
) -> Result<(), StepError> {
    let instance_id = instance_of(op).to_string();
    let engine = &state.replica_engine;
    let layout = engine.layout(&instance_id, &op.op_id).await?;
    let done = marked(layout.old.as_ref(), op) || marked(layout.live.as_ref(), op);
    if !done {
        if engine.is_running(&instance_id).await? {
            return Err(StepError::unknown(
                "the database is running; it must stay stopped",
            ));
        }
        let now = engine.fingerprint(&instance_id).await?;
        if plan.fingerprint.as_deref() != Some(now.as_str()) {
            plan.rollback = Some("target_changed".to_string());
            let step = op.step.clone();
            save_plan(state, op, &step, &plan, None).await?;
            rollback(state, op, &plan).await?;
            return Err(StepError::refused(
                "target_changed",
                "The database changed after its contents were approved; nothing was replaced.",
            ));
        }
        if layout.live.is_none() || layout.old.is_some() {
            return Err(StepError::mismatch(
                "The data directories are not in a state this step can continue from; it is blocked.",
            ));
        }
        engine.save_old(&instance_id, &op.op_id).await?;
    }
    save_plan(state, op, "old_saved", &plan, None).await
}

/// `old_saved → stage_installed`: the stage becomes the member's data, and the member is
/// recorded as a clone in the same transaction.
pub(super) async fn install(
    state: &AppState,
    op: &mut OperationRecord,
    mut plan: SeedPlan,
) -> Result<(), StepError> {
    let instance_id = instance_of(op).to_string();
    let engine = &state.replica_engine;
    let layout = engine.layout(&instance_id, &op.op_id).await?;
    if !marked(layout.live.as_ref(), op) {
        if layout.live.is_some()
            || !marked(layout.old.as_ref(), op)
            || !marked(layout.stage.as_ref(), op)
        {
            return Err(StepError::mismatch(
                "Two data directories exist and the layout does not say which is the member's; the operation is blocked.",
            ));
        }
        engine.install_stage(&instance_id, &op.op_id).await?;
    }
    plan.previous_engine = Some(MemberEngine::read(
        state.replicas.member_engine(&instance_id).await?.as_deref(),
    )?);
    let (primary, _) = serving_of(state, &op.proxy_id).await?;
    let role_oid = MemberEngine::read(
        state
            .replicas
            .member_engine(&primary.instance_id)
            .await?
            .as_deref(),
    )?
    .role_oid;
    let record = MemberEngine {
        v: 1,
        role_oid,
        phase: Phase::Cloned,
    }
    .to_json();
    let json = plan.to_json();
    op.seq = state
        .replicas
        .advance_with(
            op,
            "stage_installed",
            &StepWrite {
                plan_json: Some(&json),
                engine_json: Some(&record),
                message: Some("Starting the standby"),
            },
        )
        .await?;
    op.step = "stage_installed".to_string();
    Ok(())
}

/// `stage_installed → container_ready`: the member's container is recreated, stopped, on its
/// existing volume with the daemon-owned relay directory mounted read-only. A container that
/// already has the mount (a rebuilt follower, or a replay) is left as it is.
pub(super) async fn prepare_container(
    state: &AppState,
    op: &mut OperationRecord,
    plan: SeedPlan,
) -> Result<(), StepError> {
    let instance_id = instance_of(op).to_string();
    // From persisted data alone: the data is a clone now, so the container gets the relay
    // directory, whether it is still there, lost its mount, or was removed mid-recreation.
    super::member_start::reconcile(state, &instance_id).await?;
    save_plan(
        state,
        op,
        "container_ready",
        &plan,
        Some("Starting the standby"),
    )
    .await
}

/// The standby and its relay are runtime resources. Rebuild both on replay before trusting
/// a journal entry that says the standby previously started.
pub(super) async fn ensure_standby(
    state: &AppState,
    op: &OperationRecord,
) -> Result<(), StepError> {
    let instance_id = instance_of(op).to_string();
    let engine = &state.replica_engine;
    let layout = engine.layout(&instance_id, &op.op_id).await?;
    let cluster = topology::cluster_of(state, &op.proxy_id).await?;
    let live_ok = layout.live.as_ref().is_some_and(|live| {
        live.standby_signal
            && live.marker.as_deref() == Some(op.op_id.as_str())
            && live.system_identifier.as_deref() == Some(cluster.system_identifier.as_str())
    });
    if !live_ok {
        return Err(StepError::mismatch(
            "The installed data is not the standby this operation built; it is blocked.",
        ));
    }
    {
        let (_, serving) = serving_of(state, &op.proxy_id).await?;
        // The relay is part of the member's runtime: it is open before the standby starts.
        super::seed::open_relay(
            state,
            &op.proxy_id,
            &instance_id,
            &serving.target.instance_id,
        )
        .await?;
    }
    super::member_start::start_member(state, &instance_id, Some(&op.op_id), true).await?;
    let effective = topology::effective(state, &op.proxy_id, &instance_id).await?;
    let status = engine
        .standby_status(&effective.target, &cluster, &link_of(&instance_id))
        .await?;
    if !status.in_recovery || status.system_identifier != cluster.system_identifier {
        return Err(StepError::mismatch(
            "The started database is not a standby of the proxy's cluster; it is blocked.",
        ));
    }
    Ok(())
}

pub(super) async fn start_standby(
    state: &AppState,
    op: &mut OperationRecord,
    plan: SeedPlan,
) -> Result<(), StepError> {
    ensure_standby(state, op).await?;
    save_plan(
        state,
        op,
        "standby_started",
        &plan,
        Some("Catching up with the primary"),
    )
    .await
}

/// `standby_started → replay_verified`: the standby streams from its own slot and has replayed
/// past a barrier written on the primary after it started. Waiting holds no lock.
pub(super) async fn catch_up(
    state: &AppState,
    op: &mut OperationRecord,
    mut plan: SeedPlan,
    cancel: &CancellationToken,
) -> Result<bool, StepError> {
    let instance_id = instance_of(op).to_string();
    let engine = &state.replica_engine;
    let link = link_of(&instance_id);
    let cluster = topology::cluster_of(state, &op.proxy_id).await?;
    if plan.barrier.is_none() {
        let _locks = lock_step(state, op).await?;
        let (_, serving) = serving_of(state, &op.proxy_id).await?;
        super::cut::require_preservable(state, &serving.target, &cluster).await?;
        let barrier = engine.barrier(&serving.target, &cluster).await?;
        plan.barrier = Some(barrier);
        let step = op.step.clone();
        save_plan(state, op, &step, &plan, None).await?;
    }
    let Some(barrier) = plan.barrier.clone() else {
        return Err(StepError::unknown("the barrier was not recorded"));
    };
    let deadline = tokio::time::Instant::now() + CATCHUP_WAIT;
    loop {
        if cancel.is_cancelled() {
            return Ok(false);
        }
        let effective = topology::effective(state, &op.proxy_id, &instance_id).await?;
        let status = engine
            .standby_status(&effective.target, &cluster, &link)
            .await?;
        if !status.in_recovery || status.system_identifier != barrier.system_identifier {
            return Err(StepError::mismatch(
                "The standby is not on the cluster's history; it is blocked.",
            ));
        }
        if status.streaming
            && status.timeline == barrier.timeline
            && lsn_reached(status.replay, &barrier)
        {
            break;
        }
        progress_message(
            state,
            op,
            &format!(
                "Catching up with the primary (replayed to {}, primary at {})",
                status.replay, barrier.lsn
            ),
        )
        .await;
        if tokio::time::Instant::now() >= deadline {
            return Err(StepError::unknown("the standby is still catching up"));
        }
        tokio::time::sleep(poll_interval()).await;
    }
    let _locks = lock_step(state, op).await?;
    save_plan(state, op, "replay_verified", &plan, None).await?;
    Ok(true)
}

/// `replay_verified → committed`: verified once more, then durable and visible.
pub(super) async fn commit(
    state: &AppState,
    op: &mut OperationRecord,
    plan: SeedPlan,
) -> Result<(), StepError> {
    let instance_id = instance_of(op).to_string();
    let engine = &state.replica_engine;
    let cluster = topology::cluster_of(state, &op.proxy_id).await?;
    let effective = topology::effective(state, &op.proxy_id, &instance_id).await?;
    let status = engine
        .standby_status(&effective.target, &cluster, &link_of(&instance_id))
        .await?;
    let barrier = plan
        .barrier
        .as_ref()
        .ok_or_else(|| StepError::mismatch("The seed has no recorded replay barrier."))?;
    if !status.in_recovery || status.system_identifier != barrier.system_identifier {
        return Err(StepError::mismatch(
            "The database is no longer a standby of the recorded cluster.",
        ));
    }
    if !status.streaming
        || status.timeline != barrier.timeline
        || !lsn_reached(status.replay, barrier)
    {
        return Err(StepError::unknown(
            "The standby has not replayed the recorded barrier on its timeline.",
        ));
    }
    state.replicas.commit_replica(op).await?;
    bump(op, "committed");
    Ok(())
}

/// `committed → cleanup_done`: the saved directory is deleted, and only from here on.
pub(super) async fn cleanup(
    state: &AppState,
    op: &mut OperationRecord,
    _plan: SeedPlan,
) -> Result<(), StepError> {
    let instance_id = instance_of(op).to_string();
    let engine = &state.replica_engine;
    engine.delete_old(&instance_id, &op.op_id).await?;
    engine.discard_stage(&instance_id, &op.op_id, None).await?;
    state
        .replicas
        .finish_operation(op, "cleanup_done", "seed_done")
        .await?;
    bump(op, "cleanup_done");
    Ok(())
}

/// Puts the member back as it was before the operation touched it, and then lets it go (an
/// addition) or leaves it failed in the group (a rebuild, which retries or is removed).
/// Idempotent, and every effect is decided from the directories' markers.
pub(super) async fn rollback(
    state: &AppState,
    op: &mut OperationRecord,
    plan: &SeedPlan,
) -> Result<(), StepError> {
    let instance_id = instance_of(op).to_string();
    let engine = &state.replica_engine;
    // Intent first: a crash from here on finishes the rollback.
    let reason = plan
        .rollback
        .clone()
        .unwrap_or_else(|| "aborted".to_string());
    let mut intent = plan.clone();
    intent.rollback = Some(reason.clone());
    if plan_of(state, op).await?.rollback.is_none() {
        let step = op.step.clone();
        save_plan(state, op, &step, &intent, None).await?;
    }
    let previous = match plan.previous_engine {
        Some(record) if record.v == 1 => Some(record),
        Some(_) => {
            return Err(StepError::mismatch(
                "The saved enrollment state has an unsupported version.",
            ));
        }
        None if plan.kind == SeedKind::Add => Some(MemberEngine::default()),
        None if super::operations::reached(
            &super::seed::SEED_STEPS,
            &op.step,
            "stage_installed",
        ) =>
        {
            return Err(StepError::mismatch(
                "The previous enrollment state was not recorded for this rebuild.",
            ));
        }
        None => None,
    };
    engine.kill_copy(&instance_id, &op.op_id).await?;
    engine.relay_close(&instance_id).await?;
    let layout: Layout = engine.layout(&instance_id, &op.op_id).await?;
    if marked(layout.live.as_ref(), op) {
        if engine.is_running(&instance_id).await? {
            engine.stop(&instance_id).await?;
        }
        engine.restore_old(&instance_id, &op.op_id).await?;
    } else if layout.live.is_none() && marked(layout.old.as_ref(), op) {
        engine.restore_old(&instance_id, &op.op_id).await?;
    }
    // The set-aside copy is deleted only once the cluster that belongs in the live place is
    // there: the member's own for an addition, the group's for a rebuilt follower.
    let expected = match plan.kind {
        SeedKind::Add => original_of(state, &instance_id)
            .await?
            .cluster
            .ok_or_else(|| {
                StepError::mismatch(
                    "The original cluster identity is missing; the saved data must be retained.",
                )
            })?,
        SeedKind::Rebuild | SeedKind::Repair => topology::cluster_of(state, &op.proxy_id).await?,
    };
    engine
        .discard_stage(&instance_id, &op.op_id, Some(&expected.system_identifier))
        .await?;
    let layout = engine.layout(&instance_id, &op.op_id).await?;
    if layout.live.is_none() || marked(layout.live.as_ref(), op) || layout.old.is_some() {
        return Err(StepError::mismatch(
            "The data directories could not be put back as they were; the operation is blocked.",
        ));
    }
    if let Some(record) = previous {
        op.seq = state
            .replicas
            .advance_with(
                op,
                &op.step,
                &StepWrite {
                    engine_json: Some(&record.to_json()),
                    ..StepWrite::default()
                },
            )
            .await?;
    }
    // The link on the serving primary goes whether or not the copy ever started: a leaked slot
    // retains WAL for ever.
    {
        let (_, serving) = serving_of(state, &op.proxy_id).await?;
        let cluster = topology::cluster_of(state, &op.proxy_id).await?;
        let marker = link_marker(&op.proxy_id, &instance_id);
        let mut remaining = replica_links(state, &op.proxy_id).await?;
        remaining.retain(|names| names.role != link_of(&instance_id).role);
        match engine
            .remove_link(
                &serving.target,
                &cluster,
                &link_of(&instance_id),
                &marker,
                &remaining,
            )
            .await
        {
            Ok(()) => {}
            // A slot of that name the daemon never created is not ours to drop: the rollback
            // goes on without it.
            Err(super::engine::EngineError::Rejected {
                code: "link_slot_unowned",
                ..
            }) => {
                tracing::warn!(
                    instance_id,
                    "a foreign replication slot of the member's name was left in place"
                );
            }
            Err(error) => return Err(error.into()),
        }
    }
    match plan.kind {
        SeedKind::Add => release_original(state, op, &reason).await,
        SeedKind::Rebuild | SeedKind::Repair => {
            let message =
                "The rebuild was rolled back; the data is as it was before the switchover.";
            state.replicas.block_operation(op, message).await?;
            Ok(())
        }
    }
}

/// The member's own database is back: it runs again, is the cluster that was enrolled, and
/// accepts its original credential; only then is it released to its own endpoint.
async fn release_original(
    state: &AppState,
    op: &mut OperationRecord,
    reason: &str,
) -> Result<(), StepError> {
    let instance_id = instance_of(op).to_string();
    let engine = &state.replica_engine;
    let metadata = state.instances.get(&instance_id).await.ok_or_else(|| {
        StepError::refused("member_missing", "The member database no longer exists.")
    })?;
    let target = super::engine::MemberTarget::from_metadata(&metadata)?;
    let original = original_of(state, &instance_id).await?;
    let recorded = original.cluster.clone().ok_or_else(|| {
        StepError::mismatch("The member's own cluster identity was never recorded; it is blocked.")
    })?;
    super::member_start::start_member(state, &instance_id, Some(&op.op_id), true).await?;
    super::operations::settle_target(state, &target).await?;
    let live = engine.inspect(&target).await?;
    if !live.same_target(&recorded) {
        return Err(StepError::mismatch(
            "The restored database is not the cluster that was enrolled; the operation is blocked.",
        ));
    }
    if !engine.probe_original(&target).await? {
        engine.restore_original(&target, &recorded).await?;
        if !engine.probe_original(&target).await? {
            return Err(StepError::refused(
                "original_credentials_failed",
                "The database's original login could not authenticate; the member stays fenced.",
            ));
        }
    }
    state
        .replicas
        .release_replica(
            op,
            &recorded.to_json(),
            Some(reason.split(':').next().unwrap_or(reason)),
        )
        .await?;
    bump(op, crate::storage::repositories::PENDING_HANDOFF_STEP);
    handoff::finish(state, op).await?;
    Ok(())
}

/// Gives up an addition or rebuild at the operator's request: the same rollback a failed one
/// gets. A rebuild is then abandoned (the follower stays in the group with the data it had).
pub(super) async fn abort(state: &AppState, op: &mut OperationRecord) -> Result<(), StepError> {
    // `committed` only moves forward: the standby is ready, and the saved data may be gone.
    if super::operations::reached(&super::seed::SEED_STEPS, &op.step, "committed") {
        return Err(StepError::refused(
            "operation_in_progress",
            "The replica has already been committed; its cleanup finishes first.",
        ));
    }
    let mut plan = plan_of(state, op).await?;
    plan.rollback = Some("aborted".to_string());
    rollback(state, op, &plan).await
}
