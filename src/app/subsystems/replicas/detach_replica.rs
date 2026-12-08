//! Removing a replica from a group: its private copy is promoted and turned back into the
//! database the panel knows, then released to its own endpoint.
//!
//! A physical standby is a clone of the primary's cluster, so it answers to the primary's
//! database and login names and the primary's maintenance credential. Detaching converts it
//! back: the database and owner are renamed by OID to the member's own names, the original
//! tenant and maintenance credentials are set, and every role the group installed is dropped.
//! The maintenance credential is changed last, so a crash before that leaves the cluster's own
//! credential working and the conversion repeatable.
//!
//! | step | durable | resume |
//! |---|---|---|
//! | `reserved` | the operation owns the cut | close the source route, drain writers and check the source |
//! | `barrier_saved` | a position on the cluster's history written after the request | wait for replay past it (a failure here abandons the operation: nothing was changed) |
//! | `replay_verified` | the standby has replayed everything the primary had acknowledged | close the relay and drop the link on the primary |
//! | `relay_closed` | the cut is isolated | the primary may serve again while the slot and role are removed |
//! | `upstream_disconnected` | the link, slot and role are gone from the primary | intent to promote |
//! | `promote_intent` | the decision to promote this private copy | promote if it still recovers; inspect before any retry |
//! | `standalone_writable` | the copy is writable and follows nothing | convert the identity (already done if the member's own maintenance credential works) |
//! | `identity_converted` | the copy has the member's names and credentials | recreate its container without the relay mount and start it |
//! | `container_restored` | the container is the one the member had before it joined | verify the credentials, harden like any standalone instance |
//! | `credentials_verified` | the original login works, no group role remains | release, then the standalone handoff |
//! | `released` | the member left the group; a handoff claim holds the evidence | confirm the member's own route |

use super::{
    engine::MemberTarget,
    handoff,
    operations::{StepError, bump, instance_of, reached},
    physical::{Barrier, ConversionPlan, LinkNames, link_marker, link_marker_prefix},
    seed::{self, OriginalRecord, lsn_reached, poll_interval},
    topology::{self, MemberEngine, Phase},
};
use crate::{
    databases::postgres::replicas::sql::ownership_marker,
    routes::http::{response::ApiError, router::AppState},
    storage::repositories::{OperationRecord, PENDING_HANDOFF_STEP, StepWrite},
};

pub(super) const REPLICA_DETACH_STEPS: [&str; 11] = [
    "reserved",
    "barrier_saved",
    "replay_verified",
    "relay_closed",
    "upstream_disconnected",
    "promote_intent",
    "standalone_writable",
    "identity_converted",
    "container_restored",
    "credentials_verified",
    PENDING_HANDOFF_STEP,
];

#[cfg(not(test))]
const REPLAY_WAIT: std::time::Duration = std::time::Duration::from_secs(120);
#[cfg(test)]
const REPLAY_WAIT: std::time::Duration = std::time::Duration::from_millis(200);

/// What a replica detach is about, fixed when it starts, with no secret in it.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct DetachPlan {
    pub(super) v: u32,
    /// Marks the plan as a replica's (a primary's detach has no such field).
    pub(super) replica_detach: bool,
    pub(super) login: String,
    pub(super) instance_id: String,
    #[serde(default)]
    pub(super) barrier: Option<Barrier>,
    /// Older operations captured their barrier while the source was still taking writes.
    #[serde(default)]
    source_fenced: bool,
}

impl DetachPlan {
    pub(super) fn new(login: &str, instance_id: &str) -> Self {
        Self {
            v: 1,
            replica_detach: true,
            login: login.to_string(),
            instance_id: instance_id.to_string(),
            barrier: None,
            source_fenced: false,
        }
    }

    pub(super) fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// The replica-detach plan of the operation, if it is one. A plan that is missing, does not
/// parse or is of another version is an error: it is never read as "not a replica detach".
pub(super) async fn plan_of(
    state: &AppState,
    op: &OperationRecord,
) -> Result<Option<DetachPlan>, StepError> {
    let json = state.replicas.plan(&op.op_id).await?;
    let unreadable = || StepError::mismatch("The operation's plan is missing or unreadable.");
    let value: serde_json::Value =
        serde_json::from_str(json.as_deref().ok_or_else(unreadable)?).map_err(|_| unreadable())?;
    let header: super::operations::Plan =
        serde_json::from_value(value.clone()).map_err(|_| unreadable())?;
    if header.v != 1 || op.instance_id.as_deref() != Some(header.instance_id.as_str()) {
        return Err(unreadable());
    }
    let proxy = state
        .replicas
        .proxy(&op.proxy_id)
        .await?
        .ok_or_else(unreadable)?;
    if header.login != proxy.username {
        return Err(unreadable());
    }
    let plan = match value.get("replica_detach") {
        None => None,
        Some(serde_json::Value::Bool(true)) => {
            Some(serde_json::from_value::<DetachPlan>(value).map_err(|_| unreadable())?)
        }
        Some(_) => return Err(unreadable()),
    };
    // Both plans have the same header. A missing or spurious discriminator must never
    // send a live member through the other role's removal.
    if op.step != PENDING_HANDOFF_STEP {
        let member = state
            .replicas
            .member(&header.instance_id)
            .await?
            .ok_or_else(unreadable)?;
        let is_replica = member.role == crate::storage::repositories::MemberRole::Replica;
        if member.proxy_id != op.proxy_id || is_replica != plan.is_some() {
            return Err(unreadable());
        }
    }
    Ok(plan)
}

async fn save(
    state: &AppState,
    op: &mut OperationRecord,
    step: &str,
    plan: &DetachPlan,
    engine_json: Option<&str>,
    message: Option<&str>,
) -> Result<(), StepError> {
    let json = plan.to_json();
    op.seq = state
        .replicas
        .advance_with(
            op,
            step,
            &StepWrite {
                plan_json: Some(&json),
                engine_json,
                message,
            },
        )
        .await?;
    op.step = step.to_string();
    Ok(())
}

/// The conversion of a clone of the group's cluster into the member's own database.
pub(super) fn conversion_plan(
    proxy_id: &str,
    cluster: &crate::databases::postgres::replicas::identity::ClusterIdentity,
    original: &OriginalRecord,
) -> ConversionPlan {
    ConversionPlan {
        database_oid: cluster.database_oid,
        owner_oid: cluster.owner_oid,
        canonical_database: cluster.database.clone(),
        canonical_owner: cluster.owner.clone(),
        original_database: original.database.clone(),
        original_owner: original.username.clone(),
        proxy_marker: ownership_marker(proxy_id),
        link_marker_prefix: link_marker_prefix(proxy_id),
    }
}

/// Turns the writable clone back into the member's database, unless that already happened.
/// Safe to repeat: the member's own maintenance credential working means the last statement
/// of an earlier conversion ran.
pub(super) async fn convert(
    state: &AppState,
    op: &mut OperationRecord,
    plan_json: Option<&str>,
    step: &str,
) -> Result<(), StepError> {
    let instance_id = instance_of(op).to_string();
    let engine = &state.replica_engine;
    let metadata = state.instances.get(&instance_id).await.ok_or_else(|| {
        StepError::refused("member_missing", "The member database no longer exists.")
    })?;
    let own = MemberTarget::from_metadata(&metadata)?;
    let cluster = topology::cluster_of(state, &op.proxy_id).await?;
    let original = seed::original_of(state, &instance_id).await?;
    let record = state.replicas.member_engine(&instance_id).await?;
    let mut engine_record = MemberEngine::read(record.as_deref())?;
    let converted_identity =
        topology::converted_identity(&cluster, &original.database, &original.username);
    // Done means the member's own maintenance credential logs in, the database has the member's
    // names, and the group's proxy login is gone. The credential alone proves nothing: a member
    // whose own credential is the cluster's has it all along.
    let proxy = state
        .replicas
        .proxy(&op.proxy_id)
        .await?
        .ok_or_else(|| StepError::refused("proxy_missing", "The proxy no longer exists."))?;
    super::operations::verify_generation(state, &instance_id, &metadata.created_at).await?;
    let effective = topology::effective(state, &op.proxy_id, &instance_id).await?;
    let own_admin = engine.probe_admin(&own, &own.admin_password).await?;
    let access = if own_admin { &own } else { &effective.target };
    super::operations::settle_target(state, access).await?;

    // The rename and the password change commit separately. Inspect both possible names with
    // the credential that actually works before the conversion is allowed to drain sessions.
    let mut renamed = own.clone();
    renamed.admin_password.clone_from(&access.admin_password);
    let renamed_matches = match engine.inspect(&renamed).await {
        Ok(live) => live.same_target(&converted_identity),
        Err(error @ super::engine::EngineError::Unsettled(_)) => return Err(error.into()),
        Err(_) => false,
    };
    if !renamed_matches {
        let mut canonical = effective.target.clone();
        canonical.admin_password.clone_from(&access.admin_password);
        if !engine.inspect(&canonical).await?.same_target(&cluster) {
            return Err(StepError::mismatch(
                "The database is neither the recorded clone nor its converted identity; removal is blocked.",
            ));
        }
    }

    let converted = renamed_matches
        && own_admin
        && engine
            .login_state(&own, &proxy.username, &ownership_marker(&op.proxy_id))
            .await?
            == super::engine::LoginState::Missing;
    if !converted {
        if engine_record.phase != Phase::Cloned {
            return Err(StepError::mismatch(
                "The member is neither a clone nor converted; the operation is blocked.",
            ));
        }
        let conversion = conversion_plan(&op.proxy_id, &cluster, &original);
        engine
            .convert_identity(
                access,
                &cluster,
                &conversion,
                &own.admin_password,
                &own.tenant_password,
            )
            .await?;
        if !engine.probe_admin(&own, &own.admin_password).await? {
            return Err(StepError::unknown(
                "the member's own maintenance credential does not log in after the conversion",
            ));
        }
    }
    let live = engine.inspect(&own).await?;
    if !live.same_target(&converted_identity) {
        return Err(StepError::mismatch(
            "The converted database is not the cluster and database that were recorded; the operation is blocked.",
        ));
    }
    engine_record.phase = Phase::Converted;
    let json = engine_record.to_json();
    op.seq = state
        .replicas
        .advance_with(
            op,
            step,
            &StepWrite {
                plan_json,
                engine_json: Some(&json),
                message: Some("Verifying the database's own credentials"),
            },
        )
        .await?;
    op.step = step.to_string();
    Ok(())
}

/// The member's container goes back to the shape it had before it joined (no relay mount) and
/// runs again. A container that never had the mount is only started.
pub(super) async fn restore_container(
    state: &AppState,
    op: &OperationRecord,
) -> Result<(), StepError> {
    let instance_id = instance_of(op);
    // The data is the member's own again (the phase says so): the container is reconciled to
    // that from persisted data, whether it is mounted, unmounted or absent, and then started.
    super::member_start::start_member(state, instance_id, Some(&op.op_id), true).await
}

/// What a converted database must show before it is released: its own names and credentials,
/// none of the group's roles, and ordinary standalone hardening.
pub(super) async fn verify_converted(
    state: &AppState,
    op: &OperationRecord,
) -> Result<(), StepError> {
    let instance_id = instance_of(op);
    let engine = &state.replica_engine;
    let metadata = state.instances.get(instance_id).await.ok_or_else(|| {
        StepError::refused("member_missing", "The member database no longer exists.")
    })?;
    let own = MemberTarget::from_metadata(&metadata)?;
    let cluster = topology::cluster_of(state, &op.proxy_id).await?;
    let original = seed::original_of(state, instance_id).await?;
    let converted = topology::converted_identity(&cluster, &original.database, &original.username);
    let live = engine.inspect(&own).await?;
    if !live.same_target(&converted) {
        return Err(StepError::mismatch(
            "The converted database is not the cluster and database that were recorded; the operation is blocked.",
        ));
    }
    engine.harden_standalone(&own).await?;
    if !engine.probe_original(&own).await? {
        engine.restore_original(&own, &converted).await?;
        if !engine.probe_original(&own).await? {
            return Err(StepError::refused(
                "original_credentials_failed",
                "The database's original login could not authenticate; the member stays fenced.",
            ));
        }
    }
    Ok(())
}

async fn drive(state: &AppState, op: &mut OperationRecord) -> Result<(), StepError> {
    if reached(&REPLICA_DETACH_STEPS, &op.step, PENDING_HANDOFF_STEP) {
        return handoff::finish(state, op).await;
    }
    let plan = plan_of(state, op)
        .await?
        .ok_or_else(|| StepError::mismatch("The operation's plan is missing or unreadable."))?;
    let instance_id = instance_of(op).to_string();
    let engine = &state.replica_engine;
    let link = seed::link_of(&instance_id);
    let cluster = topology::cluster_of(state, &op.proxy_id).await?;
    let (_, serving) = seed::serving_of(state, &op.proxy_id).await?;
    if !reached(&REPLICA_DETACH_STEPS, &op.step, "upstream_disconnected") {
        super::member_start::start_member(
            state,
            &serving.target.instance_id,
            Some(&op.op_id),
            false,
        )
        .await?;
    }
    let marker = link_marker(&op.proxy_id, &instance_id);
    let mut plan = plan;

    if !relay_closed(&op.step) {
        super::routes::close(state, &plan.login, &serving.target.instance_id).await?;
    }
    if !relay_closed(&op.step)
        && (!reached(&REPLICA_DETACH_STEPS, &op.step, "replay_verified") || !plan.source_fenced)
    {
        super::member_start::start_member(state, &instance_id, Some(&op.op_id), true).await?;
        let state_link = engine
            .link_state(&serving.target, &cluster, &link, &marker)
            .await?;
        if state_link.role != super::physical::RoleState::Managed
            || !matches!(state_link.slot, super::physical::SlotState::Present { .. })
        {
            return Err(StepError::refused(
                "replica_not_following",
                "The replica's replication link is missing on the primary; it cannot be caught up and detached.",
            ));
        }
        seed::open_relay(
            state,
            &op.proxy_id,
            &instance_id,
            &serving.target.instance_id,
        )
        .await?;
        if !reached(&REPLICA_DETACH_STEPS, &op.step, "barrier_saved") || !plan.source_fenced {
            let writers = [cluster.owner.clone(), plan.login.clone()];
            engine
                .drain_clients(&serving.target, &cluster, &writers)
                .await?;
            super::cut::require_preservable(state, &serving.target, &cluster).await?;
            let barrier = engine.barrier(&serving.target, &cluster).await?;
            plan.barrier = Some(barrier);
            plan.source_fenced = true;
            save(state, op, "barrier_saved", &plan, None, None).await?;
        }
        if !reached(&REPLICA_DETACH_STEPS, &op.step, "replay_verified") {
            let barrier = plan.barrier.clone().ok_or_else(|| {
                StepError::mismatch("The barrier was not recorded; the operation is blocked.")
            })?;
            wait_for_replay(state, op, &barrier, &link).await?;
            save(state, op, "replay_verified", &plan, None, None).await?;
        }
    }
    if !relay_closed(&op.step) {
        // The relay is closed first: from here no stream can reach the copy.
        engine.relay_close(&instance_id).await?;
        save(state, op, "relay_closed", &plan, None, None).await?;
    }
    restore_source_route(state, op, &serving.target.instance_id, Some(&op.op_id)).await?;
    if !reached(&REPLICA_DETACH_STEPS, &op.step, "upstream_disconnected") {
        let mut remaining = seed::replica_links(state, &op.proxy_id).await?;
        remaining.retain(|names| names.role != link.role);
        engine
            .remove_link(&serving.target, &cluster, &link, &marker, &remaining)
            .await?;
        let gone = engine
            .link_state(&serving.target, &cluster, &link, &marker)
            .await?;
        if gone.role != super::physical::RoleState::Missing
            || gone.slot != super::physical::SlotState::Missing
        {
            return Err(StepError::unknown(
                "the replica's link is still on the primary",
            ));
        }
        save(state, op, "upstream_disconnected", &plan, None, None).await?;
    }
    if !reached(&REPLICA_DETACH_STEPS, &op.step, "promote_intent") {
        save(state, op, "promote_intent", &plan, None, None).await?;
    }
    if !reached(&REPLICA_DETACH_STEPS, &op.step, "standalone_writable") {
        let barrier = plan.barrier.clone().ok_or_else(|| {
            StepError::mismatch("The barrier was not recorded; the operation is blocked.")
        })?;
        promote_copy(state, op, &cluster, &link, &barrier).await?;
        save(
            state,
            op,
            "standalone_writable",
            &plan,
            None,
            Some("Restoring the database's own names and credentials"),
        )
        .await?;
    }
    if !reached(&REPLICA_DETACH_STEPS, &op.step, "identity_converted") {
        convert(state, op, None, "identity_converted").await?;
    }
    if !reached(&REPLICA_DETACH_STEPS, &op.step, "container_restored") {
        restore_container(state, op).await?;
        save(state, op, "container_restored", &plan, None, None).await?;
    }
    if !reached(&REPLICA_DETACH_STEPS, &op.step, "credentials_verified") {
        verify_converted(state, op).await?;
        save(state, op, "credentials_verified", &plan, None, None).await?;
    }
    // Immediately before the release, whatever the journal says.
    verify_converted(state, op).await?;
    let original = seed::original_of(state, &instance_id).await?;
    let claim = topology::converted_identity(&cluster, &original.database, &original.username);
    state
        .replicas
        .release_replica(op, &claim.to_json(), None)
        .await?;
    bump(op, PENDING_HANDOFF_STEP);
    handoff::finish(state, op).await
}

/// Promotes the private copy, from wherever an earlier attempt stopped: a copy that is already
/// writable is only cleaned up, one that still recovers is promoted, and the result is read
/// back before the step is recorded.
pub(super) async fn promote_copy(
    state: &AppState,
    op: &OperationRecord,
    cluster: &crate::databases::postgres::replicas::identity::ClusterIdentity,
    link: &LinkNames,
    barrier: &Barrier,
) -> Result<(), StepError> {
    let instance_id = instance_of(op);
    let engine = &state.replica_engine;
    super::member_start::start_member(state, instance_id, Some(&op.op_id), true).await?;
    let effective = topology::effective(state, &op.proxy_id, instance_id).await?;
    super::operations::settle_target(state, &effective.target).await?;
    let history = |message: &str| StepError::mismatch(message);
    let status = engine
        .standby_status(&effective.target, cluster, link)
        .await?;
    if status.system_identifier != barrier.system_identifier {
        return Err(history(
            "The copy is not on the cluster's history; the operation is blocked.",
        ));
    }
    if status.in_recovery {
        // Replay evidence is the barrier's own history, checked again immediately before the
        // promotion: another timeline of the same cluster proves nothing.
        if status.timeline != barrier.timeline || !lsn_reached(status.replay, barrier) {
            return Err(history(
                "The copy has not replayed the barrier on its history; it is not promoted.",
            ));
        }
        engine.promote(&effective.target, cluster).await?;
    } else if !forked_after_barrier(&status, barrier) {
        // Already writable (a promotion that was interrupted): it counts as that promotion only
        // if its timeline's own history says it forked from the barrier's timeline at or after
        // the barrier, so a copy that forked earlier and advanced on its own does not.
        return Err(history(
            "The writable copy did not fork from the barrier's history after the barrier; the operation is blocked.",
        ));
    }
    let after = engine
        .standby_status(&effective.target, cluster, link)
        .await?;
    if after.in_recovery {
        return Err(StepError::unknown(
            "the copy is still recovering after the promotion",
        ));
    }
    if !forked_after_barrier(&after, barrier) {
        return Err(history(
            "The promoted copy did not fork from the barrier's history after the barrier; the operation is blocked.",
        ));
    }
    engine.clear_recovery(&effective.target, cluster).await?;
    Ok(())
}

/// A writable copy is the barrier's promotion only if its timeline is the barrier timeline's
/// direct child and the history says it forked from that timeline at or after the barrier.
fn forked_after_barrier(status: &super::physical::StandbyStatus, barrier: &Barrier) -> bool {
    status.timeline > barrier.timeline
        && status
            .fork
            .is_some_and(|(parent, at)| parent == barrier.timeline && at >= barrier.lsn)
}

pub(super) async fn wait_for_replay(
    state: &AppState,
    op: &OperationRecord,
    barrier: &Barrier,
    link: &LinkNames,
) -> Result<(), StepError> {
    let instance_id = instance_of(op);
    let engine = &state.replica_engine;
    let cluster = topology::cluster_of(state, &op.proxy_id).await?;
    let deadline = tokio::time::Instant::now() + REPLAY_WAIT;
    loop {
        let effective = topology::effective(state, &op.proxy_id, instance_id).await?;
        let status = engine
            .standby_status(&effective.target, &cluster, link)
            .await?;
        if status.system_identifier != barrier.system_identifier {
            return Err(StepError::mismatch(
                "The replica is not on the cluster's history; the operation is blocked.",
            ));
        }
        if status.streaming
            && status.in_recovery
            && status.timeline == barrier.timeline
            && lsn_reached(status.replay, barrier)
        {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(StepError::refused(
                "replica_not_caught_up",
                "The replica has not replayed what the primary acknowledged; it was not detached and nothing was changed.",
            ));
        }
        tokio::time::sleep(poll_interval()).await;
    }
}

/// At this durable step no more source WAL can reach the private copy.
pub(super) fn relay_closed(step: &str) -> bool {
    reached(&REPLICA_DETACH_STEPS, step, "relay_closed")
}

async fn restore_source_route(
    state: &AppState,
    op: &OperationRecord,
    primary: &str,
    owner: Option<&str>,
) -> Result<(), StepError> {
    let proxy = state.replicas.proxy(&op.proxy_id).await?.ok_or_else(|| {
        StepError::refused("proxy_missing", "The replica proxy no longer exists.")
    })?;
    if !proxy.fenced && state.instances.proxy_route(&proxy.username).await.is_none() {
        super::serving::activate_primary(state, &op.proxy_id, primary, owner).await?;
    }
    Ok(())
}

/// Runs a replica's detach to completion. Before the link is dropped a failure abandons the
/// operation (nothing was changed); after it the operation only moves forward and blocks, with
/// the member fenced, until a retry or boot resumes it. The caller holds the group's locks.
pub(super) async fn run(state: &AppState, op: &mut OperationRecord) -> Result<(), ApiError> {
    match drive(state, op).await {
        Ok(()) => Ok(()),
        Err(error) => {
            // Until replay is verified nothing about the replica or the primary was changed.
            let before_link = !reached(&REPLICA_DETACH_STEPS, &op.step, "replay_verified");
            if before_link && !error.blocking && op.step != PENDING_HANDOFF_STEP {
                state
                    .replicas
                    .finish_operation(op, "abandoned", "detach_abandoned")
                    .await
                    .map_err(|storage| StepError::from(storage).api)?;
                // A failed proxy deletion also gives the intact group back to its clients.
                state
                    .replicas
                    .unfence_idle(&op.proxy_id)
                    .await
                    .map_err(|storage| StepError::from(storage).api)?;
                let (primary, _) = seed::serving_of(state, &op.proxy_id)
                    .await
                    .map_err(|e| e.api)?;
                restore_source_route(state, op, &primary.instance_id, None)
                    .await
                    .map_err(|e| e.api)?;
                return Err(error.api);
            }
            if op.step != PENDING_HANDOFF_STEP {
                let message = format!("Removal is blocked: {}", error.api);
                if let Err(storage) = state.replicas.block_operation(op, &message).await {
                    tracing::error!(op_id = %op.op_id, error = %storage, "could not record a blocked removal");
                }
            }
            Err(error.api)
        }
    }
}
