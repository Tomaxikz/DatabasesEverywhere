//! Returning the primary to standalone use, for a member detach and for a proxy delete:
//! `reserved → sessions_drained → login_removed → credential_restored → credentials_verified →
//! released`, then the standalone handoff. Only the proxy's own login is removed; the member's
//! data and original credentials never moved. Immediately before the member is released the
//! cluster identity is checked again and the original login is proven to authenticate, so the
//! release never rests on a step a restored database could have undone.

use super::{
    attach::{advance, remove_marked_login},
    detach_replica,
    engine::LoginState,
    handoff,
    operations::{
        DETACH_STEPS, StepError, bump, ensure_original_live, instance_of, load, reached, settle,
        verify_identity, withdraw_first,
    },
    routes,
    topology::{MemberEngine, Phase},
};
use crate::{
    routes::http::{response::ApiError, router::AppState},
    storage::repositories::{OperationRecord, PENDING_HANDOFF_STEP},
};

async fn drive(state: &AppState, op: &mut OperationRecord) -> Result<(), StepError> {
    if reached(&DETACH_STEPS, &op.step, PENDING_HANDOFF_STEP) {
        // Released earlier; only the member's own route is left to confirm.
        return handoff::finish(state, op).await;
    }
    // The proxy route goes first, on admission and on every resume, before anything that can fail.
    withdraw_first(state, op).await;
    super::member_start::start_member(state, instance_of(op), Some(&op.op_id), false).await?;
    let mut loaded = load(state, &op.proxy_id, instance_of(op)).await?;
    // A primary whose data is a clone of the group's cluster (it was promoted) answers to the
    // cluster's names and credential until it is converted back to its own.
    let phase = MemberEngine::read(
        state
            .replicas
            .member_engine(instance_of(op))
            .await?
            .as_deref(),
    )?
    .phase;
    let converted = matches!(phase, Phase::Cloned | Phase::Converted);
    // SQL commits the conversion before SQLite records it. At this boundary either
    // maintenance credential and either set of names may be live. convert() settles and
    // identifies the database under those possibilities before doing any further work.
    if !(phase == Phase::Cloned && op.step == "sessions_drained") {
        settle(state, &loaded).await?;
        verify_identity(state, &loaded, instance_of(op)).await?;
    }
    let engine = &state.replica_engine;
    if !reached(&DETACH_STEPS, &op.step, "sessions_drained") {
        routes::close(state, &loaded.proxy.username, &loaded.member.instance_id).await?;
        advance(state, op, "sessions_drained", None).await?;
    }
    if converted {
        if !reached(&DETACH_STEPS, &op.step, "identity_converted") {
            detach_replica::convert(state, op, None, "identity_converted").await?;
        }
        if !reached(&DETACH_STEPS, &op.step, "container_restored") {
            detach_replica::restore_container(state, op).await?;
            advance(state, op, "container_restored", None).await?;
        }
        loaded = load(state, &op.proxy_id, instance_of(op)).await?;
        verify_identity(state, &loaded, instance_of(op)).await?;
    }
    if !reached(&DETACH_STEPS, &op.step, "login_removed") {
        remove_marked_login(state, &loaded).await?;
        advance(state, op, "login_removed", None).await?;
    }
    if !reached(&DETACH_STEPS, &op.step, "credential_restored") {
        // The application can change the tenant's password through the proxy session; the
        // authoritative credential is the one the panel holds.
        engine
            .restore_original(&loaded.member, &loaded.recorded)
            .await?;
        advance(state, op, "credential_restored", None).await?;
    }
    if !reached(&DETACH_STEPS, &op.step, "credentials_verified") {
        ensure_original_live(state, &loaded).await?;
        advance(state, op, "credentials_verified", None).await?;
    }
    // Immediately before the release, whatever the journal says: the same cluster, the
    // original credential working (restored if a restored database undid it), the login gone.
    verify_identity(state, &loaded, instance_of(op)).await?;
    // A same-identity restore may have brought the managed role back after its removal was
    // journaled. If it is the role the journal recorded, it is removed again (idempotently, by
    // its OID); a role with another identity is refused by the removal itself.
    if engine
        .login_state(&loaded.member, &loaded.proxy.username, &loaded.marker)
        .await?
        == LoginState::Managed
    {
        remove_marked_login(state, &loaded).await?;
        if engine
            .login_state(&loaded.member, &loaded.proxy.username, &loaded.marker)
            .await?
            == LoginState::Managed
        {
            return Err(StepError::unknown("the proxy login is still present"));
        }
    }
    ensure_original_live(state, &loaded).await?;
    if converted {
        engine.harden_standalone(&loaded.member).await?;
        ensure_original_live(state, &loaded).await?;
        let claim = loaded.recorded.to_json();
        state
            .replicas
            .release_member_as(op, None, Some(&claim))
            .await?;
    } else {
        state.replicas.release_member(op, None).await?;
    }
    bump(op, PENDING_HANDOFF_STEP);
    handoff::finish(state, op).await
}

/// Runs a detach or delete to completion. It only ever moves forward: a failure keeps the
/// route closed and the operation blocked, so an identical retry or boot recovery resumes.
/// The caller holds the member's instance lock.
pub(super) async fn run(state: &AppState, op: &mut OperationRecord) -> Result<(), ApiError> {
    if detach_replica::plan_of(state, op)
        .await
        .map_err(|error| error.api)?
        .is_some()
    {
        return detach_replica::run(state, op).await;
    }
    match drive(state, op).await {
        Ok(()) => Ok(()),
        Err(error) => {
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
