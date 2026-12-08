//! Attaching a proxy's primary: `reserved → identity_verified → role_installed →
//! login_verified → published`. The member is reserved (with the cluster identity observed at
//! admission, and its direct route fenced first) before anything touches the database; the
//! route opens only after the proxy login has been verified end to end, and the identity and
//! the live login are checked once more immediately before publication. Anything short of
//! `published` is rolled back or resumed, never half-kept.

use super::operations::settle;
use super::{
    engine::LoginState,
    handoff,
    operations::{
        ATTACH_STEPS, Loaded, StepError, bump, engine_record, ensure_original_live,
        ensure_password_live, instance_of, load, reached, verify_identity, verify_role,
        withdraw_first,
    },
    routes,
};
use crate::{
    routes::http::{response::ApiError, router::AppState},
    storage::repositories::{OperationRecord, PENDING_HANDOFF_STEP},
};

/// Records `step` and keeps `op` in step with the journal. `engine_json` replaces the
/// member's engine record in the same transaction.
pub(super) async fn advance(
    state: &AppState,
    op: &mut OperationRecord,
    step: &str,
    engine_json: Option<&str>,
) -> Result<(), StepError> {
    op.seq = state
        .replicas
        .advance_operation(op, step, engine_json)
        .await?;
    op.step = step.to_string();
    Ok(())
}

/// Runs the remaining steps of an attachment from wherever the journal stands.
async fn drive(state: &AppState, op: &mut OperationRecord) -> Result<(), StepError> {
    // Fences first, on admission and on every resume: no proxy route, no direct route and no
    // session may exist while anything below can fail or mutate.
    withdraw_first(state, op).await;
    routes::fence_direct(state, instance_of(op)).await?;
    super::member_start::start_member(state, instance_of(op), Some(&op.op_id), false).await?;
    let mut loaded = load(state, &op.proxy_id, instance_of(op)).await?;
    // Nothing an earlier execution left running may still land.
    settle(state, &loaded).await?;
    // The journal recorded the cluster at admission; the live database must be that one.
    verify_identity(state, &loaded, instance_of(op)).await?;
    let password = state
        .replicas
        .proxy_password(&loaded.proxy.proxy_id)
        .await?;
    let engine = &state.replica_engine;

    if !reached(&ATTACH_STEPS, &op.step, "identity_verified") {
        advance(state, op, "identity_verified", None).await?;
    }
    if !reached(&ATTACH_STEPS, &op.step, "role_installed") {
        let oid = engine
            .install_login(
                &loaded.member,
                &loaded.recorded,
                &loaded.proxy.username,
                &loaded.marker,
                &password,
            )
            .await?;
        advance(state, op, "role_installed", Some(&engine_record(oid))).await?;
        loaded.role_oid = Some(oid);
    }
    if !reached(&ATTACH_STEPS, &op.step, "login_verified") {
        verify_role(state, &loaded).await?;
        if !engine
            .probe_login(&loaded.member, &loaded.proxy.username, &password)
            .await?
        {
            return Err(StepError::refused(
                "proxy_login_failed",
                "The new proxy login could not authenticate.",
            ));
        }
        advance(state, op, "login_verified", None).await?;
    }
    // Immediately before publication, whatever the journal says: the same cluster, the same
    // role holding exactly what it needs, and a password that works.
    verify_identity(state, &loaded, instance_of(op)).await?;
    verify_role(state, &loaded).await?;
    ensure_password_live(state, &loaded, &password).await?;
    state.replicas.publish_primary(op).await?;
    op.step = "published".to_string();
    // The journal now says `Ready`. If the route cannot open, the status is corrected at once
    // rather than left reporting a primary nobody can reach.
    let opened = async {
        let proxy = state
            .replicas
            .proxy(&loaded.proxy.proxy_id)
            .await?
            .unwrap_or_else(|| loaded.proxy.clone());
        routes::publish(state, &proxy, &loaded.member.instance_id).await
    }
    .await;
    if let Err(error) = &opened {
        routes::compensate_publication(
            state,
            &loaded.proxy.proxy_id,
            &loaded.member.instance_id,
            error,
        )
        .await;
    }
    opened
}

/// Completes the attachment or leaves the group in a state that can be resumed. The caller
/// holds the member's instance lock.
pub(super) async fn run(state: &AppState, op: &mut OperationRecord) -> Result<(), ApiError> {
    if op.step == PENDING_HANDOFF_STEP {
        // A rollback already released the member; only its own route is left to confirm.
        return handoff::finish(state, op).await.map_err(|error| error.api);
    }
    match drive(state, op).await {
        Ok(()) => Ok(()),
        Err(error) => {
            if op.step == "published" {
                // Committed: the member is ready, only its route is not open yet. A retry
                // or boot recovery opens it; rolling back now would undo a verified result.
                return Err(error.api);
            }
            if error.blocking {
                // The database is not the one enrolled: change nothing, stay fenced.
                block(state, op, error).await;
                return Err(ApiError::coded(
                    axum::http::StatusCode::CONFLICT,
                    "identity_mismatch",
                    "The database is not the one this attachment was recorded against; it stays blocked and fenced.",
                ));
            }
            let code = error.code();
            match rollback(state, op, code).await {
                Ok(()) => {}
                Err(blocked) => {
                    tracing::error!(op_id = %op.op_id, "attachment could not be rolled back; keeping the member fenced");
                    block(state, op, blocked).await;
                }
            }
            Err(error.api)
        }
    }
}

async fn block(state: &AppState, op: &OperationRecord, reason: StepError) {
    block_with(state, op, &format!("Attachment is blocked: {}", reason.api)).await;
}

async fn block_with(state: &AppState, op: &OperationRecord, message: &str) {
    if let Err(error) = state.replicas.block_operation(op, message).await {
        tracing::error!(op_id = %op.op_id, %error, "could not record a blocked attachment");
    }
}

/// Gives up an attachment that is blocked or interrupted, at the operator's request: the
/// same rollback a failed attachment gets. A failure keeps everything fenced.
pub(super) async fn abort(state: &AppState, op: &mut OperationRecord) -> Result<(), ApiError> {
    if op.step == PENDING_HANDOFF_STEP {
        return handoff::finish(state, op).await.map_err(|error| error.api);
    }
    match rollback(state, op, "aborted").await {
        Ok(()) => Ok(()),
        Err(error) => {
            block_with(state, op, &format!("Attachment is blocked: {}", error.api)).await;
            Err(error.api)
        }
    }
}

/// Removes the proxy login if the daemon created it, restores and verifies the member's
/// original login, and only then releases the reservation. The release is followed by the
/// handoff, which confirms the member's own route; a failure at any point keeps the
/// operation open, fenced and retryable.
pub(super) async fn rollback(
    state: &AppState,
    op: &mut OperationRecord,
    code: &str,
) -> Result<(), StepError> {
    withdraw_first(state, op).await;
    routes::fence_direct(state, instance_of(op)).await?;
    let loaded = load(state, &op.proxy_id, instance_of(op)).await?;
    settle(state, &loaded).await?;
    verify_identity(state, &loaded, instance_of(op)).await?;
    remove_marked_login(state, &loaded).await?;
    state
        .replica_engine
        .restore_original(&loaded.member, &loaded.recorded)
        .await?;
    ensure_original_live(state, &loaded).await?;
    // The same cluster, with the login gone, immediately before the member is released.
    verify_identity(state, &loaded, instance_of(op)).await?;
    if state
        .replica_engine
        .login_state(&loaded.member, &loaded.proxy.username, &loaded.marker)
        .await?
        == LoginState::Managed
    {
        return Err(StepError::unknown("the proxy login is still present"));
    }
    state.replicas.release_member(op, Some(code)).await?;
    bump(op, PENDING_HANDOFF_STEP);
    handoff::finish(state, op).await
}

/// Drops the login only if it carries this proxy's marker. A role the daemon did not
/// create is left alone: the attachment never owned it.
pub(super) async fn remove_marked_login(
    state: &AppState,
    loaded: &Loaded,
) -> Result<(), StepError> {
    let engine = &state.replica_engine;
    let (member, login, marker) = (&loaded.member, &loaded.proxy.username, &loaded.marker);
    match engine.login_state(member, login, marker).await? {
        LoginState::Missing | LoginState::Foreign => Ok(()),
        LoginState::Managed => engine
            .remove_login(member, &loaded.recorded, login, marker, loaded.role_oid)
            .await
            .map_err(StepError::from),
    }
}
