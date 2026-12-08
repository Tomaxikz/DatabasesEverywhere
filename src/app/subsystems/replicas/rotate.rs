//! Rotating the proxy login's password on a live primary: `reserved → fenced →
//! password_applied → password_verified → committed`. The new password is held encrypted in
//! the journal until it is verified on the database, the old one is proven dead, and only
//! then does storage switch over. The route stays closed until the commit. A resume repairs
//! a database that lost the applied password (a restore of the same cluster) by applying the
//! pending verifier again, and checks identity, role and password once more immediately
//! before the commit.

use secrecy::ExposeSecret;

use crate::databases::postgres::replicas::credential_equivalent;

use super::operations::{require_role_oid, settle};
use super::{
    attach::advance,
    operations::{
        ROTATE_STEPS, StepError, ensure_password_live, instance_of, load, reached, verify_identity,
        verify_role, withdraw_first,
    },
    routes,
};
use crate::{
    routes::http::{response::ApiError, router::AppState},
    storage::repositories::OperationRecord,
};

async fn drive(state: &AppState, op: &mut OperationRecord) -> Result<(), StepError> {
    // Closed first, on admission and on every resume, before anything that can fail.
    withdraw_first(state, op).await;
    super::member_start::start_member(state, instance_of(op), Some(&op.op_id), false).await?;
    let loaded = load(state, &op.proxy_id, instance_of(op)).await?;
    settle(state, &loaded).await?;
    verify_identity(state, &loaded, instance_of(op)).await?;
    let engine = &state.replica_engine;
    let (member, login) = (&loaded.member, &loaded.proxy.username);
    let new = state.replicas.pending_secret(op).await?.ok_or_else(|| {
        StepError::refused(
            "rotation_secret_missing",
            "The pending password is not stored.",
        )
    })?;

    if !reached(&ROTATE_STEPS, &op.step, "fenced") {
        routes::close(state, login, &member.instance_id).await?;
        advance(state, op, "fenced", None).await?;
    }
    if !reached(&ROTATE_STEPS, &op.step, "password_applied") {
        engine
            .set_password(
                member,
                &loaded.recorded,
                login,
                &loaded.marker,
                require_role_oid(&loaded)?,
                &new,
            )
            .await?;
        advance(state, op, "password_applied", None).await?;
    }
    // The role must still be the installed one, and the new password must work now,
    // repaired if the database no longer has it.
    verify_role(state, &loaded).await?;
    ensure_password_live(state, &loaded, &new).await?;
    // Whatever the journal says, the old password must be rejected before the commit, unless it
    // is the same SCRAM password spelled differently (then it cannot be, and need not be).
    let old = state
        .replicas
        .proxy_password(&loaded.proxy.proxy_id)
        .await?;
    if !credential_equivalent(old.expose_secret(), new.expose_secret())
        && engine.probe_login(member, login, &old).await?
    {
        // The old password still works: the change did not take. Apply it again.
        engine
            .set_password(
                member,
                &loaded.recorded,
                login,
                &loaded.marker,
                require_role_oid(&loaded)?,
                &new,
            )
            .await?;
        if engine.probe_login(member, login, &old).await? {
            return Err(StepError::refused(
                "old_password_still_valid",
                "The previous proxy password still authenticates.",
            ));
        }
    }
    if !reached(&ROTATE_STEPS, &op.step, "password_verified") {
        advance(state, op, "password_verified", None).await?;
    }
    // Immediately before the commit that makes the new password authoritative.
    verify_identity(state, &loaded, instance_of(op)).await?;
    verify_role(state, &loaded).await?;
    ensure_password_live(state, &loaded, &new).await?;
    state.replicas.commit_rotation(op).await?;
    op.step = "committed".to_string();
    // `Ready` is durable; a route that cannot open corrects the status at once.
    let opened = async {
        let committed = state
            .replicas
            .proxy(&loaded.proxy.proxy_id)
            .await?
            .unwrap_or_else(|| loaded.proxy.clone());
        routes::publish(state, &committed, &member.instance_id).await
    }
    .await;
    if let Err(error) = &opened {
        routes::compensate_publication(state, &loaded.proxy.proxy_id, &member.instance_id, error)
            .await;
    }
    opened
}

/// Runs a rotation to completion; it only moves forward, so a failure keeps the route closed
/// and the operation blocked until an identical retry or boot recovery finishes it.
pub(super) async fn run(state: &AppState, op: &mut OperationRecord) -> Result<(), ApiError> {
    match drive(state, op).await {
        Ok(()) => Ok(()),
        Err(error) => {
            if op.step != "committed" {
                let message = format!("Password rotation is blocked: {}", error.api);
                if let Err(storage) = state.replicas.block_operation(op, &message).await {
                    tracing::error!(op_id = %op.op_id, error = %storage, "could not record a blocked rotation");
                }
            }
            Err(error.api)
        }
    }
}
