//! Whether a primary is actually serving its proxy, and bringing it back when it is not.
//! A replayed request answers success only after this verifies the durable postcondition.

use axum::http::StatusCode;

use super::{
    operations::{StepError, load, verify_identity, verify_role},
    routes,
};
use crate::{
    routes::http::{response::ApiError, router::AppState},
    storage::repositories::{MemberRole, MemberState},
};

fn not_serving(message: &str) -> ApiError {
    ApiError::coded(
        StatusCode::SERVICE_UNAVAILABLE,
        "primary_not_serving",
        message,
    )
}

/// Checks everything an "already done" answer relies on: the member is the primary and
/// ready, no operation is pending, the route is open at the proxy's current epoch, the live
/// database is still the recorded cluster, the proxy login is still the role that was installed
/// and the proxy password really authenticates on it.
pub(super) async fn verify_primary(
    state: &AppState,
    proxy_id: &str,
    instance_id: &str,
) -> Result<(), ApiError> {
    verify_primary_with(state, proxy_id, instance_id, false).await
}

/// The same, for a caller whose own work leaves the primary serving: an unfinished addition of
/// a replica does not disqualify it.
pub(super) async fn verify_primary_with(
    state: &AppState,
    proxy_id: &str,
    instance_id: &str,
    replica_work_allowed: bool,
) -> Result<(), ApiError> {
    let storage = |error| ApiError::runtime_context("replica storage failed")(error);
    let proxy = state
        .replicas
        .proxy(proxy_id)
        .await
        .map_err(storage)?
        .ok_or(ApiError::NotFound)?;
    let member = state
        .replicas
        .member(instance_id)
        .await
        .map_err(storage)?
        .filter(|member| member.proxy_id == proxy_id && member.role == MemberRole::Primary)
        .ok_or(ApiError::NotFound)?;
    if member.state != MemberState::Ready || proxy.fenced {
        return Err(not_serving("The primary is not ready yet."));
    }
    if let Some(op) = state
        .replicas
        .open_operation(proxy_id)
        .await
        .map_err(storage)?
        && !(replica_work_allowed && op.kind == crate::storage::repositories::OpKind::Seed)
    {
        return Err(not_serving(
            "An operation on this proxy is still unfinished.",
        ));
    }
    let route = state.instances.proxy_route(&proxy.username).await;
    if !route.is_some_and(|route| route.primary_id == instance_id && route.epoch == proxy.epoch) {
        return Err(not_serving("The proxy's route is not open."));
    }
    let loaded = load(state, proxy_id, instance_id)
        .await
        .map_err(|error| error.api)?;
    verify_identity(state, &loaded, instance_id)
        .await
        .map_err(|error| error.api)?;
    verify_role(state, &loaded)
        .await
        .map_err(|error| error.api)?;
    let password = state
        .replicas
        .proxy_password(proxy_id)
        .await
        .map_err(storage)?;
    match state
        .replica_engine
        .probe_login(&loaded.member, &proxy.username, &password)
        .await
    {
        Ok(true) => Ok(()),
        Ok(false) => Err(not_serving(
            "The proxy login does not authenticate on the primary.",
        )),
        Err(error) => Err(not_serving(&error.to_string())),
    }
}

/// Brings a ready primary back: starts it if it is down, verifies the cluster, the login's
/// role and password, records `Ready` and only then opens the route. Used at boot, for
/// container events and when a replayed request finds the route closed. The route is
/// withdrawn first and stays withdrawn on every failure. The caller holds the topology lock
/// and the member's instance lock.
pub(super) async fn activate_primary(
    state: &AppState,
    proxy_id: &str,
    instance_id: &str,
    owner: Option<&str>,
) -> Result<(), StepError> {
    state.instances.withdraw_proxy_routes_for(instance_id).await;
    let result = activate_verified(state, proxy_id, instance_id, owner).await;
    if result.is_err() {
        state.instances.withdraw_proxy_routes_for(instance_id).await;
    }
    result
}

async fn activate_verified(
    state: &AppState,
    proxy_id: &str,
    instance_id: &str,
    owner: Option<&str>,
) -> Result<(), StepError> {
    state
        .replicas
        .member(instance_id)
        .await?
        .filter(|member| member.proxy_id == proxy_id && member.role == MemberRole::Primary)
        .ok_or_else(|| {
            StepError::refused(
                "member_missing",
                "The database is not this proxy's primary.",
            )
        })?;
    super::member_start::start_member(state, instance_id, owner, false).await?;
    let loaded = load(state, proxy_id, instance_id).await?;
    verify_identity(state, &loaded, instance_id).await?;
    verify_role(state, &loaded).await?;
    let password = state.replicas.proxy_password(proxy_id).await?;
    if !state
        .replica_engine
        .probe_login(&loaded.member, &loaded.proxy.username, &password)
        .await?
    {
        return Err(StepError::refused(
            "proxy_login_failed",
            "The proxy login does not authenticate on the primary.",
        ));
    }
    // `Ready` is durable before the route can serve; if it cannot be recorded nothing opens.
    if !state
        .replicas
        .set_member_state(instance_id, proxy_id, MemberState::Ready, None)
        .await?
    {
        return Err(StepError::refused(
            "member_missing",
            "The database is no longer this proxy's primary.",
        ));
    }
    if let Err(error) = routes::publish(state, &loaded.proxy, instance_id).await {
        state.instances.withdraw_proxy_routes_for(instance_id).await;
        let message = format!("The proxy could not open: {}", error.api);
        super::recovery::record_member_state(
            state,
            instance_id,
            proxy_id,
            MemberState::Failed,
            &message,
        )
        .await;
        return Err(error);
    }
    Ok(())
}
