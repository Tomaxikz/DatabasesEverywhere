//! Publishing and closing a proxy's route and the sessions behind it. Returning a released
//! member's own route is the handoff's job (`handoff`).

use std::time::Duration;

use super::operations::StepError;
use crate::{
    databases::postgres::replicas::identity::ClusterIdentity, routes::http::router::AppState,
    server::proxy_routes::ProxyRouteSpec, storage::repositories::ProxyRecord,
};

#[cfg(not(test))]
const SESSION_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(test)]
const SESSION_DRAIN_TIMEOUT: Duration = Duration::from_millis(300);

/// Withdraws the proxy's route first, so no handshake can resolve it, then closes every
/// session on its primary, pending handshakes included. While a member is enrolled all
/// sessions on it are the proxy's, because its direct route stays fenced. Sessions that are
/// still closing after the wait are a retryable failure, never success: the route stays
/// fenced and the caller must not move on.
pub(super) async fn close(
    state: &AppState,
    login: &str,
    primary_id: &str,
) -> Result<(), StepError> {
    state.instances.withdraw_proxy_route(login).await;
    drain(state, primary_id).await
}

/// Fences the member's direct route and closes its direct sessions. The pin keeps any
/// later republish from reopening it while the group owns the instance.
pub(super) async fn fence_direct(state: &AppState, instance_id: &str) -> Result<(), StepError> {
    state.instances.pin_routes_fenced(instance_id).await;
    drain(state, instance_id).await
}

async fn drain(state: &AppState, instance_id: &str) -> Result<(), StepError> {
    let sessions = state.gateway_supervisor.tenant_sessions();
    if sessions
        .cancel_and_wait(instance_id, SESSION_DRAIN_TIMEOUT)
        .await
    {
        Ok(())
    } else {
        tracing::warn!(%instance_id, "sessions were still closing after the drain wait");
        Err(StepError::unknown(
            "open sessions are still closing; the route stays fenced and the step is retried",
        ))
    }
}

/// Opens the proxy's login to its primary, from the cluster identity recorded when the
/// primary was verified and the instance's current runtime generation.
pub(super) async fn publish(
    state: &AppState,
    proxy: &ProxyRecord,
    primary_id: &str,
) -> Result<(), StepError> {
    let cluster = state
        .replicas
        .proxy_cluster(&proxy.proxy_id)
        .await?
        .as_deref()
        .and_then(ClusterIdentity::from_json)
        .ok_or_else(|| StepError::unknown("the proxy's cluster identity is not recorded"))?;
    let metadata = state
        .instances
        .get(primary_id)
        .await
        .ok_or_else(|| StepError::unknown("the primary database is not loaded"))?;
    // Never stamp a route with a generation the member was not enrolled in.
    super::operations::verify_generation(state, primary_id, &metadata.created_at).await?;
    let opened = state
        .instances
        .publish_proxy_route(ProxyRouteSpec {
            proxy_id: proxy.proxy_id.clone(),
            epoch: proxy.epoch,
            login: proxy.username.clone(),
            database: cluster.database,
            primary_id: primary_id.to_string(),
            generation: metadata.created_at.clone(),
            endpoint: metadata.backend.clone(),
        })
        .await;
    if opened {
        Ok(())
    } else {
        Err(StepError::unknown(
            "the primary database is not running, so the proxy cannot open yet",
        ))
    }
}

/// A route that could not open after the journal already said `Ready`: it stays closed and the
/// member's status says so, as event activation does, instead of reporting a primary that is not
/// reachable.
pub(super) async fn compensate_publication(
    state: &AppState,
    proxy_id: &str,
    instance_id: &str,
    error: &StepError,
) {
    state.instances.withdraw_proxy_routes_for(instance_id).await;
    let message = format!("The proxy could not open: {}", error.api);
    super::recovery::record_member_state(
        state,
        instance_id,
        proxy_id,
        crate::storage::repositories::MemberState::Failed,
        &message,
    )
    .await;
}
