use axum::http::StatusCode;
use uuid::Uuid;

use crate::{
    databases::protocol::Protocol,
    routes::http::{response::ApiError, router::AppState},
    server::placement::DeploymentMode,
    storage::repositories::{MemberRole, ProxyRecord},
    subsystems::instances::requests::validate_database_password,
};

/// A client login is `px_` plus 20 lowercase hex characters, the form the panel generates.
const LOGIN_PREFIX: &str = "px_";
const LOGIN_HEX_LEN: usize = 20;

/// Canonical lowercase hyphenated form, so the same UUID never has two spellings in storage
/// or in a lookup.
pub(super) fn parse_uuid(field: &str, value: &str) -> Result<String, ApiError> {
    Uuid::parse_str(value)
        .map(|uuid| uuid.hyphenated().to_string())
        .map_err(|_| ApiError::BadRequest(format!("{field} must be a UUID")))
}

pub(super) fn validate_login(username: &str) -> Result<(), ApiError> {
    let valid = username.strip_prefix(LOGIN_PREFIX).is_some_and(|hex| {
        hex.len() == LOGIN_HEX_LEN && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    if valid {
        Ok(())
    } else {
        Err(ApiError::BadRequest(format!(
            "username must be {LOGIN_PREFIX} followed by {LOGIN_HEX_LEN} lowercase hex characters"
        )))
    }
}

pub(super) fn validate_password(password: &str) -> Result<(), ApiError> {
    validate_database_password(Protocol::Postgres, password)
}

pub(super) fn require_postgres(protocol: Protocol) -> Result<(), ApiError> {
    if protocol == Protocol::Postgres {
        Ok(())
    } else {
        Err(ApiError::coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_replica_engine",
            format!(
                "Replica proxies support PostgreSQL only; {} cannot be proxied.",
                protocol.as_str()
            ),
        ))
    }
}

/// Refuses an instance that can never be a member, whichever proxy it is meant for.
pub(super) async fn require_local_dedicated_postgres(
    state: &AppState,
    instance_id: &str,
) -> Result<std::sync::Arc<crate::server::metadata::InstanceMetadata>, ApiError> {
    // The request names no source node, so a UUID held by another node and one that does
    // not exist at all look the same here.
    let Some(instance) = state.instances.snapshot(instance_id).await else {
        return Err(ApiError::coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "instance_not_local",
            "Instance is absent from this node. Cross-node replication is unsupported.",
        ));
    };
    require_postgres(instance.protocol)?;
    if instance.deployment_mode == DeploymentMode::Shared {
        return Err(ApiError::coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "shared_member_unsupported",
            "Databases in a shared pool cannot join a replica proxy; only dedicated PostgreSQL instances can.",
        ));
    }
    Ok(instance)
}

/// The container's project label must name the proxy's server. A missing label means the
/// daemon cannot tell whose database this is, which is not the same as a different owner.
pub(super) async fn enrollment_identity(
    state: &AppState,
    instance_id: &str,
    server_id: &str,
) -> Result<super::engine::ContainerIdentity, ApiError> {
    let identity = state
        .replica_engine
        .container_identity(instance_id)
        .await
        .map_err(|error| {
            tracing::warn!(%instance_id, %error, "could not inspect the member's container");
            unverified_owner()
        })?
        .filter(|identity| !identity.image_id.is_empty())
        .ok_or_else(|| {
            super::operations::StepError::unknown(
                "The member's container image could not be recorded.",
            )
            .api
        })?;
    verify_owner(identity.project_id.as_deref(), server_id)?;
    Ok(identity)
}

pub(super) fn verify_owner(label: Option<&str>, server_id: &str) -> Result<(), ApiError> {
    let Some(label) = label else {
        return Err(ApiError::coded(
            StatusCode::CONFLICT,
            "member_owner_unverified",
            "The database's container carries no project label, so its owning server cannot be verified.",
        ));
    };
    match Uuid::parse_str(label) {
        Ok(owner) if owner.hyphenated().to_string() == server_id => Ok(()),
        _ => Err(ApiError::coded(
            StatusCode::FORBIDDEN,
            "member_server_mismatch",
            "The database belongs to a different server than the proxy.",
        )),
    }
}

pub(super) fn unverified_owner() -> ApiError {
    ApiError::coded(
        StatusCode::CONFLICT,
        "member_owner_unverified",
        "The database's owning server could not be verified; check that its container exists.",
    )
}

/// Whether an ordinary PostgreSQL instance already uses this login: the gateway routes by
/// login, so the proxy would shadow it or be shadowed.
pub(super) async fn login_in_use(state: &AppState, username: &str) -> bool {
    !state
        .instances
        .snapshots_matching(|instance| {
            instance.protocol == Protocol::Postgres && instance.database.username == username
        })
        .await
        .is_empty()
}

/// Group rules independent of the container: one group per instance, a primary before any
/// replica, one primary per proxy.
pub(super) async fn check_membership(
    state: &AppState,
    proxy: &ProxyRecord,
    instance_id: &str,
    role: MemberRole,
) -> Result<(), ApiError> {
    let storage = |error| ApiError::runtime_context("replica storage failed")(error);
    if state
        .replicas
        .member(instance_id)
        .await
        .map_err(storage)?
        .is_some()
    {
        return Err(conflict(
            "already_member",
            "This database already belongs to a replica proxy.",
        ));
    }
    // A released member is not free until its handoff is confirmed, whoever released it.
    if state
        .replicas
        .handoff_claim(instance_id)
        .await
        .map_err(storage)?
        .is_some()
    {
        return Err(conflict(
            "handoff_pending",
            "This database was released from a replica proxy and is still being handed back; repeat the request that removed it, then enroll it.",
        ));
    }
    let members = state
        .replicas
        .members(&proxy.proxy_id)
        .await
        .map_err(storage)?;
    let has_primary = members
        .iter()
        .any(|member| member.role == MemberRole::Primary);
    match (role, has_primary) {
        (MemberRole::Primary, true) => Err(conflict(
            "primary_exists",
            "The proxy already has a primary.",
        )),
        (MemberRole::Replica, false) => Err(conflict(
            "primary_required",
            "Add the primary before any replica.",
        )),
        _ => Ok(()),
    }
}

pub(super) fn conflict(code: &'static str, message: &str) -> ApiError {
    ApiError::coded(StatusCode::CONFLICT, code, message)
}
