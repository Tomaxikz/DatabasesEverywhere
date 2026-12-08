//! Lifecycle ownership. A database enrolled in a replica group is owned by that group: any
//! operation that would change it on its own is refused until it is detached. Every guard
//! answers from the in-memory ownership index loaded at startup, with no I/O, so nodes
//! without proxies behave exactly as before and cannot be failed by replica storage.

use axum::http::StatusCode;

use crate::{
    databases::protocol::Protocol,
    routes::http::{response::ApiError, router::AppState},
    server::ownership::OwnershipUnavailable,
    server::{jobs::import_export::JobAdmissionError, metadata::InstanceStatus},
    storage::repositories::AuditEvent,
};

pub(crate) const DETACH_REQUIRED: &str = "detach_required";

/// A proxy login is `px_` plus this many lowercase hex characters.
const LOGIN_PREFIX: &str = "px_";
const LOGIN_HEX_LEN: usize = 20;

pub(crate) fn unavailable(error: OwnershipUnavailable) -> ApiError {
    ApiError::ServiceUnavailable(error.to_string())
}

/// Writes an audit row; a failure is logged and never changes the request's outcome, so a
/// full disk cannot turn a refusal into a different answer.
pub(crate) async fn audit(state: &AppState, event: &AuditEvent<'_>) {
    if let Err(error) = state.replicas.record_audit(event).await {
        tracing::warn!(%error, event = event.event, proxy_id = event.proxy_id,
            "could not record a replica audit event");
    }
}

/// A refusal that has been decided but not yet recorded, so a caller holding a node-wide
/// lock can release it before the audit write.
pub(crate) struct MemberRefusal {
    proxy_id: String,
    instance_id: String,
    action: String,
}

impl MemberRefusal {
    /// Records the refusal and returns its 409 `detach_required`.
    pub(crate) async fn into_error(self, state: &AppState, actor: &str) -> ApiError {
        audit(
            state,
            &AuditEvent {
                op_id: None,
                proxy_id: &self.proxy_id,
                instance_id: Some(&self.instance_id),
                actor,
                event: "refused",
                detail_code: Some(DETACH_REQUIRED),
                refusal: true,
            },
        )
        .await;
        ApiError::coded(
            StatusCode::CONFLICT,
            DETACH_REQUIRED,
            format!(
                "This database belongs to replica proxy {}; detach it from the proxy before {}.",
                self.proxy_id, self.action
            ),
        )
    }
}

/// Decides, from memory only, whether `instance_id` is enrolled. No I/O.
pub(crate) fn member_refusal(
    state: &AppState,
    instance_id: &str,
    action: &str,
) -> Result<Option<MemberRefusal>, ApiError> {
    let ownership = state.replicas.ownership();
    // A released instance whose handoff is not confirmed is still the group's to finish.
    Ok(ownership
        .owner_of(instance_id)
        .map_err(unavailable)?
        .or_else(|| ownership.claim_of(instance_id))
        .map(|proxy_id| MemberRefusal {
            proxy_id,
            instance_id: instance_id.to_string(),
            action: action.to_string(),
        }))
}

/// Refuses `action` on an enrolled instance with 409 `detach_required`. `actor` is the
/// authenticated token's name, or `daemon` for work the daemon starts itself.
pub(crate) async fn ensure_not_member(
    state: &AppState,
    instance_id: &str,
    actor: &str,
    action: &str,
) -> Result<(), ApiError> {
    match member_refusal(state, instance_id, action)? {
        Some(refusal) => Err(refusal.into_error(state, actor).await),
        None => Ok(()),
    }
}

/// Refuses an ordinary PostgreSQL instance whose login a proxy owns or will own. The
/// generated proxy namespace is reserved only while replicas are enabled, so a node
/// without the feature keeps accepting every login it accepted before.
pub(crate) async fn ensure_login_available(
    state: &AppState,
    protocol: Protocol,
    username: &str,
) -> Result<(), ApiError> {
    if protocol != Protocol::Postgres {
        return Ok(());
    }
    let owner = state
        .replicas
        .ownership()
        .login_owner(username)
        .map_err(unavailable)?;
    let reserved = owner.is_some()
        || (state.config.replicas.enabled
            && username.strip_prefix(LOGIN_PREFIX).is_some_and(|hex| {
                hex.len() == LOGIN_HEX_LEN
                    && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            }));
    if reserved {
        return Err(ApiError::coded(
            StatusCode::CONFLICT,
            "login_reserved",
            "This login is reserved for replica proxies; choose another username.",
        ));
    }
    Ok(())
}

/// What must hold before an instance may be reserved by a group: nothing else may own it.
/// The returned permit keeps new data operations out until the caller has reserved it.
pub(crate) async fn ensure_enrollable(
    state: &AppState,
    instance_id: &str,
    status: InstanceStatus,
) -> Result<crate::server::jobs::import_export::ImportExportJobPermit, ApiError> {
    let busy = |what: &str| {
        ApiError::coded(
            StatusCode::CONFLICT,
            "operation_in_progress",
            format!("This database cannot join a proxy while {what}."),
        )
    };
    if !matches!(status, InstanceStatus::Running | InstanceStatus::Stopped) {
        return Err(busy(
            "it is being created, deleted, repaired or quarantined",
        ));
    }
    let permit = state
        .import_export_jobs
        .try_admit_exclusive(instance_id)
        .map_err(|error| match error {
            JobAdmissionError::InstanceCapacity => {
                busy("an import, export, backup or restore is running")
            }
            JobAdmissionError::GlobalCapacity => ApiError::ServiceUnavailable(
                "the node is at its data-operation capacity; retry later".into(),
            ),
            JobAdmissionError::ShuttingDown => {
                ApiError::ServiceUnavailable("the daemon is shutting down".into())
            }
        })?;
    crate::subsystems::instances::deployment::ensure_no_active_migration(state, instance_id)
        .await
        .map_err(|_| busy("a deployment migration is active"))?;
    let backups = state
        .backup_jobs
        .needing_recovery(Some(instance_id))
        .await
        .map_err(|error| ApiError::runtime_context("backup journal unavailable")(error))?;
    if !backups.is_empty() {
        return Err(busy("an online backup is unfinished"));
    }
    Ok(permit)
}
