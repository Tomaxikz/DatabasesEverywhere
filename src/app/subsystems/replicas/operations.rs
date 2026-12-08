//! Shared parts of the journaled operations: step order, failure classification and the
//! loading of what a step needs. A step does its effect, verifies it, then records it, and
//! is safe to run again: the journal's step says where to resume, never what is true.

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};

use secrecy::SecretString;

use super::engine::{EngineError, MemberTarget};
use crate::databases::postgres::replicas::identity::ClusterIdentity;
use crate::{
    routes::http::{response::ApiError, router::AppState},
    storage::repositories::{OperationRecord, PENDING_HANDOFF_STEP, ProxyRecord, RepositoryError},
};

pub(super) const ATTACH_STEPS: [&str; 5] = [
    "reserved",
    "identity_verified",
    "role_installed",
    "login_verified",
    "published",
];
/// `released` is the persisted standalone handoff: the member is no longer owned and the
/// operation stays open until its own route is confirmed (see `handoff`).
pub(super) const DETACH_STEPS: [&str; 8] = [
    "reserved",
    "sessions_drained",
    // Only for a primary whose data is a clone of the group's cluster.
    "identity_converted",
    "container_restored",
    "login_removed",
    "credential_restored",
    "credentials_verified",
    PENDING_HANDOFF_STEP,
];
pub(super) const ROTATE_STEPS: [&str; 5] = [
    "reserved",
    "fenced",
    "password_applied",
    "password_verified",
    "committed",
];

/// Whether the operation has already recorded `target` or a later step.
pub(super) fn reached(order: &[&str], current: &str, target: &str) -> bool {
    let position = |step: &str| order.iter().position(|candidate| *candidate == step);
    match (position(current), position(target)) {
        (Some(current), Some(target)) => current >= target,
        _ => false,
    }
}

/// What an operation is about, fixed when it starts and never holding a secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Plan {
    pub(super) v: u32,
    pub(super) login: String,
    pub(super) instance_id: String,
}

impl Plan {
    pub(super) fn new(login: &str, instance_id: &str) -> Self {
        Self {
            v: 1,
            login: login.to_string(),
            instance_id: instance_id.to_string(),
        }
    }

    pub(super) fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// A step failed. Whether the effect applied is not decided here: every step is
/// idempotent, so the caller rolls back or resumes from the journal either way.
#[derive(Debug)]
pub(super) struct StepError {
    pub(super) api: ApiError,
    /// The step must not be rolled back or retried by changing anything: the operation
    /// blocks, fenced, until an operator resolves it. Used when the live database is not
    /// the one the operation was recorded against.
    pub(super) blocking: bool,
}

impl StepError {
    pub(super) fn unknown(message: &str) -> Self {
        Self {
            api: ApiError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                "member_unavailable",
                message,
            ),
            blocking: false,
        }
    }

    pub(super) fn refused(code: &'static str, message: &str) -> Self {
        Self {
            api: ApiError::coded(StatusCode::CONFLICT, code, message),
            blocking: false,
        }
    }

    /// A privileged execution has not been confirmed gone: nothing proceeds or rolls back.
    pub(super) fn unsettled(message: &str) -> Self {
        Self {
            api: ApiError::coded(StatusCode::CONFLICT, "execution_unsettled", message),
            blocking: true,
        }
    }

    /// The member was released but its own route is not confirmed yet.
    pub(super) fn handoff_pending(message: &str) -> Self {
        Self {
            api: ApiError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                "standalone_route_pending",
                message,
            ),
            blocking: false,
        }
    }

    /// The database is not the one this operation was recorded against.
    pub(super) fn mismatch(message: &str) -> Self {
        Self {
            api: ApiError::coded(StatusCode::CONFLICT, "identity_mismatch", message),
            blocking: true,
        }
    }

    pub(super) fn code(&self) -> &'static str {
        match &self.api {
            ApiError::Coded { code, .. } => code,
            _ => "internal_error",
        }
    }
}

impl From<EngineError> for StepError {
    fn from(error: EngineError) -> Self {
        match error {
            EngineError::Rejected { code, message } => Self::refused(code, &message),
            EngineError::Unavailable(message) => Self::unknown(&message),
            EngineError::Mismatch(message) => Self::mismatch(&message),
            EngineError::Unsettled(message) => Self::unsettled(&message),
        }
    }
}

impl From<RepositoryError> for StepError {
    fn from(error: RepositoryError) -> Self {
        let api = match error {
            RepositoryError::ReplicaSecretUnreadable { .. } => ApiError::coded(
                StatusCode::CONFLICT,
                "proxy_secret_unrecoverable",
                "The stored proxy password cannot be read; the proxy's password needs recovery.",
            ),
            RepositoryError::ReplicaOperationStale { .. } => ApiError::coded(
                StatusCode::CONFLICT,
                "operation_in_progress",
                "Another request is already changing this proxy.",
            ),
            error => ApiError::runtime_context("replica storage failed")(error),
        };
        Self {
            api,
            blocking: false,
        }
    }
}

/// The instance a journaled operation is about.
pub(super) fn instance_of(op: &OperationRecord) -> &str {
    op.instance_id.as_deref().unwrap_or_default()
}

/// Everything a step needs, loaded fresh from storage and the instance store.
pub(super) struct Loaded {
    pub(super) proxy: ProxyRecord,
    pub(super) member: MemberTarget,
    pub(super) marker: String,
    /// The runtime generation the instance is in now.
    pub(super) generation: String,
    /// The physical identity recorded when the member was reserved.
    pub(super) recorded: ClusterIdentity,
    /// The managed proxy role's OID, once the role has been installed.
    pub(super) role_oid: Option<u32>,
}

/// The engine record kept with the member: the identity of the role the daemon installed.
pub(super) fn engine_record(role_oid: u32) -> String {
    serde_json::json!({"v": 1, "role_oid": role_oid}).to_string()
}

/// Loads what a step needs. The recorded identity is required evidence: one that is missing,
/// unreadable or of an unsupported version blocks the operation, it never means that there is
/// nothing to check.
pub(super) async fn load(
    state: &AppState,
    proxy_id: &str,
    instance_id: &str,
) -> Result<Loaded, StepError> {
    let proxy = state
        .replicas
        .proxy(proxy_id)
        .await?
        .ok_or_else(|| StepError::refused("proxy_missing", "The proxy no longer exists."))?;
    let metadata = state.instances.get(instance_id).await.ok_or_else(|| {
        StepError::refused("member_missing", "The member database no longer exists.")
    })?;
    let mut recorded = state
        .replicas
        .proxy_cluster(proxy_id)
        .await?
        .as_deref()
        .and_then(ClusterIdentity::from_json)
        .ok_or_else(|| {
            StepError::mismatch(
                "The identity recorded for this proxy's database is missing or unreadable; the operation is blocked.",
            )
        })?;
    let effective = super::topology::effective(state, proxy_id, instance_id).await?;
    if effective.engine.phase == super::topology::Phase::Converted {
        recorded = super::topology::converted_identity(
            &recorded,
            &metadata.database.name,
            &metadata.database.username,
        );
    }
    Ok(Loaded {
        generation: metadata.created_at.clone(),
        member: effective.target,
        marker: crate::databases::postgres::replicas::sql::ownership_marker(&proxy.proxy_id),
        proxy,
        recorded,
        role_oid: effective.engine.role_oid,
    })
}

/// The topology lock of one proxy: attach, detach, delete, rotate and the container events of
/// that proxy's members run one at a time, and so does the answer to an identical proxy create.
/// Lock order: creation, then this, then instance locks (see `InstanceLocks`).
pub(super) async fn lock_proxy(
    state: &AppState,
    proxy_id: &str,
) -> tokio::sync::OwnedMutexGuard<()> {
    state
        .instance_locks
        .lock(&format!("replica-proxy:{proxy_id}"))
        .await
}

/// Withdraws every proxy route whose primary is this instance. In memory and infallible, it
/// is the first thing each driver does, on admission and on every resume, before any
/// external work that can fail.
pub(super) async fn withdraw_first(state: &AppState, op: &OperationRecord) {
    state
        .instances
        .withdraw_proxy_routes_for(instance_of(op))
        .await;
}

/// Checks that the live database is the one the member was enrolled with: the instance's
/// runtime generation, and the cluster system identifier and the database and owner OIDs and
/// names recorded at admission. A mismatch blocks without touching anything.
pub(super) async fn verify_identity(
    state: &AppState,
    loaded: &Loaded,
    instance_id: &str,
) -> Result<(), StepError> {
    verify_generation(state, instance_id, &loaded.generation).await?;
    let live = state.replica_engine.inspect(&loaded.member).await?;
    if live.same_target(&loaded.recorded) {
        Ok(())
    } else {
        Err(StepError::mismatch(
            "The database is no longer the cluster this proxy enrolled; the operation is blocked.",
        ))
    }
}

/// The login the proxy installed is still that role and holds exactly what it needs.
pub(super) async fn verify_role(state: &AppState, loaded: &Loaded) -> Result<(), StepError> {
    let Some(oid) = loaded.role_oid else {
        return Err(StepError::refused(
            "proxy_login_failed",
            "The proxy login's identity was never recorded.",
        ));
    };
    state
        .replica_engine
        .verify_login(
            &loaded.member,
            &loaded.recorded,
            &loaded.proxy.username,
            &loaded.marker,
            oid,
        )
        .await?;
    Ok(())
}

/// The managed role's recorded OID, which every change to the role is bound to.
pub(super) fn require_role_oid(loaded: &Loaded) -> Result<u32, StepError> {
    loaded.role_oid.ok_or_else(|| {
        StepError::refused(
            "proxy_login_failed",
            "The proxy login's identity was never recorded.",
        )
    })
}

/// Ends whatever an earlier execution of this operation left running in the database, and
/// confirms it ended, before anything is resumed.
pub(super) async fn settle(state: &AppState, loaded: &Loaded) -> Result<(), StepError> {
    state.replica_engine.settle_orphans(&loaded.member).await?;
    Ok(())
}

/// Ends whatever an earlier execution left running in this database, for a member that is not
/// the operation's own `Loaded`.
pub(super) async fn settle_target(
    state: &AppState,
    member: &MemberTarget,
) -> Result<(), StepError> {
    state.replica_engine.settle_orphans(member).await?;
    Ok(())
}

/// The proxy login accepts `password` on the live database. A login whose password was
/// reverted (the database was restored from an older copy of the same cluster) gets the
/// authoritative password applied again, which is safe because the role has just been verified
/// to be the one the daemon installed.
pub(super) async fn ensure_password_live(
    state: &AppState,
    loaded: &Loaded,
    password: &SecretString,
) -> Result<(), StepError> {
    let engine = &state.replica_engine;
    let login = &loaded.proxy.username;
    if engine.probe_login(&loaded.member, login, password).await? {
        return Ok(());
    }
    engine
        .set_password(
            &loaded.member,
            &loaded.recorded,
            login,
            &loaded.marker,
            require_role_oid(loaded)?,
            password,
        )
        .await?;
    if engine.probe_login(&loaded.member, login, password).await? {
        Ok(())
    } else {
        Err(StepError::refused(
            "proxy_login_failed",
            "The proxy login could not authenticate.",
        ))
    }
}

/// The member's original tenant credential logs in on the live database, restored if it
/// does not: the postcondition every release to standalone use rests on.
pub(super) async fn ensure_original_live(
    state: &AppState,
    loaded: &Loaded,
) -> Result<(), StepError> {
    let engine = &state.replica_engine;
    if !engine.probe_original(&loaded.member).await? {
        engine
            .restore_original(&loaded.member, &loaded.recorded)
            .await?;
    }
    if engine.probe_original(&loaded.member).await? {
        Ok(())
    } else {
        Err(StepError::refused(
            "original_credentials_failed",
            "The database's original login could not authenticate; the member stays fenced.",
        ))
    }
}

/// Moves `op` to the step a transaction just recorded.
pub(super) fn bump(op: &mut OperationRecord, step: &str) {
    op.seq += 1;
    op.step = step.to_string();
}

/// The recorded enrollment generation must equal the generation the instance is in.
pub(super) async fn verify_generation(
    state: &AppState,
    instance_id: &str,
    generation: &str,
) -> Result<(), StepError> {
    let original = state.replicas.member_original(instance_id).await?;
    let recorded = original
        .as_deref()
        .and_then(|json| serde_json::from_str::<serde_json::Value>(json).ok())
        // The record is versioned evidence: another version is not read as this one.
        .filter(|value| value["v"].as_u64() == Some(1))
        .and_then(|value| value["generation"].as_str().map(str::to_string));
    if recorded.as_deref() == Some(generation) {
        Ok(())
    } else {
        Err(StepError::mismatch(
            "The database was replaced since it was enrolled; the operation is blocked.",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_step_is_reached_by_itself_and_by_later_ones_only() {
        assert!(reached(
            &ATTACH_STEPS,
            "role_installed",
            "identity_verified"
        ));
        assert!(reached(&ATTACH_STEPS, "role_installed", "role_installed"));
        assert!(!reached(
            &ATTACH_STEPS,
            "identity_verified",
            "role_installed"
        ));
        assert!(!reached(&ATTACH_STEPS, "reserved", "login_verified"));
        // An unknown step proves nothing, so nothing is skipped.
        assert!(!reached(&ATTACH_STEPS, "mystery", "reserved"));
    }

    #[test]
    fn plans_carry_names_only() {
        let json = Plan::new("px_aaaaaaaaaaaaaaaaaaaa", "inst").to_json();
        assert_eq!(
            json,
            r#"{"v":1,"login":"px_aaaaaaaaaaaaaaaaaaaa","instance_id":"inst"}"#
        );
    }

    #[test]
    fn engine_errors_map_to_conflicts_and_unavailability() {
        let rejected = StepError::from(EngineError::rejected("incompatible_cluster", "no"));
        assert_eq!(rejected.code(), "incompatible_cluster");
        assert_eq!(rejected.api.status(), StatusCode::CONFLICT);
        let unknown = StepError::from(EngineError::unavailable("down"));
        assert_eq!(unknown.code(), "member_unavailable");
        assert_eq!(unknown.api.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
