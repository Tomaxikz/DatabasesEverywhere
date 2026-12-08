//! Replica proxies: one client login in front of a primary PostgreSQL database and its
//! physical standbys. A proxy can be created, deleted and re-passworded, and can get its
//! primary attached and detached; every operation that changes a database is journaled and
//! resumes after a crash. Replicas are physical standbys seeded by base backup and reached
//! only through a daemon-owned relay; promotion is a planned switchover, and removing a
//! replica turns its copy back into the database the panel knows.

use axum::{extract::FromRequestParts, http::StatusCode, http::request::Parts};

use crate::{
    auth::scopes,
    config::Config,
    routes::http::{policy::ApiRequestContext, response::ApiError, router::AppState},
};

mod admission;
mod attach;
mod boot;
mod cut;
mod detach;
mod detach_replica;
pub(crate) mod engine;
mod exec;
pub(crate) mod guards;
pub(crate) mod handlers;
mod handoff;
pub(crate) mod member_handlers;
mod member_start;
pub(crate) mod model;
mod operations;
pub(crate) mod physical;
mod promote;
mod reconcile;
pub(crate) mod recovery;
mod repair;
mod replica_activate;
mod replica_add;
mod replica_remove;
pub(crate) mod roots;
mod rotate;
mod routes;
mod seed;
mod seed_install;
mod serving;
mod status;
pub(crate) mod topology;
pub(crate) mod worker;

pub(crate) use boot::recover_groups;
pub(crate) use handlers::{create_proxy, delete_proxy, set_proxy_password};
pub(crate) use member_handlers::{add_member, delete_member, list_members, set_primary};

/// What `/api/system` reports as `replica_proxies`: the feature is on and has an endpoint to
/// advertise. The panel selects its live backend from this, so a node with the feature off, or
/// without a usable public host and gateway port, reports false.
pub(crate) fn proxies_ready(config: &Config) -> bool {
    config.replicas.enabled && public_endpoint(config).is_ok()
}

/// The endpoint handed to clients: the configured host and the PostgreSQL gateway's port
/// unless `replicas.public_port` overrides it.
pub(crate) fn public_endpoint(config: &Config) -> Result<(String, u16), ApiError> {
    let port = match config.replicas.public_port {
        Some(port) => port,
        None => config
            .postgres
            .bind
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
            .filter(|port| *port != 0)
            .ok_or_else(|| {
                ApiError::Runtime("postgres listener bind has no usable port".to_string())
            })?,
    };
    Ok((config.replicas.public_host.clone(), port))
}

pub(crate) fn disabled() -> ApiError {
    ApiError::coded(
        StatusCode::FORBIDDEN,
        "replicas_disabled",
        "Replica proxies are disabled on this node; set replicas.enabled in its config.",
    )
}

/// Authenticates, checks the scope, then checks the feature gate, in that order, so a
/// caller without access learns nothing about the node's configuration and a disabled
/// node answers the same way whatever the path or body holds.
pub(crate) struct ReplicaAccess<const WRITE: bool>(ApiRequestContext);

impl<const WRITE: bool> ReplicaAccess<WRITE> {
    pub(crate) fn token_name(&self) -> &str {
        self.0.token_name()
    }
}

impl<const WRITE: bool> FromRequestParts<AppState> for ReplicaAccess<WRITE> {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let auth = ApiRequestContext::from_request_parts(parts, state).await?;
        auth.require_scope(if WRITE {
            scopes::INSTANCES_WRITE
        } else {
            scopes::INSTANCES_READ
        })?;
        if !state.config.replicas.enabled {
            return Err(disabled());
        }
        Ok(Self(auth))
    }
}

#[cfg(test)]
mod containment_tests;
#[cfg(test)]
mod crash_group_tests;
#[cfg(test)]
mod crash_tests;
#[cfg(test)]
mod event_tests;
#[cfg(test)]
pub(crate) mod fake_engine;
#[cfg(test)]
pub(crate) mod fake_physical;
#[cfg(test)]
mod fencing_tests;
#[cfg(test)]
mod group_tests;
#[cfg(test)]
mod guard_tests;
#[cfg(test)]
mod handoff_tests;
#[cfg(test)]
mod hardening_tests;
#[cfg(test)]
mod identity_tests;
#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod ownership_tests;
#[cfg(test)]
mod race_tests;
#[cfg(test)]
mod repair_tests;
#[cfg(test)]
mod review_tests;
#[cfg(test)]
mod seed_tests;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod zero_row_tests;
