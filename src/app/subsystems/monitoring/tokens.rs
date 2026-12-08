use std::{collections::HashSet, fmt};

use axum::extract::State;
use serde::{Deserialize, Serialize};

use super::websocket::BindableGenerations;
use crate::{
    auth::{jwt, scopes},
    routes::http::{
        policy::ApiRequestContext,
        response::{ApiError, ApiJson, ApiResponse, ApiResult},
        router::AppState,
    },
};

const DEFAULT_TTL_SECONDS: i64 = 900;
const MAX_TTL_SECONDS: i64 = 3600;
const MAX_TARGETS: usize = 256;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(
    as = WsTokenRequest,
    description = "Use either instances with instance scopes, or pools plus server_id with pool scopes."
)]
pub struct IssueWsTokenRequest {
    #[serde(default)]
    #[schema(max_items = 256)]
    pub pools: Vec<String>,
    pub server_id: Option<String>,
    pub subject: String,
    #[schema(schema_with = ws_scopes_schema)]
    pub scopes: Vec<String>,
    #[serde(default)]
    #[schema(max_items = 256)]
    pub instances: Vec<String>,
    #[serde(default)]
    pub all_instances: bool,
    #[schema(minimum = 1, maximum = 3600, default = 900)]
    pub ttl_seconds: Option<i64>,
}

fn ws_scopes_schema() -> utoipa::openapi::Array {
    let scopes = [
        scopes::MONITOR_READ,
        scopes::LOGS_READ,
        scopes::IMPORT_EXPORT_READ,
        scopes::POOLS_MONITOR,
        scopes::POOLS_LOGS,
    ];
    utoipa::openapi::Array::new(crate::routes::openapi::literal(scopes.map(Into::into)))
}

#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = WsTokenResponse)]
pub struct IssueWsTokenResponse {
    #[schema(schema_with = crate::routes::openapi::literals::bearer)]
    pub token_type: &'static str,
    pub token: String,
    pub expires_at_unix: i64,
}

impl fmt::Debug for IssueWsTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssueWsTokenResponse")
            .field("expires_at_unix", &self.expires_at_unix)
            .finish_non_exhaustive()
    }
}

#[utoipa::path(
    post,
    path = "/api/ws-token",
    tag = "monitoring",
    summary = "Issue short-lived WebSocket JWT for monitoring/log streams.",
    extensions(("x-required-scope" = json!(scopes::WS_TOKENS_WRITE))),
    request_body = IssueWsTokenRequest,
    responses((status = 200, description = "WebSocket token.", body = IssueWsTokenResponse))
)]
pub async fn issue_ws_token(
    State(state): State<AppState>,
    auth: ApiRequestContext,
    ApiJson(request): ApiJson<IssueWsTokenRequest>,
) -> ApiResult<IssueWsTokenResponse> {
    auth.require_scope(scopes::WS_TOKENS_WRITE)?;
    validate_request(&request)?;
    let ttl_seconds = request.ttl_seconds.unwrap_or(DEFAULT_TTL_SECONDS);
    let targets = if request.pools.is_empty() {
        instance_targets(&state, &request).await?
    } else {
        pool_targets(&state, &request).await?
    };
    let (token, expires_at_unix) = jwt::issue_ws_token(
        state.config.websocket_jwt_secret(),
        request.subject.trim(),
        request.scopes.clone(),
        targets,
        ttl_seconds,
    )
    .map_err(ApiError::runtime)?;

    tracing::info!(
        event = "audit ws_token_issued",
        subject = %request.subject,
        scopes = ?request.scopes,
        instances = ?request.instances,
        all_instances = request.all_instances,
        expires_at_unix,
    );

    Ok(ApiResponse::ok(IssueWsTokenResponse {
        token_type: "Bearer",
        token,
        expires_at_unix,
    }))
}

async fn instance_targets(
    state: &AppState,
    request: &IssueWsTokenRequest,
) -> Result<jwt::WsTargets, ApiError> {
    let generation = if request.all_instances {
        None
    } else {
        Some(instance_generation_digest(state, &request.instances).await?)
    };
    Ok(jwt::WsTargets::Instances {
        instances: request.instances.clone(),
        all_instances: request.all_instances,
        generation,
    })
}

async fn instance_generation_digest(
    state: &AppState,
    instance_ids: &[String],
) -> Result<String, ApiError> {
    let mut generations = Vec::with_capacity(instance_ids.len());
    for instance_id in instance_ids {
        let generation = BindableGenerations::of(state, instance_id)
            .await
            .preferred()
            .ok_or(ApiError::NotFound)?;
        generations.push((instance_id.clone(), generation));
    }
    Ok(jwt::instance_generation_digest(&generations))
}

async fn pool_targets(
    state: &AppState,
    request: &IssueWsTokenRequest,
) -> Result<jwt::WsTargets, ApiError> {
    let server_id = request
        .server_id
        .clone()
        .ok_or_else(|| ApiError::BadRequest("pool tokens require server_id".into()))?;
    let owner = crate::server::placement::PoolOwner {
        panel_id: state.config.token_id.clone(),
        server_id,
    };
    owner.check().map_err(ApiError::BadRequest)?;
    let mut grants = Vec::new();
    for pool_id in &request.pools {
        let pool = crate::subsystems::pools::load(state, pool_id).await?;
        if pool.owner.as_ref() != Some(&owner) {
            return Err(ApiError::Forbidden("pool ownership".into()));
        }
        grants.push(jwt::PoolGrant {
            runtime_id: pool.runtime_id,
            owner: owner.clone(),
            created_at: pool.created_at,
        });
    }
    Ok(jwt::WsTargets::Pools(grants))
}

fn validate_request(request: &IssueWsTokenRequest) -> Result<(), ApiError> {
    if request.subject.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "subject must not be empty".to_string(),
        ));
    }
    if request.scopes.is_empty() {
        return Err(ApiError::BadRequest("scopes must not be empty".to_string()));
    }
    if request.all_instances && !request.instances.is_empty() {
        return Err(ApiError::BadRequest(
            "all_instances=true may not be combined with an instance allow-list".to_string(),
        ));
    }
    if !request.all_instances && request.instances.is_empty() && request.pools.is_empty() {
        return Err(ApiError::BadRequest(
            "provide at least one instance or explicitly set all_instances=true".to_string(),
        ));
    }
    if request.instances.len() > MAX_TARGETS {
        return Err(ApiError::BadRequest(
            "instances may contain at most 256 entries".to_string(),
        ));
    }
    let mut unique_instances = HashSet::with_capacity(request.instances.len());
    for instance_id in &request.instances {
        crate::utils::ids::validate_instance_id(instance_id).map_err(ApiError::bad_request)?;
        if !unique_instances.insert(instance_id) {
            return Err(ApiError::BadRequest(
                "instances must not contain duplicates".to_string(),
            ));
        }
    }
    if !request.pools.is_empty() {
        if request.pools.len() > MAX_TARGETS
            || request.all_instances
            || !request.instances.is_empty()
            || request.server_id.is_none()
        {
            return Err(ApiError::BadRequest("pool tokens require an explicit pool allow-list and server_id, without instance targets".into()));
        }
        let mut seen = HashSet::new();
        for id in &request.pools {
            crate::utils::ids::validate_instance_id(id).map_err(ApiError::bad_request)?;
            if !seen.insert(id) {
                return Err(ApiError::BadRequest("duplicate pool target".into()));
            }
        }
    } else if request.server_id.is_some() {
        return Err(ApiError::BadRequest(
            "server_id applies only to pool tokens".into(),
        ));
    }
    for scope in &request.scopes {
        let allowed = if request.pools.is_empty() {
            known_scope(scope)
        } else {
            matches!(scope.as_str(), scopes::POOLS_LOGS | scopes::POOLS_MONITOR)
        };
        if !allowed {
            return Err(ApiError::BadRequest(format!("unsupported scope {scope}")));
        }
    }
    let ttl_seconds = request.ttl_seconds.unwrap_or(DEFAULT_TTL_SECONDS);
    if !(1..=MAX_TTL_SECONDS).contains(&ttl_seconds) {
        return Err(ApiError::BadRequest(format!(
            "ttl_seconds must be between 1 and {MAX_TTL_SECONDS}"
        )));
    }
    Ok(())
}

fn known_scope(scope: &str) -> bool {
    matches!(
        scope,
        scopes::MONITOR_READ | scopes::LOGS_READ | scopes::IMPORT_EXPORT_READ
    )
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

    use super::*;

    fn request(instances: Vec<&str>, all_instances: bool) -> IssueWsTokenRequest {
        IssueWsTokenRequest {
            pools: Vec::new(),
            server_id: None,
            subject: "panel-user".to_string(),
            scopes: vec![scopes::MONITOR_READ.to_string()],
            instances: instances.into_iter().map(str::to_string).collect(),
            all_instances,
            ttl_seconds: Some(60),
        }
    }

    #[test]
    fn instance_scope_must_be_explicit_unambiguous_and_unique() -> anyhow::Result<()> {
        assert!(matches!(
            validate_request(&request(Vec::new(), false)),
            Err(ApiError::BadRequest(_))
        ));
        validate_request(&request(Vec::new(), true))?;
        assert!(validate_request(&request(vec!["inst_one"], true)).is_err());
        assert!(matches!(
            validate_request(&request(vec!["inst_one", "inst_one"], false)),
            Err(ApiError::BadRequest(_))
        ));

        Ok(())
    }

    #[test]
    fn issued_token_is_visible_only_in_the_wire_response() -> anyhow::Result<()> {
        let response = IssueWsTokenResponse {
            token_type: "Bearer",
            token: "test-only-ws-credential".into(),
            expires_at_unix: 100,
        };
        assert_eq!(serde_json::to_value(&response)?["token"], response.token);
        assert!(!format!("{response:?}").contains(&response.token));
        Ok(())
    }

    #[tokio::test]
    async fn tokens_bind_running_creations_and_reject_unknown_instances() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::subsystems::test_support::database(crate::config::Config::default()).await;
        assert!(matches!(
            instance_generation_digest(&state, &["creating_one".to_string()]).await,
            Err(ApiError::NotFound)
        ));
        let _permit = state
            .install_progress
            .try_begin_instance_creation(
                "creating_one",
                crate::databases::protocol::Protocol::Postgres,
                "postgres:18.4",
                true,
            )
            .map_err(|error| anyhow::anyhow!("{error:?}"))?;
        let generation = state
            .install_progress
            .get("creating_one")
            .context("missing creating_one entry")?
            .creation_generation()
            .context("expected a value from creation_generation")?;
        assert_eq!(
            instance_generation_digest(&state, &["creating_one".to_string()]).await?,
            jwt::instance_generation_digest(&[("creating_one".to_string(), generation)])
        );

        Ok(())
    }
}
