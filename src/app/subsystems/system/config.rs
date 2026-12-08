use std::{path::Path, sync::Arc};

use axum::extract::State;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::Mutex;

use crate::{
    auth::scopes,
    config::{Config, load::load_config, validate::validate_config},
    io::files::atomic_replace_private,
    routes::http::{
        policy::ApiRequestContext,
        response::{ApiError, ApiJson, ApiResponse, ApiResult},
        router::AppState,
    },
};

const FORBIDDEN_PATCH_PATHS: &[&[&str]] = &[
    &["daemon", "recover_shared_pools"],
    &["token"],
    &["jwt_signing_key"],
    &["token_id"],
    &["uuid"],
    &["paths"],
    &["images"],
    // Node identity and where it connects: a remote patch must not repoint a node at another
    // cluster, add peers, or open forwards.
    &["tether"],
    // Enabling it changes boot ownership of enrolled containers, and public_host is the
    // address handed to clients as the proxy endpoint.
    &["replicas"],
    &["disk", "fuse_quota_binary"],
    &["disk", "fuse_quota_binary_sha256"],
    &["backups", "storage", "s3", "endpoint"],
    &["backups", "storage", "kopia", "executable"],
    &["backups", "storage", "kopia", "config_file"],
];

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ConfigPatchResponse {
    pub applied: bool,
    pub restart_required: bool,
    pub config_path: String,
}

#[derive(Debug, Clone, Default)]
pub struct ConfigPatchCoordinator {
    inner: Arc<Mutex<()>>,
}

impl ConfigPatchCoordinator {
    async fn apply(&self, path: &Path, patch: Value) -> Result<(), ApiError> {
        let _guard = self.inner.lock().await;
        let path = path.to_path_buf();
        tokio::task::spawn_blocking(move || apply_config_patch(&path, patch))
            .await
            .map_err(ApiError::runtime_context("failed to join config writer"))?
    }
}

#[utoipa::path(
    patch,
    path = "/api/system/config",
    tag = "system",
    summary = "Merge a validated config patch into the daemon config file.",
    description = "Writes config.yml and returns restart_required=true. Refuses identity/token, managed-path, container-image, S3-endpoint, executable-helper, Fuse helper, tether, and replicas edits, including replacement or removal of their ancestors. The allocation.prevent_cpu_overallocation, allocation.prevent_memory_overallocation, and allocation.prevent_disk_overallocation booleans may be changed independently; all default to true.",
    extensions(("x-required-scope" = json!(scopes::CONFIG_ADMIN))),
    request_body = std::collections::HashMap<String, Value>,
    responses((status = 200, description = "Config patch applied.", body = ConfigPatchResponse))
)]
pub async fn patch_config(
    State(state): State<AppState>,
    auth: ApiRequestContext,
    ApiJson(patch): ApiJson<Value>,
) -> ApiResult<ConfigPatchResponse> {
    auth.require_scope(scopes::CONFIG_ADMIN)?;
    if !patch.is_object() {
        return Err(ApiError::BadRequest(
            "config patch must be a JSON object".to_string(),
        ));
    }
    reject_forbidden_paths(&patch)?;
    state
        .config_patches
        .apply(&state.config_path, patch)
        .await?;

    tracing::info!(
        event = "audit config_patch_applied",
        config = %state.config_path.display(),
        "config patch written; daemon restart required"
    );

    Ok(ApiResponse::ok(ConfigPatchResponse {
        applied: true,
        restart_required: true,
        config_path: state.config_path.display().to_string(),
    }))
}

fn apply_config_patch(path: &Path, patch: Value) -> Result<(), ApiError> {
    let current =
        load_config(path).map_err(ApiError::runtime_context("failed to load current config"))?;
    let mut document = serde_json::to_value(current)
        .map_err(ApiError::runtime_context("failed to serialize config"))?;
    merge_json(&mut document, patch);
    let config: Config = serde_json::from_value(document)
        .map_err(|error| ApiError::BadRequest(format!("invalid config patch: {error}")))?;
    validate_config(&config).map_err(ApiError::bad_request)?;
    let yaml = yaml_serde::to_string(&config)
        .map_err(ApiError::runtime_context("failed to encode config"))?;
    atomic_replace_private(path, yaml.as_bytes())
        .map_err(ApiError::runtime_context("failed to write config"))
}

fn merge_json(target: &mut Value, patch: Value) {
    match (target, patch) {
        (Value::Object(target), Value::Object(patch)) => {
            for (key, value) in patch {
                if value.is_null() {
                    target.remove(&key);
                } else {
                    merge_json(target.entry(key).or_insert(Value::Null), value);
                }
            }
        }
        (target, patch) => *target = patch,
    }
}

fn reject_forbidden_paths(patch: &Value) -> Result<(), ApiError> {
    for path in FORBIDDEN_PATCH_PATHS {
        if value_touches_path(patch, path) {
            return Err(ApiError::BadRequest(format!(
                "config patch may not modify {}",
                path.join(".")
            )));
        }
    }
    Ok(())
}

fn value_touches_path(value: &Value, path: &[&str]) -> bool {
    let mut current = value;
    for (index, segment) in path.iter().enumerate() {
        let Some(next) = current.get(*segment) else {
            return false;
        };
        if index + 1 < path.len() && !next.is_object() {
            return true;
        }
        current = next;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obsolete_recovery_setting_cannot_be_changed_through_the_api() {
        for patch in [
            serde_json::json!({"daemon": {"recover_shared_pools": ["pool_x"]}}),
            serde_json::json!({"daemon": {"recover_shared_pools": null}}),
            serde_json::json!({"daemon": null}),
        ] {
            assert!(reject_forbidden_paths(&patch).is_err());
        }
        assert!(
            reject_forbidden_paths(&serde_json::json!({"daemon": {"engine": "docker"}})).is_ok()
        );
    }

    #[test]
    fn merge_json_replaces_scalars_and_merges_objects() {
        let mut target = serde_json::json!({
            "api": { "host": "127.0.0.1", "port": 8090 },
            "debug": false
        });
        merge_json(
            &mut target,
            serde_json::json!({
                "api": { "port": 9090 },
                "debug": true
            }),
        );

        assert_eq!(target["api"]["host"], "127.0.0.1");
        assert_eq!(target["api"]["port"], 9090);
        assert_eq!(target["debug"], true);
    }

    #[test]
    fn rejects_every_protected_config_patch_path() {
        let cases = [
            ("API token", serde_json::json!({ "token": "new" })),
            (
                "JWT signing key",
                serde_json::json!({ "jwt_signing_key": "new" }),
            ),
            (
                "FuseQuota helper",
                serde_json::json!({
                    "disk": {
                        "fuse_quota_binary": "/var/lib/dbev/imports/attacker",
                        "fuse_quota_binary_sha256": "a".repeat(64)
                    }
                }),
            ),
            (
                "runtime data path",
                serde_json::json!({ "paths": { "data": "/tmp/attacker" } }),
            ),
            (
                "database image",
                serde_json::json!({ "images": { "postgres": "attacker/image:1" } }),
            ),
            (
                "S3 endpoint",
                serde_json::json!({
                    "backups": { "storage": { "s3": { "endpoint": "https://attacker.example" } } }
                }),
            ),
            (
                "Kopia executable",
                serde_json::json!({
                    "backups": { "storage": { "kopia": { "executable": "/tmp/attacker" } } }
                }),
            ),
            (
                "Kopia repository config",
                serde_json::json!({
                    "backups": { "storage": { "kopia": { "config_file": "/tmp/attacker" } } }
                }),
            ),
            ("disk ancestor removal", serde_json::json!({ "disk": null })),
            (
                "tether peers",
                serde_json::json!({ "tether": { "peers": [{ "node": "x", "address": "10.0.0.9:7100" }] } }),
            ),
            (
                "tether enable",
                serde_json::json!({ "tether": { "enabled": true } }),
            ),
            ("tether removal", serde_json::json!({ "tether": null })),
            ("tether replacement", serde_json::json!({ "tether": "off" })),
            (
                "replicas enable",
                serde_json::json!({ "replicas": { "enabled": true } }),
            ),
            (
                "replicas public host",
                serde_json::json!({ "replicas": { "public_host": "attacker.example" } }),
            ),
            (
                "replicas public port",
                serde_json::json!({ "replicas": { "public_port": 1 } }),
            ),
            ("replicas removal", serde_json::json!({ "replicas": null })),
            (
                "replicas replacement",
                serde_json::json!({ "replicas": "on" }),
            ),
            (
                "Kopia ancestor replacement",
                serde_json::json!({ "backups": { "storage": { "kopia": null } } }),
            ),
        ];
        for (name, patch) in cases {
            assert!(
                reject_forbidden_paths(&patch).is_err(),
                "accepted protected patch path: {name}"
            );
        }
    }

    #[test]
    fn permits_non_executable_backup_storage_patches() -> anyhow::Result<()> {
        let patch = serde_json::json!({
            "backups": {
                "storage": {
                    "driver": "s3",
                    "s3": { "bucket": "node-backups" }
                }
            }
        });
        reject_forbidden_paths(&patch)?;

        Ok(())
    }

    #[test]
    fn sequential_patches_merge_against_the_latest_disk_config() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("config.yml");
        std::fs::write(
            &path,
            r#"
remote: https://panel.example.com
uuid: node-uuid
token_id: token-id
token: test-api-token-0123456789abcdef-01
jwt_signing_key: test-jwt-signing-key-0123456789abcdef-02
api:
  host: 127.0.0.1
  port: 8090
paths:
  data: /var/lib/databases-everywhere
  sockets: /run/databases-everywhere
  logs: /var/log/databases-everywhere
  artifacts: /var/lib/databases-everywhere/artifacts
"#,
        )?;

        apply_config_patch(&path, serde_json::json!({"api": {"port": 9090}}))?;
        apply_config_patch(&path, serde_json::json!({"debug": true}))?;
        apply_config_patch(
            &path,
            serde_json::json!({
                "allocation": {
                    "prevent_cpu_overallocation": false,
                    "prevent_memory_overallocation": false,
                    "prevent_disk_overallocation": false
                }
            }),
        )?;

        let config = load_config(&path)?;
        assert_eq!(config.api.port, 9090);
        assert!(config.debug);
        assert!(!config.allocation.prevent_cpu_overallocation);
        assert!(!config.allocation.prevent_memory_overallocation);
        assert!(!config.allocation.prevent_disk_overallocation);

        Ok(())
    }
}
