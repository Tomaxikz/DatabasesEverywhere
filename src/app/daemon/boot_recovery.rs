use std::path::{Path, PathBuf};

use anyhow::Context;
use futures::StreamExt;
use serde::Deserialize;

use crate::{
    daemon::{
        server::start_gateway_listeners,
        startup::{log_gateway_listeners, start_known_instances},
    },
    databases::protocol::Protocol,
    routes::http::response::ApiError,
    server::{
        manager::InstanceManager,
        metadata::InstanceStatus,
        paths::InstancePaths,
        placement::{
            lifecycle::{start_shared_runtimes, sync_shared_compatibility},
            tenant::recovery::reconcile_shared_tenants,
        },
    },
    state::AppState,
    utils::constants::MANAGED_INSTANCE_LIFECYCLE_CONCURRENCY,
};

pub(super) async fn disable_runtime_restarts(state: &AppState) -> anyhow::Result<()> {
    let runtimes = state.placements.list().await?;
    futures::stream::iter(runtimes)
        .map(|runtime| async move {
            let _operation = state.instance_locks.lock(&runtime.runtime_id).await;
            let Err(error) = state
                .docker
                .disable_restarts(runtime.protocol, &runtime.runtime_id)
                .await
            else {
                return;
            };
            tracing::error!(runtime_id = %runtime.runtime_id, %error,
                "could not disable engine restarts; stopping this container before boot recovery");
            contain_runtime_without_restart_policy(state, &runtime).await;
        })
        .buffer_unordered(MANAGED_INSTANCE_LIFECYCLE_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    Ok(())
}

async fn contain_runtime_without_restart_policy(
    state: &AppState,
    runtime: &crate::server::placement::EngineRuntime,
) {
    if runtime.deployment_mode == crate::server::placement::DeploymentMode::Shared {
        crate::server::placement::containment::contain_locked(
            state,
            runtime,
            "engine restart policy could not be repaired",
            Some(crate::storage::quarantine::QuarantineKind::SecurityAttestation),
        )
        .await;
        return;
    }
    if let Some(mut metadata) = state.instances.get(&runtime.runtime_id).await {
        crate::server::sessions::fence(
            &state.instances,
            &state.gateway_supervisor.tenant_sessions(),
            &metadata.instance_id,
        )
        .await;
        metadata.status = InstanceStatus::Failed;
        metadata.desired_state = crate::server::metadata::DesiredInstanceState::Stopped;
        if let Err(error) = state.manager.upsert_fenced(metadata).await {
            tracing::error!(runtime_id = %runtime.runtime_id, %error,
                "could not persist stopped intent after restart-policy repair failed");
        }
    }
    if let Err(error) = state
        .docker
        .stop(runtime.protocol, &runtime.runtime_id)
        .await
        && !error.is_not_found()
        && !error.is_not_running()
    {
        tracing::error!(runtime_id = %runtime.runtime_id, %error,
            "could not stop container after restart-policy repair failed");
    }
}

async fn cleanup_old_console_logs(state: &AppState) {
    let runtimes = match state.placements.list().await {
        Ok(runtimes) => runtimes,
        Err(error) => {
            tracing::warn!(%error, "could not list runtimes for legacy console-log cleanup");
            return;
        }
    };
    let clickhouse_runtimes = runtimes
        .into_iter()
        .filter(|runtime| runtime.protocol.engine().family().is_columnar());
    for runtime in clickhouse_runtimes {
        let _operation = state.instance_locks.lock(&runtime.runtime_id).await;
        let Ok(Some(current)) = state.placements.get(&runtime.runtime_id).await else {
            continue;
        };
        if current.status != crate::server::placement::EngineRuntimeStatus::Running {
            continue;
        }
        let log_policy_is_current = matches!(
            state
                .docker
                .log_policy_is_current(current.protocol, &current.runtime_id)
                .await,
            Ok(true)
        );
        if !log_policy_is_current {
            continue;
        }
        let Ok(paths) = InstancePaths::new(&state.config.paths, &current.runtime_id) else {
            continue;
        };
        match crate::databases::clickhouse::docker::remove_legacy_logs(&paths.logs).await {
            Ok((0, _)) => {}
            Ok((files, bytes)) => {
                tracing::info!(event = "audit legacy_clickhouse_logs_removed", runtime_id = %current.runtime_id, files, bytes,
                "removed obsolete ClickHouse file logs after console-policy upgrade; database data and backups were not removed")
            }
            Err(error) => {
                tracing::warn!(runtime_id = %current.runtime_id, %error, "legacy ClickHouse log cleanup was incomplete; it will be retried on boot")
            }
        }
    }
}

pub(super) async fn finish_runtime_boot(state: AppState) {
    let Some(_mutation) = state.daemon_shutdown.try_admit_background_mutation() else {
        return;
    };
    if let Err(error) = start_known_instances(
        &state.config,
        &state.manager,
        &state.docker,
        &state.instance_locks,
    )
    .await
    {
        tracing::error!(
            %error,
            "managed instance background startup failed; API remains available and database gateways remain closed"
        );
        state
            .gateway_supervisor
            .fail_and_stop("managed instance startup failed");
        return;
    }
    // Enrolled members are skipped above: their groups resume interrupted operations, start
    // their primaries and open proxy routes before any gateway accepts a connection.
    crate::subsystems::replicas::recover_groups(&state).await;
    if let Err(error) = start_shared_runtimes(&state).await {
        tracing::error!(
            %error,
            "shared pool background startup failed; API remains available and affected tenant routes remain closed"
        );
    }
    let resumed_shared_deletions =
        crate::subsystems::instances::recover_shared_deletions(&state).await;
    if resumed_shared_deletions > 0 {
        tracing::info!(
            resumed_shared_deletions,
            "finished shared tenant deletions after their physical pools became available"
        );
    }
    if !state.import_export_jobs.is_accepting() {
        return;
    }

    let compatibility = crate::server::compatibility::sync_compatibility(&state).await;
    let shared_compatibility = sync_shared_compatibility(&state).await;
    cleanup_old_console_logs(&state).await;
    if compatibility.failed == 0 && shared_compatibility.failed == 0 {
        tracing::info!(
            checked = compatibility.checked,
            attestations_reused = compatibility.attestations_reused,
            probed = compatibility.probed,
            images_upgraded = compatibility.images_upgraded,
            upgrades_deferred = compatibility.deferred,
            unchanged_images = compatibility
                .checked
                .saturating_sub(compatibility.images_upgraded),
            failed = 0,
            shared_pools_checked = shared_compatibility.checked,
            shared_attestations_reused = shared_compatibility.reused,
            shared_pools_probed = shared_compatibility.probed,
            "configured image reconciliation and database compatibility attestation completed successfully"
        );
    } else {
        tracing::warn!(
            checked = compatibility.checked,
            attestations_reused = compatibility.attestations_reused,
            probed = compatibility.probed,
            images_upgraded = compatibility.images_upgraded,
            upgrades_deferred = compatibility.deferred,
            failed = compatibility.failed,
            shared_pools_checked = shared_compatibility.checked,
            shared_attestations_reused = shared_compatibility.reused,
            shared_pools_probed = shared_compatibility.probed,
            shared_pools_failed = shared_compatibility.failed,
            "configured image reconciliation completed with isolated instance failures"
        );
    }
    let shared_tenants = match reconcile_shared_tenants(&state).await {
        Ok(summary) => summary,
        Err(error) => {
            tracing::error!(
                %error,
                "shared tenant state reconciliation failed; database gateways remain closed"
            );
            state
                .gateway_supervisor
                .fail_and_stop("shared tenant state reconciliation failed");
            return;
        }
    };
    tracing::info!(
        checked = shared_tenants.checked,
        opened = shared_tenants.opened,
        fenced = shared_tenants.fenced,
        quarantined = shared_tenants.quarantined,
        pools_contained = shared_tenants.pools_contained,
        "reapplied durable shared tenant credentials, quotas, and access state before gateway publication"
    );
    if !state.import_export_jobs.is_accepting() {
        return;
    }

    let (qdrant_bridges_checked, qdrant_bridge_cleanup_errors) =
        cleanup_stale_qdrant_bridges(&state).await;
    if qdrant_bridge_cleanup_errors > 0 {
        tracing::warn!(
            qdrant_bridges_checked,
            qdrant_bridge_cleanup_errors,
            "stale qdrant remote-import bridge cleanup completed with errors"
        );
    } else {
        tracing::info!(
            qdrant_bridges_checked,
            "stale qdrant remote-import bridge cleanup complete"
        );
    }
    if !state.import_export_jobs.is_accepting() {
        return;
    }

    let postgres_role_hardening = crate::databases::postgres::hardening::harden_on_boot(
        &state.manager,
        &state.docker,
        &state.instance_locks,
    )
    .await;
    for failure in &postgres_role_hardening.failures {
        tracing::debug!(
            instance_id = %failure.instance_id,
            reason = %failure.reason,
            "PostgreSQL boot-hardening failure included in the per-instance summary"
        );
    }
    if postgres_role_hardening.failures.is_empty() {
        tracing::info!(
            checked = postgres_role_hardening.checked,
            hardened = postgres_role_hardening.hardened,
            administrator_credentials_migrated =
                postgres_role_hardening.administrator_credentials_migrated,
            attestations_reused = postgres_role_hardening.attestations_reused,
            deferred = postgres_role_hardening.deferred,
            failed = 0,
            "PostgreSQL role and local authentication hardening completed successfully"
        );
    } else {
        tracing::warn!(
            checked = postgres_role_hardening.checked,
            hardened = postgres_role_hardening.hardened,
            administrator_credentials_migrated =
                postgres_role_hardening.administrator_credentials_migrated,
            attestations_reused = postgres_role_hardening.attestations_reused,
            deferred = postgres_role_hardening.deferred,
            failed = postgres_role_hardening.failures.len(),
            "PostgreSQL authentication hardening completed with isolated instance failures"
        );
    }
    if !state.import_export_jobs.is_accepting() {
        return;
    }

    let mysql_auth_hardening =
        crate::subsystems::instances::create::harden_mysql_accounts(&state).await;
    for failure in &mysql_auth_hardening.failures {
        tracing::debug!(
            instance_id = %failure.instance_id,
            reason = %failure.reason,
            "MySQL boot-hardening failure included in the per-instance summary"
        );
    }
    if mysql_auth_hardening.failures.is_empty() {
        tracing::info!(
            checked = mysql_auth_hardening.checked,
            root_credentials_migrated = mysql_auth_hardening.root_credentials_migrated,
            verifiers_repaired = mysql_auth_hardening.verifiers_repaired,
            attestations_reused = mysql_auth_hardening.attestations_reused,
            failed = 0,
            "MySQL caching_sha2_password migration completed successfully"
        );
    } else {
        tracing::warn!(
            checked = mysql_auth_hardening.checked,
            root_credentials_migrated = mysql_auth_hardening.root_credentials_migrated,
            verifiers_repaired = mysql_auth_hardening.verifiers_repaired,
            attestations_reused = mysql_auth_hardening.attestations_reused,
            failed = mysql_auth_hardening.failures.len(),
            "MySQL authentication migration completed with isolated instance failures"
        );
    }
    if !state.import_export_jobs.is_accepting() {
        return;
    }

    let shared_disk_failures =
        crate::subsystems::monitoring::resources::prime_shared_disk_quotas(&state).await;
    if shared_disk_failures == 0 {
        tracing::info!(
            "shared tenant disk quotas were measured and enforced before gateway publication"
        );
    } else {
        tracing::warn!(
            shared_pools_failed = shared_disk_failures,
            "shared tenant disk quota initialization completed fail-closed; affected tenant routes remain fenced while background sampling retries"
        );
    }
    if !state.import_export_jobs.is_accepting() {
        return;
    }

    let active_migration_fences =
        match crate::subsystems::instances::fence_active_deployment_migration_routes(&state).await {
            Ok(active) => active,
            Err(error) => {
                tracing::error!(
                    %error,
                    "could not enumerate active deployment migrations before gateway publication; database gateways remain closed"
                );
                state
                    .gateway_supervisor
                    .fail_and_stop("deployment migration route fencing failed");
                return;
            }
        };
    if active_migration_fences > 0 {
        tracing::warn!(
            active_migration_fences,
            "reasserted active deployment migration route fences before gateway publication"
        );
    }

    if let Err(error) = start_gateway_listeners(
        &state.config,
        state.instances.clone(),
        state.resource_cache.clone(),
        state.gateway_supervisor.clone(),
    )
    .await
    {
        tracing::error!(
            %error,
            "database gateway startup failed; API remains available"
        );
        return;
    }
    log_gateway_listeners(&state.config);
    crate::subsystems::backups::start_scheduler(state);
}

pub(super) async fn cleanup_stale_qdrant_bridges(state: &AppState) -> (usize, usize) {
    let instance_ids = state
        .instances
        .list()
        .await
        .into_iter()
        .filter(|metadata| metadata.protocol.engine().family().is_vector())
        .map(|metadata| metadata.instance_id)
        .collect::<Vec<_>>();
    let outcomes = futures::stream::iter(instance_ids)
        .map(|instance_id| async move {
            let _operation = state.instance_locks.lock(&instance_id).await;
            let Some(metadata) = state.instances.get(&instance_id).await else {
                return Ok::<_, (String, ApiError)>(false);
            };
            if !metadata.protocol.engine().family().is_vector()
                || metadata.status != InstanceStatus::Running
            {
                return Ok(false);
            }
            crate::subsystems::import_export::remote::cleanup_stale_bridge(state, &instance_id)
                .await
                .map(|()| true)
                .map_err(|error| (instance_id, error))
        })
        .buffer_unordered(MANAGED_INSTANCE_LIFECYCLE_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;

    let mut checked = 0_usize;
    let mut errors = 0_usize;
    for outcome in outcomes {
        match outcome {
            Ok(true) => checked += 1,
            Ok(false) => {}
            Err((instance_id, error)) => {
                errors += 1;
                tracing::warn!(
                    %instance_id,
                    %error,
                    "failed to clean stale qdrant remote-import bridge"
                );
            }
        }
    }
    (checked, errors)
}

pub(super) async fn quarantine_interrupted_jobs(
    manager: &InstanceManager,
    instance_ids: &[String],
) -> anyhow::Result<usize> {
    let store = manager.store();
    let mut quarantined = 0;
    for instance_id in instance_ids {
        let Some(mut metadata) = store.get(instance_id).await else {
            tracing::warn!(
                %instance_id,
                "interrupted running import job references missing instance metadata"
            );
            continue;
        };
        metadata.status = InstanceStatus::Quarantined;
        metadata.desired_state = crate::server::metadata::DesiredInstanceState::Stopped;
        metadata.updated_at = crate::server::jobs::import_export::now_rfc3339();
        manager
            .quarantine(
                metadata.clone(),
                crate::storage::quarantine::QuarantineKind::ImportRestoreIncomplete,
            )
            .await
            .with_context(|| format!("failed to quarantine interrupted instance {instance_id}"))?;
        quarantined += 1;
        tracing::warn!(
            event = "audit interrupted_job_instance_quarantined",
            %instance_id,
            protocol = %metadata.protocol,
            "quarantined instance before container reconciliation and gateway startup"
        );
    }
    Ok(quarantined)
}

pub(super) async fn quarantine_restore_workspaces(
    manager: &InstanceManager,
    volumes_root: &Path,
    max_entries: usize,
) -> anyhow::Result<usize> {
    let mut entries = match tokio::fs::read_dir(volumes_root).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "failed to scan physical restore workspaces below {}",
                    volumes_root.display()
                )
            });
        }
    };
    let mut scanned = 0_usize;
    let mut quarantined = 0_usize;
    let mut seen_instances = std::collections::HashSet::new();
    while let Some(entry) = entries.next_entry().await.with_context(|| {
        format!(
            "failed while scanning physical restore workspaces below {}",
            volumes_root.display()
        )
    })? {
        scanned += 1;
        if scanned > max_entries {
            anyhow::bail!(
                "volumes root {} exceeds the {}-entry physical restore recovery scan safety limit",
                volumes_root.display(),
                max_entries
            );
        }
        let Some(instance_id) = workspace_instance_id(&entry.file_name()) else {
            continue;
        };
        let file_type = entry.file_type().await.with_context(|| {
            format!(
                "failed to inspect physical restore workspace {}",
                entry.path().display()
            )
        })?;
        if file_type.is_symlink() || !file_type.is_dir() {
            tracing::warn!(
                event = "audit unsafe_physical_restore_workspace_ignored",
                path = %entry.path().display(),
                %instance_id,
                "ignored a generated physical restore workspace name that is not a real directory"
            );
            continue;
        }
        if !seen_instances.insert(instance_id.clone()) {
            continue;
        }
        tracing::error!(
            event = "audit retained_physical_restore_workspace",
            path = %entry.path().display(),
            %instance_id,
            "an interrupted physical restore left rollback state beside the instance volume; quarantining its target"
        );
        let Some(mut instance) = manager.store().get(&instance_id).await else {
            tracing::warn!(
                path = %entry.path().display(),
                %instance_id,
                "physical restore workspace references missing instance metadata"
            );
            continue;
        };
        let already_safe = instance.status == InstanceStatus::Quarantined
            && instance.desired_state == crate::server::metadata::DesiredInstanceState::Stopped;
        if already_safe {
            // Preserve older causes, but also record this currently observed
            // rollback blocker even if the target was already quarantined.
            manager
                .quarantine(
                    instance,
                    crate::storage::quarantine::QuarantineKind::ImportRestoreIncomplete,
                )
                .await?;
            continue;
        }
        instance.status = InstanceStatus::Quarantined;
        instance.desired_state = crate::server::metadata::DesiredInstanceState::Stopped;
        instance.updated_at = crate::server::jobs::import_export::now_rfc3339();
        manager
            .quarantine(
                instance,
                crate::storage::quarantine::QuarantineKind::ImportRestoreIncomplete,
            )
            .await
            .with_context(|| {
                format!("failed to persist physical restore recovery quarantine for {instance_id}")
            })?;
        quarantined += 1;
    }
    Ok(quarantined)
}

pub(super) fn workspace_instance_id(name: &std::ffi::OsStr) -> Option<String> {
    const PREFIX: &str = ".dbe-restore-";
    const UUID_LENGTH: usize = 36;

    let name = name.to_str()?;
    let value = name.strip_prefix(PREFIX)?;
    let separator = value.len().checked_sub(UUID_LENGTH + 1)?;
    if value.as_bytes().get(separator) != Some(&b'-') {
        return None;
    }
    let instance_id = &value[..separator];
    let uuid = &value[separator + 1..];
    let parsed = uuid::Uuid::parse_str(uuid).ok()?;
    if parsed.hyphenated().to_string() != uuid {
        return None;
    }
    crate::utils::ids::validate_instance_id(instance_id).ok()?;
    Some(instance_id.to_string())
}

#[derive(Debug, Deserialize)]
pub(super) struct RetainedImportRecoveryIdentity {
    schema_version: u32,
    recovery_kind: String,
    instance_id: String,
    protocol: String,
}

pub(super) async fn quarantine_import_manifests(
    manager: &InstanceManager,
    tmp_root: &Path,
) -> anyhow::Result<usize> {
    const MAX_MANIFESTS: usize = 1024;
    const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
    const MAX_SCANNED_ENTRIES_PER_ROOT: usize = 4096;

    let root = tmp_root.join("import-export");
    let mut manifests = Vec::new();
    collect_logical_manifests(
        &root,
        &mut manifests,
        MAX_MANIFESTS,
        MAX_SCANNED_ENTRIES_PER_ROOT,
    )
    .await?;
    let remote_root = tmp_root.join("remote-import");
    collect_remote_manifests(
        &remote_root,
        &mut manifests,
        MAX_MANIFESTS,
        MAX_SCANNED_ENTRIES_PER_ROOT,
    )
    .await?;

    let mut quarantined = 0_usize;
    let mut seen_instances = std::collections::HashSet::new();
    for path in manifests {
        let (identity, manifest_protocol) =
            read_recovery_identity(&path, MAX_MANIFEST_BYTES).await?;
        tracing::error!(
            event = "audit retained_import_recovery_manifest",
            path = %path.display(),
            instance_id = %identity.instance_id,
            protocol = %manifest_protocol,
            recovery_kind = %identity.recovery_kind,
            "an interrupted import has durable rollback metadata; quarantining its target"
        );
        if !seen_instances.insert(identity.instance_id.clone()) {
            continue;
        }
        let Some(mut instance) = manager.store().get(&identity.instance_id).await else {
            tracing::warn!(
                instance_id = %identity.instance_id,
                path = %path.display(),
                "recovery manifest references missing instance metadata"
            );
            continue;
        };
        if instance.protocol != manifest_protocol {
            anyhow::bail!(
                "recovery manifest {} protocol {} does not match stored instance {} protocol {}",
                path.display(),
                manifest_protocol,
                identity.instance_id,
                instance.protocol
            );
        }
        if instance.status != InstanceStatus::Quarantined {
            instance.status = InstanceStatus::Quarantined;
            instance.desired_state = crate::server::metadata::DesiredInstanceState::Stopped;
            instance.updated_at = crate::server::jobs::import_export::now_rfc3339();
            manager
                .quarantine(
                    instance,
                    crate::storage::quarantine::QuarantineKind::ImportRestoreIncomplete,
                )
                .await
                .with_context(|| {
                    format!(
                        "failed to persist recovery quarantine for {}",
                        identity.instance_id
                    )
                })?;
            quarantined += 1;
        } else {
            manager
                .quarantine(
                    instance,
                    crate::storage::quarantine::QuarantineKind::ImportRestoreIncomplete,
                )
                .await?;
        }
    }
    Ok(quarantined)
}

async fn read_recovery_identity(
    path: &Path,
    max_manifest_bytes: u64,
) -> anyhow::Result<(RetainedImportRecoveryIdentity, Protocol)> {
    let manifest_path = path.to_path_buf();
    let contents = tokio::task::spawn_blocking(move || {
        crate::io::files::read_bounded_private_file(&manifest_path, max_manifest_bytes)
    })
    .await
    .with_context(|| format!("failed to join recovery manifest read {}", path.display()))?
    .with_context(|| format!("failed to read recovery manifest {}", path.display()))?;
    let identity: RetainedImportRecoveryIdentity = serde_json::from_slice(&contents)
        .with_context(|| format!("invalid recovery manifest {}", path.display()))?;
    let supported_kind = matches!(
        identity.recovery_kind.as_str(),
        "logical_remote_import"
            | "redis_remote_import"
            | "valkey_remote_import"
            | "qdrant_remote_import"
    );
    if identity.schema_version != 1 || !supported_kind {
        anyhow::bail!(
            "unsupported recovery manifest schema or kind in {}",
            path.display()
        );
    }
    crate::utils::ids::validate_instance_id(&identity.instance_id)
        .with_context(|| format!("unsafe instance id in {}", path.display()))?;
    let manifest_protocol = identity
        .protocol
        .parse::<Protocol>()
        .with_context(|| format!("invalid protocol in {}", path.display()))?;
    if !recovery_matches_protocol(&identity.recovery_kind, manifest_protocol) {
        anyhow::bail!(
            "recovery kind and protocol do not match in {}",
            path.display()
        );
    }
    Ok((identity, manifest_protocol))
}

pub(super) async fn collect_logical_manifests(
    root: &Path,
    manifests: &mut Vec<PathBuf>,
    max_manifests: usize,
    max_scanned_entries: usize,
) -> anyhow::Result<()> {
    let mut entries = match tokio::fs::read_dir(root).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to scan recovery root {}", root.display()));
        }
    };
    let mut scanned = 0_usize;
    while let Some(entry) = entries
        .next_entry()
        .await
        .with_context(|| format!("failed while scanning recovery root {}", root.display()))?
    {
        scanned += 1;
        if scanned > max_scanned_entries {
            anyhow::bail!(
                "recovery root {} exceeds the {}-entry scan safety limit",
                root.display(),
                max_scanned_entries
            );
        }
        let name = entry.file_name();
        if is_recovery_manifest(&name) {
            push_recovery_manifest(manifests, entry.path(), max_manifests)?;
        }
    }
    Ok(())
}

pub(super) async fn collect_remote_manifests(
    root: &Path,
    manifests: &mut Vec<PathBuf>,
    max_manifests: usize,
    max_scanned_entries: usize,
) -> anyhow::Result<()> {
    let mut entries = match tokio::fs::read_dir(root).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to scan recovery root {}", root.display()));
        }
    };
    let mut scanned = 0_usize;
    while let Some(entry) = entries
        .next_entry()
        .await
        .with_context(|| format!("failed while scanning recovery root {}", root.display()))?
    {
        scanned += 1;
        if scanned > max_scanned_entries {
            anyhow::bail!(
                "recovery root {} exceeds the {}-entry scan safety limit",
                root.display(),
                max_scanned_entries
            );
        }
        if !is_uuid_filename(&entry.file_name()) {
            continue;
        }
        let directory = entry.path();
        let metadata = tokio::fs::symlink_metadata(&directory)
            .await
            .with_context(|| {
                format!(
                    "failed to inspect remote-import recovery entry {}",
                    directory.display()
                )
            })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            continue;
        }
        let manifest = directory.join("recovery-manifest.json");
        match tokio::fs::symlink_metadata(&manifest).await {
            Ok(_) => push_recovery_manifest(manifests, manifest, max_manifests)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to inspect recovery manifest {}", manifest.display())
                });
            }
        }
    }
    Ok(())
}

pub(super) fn push_recovery_manifest(
    manifests: &mut Vec<PathBuf>,
    path: PathBuf,
    max_manifests: usize,
) -> anyhow::Result<()> {
    if manifests.len() >= max_manifests {
        anyhow::bail!(
            "retained import recovery manifest count exceeds the {}-file safety limit",
            max_manifests
        );
    }
    manifests.push(path);
    Ok(())
}

pub(super) fn is_recovery_manifest(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    let Some(uuid) = name
        .strip_prefix(".dbe-import-recovery-")
        .and_then(|name| name.strip_suffix(".json"))
    else {
        return false;
    };
    is_canonical_uuid(uuid)
}

pub(super) fn is_uuid_filename(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(is_canonical_uuid)
}

pub(super) fn is_canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && uuid::Uuid::parse_str(value).is_ok_and(|parsed| parsed.hyphenated().to_string() == value)
}

pub(super) fn recovery_matches_protocol(kind: &str, protocol: Protocol) -> bool {
    kind == protocol.engine().remote_import_recovery_kind()
}
