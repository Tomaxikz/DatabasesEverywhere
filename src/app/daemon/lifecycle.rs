use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::Context;

use crate::{
    auth::api_token::ApiToken,
    config::{Config, load::load_config},
    daemon::{
        boot_recovery::{
            disable_runtime_restarts, quarantine_import_manifests, quarantine_interrupted_jobs,
            quarantine_restore_workspaces,
        },
        import_temp_cleanup::{cleanup_orphaned_staging, cleanup_shared_restore_sandboxes},
        logging::init_logging,
        orphan_reservations::recover_orphan_reservations,
        runtime_paths::{
            DAEMON_LOCK_FILE, lock_daemon, log_disk_mode, prepare_rootless_paths,
            prepare_runtime_dirs, validate_runtime_support,
        },
        server::{serve_api, startup_banner},
        setup::{configure_fuse_host, warn_memory_overcommit},
        startup::{log_boot_config, restore_disk_limits, sync_cpu_burst_limits},
    },
    routes::http::router::build_router,
    runtime::docker::DockerRuntime,
    server::{
        jobs::import_export::ImportExportJobs,
        manager::InstanceManager,
        placement::lifecycle::{
            reconcile_shared_runtimes, recover_pool_deletions, restore_shared_limits,
            sync_shared_cpu_burst,
        },
        reconcile,
        state::InstanceStore,
    },
    state::{AppState, AppStateData},
    storage::{
        import_export_jobs::ImportExportJobRepository, import_uploads::ImportUploadRepository,
        repositories::InstanceRepository, sqlite,
    },
    subsystems::instances::progress::InstallProgressStore,
};

const RETAINED_COMPLETED_JOBS: u32 = 10_000;

pub(crate) async fn run_daemon(config_path: PathBuf) -> anyhow::Result<()> {
    let mut config = load_config(&config_path)?;
    let runtime_directories = prepare_runtime_dirs(&config)
        .await
        .context("failed to create runtime directories")?;
    let _daemon_lock = lock_daemon(&config).await?;
    let _log_guard = init_logging(&config)?;
    warn_memory_overcommit();
    log_disk_mode(&mut config)?;
    let config = Arc::new(crate::config::RuntimeConfig::new(config)?);
    let socket_bridge_helper = crate::runtime::socket_bridge::install_helper(&config.paths)
        .await
        .context("failed to install the container socket bridge helper")?;
    tracing::info!("\n{}", startup_banner(config.tether.enabled));
    for directory in runtime_directories {
        tracing::info!(
            path = %directory.path,
            existed = directory.existed,
            "runtime directory ready"
        );
    }
    tracing::info!(
        phase = "configuration",
        version = env!("CARGO_PKG_VERSION"),
        config = %config_path.display(),
        logs = %config.paths.logs_root(),
        uuid = %config.uuid,
        token_id = %config.token_id,
        remote = %config.remote,
        api_bind = %config.api.bind_addr(),
        api_host = %config.api.host,
        api_port = config.api.port,
        api_ssl = config.api.ssl.enabled,
        "startup phase 1/5: configuration loaded"
    );
    tracing::info!(
        path = %Path::new(&config.paths.locks_root()).join(DAEMON_LOCK_FILE).display(),
        "exclusive daemon lock acquired"
    );
    tracing::info!(
        path = %socket_bridge_helper.display(),
        "private container socket bridge helper ready"
    );
    log_boot_config(&config, &config_path);
    configure_fuse_host(&config).context("failed to prepare fuse quota host configuration")?;
    tracing::info!(
        phase = "host_preflight",
        "startup phase 2/5: validating host capabilities and storage"
    );
    let disk_limiter = validate_runtime_support(&config, true).await?;
    tracing::info!(
        mode = %config.disk.mode.method(),
        enforced = config.disk.mode.enforced(),
        data_path = %config.paths.data,
        "disk limiter preflight ok"
    );
    let backup_storage = crate::server::backup::BackupStorage::from_config(&config)
        .context("failed to configure backup storage")?;
    backup_storage
        .preflight()
        .await
        .context("backup storage preflight failed")?;
    let backups_root = config.paths.backups_root();
    if crate::server::backup::cleanup_staging(Path::new(&backups_root))
        .await
        .context("failed to clean incomplete backup staging")?
    {
        tracing::info!("removed incomplete backup staging from an earlier daemon run");
    }
    let tmp_root = config.paths.tmp_root();
    let removed_materialization_roots =
        crate::server::backup::cleanup_materializations(Path::new(&tmp_root))
            .await
            .context("failed to clean incomplete backup materializations")?;
    if removed_materialization_roots > 0 {
        tracing::info!(
            removed_materialization_roots,
            "removed incomplete backup materializations from an earlier daemon run"
        );
    }
    tracing::info!(
        driver = backup_storage.kind().as_str(),
        "backup storage preflight ok"
    );

    let store = InstanceStore::default();
    let pool = sqlite::connect(std::path::Path::new(&config.paths.metadata_root()))
        .await
        .context("failed to initialize sqlite storage")?;
    let metadata_root = config.paths.metadata_root();
    tracing::info!(path = %metadata_root, "sqlite metadata storage ready");
    let repository = InstanceRepository::encrypted(pool.clone(), Path::new(&metadata_root))
        .context("failed to initialize encrypted metadata secret storage")?;
    // Loaded before any instance is published, from the secret store the metadata
    // repository already opened, and startup stops if it cannot be: an empty index would
    // leave replica members unprotected.
    let replicas = crate::storage::repositories::ReplicaRepository::load(
        pool.clone(),
        repository
            .secret_store()
            .cloned()
            .context("encrypted metadata storage is required for replica groups")?,
        store.ownership(),
    )
    .await
    .context("failed to load replica group ownership")?;
    let placements = crate::server::placement::PlacementRepository::encrypted(
        pool.clone(),
        Path::new(&metadata_root),
    )
    .context("failed to initialize encrypted engine runtime storage")?;
    let migration_recovery = placements
        .migrations()
        .recover_unfinished()
        .await
        .context("failed to classify interrupted deployment migrations")?;
    if migration_recovery.failed_before_mutation > 0
        || migration_recovery.rollback_pending > 0
        || migration_recovery.cleanup_pending > 0
        || migration_recovery.already_pending > 0
    {
        tracing::warn!(
            failed_before_mutation = migration_recovery.failed_before_mutation,
            rollback_pending = migration_recovery.rollback_pending,
            cleanup_pending = migration_recovery.cleanup_pending,
            manual_or_already_pending = migration_recovery.already_pending,
            "classified interrupted deployment migrations before publishing database routes"
        );
    }
    let job_repository = ImportExportJobRepository::new(pool.clone());
    let interrupted_running_import_instances = job_repository
        .running_import_ids()
        .await
        .context("failed to identify interrupted running import jobs")?;
    let failed_jobs = job_repository
        .fail_unfinished(
            "daemon restarted before import/export job completed",
            &crate::server::jobs::import_export::now_rfc3339(),
        )
        .await
        .context("failed to reconcile import/export jobs")?;
    if failed_jobs > 0 {
        tracing::warn!(failed_jobs, "marked unfinished import/export jobs failed");
    }
    let job_repository_for_prune = job_repository.clone();
    let import_export_jobs =
        ImportExportJobs::with_repo_and_config(job_repository, &config.artifacts);
    let scheduler_capacity = import_export_jobs.scheduler_snapshot().capacity;
    tracing::info!(
        mode = ?scheduler_capacity.mode,
        max_active_jobs = scheduler_capacity.max_active_jobs,
        memory_budget_mib = scheduler_capacity.memory_budget_mib,
        io_budget_mib = scheduler_capacity.io_budget_mib,
        cpu_units = scheduler_capacity.cpu_units,
        max_queued_jobs = config.artifacts.import_export_scheduler.max_queued_jobs,
        max_queued_jobs_per_instance = config
            .artifacts
            .import_export_scheduler
            .max_queued_jobs_per_instance,
        "import/export scheduler initialized"
    );
    let import_uploads = crate::subsystems::import_export::ImportUploadService::with_limits(
        ImportUploadRepository::new(pool.clone()),
        config.artifacts.import_upload_max_concurrent,
        scheduler_capacity.max_active_jobs,
        config.daemon.limits.upload_inspections,
    );
    let manager = InstanceManager::new(store.clone(), repository);
    manager
        .load_from_storage()
        .await
        .context("failed to load local instance metadata from sqlite")?;
    let migrated_qdrant_routes =
        migrate_qdrant_fingerprints(&manager, config.websocket_jwt_secret())
            .await
            .context("failed to migrate Qdrant route fingerprints")?;
    if migrated_qdrant_routes > 0 {
        tracing::info!(
            migrated_qdrant_routes,
            "migrated Qdrant routes to keyed fingerprints"
        );
    }
    let quarantined_interrupted_instances =
        quarantine_interrupted_jobs(&manager, &interrupted_running_import_instances).await?;
    if quarantined_interrupted_instances > 0 {
        tracing::warn!(
            quarantined_interrupted_instances,
            "quarantined instances with mutating import jobs interrupted by an unclean shutdown"
        );
    }
    let volumes_root = config.paths.volumes_root();
    let quarantined_physical_restore_instances = quarantine_restore_workspaces(
        &manager,
        Path::new(&volumes_root),
        config.daemon.limits.recovery_volume_entries,
    )
    .await
    .context("failed to quarantine instances with retained physical restore workspaces")?;
    if quarantined_physical_restore_instances > 0 {
        tracing::warn!(
            quarantined_physical_restore_instances,
            "quarantined instances with retained physical restore rollback state"
        );
    }
    let quarantined_recovery_instances =
        quarantine_import_manifests(&manager, Path::new(&config.paths.tmp_root()))
            .await
            .context("failed to quarantine instances with retained import recovery manifests")?;
    if quarantined_recovery_instances > 0 {
        tracing::warn!(
            quarantined_recovery_instances,
            "quarantined instances with retained import recovery manifests"
        );
    }
    let import_temp_cleanup = cleanup_orphaned_staging(Path::new(&config.paths.tmp_root()))
        .await
        .context("failed to clean orphaned logical import staging")?;
    tracing::info!(
        scanned_entries = import_temp_cleanup.scanned_entries,
        removed_files = import_temp_cleanup.removed_files,
        removed_directories = import_temp_cleanup.removed_directories,
        protected_rollbacks = import_temp_cleanup.protected_rollbacks,
        skipped_entries = import_temp_cleanup.skipped_entries,
        "orphaned logical import staging cleanup complete"
    );

    let mut docker = DockerRuntime::new(&config.daemon, false)
        .context("failed to connect to container engine API")?
        .with_node_id(config.uuid.clone())
        .with_startup_history(pool.clone());
    docker
        .refresh_engine_info()
        .await
        .context("failed to negotiate and validate the configured container engine")?;
    let docker_ping = docker
        .ping()
        .await
        .context("failed to ping container engine API")?;
    docker
        .detect_host_paths(&host_path_roots(&config))
        .await
        .context("failed to map dbev's folders to host paths")?;
    prepare_rootless_paths(&config, &docker)
        .context("failed to prepare rootless Podman bind-mount paths")?;
    reconcile::validate_runtime(&manager, &docker)
        .await
        .context("configured container engine is incompatible with stored instances")?;
    match docker.cleanup_version_probes().await {
        Ok(count) if count > 0 => tracing::info!(count, "removed interrupted image version probes"),
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, "image version probe cleanup incomplete"),
    }
    reconcile_remote_import_leftovers(&config, &docker).await?;
    tracing::info!(
        phase = "container_engine",
        engine = %docker.engine_name(),
        socket = %docker.socket_path(),
        rootless_podman = docker.uses_rootless_podman(),
        engine_version = docker.engine_version().unwrap_or("unknown"),
        engine_api_version = docker.engine_api_version().unwrap_or("unknown"),
        cgroup_version = docker.cgroup_version().unwrap_or("unknown"),
        response = %docker_ping,
        "startup phase 3/5: container engine ready"
    );
    tracing::info!(
        engine = %docker.engine_name(),
        "database containers will run with network_mode=none and private Unix sockets"
    );
    let instance_locks = crate::server::locks::InstanceLocks::default();
    let shutdown_jobs = import_export_jobs.clone();
    let install_progress =
        InstallProgressStore::with_creation_limit(config.daemon.limits.instance_creations);
    let shutdown_creations = install_progress.clone();
    let state = AppState::new(AppStateData {
        config: config.clone(),
        config_path: config_path.clone(),
        config_patches: crate::subsystems::system::config::ConfigPatchCoordinator::default(),
        api_token: ApiToken::from_config(&config),
        instances: store.clone(),
        manager: manager.clone(),
        placements: placements.clone(),
        instance_locks: instance_locks.clone(),
        docker: docker.clone(),
        import_export_jobs: import_export_jobs.clone(),
        backup_jobs: crate::storage::backup_jobs::BackupJobRepository::new(pool.clone()),
        replicas,
        replica_engine: crate::subsystems::replicas::engine::EngineHandle::new(
            crate::databases::postgres::replicas::DockerPrimaryEngine::with_host(
                docker.clone(),
                config.paths.clone(),
                std::sync::Arc::new(crate::subsystems::replicas::roots::StoreRoots::new(
                    store.clone(),
                    config.clone(),
                    docker.clone(),
                )),
            ),
        ),
        import_uploads: import_uploads.clone(),
        api_rate_limiter: crate::routes::http::limits::ApiRateLimiter::with_limits(
            config.security.api_rate_limit_per_minute,
            &config.daemon.limits,
        ),
        install_progress,
        artifact_downloads: crate::subsystems::artifacts::ArtifactDownloadTickets::default(),
        resource_cache: crate::subsystems::monitoring::resources::ResourceCache::default()
            .with_activity_repository(crate::storage::activity::ActivityRepository::new(
                pool.clone(),
            )),
        soft_disk_limiter: crate::server::disk::soft::SoftDiskLimiter::new(
            config.disk.soft_scanner.clone(),
        ),
        monitoring_cache:
            crate::subsystems::monitoring::websocket::MonitoringSnapshotCache::default(),
        instance_runtime_cache: crate::subsystems::instances::InstanceRuntimeInfoCache::default(),
        daemon_shutdown: crate::state::DaemonShutdown::default(),
    });
    // Before anything that can start, upgrade, harden or republish an instance.
    let replica_admission = crate::subsystems::replicas::recovery::admit_at_boot(&state)
        .await
        .context("failed to admit replica group members at boot")?;
    if replica_admission.members > 0 {
        tracing::info!(
            members = replica_admission.members,
            "replica group members are fenced and owned by their groups"
        );
    }
    // Retries any stop that failed at admission, without holding boot back.
    crate::subsystems::replicas::recovery::spawn_containment(&state);
    disable_runtime_restarts(&state).await?;
    super::legacy_credentials::recover(&state).await?;
    // Interrupted migration recovery may start its authoritative source or
    // target in order to verify credentials and finish cleanup. Re-establish
    // the recorded data bind and disk boundary before any such activation;
    // gateway listeners remain closed until the later tenant-security pass.
    restore_disk_limits(&config, &manager, &docker, &disk_limiter)
        .await
        .context("failed to reapply instance disk limits before recovery")?;
    restore_shared_limits(&state, &disk_limiter)
        .await
        .context("failed to reapply shared pool limits before recovery")?;
    crate::subsystems::instances::recover_deployment_migrations(&state)
        .await
        .context(
            "failed to recover interrupted deployment migrations before shared pool reconciliation",
        )?;
    let orphan_recovery = recover_orphan_reservations(&state)
        .await
        .context("failed to recover interrupted shared tenant creations")?;
    if orphan_recovery.checked > 0 {
        tracing::info!(
            checked = orphan_recovery.checked,
            cleaned = orphan_recovery.cleaned,
            quarantined = orphan_recovery.quarantined,
            "finished interrupted shared tenant creation recovery"
        );
    }
    let recovered_shared_deletions =
        crate::subsystems::instances::recover_shared_deletions(&state).await;
    if recovered_shared_deletions > 0 {
        tracing::info!(
            recovered_shared_deletions,
            "finished interrupted shared tenant deletion recovery"
        );
    }
    let removed_empty_shared_runtimes = recover_pool_deletions(&state).await;
    if removed_empty_shared_runtimes > 0 {
        tracing::info!(
            removed_empty_shared_runtimes,
            "finished interrupted cleanup for empty shared pools"
        );
    }
    // Orphan/deletion recovery can release reservations. Tighten the shared
    // aggregate again around the surviving tenants after those durable
    // cleanup commits.
    restore_shared_limits(&state, &disk_limiter)
        .await
        .context("failed to reapply shared pool limits")?;
    tracing::info!("dedicated instance and shared pool limits reconciled");
    let reconcile_summary = reconcile::reconcile_all(&manager, &docker)
        .await
        .context("failed to reconcile instance metadata")?;
    let shared_reconcile = reconcile_shared_runtimes(&state)
        .await
        .context("failed to reconcile shared pool metadata")?;
    tracing::info!(
        phase = "instance_reconciliation",
        dedicated_checked = reconcile_summary.checked,
        dedicated_booting = reconcile_summary.booting,
        dedicated_running = reconcile_summary.running,
        dedicated_stopped = reconcile_summary.stopped,
        dedicated_failed = reconcile_summary.failed,
        dedicated_quarantined = reconcile_summary.quarantined,
        shared_pools_checked = shared_reconcile.checked,
        shared_pools_booting = shared_reconcile.booting,
        shared_pools_running = shared_reconcile.running,
        shared_pools_stopped = shared_reconcile.stopped,
        shared_pools_failed = shared_reconcile.failed,
        shared_pools_quarantined = shared_reconcile.quarantined,
        "startup phase 4/5: dedicated instances and physical shared pools reconciled"
    );
    // Interrupted online backups: clean up only resources their journal proves
    // they own in the matching runtime generation. Failures stay pending and
    // block further backups of that instance; they never block startup.
    match crate::subsystems::backups::recover_interrupted_backups(&state).await {
        Ok(summary) if summary != Default::default() => tracing::warn!(
            recovered = summary.recovered,
            published = summary.published,
            cleanup_pending = summary.cleanup_pending,
            "classified interrupted online backup jobs"
        ),
        Ok(_) => {}
        Err(error) => tracing::error!(%error, "online backup job recovery failed"),
    }
    sync_cpu_burst_limits(&manager, &docker).await;
    // Scan failed/quarantined pools before API handlers, container
    // event workers, or database gateway listeners can mutate/publish tenants.
    super::pool_recovery::recover_dead_pools(&state).await?;
    super::fuse_cleanup::cleanup(&state).await;
    sync_shared_cpu_burst(&placements, &docker, &instance_locks)
        .await
        .context("failed to reconcile shared pool CPU burst policy")?;
    let expired_one_use_exports = crate::subsystems::artifacts::sweep_one_use_exports(&state)
        .await
        .context("failed to reconcile one-use export spools")?;
    if expired_one_use_exports > 0 {
        tracing::info!(
            removed = expired_one_use_exports,
            "expired one-use exports removed during startup"
        );
    }
    let upload_recovery = crate::subsystems::import_export::reconcile_import_uploads(&state)
        .await
        .context("failed to reconcile temporary import uploads")?;
    if upload_recovery.examined > 0 || upload_recovery.failures > 0 {
        tracing::info!(
            examined = upload_recovery.examined,
            restored_ready = upload_recovery.restored_ready,
            blocked = upload_recovery.blocked,
            deleted = upload_recovery.deleted,
            failures = upload_recovery.failures,
            "temporary import upload recovery completed"
        );
    }
    let pruned_jobs = job_repository_for_prune
        .prune_completed(RETAINED_COMPLETED_JOBS)
        .await
        .context("failed to prune completed import/export jobs during startup")?;
    if pruned_jobs > 0 {
        tracing::info!(pruned_jobs, "pruned old completed import/export jobs");
    }
    let services = super::services::BackgroundServices::start(&state);
    let server_result = serve_api(
        &config,
        build_router(state.clone()),
        shutdown_jobs,
        shutdown_creations,
        state.api_rate_limiter.clone(),
        state.daemon_shutdown.clone(),
        state.gateway_supervisor.clone(),
    )
    .await;
    services.shutdown(&state, server_result.is_err()).await?;
    server_result
}

fn host_path_roots(config: &Config) -> Vec<PathBuf> {
    let paths = &config.paths;
    [
        paths.metadata_root(),
        paths.volumes_root(),
        paths.backups_root(),
        paths.logs_root(),
        paths.artifacts_root(),
        paths.exports_root(),
        paths.imports_root(),
        paths.fuse_root(),
        paths.tmp_root(),
        paths.sockets_root(),
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

async fn reconcile_remote_import_leftovers(
    config: &Config,
    docker: &DockerRuntime,
) -> anyhow::Result<()> {
    let remote_import_helper_reconciliation = docker.reconcile_import_helpers().await;
    match &remote_import_helper_reconciliation {
        Ok(reconciled_remote_import_helpers) if *reconciled_remote_import_helpers > 0 => {
            tracing::warn!(
                reconciled_remote_import_helpers = *reconciled_remote_import_helpers,
                "removed stale remote import helper containers"
            );
        }
        Ok(_) => {}
        Err(error) => {
            tracing::error!(
                %error,
                "failed to reconcile stale remote import helper containers; credential cleanup will still run before startup aborts"
            );
        }
    }
    let helpers_reconciled = remote_import_helper_reconciliation.is_ok();
    if helpers_reconciled {
        match cleanup_shared_restore_sandboxes(Path::new(&config.paths.tmp_root())).await {
            Ok(summary) => tracing::info!(
                scanned_entries = summary.scanned_entries,
                removed_directories = summary.removed_directories,
                skipped_entries = summary.skipped_entries,
                "stale shared restore sandbox cleanup complete"
            ),
            Err(error) => tracing::warn!(
                %error,
                "stale shared restore sandbox cleanup failed; the next boot will retry it"
            ),
        }
    }
    let remote_import_tmp_root = PathBuf::from(config.paths.tmp_root());
    let stale_credential_cleanup =
        crate::subsystems::import_export::remote::cleanup_stale_import_secrets(
            &remote_import_tmp_root,
            helpers_reconciled,
        )
        .await;
    if stale_credential_cleanup.errors > 0 {
        tracing::warn!(
            scanned_entries = stale_credential_cleanup.scanned_entries,
            job_directories = stale_credential_cleanup.job_directories,
            removed_files = stale_credential_cleanup.removed_files,
            removed_directories = stale_credential_cleanup.removed_directories,
            skipped_entries = stale_credential_cleanup.skipped_entries,
            errors = stale_credential_cleanup.errors,
            limit_reached = stale_credential_cleanup.limit_reached,
            "stale remote import credential cleanup completed with errors"
        );
    } else {
        tracing::info!(
            scanned_entries = stale_credential_cleanup.scanned_entries,
            job_directories = stale_credential_cleanup.job_directories,
            removed_files = stale_credential_cleanup.removed_files,
            removed_directories = stale_credential_cleanup.removed_directories,
            skipped_entries = stale_credential_cleanup.skipped_entries,
            "stale remote import credential cleanup completed"
        );
    }
    remote_import_helper_reconciliation
        .context("failed to reconcile stale remote import helper containers")?;
    Ok(())
}

async fn migrate_qdrant_fingerprints(
    manager: &InstanceManager,
    daemon_secret: &[u8],
) -> anyhow::Result<usize> {
    let mut migrated = 0;
    for mut metadata in manager.store().list().await {
        let Some(api_key) = metadata.tenant_password.as_deref() else {
            continue;
        };
        let Some(fingerprint) = metadata
            .protocol
            .engine()
            .tenant_route_fingerprint(daemon_secret, api_key)
        else {
            continue;
        };
        if metadata.route_key_sha256.as_deref() == Some(fingerprint.as_str()) {
            continue;
        }
        metadata.route_key_sha256 = Some(fingerprint);
        manager.upsert(metadata).await?;
        migrated += 1;
    }
    Ok(migrated)
}
