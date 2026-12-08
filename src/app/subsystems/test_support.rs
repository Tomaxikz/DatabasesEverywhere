use std::{path::PathBuf, sync::Arc};

use sqlx::SqlitePool;

use crate::{
    auth::api_token::ApiToken,
    config::Config,
    routes::http::router::{AppState, AppStateData, DaemonShutdown},
    runtime::docker::DockerRuntime,
    server::jobs::import_export::ImportExportJobs,
    server::{manager::InstanceManager, state::InstanceStore},
};

pub(crate) fn state(
    config: Config,
    config_path: PathBuf,
    api_token: ApiToken,
    instances: InstanceStore,
    manager: InstanceManager,
    pool: SqlitePool,
) -> AppState {
    state_with_engine(
        config,
        config_path,
        api_token,
        instances,
        manager,
        pool,
        None,
    )
}

/// `engine` replaces the replica proxies' database side; `None` uses the production one
/// against the offline test runtime, which cannot reach any container.
pub(crate) fn state_with_engine(
    config: Config,
    config_path: PathBuf,
    api_token: ApiToken,
    instances: InstanceStore,
    manager: InstanceManager,
    pool: SqlitePool,
    engine: Option<crate::subsystems::replicas::engine::EngineHandle>,
) -> AppState {
    state_with_runtime(
        config,
        config_path,
        api_token,
        instances,
        manager,
        pool,
        (
            DockerRuntime::offline_for_tests(&Default::default(), false),
            engine,
        ),
    )
}

/// A real Docker test provides both its runtime and the replica engine that uses it.
pub(crate) fn state_with_runtime(
    config: Config,
    config_path: PathBuf,
    api_token: ApiToken,
    instances: InstanceStore,
    manager: InstanceManager,
    pool: SqlitePool,
    runtime: (
        DockerRuntime,
        Option<crate::subsystems::replicas::engine::EngineHandle>,
    ),
) -> AppState {
    let (docker, engine) = runtime;
    let docker = docker.with_startup_history(pool.clone());
    let replica_engine = engine.unwrap_or_else(|| {
        crate::subsystems::replicas::engine::EngineHandle::new(
            crate::databases::postgres::replicas::DockerPrimaryEngine::new(docker.clone()),
        )
    });
    let config = Arc::new(crate::config::RuntimeConfig::new(config).expect("state should succeed"));
    let ownership = instances.ownership();
    AppState::new(AppStateData {
        config: Arc::clone(&config),
        config_path,
        config_patches: crate::subsystems::system::config::ConfigPatchCoordinator::default(),
        api_token,
        instances,
        manager,
        placements: crate::server::placement::PlacementRepository::new(pool.clone()),
        instance_locks: crate::server::locks::InstanceLocks::default(),
        docker,
        import_export_jobs: ImportExportJobs::default(),
        backup_jobs: crate::storage::backup_jobs::BackupJobRepository::new(pool.clone()),
        replicas: crate::storage::repositories::ReplicaRepository::unloaded(
            pool.clone(),
            crate::storage::secrets::SecretStore::ephemeral().expect("ephemeral key"),
            ownership,
        ),
        replica_engine,
        import_uploads: crate::subsystems::import_export::ImportUploadService::with_limits(
            crate::storage::import_uploads::ImportUploadRepository::new(pool),
            config.artifacts.import_upload_max_concurrent,
            2,
            config.daemon.limits.upload_inspections,
        ),
        api_rate_limiter: crate::routes::http::limits::ApiRateLimiter::with_limits(
            config.security.api_rate_limit_per_minute,
            &config.daemon.limits,
        ),
        install_progress:
            crate::subsystems::instances::progress::InstallProgressStore::with_creation_limit(
                config.daemon.limits.instance_creations,
            ),
        artifact_downloads: crate::subsystems::artifacts::ArtifactDownloadTickets::default(),
        resource_cache: crate::subsystems::monitoring::resources::ResourceCache::default(),
        soft_disk_limiter: crate::server::disk::soft::SoftDiskLimiter::new(
            config.disk.soft_scanner.clone(),
        ),
        monitoring_cache:
            crate::subsystems::monitoring::websocket::MonitoringSnapshotCache::default(),
        instance_runtime_cache: crate::subsystems::instances::InstanceRuntimeInfoCache::default(),
        daemon_shutdown: DaemonShutdown::default(),
    })
}

pub(crate) async fn database(config: Config) -> (AppState, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir should succeed");
    let pool = crate::storage::sqlite::connect(dir.path())
        .await
        .expect("path should succeed");
    let store = InstanceStore::default();
    let manager = InstanceManager::new(
        store.clone(),
        crate::storage::repositories::InstanceRepository::new(pool.clone()),
    );
    let state = state(
        config,
        dir.path().join("config.yml"),
        ApiToken::new("secret"),
        store,
        manager,
        pool,
    );
    (state, dir)
}
