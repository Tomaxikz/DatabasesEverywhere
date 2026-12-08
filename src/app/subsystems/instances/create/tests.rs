use super::allocation::{enforce_cpu_allocation, enforce_resource_allocation};
use super::conflicts::reject_duplicate_instance;
use super::*;
use crate::server::metadata::InstanceStatus;
use crate::utils::limits::mib_to_bytes;
use crate::{
    config::{Config, ImageAllowlistConfig, ImageConfig},
    server::state::InstanceStore,
    subsystems::test_support::database as test_state,
};

#[tokio::test]
async fn create_request_enforces_configured_and_allowlisted_images() -> anyhow::Result<()> {
    let (state, _directory) = test_state(Config {
        images: ImageConfig {
            postgres: "postgres:18.4".to_string(),
            allowed: ImageAllowlistConfig {
                postgres: vec!["postgres:18.5".to_string()],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    })
    .await;
    for image in ["postgres:18.4", "postgres:18.5"] {
        let mut request = create_request(Protocol::Postgres);
        request.image = Some(image.to_string());
        assert_eq!(resolve_image(&state, &request)?, image);
    }
    let mut request = create_request(Protocol::Postgres);
    request.image = Some("postgres:18.6".to_string());
    assert!(
        resolve_image(&state, &request)
            .expect_err("resolve image should return an error")
            .to_string()
            .contains("is not allowed")
    );

    Ok(())
}

#[test]
fn qdrant_creation_resolves_fuse_fallback_to_soft_scanner() {
    let limiter = crate::server::disk::DiskLimiter::new(crate::config::DiskConfig::default())
        .for_protocol(Protocol::Qdrant);

    assert_eq!(limiter.mode(), crate::config::DiskLimitMode::SoftScanner);
}

#[tokio::test]
async fn create_request_allows_same_database_name_for_a_distinct_route_user() -> anyhow::Result<()>
{
    let (state, _directory) = test_state(Config::default()).await;
    state
        .instances
        .upsert(sample_metadata(
            "inst_existing_pg",
            Protocol::Postgres,
            "shared_db",
            "first_user",
        ))
        .await;
    let mut request = create_request(Protocol::Postgres);
    request.instance_id = "inst_new_pg".to_string();
    request.database = "shared_db".to_string();
    request.username = "second_user".to_string();

    reject_duplicate_instance(&state, &request).await?;

    Ok(())
}

#[tokio::test]
async fn create_request_honors_the_replica_proxy_login_namespace() -> anyhow::Result<()> {
    let mut request = create_request(Protocol::Postgres);
    request.instance_id = "inst_px".to_string();
    request.username = "px_0123456789abcdef0123".to_string();

    // Unchanged while the feature is off.
    let (state, _directory) = test_state(Config::default()).await;
    reject_duplicate_instance(&state, &request).await?;

    let (state, _directory) = test_state(Config {
        replicas: crate::config::ReplicasConfig {
            enabled: true,
            public_host: "db.example.com".to_string(),
            public_port: None,
        },
        ..Default::default()
    })
    .await;
    let error = reject_duplicate_instance(&state, &request)
        .await
        .expect_err("the proxy namespace is reserved");
    assert_eq!(error.status(), axum::http::StatusCode::CONFLICT);
    assert!(error.to_string().contains("reserved for replica proxies"));
    request.protocol = Protocol::Mysql;
    reject_duplicate_instance(&state, &request).await?;
    Ok(())
}

#[tokio::test]
async fn create_request_rejects_existing_cache_route_for_username() {
    for protocol in [Protocol::Redis, Protocol::Valkey] {
        let (state, _directory) = test_state(Config::default()).await;
        state
            .instances
            .upsert(sample_metadata(
                "inst_existing_cache",
                protocol,
                "first_cache",
                "shared_user",
            ))
            .await;
        let mut request = create_request(protocol);
        request.instance_id = "inst_new_cache".to_string();
        request.database = "second_cache".to_string();
        request.username = "shared_user".to_string();

        let error = reject_duplicate_instance(&state, &request)
            .await
            .expect_err("reject duplicate instance should return an error");
        assert!(matches!(error, ApiError::Conflict(_)));
        assert!(
            error.to_string().contains(&format!(
                "{protocol} route already exists for username shared_user"
            )),
            "wrong conflict for {protocol}: {error}"
        );
    }
}

#[tokio::test]
async fn redis_and_valkey_use_separate_route_namespaces() -> anyhow::Result<()> {
    let (state, _directory) = test_state(Config::default()).await;
    state
        .instances
        .upsert(sample_metadata(
            "inst_existing_redis",
            Protocol::Redis,
            "cache",
            "shared_user",
        ))
        .await;
    let mut request = create_request(Protocol::Valkey);
    request.instance_id = "inst_new_valkey".to_string();
    request.database = "cache".to_string();
    request.username = "shared_user".to_string();

    reject_duplicate_instance(&state, &request).await?;

    Ok(())
}

#[tokio::test]
async fn create_never_adopts_or_purges_an_existing_runtime_id() -> anyhow::Result<()> {
    let (state, _directory) = test_state(Config::default()).await;
    let runtime_id = "pool_postgres_reserved";
    let runtime = crate::server::placement::EngineRuntime::legacy_dedicated(
        &sample_metadata(
            runtime_id,
            Protocol::Postgres,
            "existing_db",
            "existing_user",
        ),
        crate::server::placement::EngineRuntimeStatus::Running,
        "postgres:18.4".to_string(),
    );
    state.placements.save(&runtime).await?;

    let mut request = create_request(Protocol::Postgres);
    request.instance_id = runtime_id.to_string();
    request.purge_stale_resources = true;
    request.purge_stale_resources_confirmation =
        Some(crate::routes::http::policy::DestructiveActionConfirmation {
            confirm: true,
            reason: "test runtime namespace protection".to_string(),
        });

    let error = reject_duplicate_instance(&state, &request)
        .await
        .expect_err("reject duplicate instance should return an error");
    assert!(matches!(error, ApiError::Conflict(_)));
    assert!(error.to_string().contains("managed database runtime"));
    assert!(state.placements.get(runtime_id).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn shared_create_waits_for_boot_recovery() {
    let (state, _directory) = test_state(Config {
        token_id: "test-panel".into(),
        ..Default::default()
    })
    .await;
    let mut request = create_request(Protocol::Postgres);
    request.deployment_mode = crate::server::placement::DeploymentMode::Shared;
    request.server_id = Some("server-a".into());
    request.pool_id = Some("existing-pool".into());
    request.limits = Some(crate::subsystems::instances::requests::LimitsRequest {
        cpu_cores: 0.0,
        memory_mib: 0,
        disk_mib: 1024,
    });

    let error = create_instance_from_request(&state, request)
        .await
        .expect_err("create instance from request should return an error");
    assert_eq!(error.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert!(error.to_string().contains("gateway recovery completes"));
}

#[tokio::test]
async fn shared_claim_keeps_pool_locked_through_caller_handoff() -> anyhow::Result<()> {
    use anyhow::Context as _;

    let mut config = Config::default();
    config.allocation.prevent_cpu_overallocation = false;
    config.allocation.prevent_memory_overallocation = false;
    config.allocation.prevent_disk_overallocation = false;
    let (state, _directory) = test_state(config).await;
    let mut request = create_request(Protocol::Postgres);
    request.deployment_mode = crate::server::placement::DeploymentMode::Shared;
    let image = resolve_image(&state, &request)?;
    let limits = crate::utils::limits::InstanceLimits {
        cpu_cores: 0.1,
        memory_mib: 128,
        disk_mib: 256,
        ..Default::default()
    };
    let mut runtime = crate::server::placement::EngineRuntime::legacy_dedicated(
        &sample_metadata(
            "pool_postgres_handoff",
            Protocol::Postgres,
            "pool_db",
            "pool_user",
        ),
        crate::server::placement::EngineRuntimeStatus::Running,
        image.clone(),
    );
    runtime.deployment_mode = crate::server::placement::DeploymentMode::Shared;
    runtime.max_tenants = 64;
    runtime.limits = crate::utils::limits::InstanceLimits::default();
    runtime.owner = Some(crate::server::placement::test_support::owner(
        "handoff-server",
    ));
    request.server_id = Some("handoff-server".into());
    request.pool_id = Some(runtime.runtime_id.clone());
    request.owner = runtime.owner.clone();

    state.placements.save(&runtime).await?;

    let (claimed, operation) =
        super::shared::claim_runtime(&state, &request, &image, &mut limits.clone()).await?;
    assert_eq!(
        state
            .placements
            .get_reservation(&request.instance_id)
            .await?
            .context("get reservation should provide a value")?
            .state,
        crate::server::placement::TenantReservationState::Reserved
    );
    assert!(
        state
            .manager
            .get_persisted(&request.instance_id)
            .await?
            .is_none()
    );

    let waiter = tokio::spawn({
        let locks = state.instance_locks.clone();
        let runtime_id = claimed.runtime_id;
        async move { locks.lock(&runtime_id).await }
    });
    tokio::task::yield_now().await;
    assert!(!waiter.is_finished());
    drop(operation);
    tokio::time::timeout(std::time::Duration::from_secs(1), waiter).await??;

    Ok(())
}

#[tokio::test]
async fn failed_legacy_mysql_is_removed_without_affecting_healthy_mysql_routes() {
    let store = InstanceStore::default();
    let legacy = sample_metadata(
        "inst_legacy_mysql",
        Protocol::Mysql,
        "legacy_db",
        "legacy_user",
    );
    let healthy = sample_metadata(
        "inst_healthy_mysql",
        Protocol::Mysql,
        "healthy_db",
        "healthy_user",
    );
    store.upsert(legacy.clone()).await;
    store.upsert(healthy).await;

    let failed = failed_auth_metadata(&legacy);
    store.upsert(failed.clone()).await;

    assert_eq!(failed.status, InstanceStatus::Failed);
    assert_eq!(
        failed.desired_state,
        crate::server::metadata::DesiredInstanceState::Running
    );
    assert!(matches!(
        store.resolve_mysql("legacy_user", Some("legacy_db")).await,
        crate::server::state::DatabaseRouteResolution::NotFound
    ));
    assert!(matches!(
        store
            .resolve_mysql("healthy_user", Some("healthy_db"))
            .await,
        crate::server::state::DatabaseRouteResolution::Found { .. }
    ));
}

#[test]
fn allocation_guard_rejects_overcommit_but_allows_decreases() -> anyhow::Result<()> {
    for (resource, allocated, requested, pool, free, reserve, diagnostic) in [
        (
            "memory",
            7_000,
            2_000,
            8_000,
            16_000,
            512,
            "projected allocation 9000 MiB",
        ),
        (
            "disk",
            10_000,
            1_500,
            20_000,
            3_000,
            2_048,
            "safety reserve would be breached",
        ),
    ] {
        let error = enforce_resource_allocation(
            resource,
            mib_to_bytes(allocated),
            0,
            mib_to_bytes(requested),
            mib_to_bytes(pool),
            mib_to_bytes(free),
            mib_to_bytes(reserve),
        )
        .expect_err("mib to bytes should return an error");

        assert!(matches!(error, ApiError::ServiceUnavailable(_)));
        assert!(error.to_string().contains(diagnostic));
    }

    enforce_resource_allocation(
        "memory",
        mib_to_bytes(10_000),
        mib_to_bytes(2_000),
        mib_to_bytes(1_000),
        mib_to_bytes(8_000),
        0,
        mib_to_bytes(512),
    )?;

    Ok(())
}

#[test]
fn cpu_allocation_guard_rejects_overcommit_but_allows_decreases() -> anyhow::Result<()> {
    let error = enforce_cpu_allocation(7.5, 0.0, 1.0, 8)
        .expect_err("enforce cpu allocation should return an error");

    assert!(matches!(error, ApiError::ServiceUnavailable(_)));
    assert!(
        error
            .to_string()
            .contains("projected allocation 8.50 cores")
    );
    assert!(error.to_string().contains("detected 8-core capacity"));

    enforce_cpu_allocation(12.0, 4.0, 2.0, 8)?;

    Ok(())
}

fn create_request(protocol: Protocol) -> CreateInstanceRequest {
    CreateInstanceRequest {
        server_id: None,
        pool_id: None,
        owner: None,
        instance_id: "inst_test_pg".to_string(),
        protocol,
        deployment_mode: crate::server::placement::DeploymentMode::Dedicated,
        database: "test_db".to_string(),
        username: "test_user".to_string(),
        password: "test-password".to_string(),
        public_host: "127.0.0.1".to_string(),
        public_port: None,
        project_id: None,
        image: None,
        limits: None,
        purge_stale_resources: false,
        purge_stale_resources_confirmation: None,
    }
}

fn sample_metadata(
    instance_id: &str,
    protocol: Protocol,
    database: &str,
    username: &str,
) -> InstanceMetadata {
    let mut metadata = crate::server::test_support::metadata(instance_id, protocol);
    metadata.public.host = "127.0.0.1".to_string();
    metadata.public.port = 5432;
    metadata.backend = BackendEndpoint::UnixSocket {
        socket_path: format!("/run/dbev/sockets/{instance_id}/.s.PGSQL.5432"),
    };
    metadata.database.name = database.to_string();
    metadata.database.username = username.to_string();
    metadata
}

#[tokio::test]
async fn server_claim_never_substitutes_an_unavailable_full_or_incompatible_pool()
-> anyhow::Result<()> {
    use anyhow::Context as _;

    for protocol in Protocol::ALL
        .into_iter()
        .filter(|protocol| crate::server::placement::DeploymentMode::Shared.supports(*protocol))
    {
        for problem in ["stopped", "full", "image", "owner", "disk"] {
            let (state, _dir) = test_state(Config::default()).await;
            let mut pool = crate::server::placement::test_support::runtime(
                "existing-pool",
                protocol,
                "existing-image",
            );
            pool.owner = Some(crate::server::placement::test_support::owner("server-a"));
            pool.max_tenants = 1;
            pool.limits.disk_mib = 4096;
            if problem == "stopped" {
                pool.status = crate::server::placement::EngineRuntimeStatus::Stopped;
            }
            state.placements.save(&pool).await?;
            let mut limits = crate::utils::limits::InstanceLimits {
                disk_mib: 128,
                ..Default::default()
            };
            if problem == "full" {
                state
                    .placements
                    .reserve(crate::server::placement::ReserveTenant {
                        owner: pool.owner.clone().context("expected a value from clone")?,
                        instance_id: "existing-tenant",
                        runtime_id: &pool.runtime_id,
                        database: "existing_db",
                        username: "existing_user",
                        limits: &limits,
                    })
                    .await?;
            }
            let mut request = create_request(protocol);
            request.server_id = Some("server-a".into());
            request.pool_id = Some("existing-pool".into());
            request.owner = pool.owner.clone();
            request.deployment_mode = crate::server::placement::DeploymentMode::Shared;
            request.image = (problem == "image").then(|| "different-image".into());
            if problem == "owner" {
                request.owner = Some(crate::server::placement::test_support::owner(
                    "another-server",
                ));
            }
            if problem == "disk" {
                limits.disk_mib = pool.limits.disk_mib + 1;
            }
            let image = request.image.as_deref().unwrap_or("existing-image");
            let error = super::shared::claim_runtime(&state, &request, image, &mut limits)
                .await
                .expect_err("claim runtime should return an error");
            assert_eq!(
                error.status(),
                http::StatusCode::CONFLICT,
                "{protocol}/{problem}: {error}"
            );
            assert_eq!(state.placements.list().await?.len(), 1);
            assert!(
                state
                    .placements
                    .get_reservation(&request.instance_id)
                    .await?
                    .is_none()
            );
            if problem == "full" {
                request.limits = Some(crate::subsystems::instances::requests::LimitsRequest {
                    cpu_cores: 0.0,
                    memory_mib: 0,
                    disk_mib: 128,
                });
                let instance_id = request.instance_id.clone();
                let error = super::shared::create(&state, request)
                    .await
                    .expect_err("create should return an error");
                assert_eq!(error.status(), http::StatusCode::CONFLICT);
                let diagnostic = state
                    .install_progress
                    .get(&instance_id)
                    .context("expected a value from get")?
                    .diagnostic
                    .context("get should provide a value")?;
                assert_eq!(diagnostic.code, "conflict");
                assert!(diagnostic.message.contains("shared_pool_full"));
            }
        }
    }

    Ok(())
}
