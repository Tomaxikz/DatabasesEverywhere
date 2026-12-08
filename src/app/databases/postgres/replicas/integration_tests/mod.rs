//! Replica proxies against real PostgreSQL 18.4 containers, driven through the daemon's own
//! HTTP handlers and a real gateway listener. Opt in with
//! `cargo test --lib -- --ignored databases::postgres::replicas::integration_tests`.
//! Needs a local Docker daemon and the `postgres:18.4` image, and a `psql` client on the
//! PATH. Containers are created from the production dedicated spec, provisioned and
//! hardened like a real instance, and removed when the test ends.

use std::{
    path::Path,
    process::{Command, Output, Stdio},
    time::Duration,
};

use axum::http::{Method, StatusCode};
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use super::DockerPrimaryEngine;
use crate::{
    config::{DaemonConfig, PathConfig},
    databases::{self, engine::DedicatedSpecInput, protocol::Protocol},
    gateway::{
        listeners::run_postgres_listener, protocols::qdrant::QdrantRouteKey,
        resolver::RouteResolver, security::GatewayConnectionLimiter,
    },
    runtime::docker::{DockerRuntime, ExecRecovery},
    server::{metadata::InstanceMetadata, paths::InstancePaths, test_support},
    subsystems::{
        monitoring::resources::ResourceCache,
        replicas::{
            engine::EngineHandle,
            tests::{Fixture, LOGIN, PASSWORD, PROXY, SERVER, member_path},
        },
    },
    utils::backend::{BackendEndpoint, backend_socket_path},
};

const IMAGE: &str = "postgres:18.4";
const STARTUP_TIMEOUT: Duration = Duration::from_secs(120);
const ROTATED: &str = "a rotated proxy password for the integration test";

struct Member {
    instance_id: String,
    database: &'static str,
    username: &'static str,
    tenant_password: &'static str,
    container: String,
    metadata: InstanceMetadata,
}

impl Drop for Member {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "--force", &self.container])
            .output();
    }
}

fn path_config(root: &Path) -> PathConfig {
    let path = |name: &str| root.join(name).display().to_string();
    let config = PathConfig {
        data: path("data"),
        run: path("run"),
        metadata: path("metadata"),
        volumes: path("volumes"),
        backups: path("backups"),
        sockets: path("sockets"),
        locks: path("locks"),
        logs: path("logs"),
        artifacts: path("artifacts"),
        exports: path("exports"),
        imports: path("imports"),
        fuse: path("fuse"),
        tmp: path("tmp"),
    };
    for directory in [
        &config.data,
        &config.metadata,
        &config.volumes,
        &config.backups,
        &config.sockets,
        &config.locks,
        &config.logs,
        &config.artifacts,
        &config.exports,
        &config.imports,
        &config.fuse,
        &config.tmp,
    ] {
        std::fs::create_dir_all(directory).expect("create the test root");
    }
    config
}

/// A dedicated PostgreSQL instance built the way the daemon builds one: the production
/// container spec, the tenant role provisioned and local authentication hardened.
async fn start_member(
    docker: &DockerRuntime,
    config: &PathConfig,
    database: &'static str,
    username: &'static str,
    tenant_password: &'static str,
    admin_password: &'static str,
) -> Member {
    let instance_id = uuid::Uuid::new_v4().hyphenated().to_string();
    let paths = InstancePaths::new(config, &instance_id).expect("instance paths");
    paths.create_dirs().await.expect("instance directories");
    let container = docker
        .container_name(Protocol::Postgres, &instance_id)
        .expect("managed container name");
    let mut spec = databases::postgres::docker::instance_spec(DedicatedSpecInput {
        instance_id: &instance_id,
        image: IMAGE,
        database,
        username,
        password: SecretString::from(tenant_password.to_string()),
        maintenance_password: SecretString::from(admin_password.to_string()),
        data_path: paths.data.clone(),
        sockets: paths.sockets.clone(),
        hosted_config: None,
        socket_bridge_binary: paths.socket_bridge_binary.clone(),
    });
    let limits = crate::utils::limits::InstanceLimits {
        cpu_cores: 1.0,
        memory_mib: 384,
        disk_mib: 2048,
        disk_enforced: false,
        disk_enforcement_method: crate::config::DiskLimitMode::SoftScanner
            .method()
            .to_string(),
    };
    spec.cpu_cores = limits.cpu_cores;
    spec.memory_mib = limits.memory_mib;
    spec.disk_mib = limits.disk_mib;
    spec.project_id = Some(SERVER.to_string());
    spec.user = Some(
        crate::subsystems::instances::create::prepare_instance_container_user(
            docker,
            &paths,
            Protocol::Postgres,
        )
        .await
        .expect("bind-mount ownership"),
    );
    docker.create(&spec).await.expect("create the container");
    let member = Member {
        instance_id: instance_id.clone(),
        database,
        username,
        tenant_password,
        container,
        metadata: {
            let mut metadata = test_support::metadata(&instance_id, Protocol::Postgres);
            metadata.limits = limits;
            metadata.runtime_id = instance_id.clone();
            metadata.database.name = database.to_string();
            metadata.database.username = username.to_string();
            metadata.postgres_admin_password = Some(admin_password.to_string());
            metadata.tenant_password = Some(tenant_password.to_string());
            metadata.backend = BackendEndpoint::UnixSocket {
                socket_path: backend_socket_path(&paths.sockets, Protocol::Postgres)
                    .display()
                    .to_string(),
            };
            metadata
        },
    };
    docker
        .start(Protocol::Postgres, &instance_id)
        .await
        .expect("start the container");
    docker
        .wait_until_ready(Protocol::Postgres, &instance_id, STARTUP_TIMEOUT)
        .await
        .expect("PostgreSQL becomes ready");
    databases::postgres::hardening::provision_tenant_role(
        docker,
        &instance_id,
        database,
        username,
        &SecretString::from(tenant_password.to_string()),
        &SecretString::from(admin_password.to_string()),
        ExecRecovery::CallerHandles,
    )
    .await
    .expect("provision and harden the tenant role");
    member
}

fn psql(port: u16, user: &str, password: &str, database: Option<&str>, sql: &str) -> Output {
    let mut command = Command::new("psql");
    command
        .env("PGPASSWORD", password)
        .env("PGCONNECT_TIMEOUT", "10")
        .args([
            "-X",
            "-At",
            "-v",
            "ON_ERROR_STOP=1",
            "-h",
            "127.0.0.1",
            "-p",
        ])
        .arg(port.to_string())
        .args(["-U", user]);
    if let Some(database) = database {
        command.args(["-d", database]);
    }
    command.args(["-c", sql]).output().expect("run psql")
}

fn ok(output: &Output) -> String {
    assert!(
        output.status.success(),
        "psql failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn failed(output: &Output) -> bool {
    !output.status.success()
}

/// A query run inside the member's own container as its maintenance login.
fn admin_sql(member: &Member, admin_password: &str, database: &str, sql: &str) -> String {
    admin_sql_with(member, admin_password, database, sql, &[])
}

/// The same with event triggers off, so the test's own session never runs trigger code the
/// test installed to catch the daemon's.
fn admin_sql_quiet(member: &Member, admin_password: &str, database: &str, sql: &str) -> String {
    admin_sql_with(
        member,
        admin_password,
        database,
        sql,
        &["-e", "PGOPTIONS=-c event_triggers=off"],
    )
}

fn admin_sql_with(
    member: &Member,
    admin_password: &str,
    database: &str,
    sql: &str,
    extra: &[&str],
) -> String {
    let output = Command::new("docker")
        .args(["exec", "-e", &format!("PGPASSWORD={admin_password}")])
        .args(extra)
        .args([
            &member.container,
            "psql",
            "-X",
            "-At",
            "-h",
            "/var/run/postgresql",
            "-U",
            "dbe_admin",
            "-d",
            database,
            "-c",
            sql,
        ])
        .stderr(Stdio::piped())
        .output()
        .expect("docker exec psql");
    ok(&output)
}

async fn gateway(fixture: &Fixture) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the gateway");
    let port = listener.local_addr().expect("gateway address").port();
    let supervisor = &fixture.state.gateway_supervisor;
    supervisor.begin(1);
    supervisor.mark_ready();
    let resolver = RouteResolver::new(
        fixture.store.clone(),
        ResourceCache::default(),
        QdrantRouteKey::new(b"replica-integration"),
        supervisor.tenant_sessions(),
    );
    tokio::spawn(run_postgres_listener(
        listener,
        "127.0.0.1:0",
        resolver,
        None,
        GatewayConnectionLimiter::new(10_000),
        supervisor.subscribe_shutdown(),
        supervisor.connection_tracker(),
    ));
    port
}

async fn call(
    fixture: &Fixture,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    fixture.call(method, uri, body).await
}

mod hostile;
mod interrupted;
mod lifecycle;
mod physical;
mod recreation;
