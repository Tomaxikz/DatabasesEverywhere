use std::{net::SocketAddr, sync::Arc};

use anyhow::Context;
use axum::Router;
use axum_server::{
    Handle,
    accept::{DefaultAcceptor, NoDelayAcceptor},
    tls_rustls::RustlsConfig,
};
use hyper_util::rt::TokioTimer;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::net::TcpListener;

use crate::{
    config::Config,
    daemon::{
        API_CONNECTION_DRAIN_TIMEOUT, API_HEADER_READ_TIMEOUT, API_MUTATION_DRAIN_TIMEOUT,
        API_TLS_HANDSHAKE_TIMEOUT, GATEWAY_CONNECTION_DRAIN_TIMEOUT,
        GATEWAY_CONNECTION_FORCE_CLOSE_TIMEOUT, WEBSOCKET_DRAIN_TIMEOUT,
        admission::ApiConnectionAcceptor, api_socket::ApiSocket,
    },
    gateway::{
        listeners, resolver::RouteResolver, security::GatewayConnectionLimiter,
        supervisor::GatewaySupervisor, tether::Dispatch,
    },
    server::{jobs::import_export::ImportExportJobs, state::InstanceStore},
    subsystems::instances::progress::InstallProgressStore,
};

#[derive(Debug, Clone, Copy)]
pub(super) enum GatewayListenerKind {
    Postgres,
    Redis,
    Valkey,
    Mariadb,
    Mysql,
    Mongodb,
    Clickhouse,
    ClickhouseHttp,
    Qdrant,
}

impl GatewayListenerKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Redis => "redis",
            Self::Valkey => "valkey",
            Self::Mariadb => "mariadb",
            Self::Mysql => "mysql",
            Self::Mongodb => "mongodb",
            Self::Clickhouse => "clickhouse",
            Self::ClickhouseHttp => "clickhouse_http",
            Self::Qdrant => "qdrant",
        }
    }
}

pub(super) struct PreparedGatewayListener {
    kind: GatewayListenerKind,
    bind: String,
    listener: TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
}

impl PreparedGatewayListener {
    async fn bind(
        kind: GatewayListenerKind,
        bind: String,
        tls: Option<tokio_rustls::TlsAcceptor>,
    ) -> anyhow::Result<Self> {
        let listener = TcpListener::bind(&bind)
            .await
            .with_context(|| format!("failed to bind {} listener on {bind}", kind.as_str()))?;
        Ok(Self {
            kind,
            bind,
            listener,
            tls,
        })
    }
}

pub(super) async fn start_gateway_listeners(
    config: &Config,
    store: InstanceStore,
    resources: crate::subsystems::monitoring::resources::ResourceCache,
    supervisor: GatewaySupervisor,
) -> anyhow::Result<()> {
    let connection_limit = config.security.db_connection_limit_per_minute;
    let public = usize::from(config.postgres.enabled)
        + usize::from(config.redis.enabled)
        + usize::from(config.valkey.enabled)
        + usize::from(config.mariadb.enabled)
        + usize::from(config.mysql.enabled)
        + usize::from(config.mongodb.enabled)
        + usize::from(config.clickhouse.enabled) * 2
        + usize::from(config.qdrant.enabled);
    // Tether adds one task per forward and, when some peer may open streams to this node,
    // the task that accepts them. Tunnelled connections use the public listeners' handlers
    // in process, so there are no further sockets.
    let tether = &config.tether;
    let expected = if tether.enabled {
        public + tether.forwards.len() + usize::from(tether.peers.iter().any(|peer| peer.inbound))
    } else {
        public
    };
    if !supervisor.begin(expected) {
        anyhow::bail!("daemon shutdown started before gateway listeners were bound");
    }

    // One per-client-IP limiter for everything client-facing: public listeners, forwards and
    // tunnelled connections (keyed by the client the entry node asserts).
    let limiter = GatewayConnectionLimiter::with_active_limit(
        connection_limit,
        config.daemon.limits.gateway_connections_per_peer,
    );
    let prepared = match prepare_gateway_listeners(config).await {
        Ok(prepared) => prepared,
        Err(error) => {
            supervisor.fail_and_stop("gateway listener bind failed");
            return Err(error);
        }
    };
    let resolver = RouteResolver::new(
        store,
        resources,
        crate::gateway::protocols::qdrant::QdrantRouteKey::new(config.websocket_jwt_secret()),
        supervisor.tenant_sessions(),
    );
    // Each listener's entry is also what tether dispatches tunnelled connections to, so the
    // two share one connection cap per protocol.
    let mut dispatch = Dispatch::new();
    let mut serving = Vec::new();
    for listener in prepared {
        let name = listener.kind.as_str();
        let entry = listeners::protocol_entry(
            name,
            resolver.clone(),
            listener.tls.clone(),
            limiter.clone(),
            supervisor.connection_tracker(),
        )
        .with_context(|| format!("no handler for {name}"))?;
        dispatch.insert(name, entry.clone());
        serving.push((listener, entry));
    }
    let tether = if config.tether.enabled {
        match crate::gateway::tether::bind(config, dispatch, limiter).await {
            Ok(tether) => Some(tether),
            Err(error) => {
                supervisor.fail_and_stop("tether bind failed");
                return Err(error);
            }
        }
    } else {
        None
    };
    if supervisor.is_stopping() {
        anyhow::bail!("daemon shutdown started while gateway listeners were binding");
    }
    let mut listeners = tokio::task::JoinSet::new();
    for (listener, entry) in serving {
        let protocol = listener.kind.as_str().to_string();
        let shutdown = supervisor.subscribe_shutdown();
        listeners.spawn(async move {
            let result =
                listeners::run_listener(listener.listener, &listener.bind, entry, shutdown).await;
            (protocol, result)
        });
    }
    if let Some(tether) = tether {
        tether.spawn(&supervisor, &mut listeners).await;
    }
    supervisor.mark_ready();

    if expected == 0 {
        return Ok(());
    }
    tokio::spawn(async move {
        while let Some(outcome) = listeners.join_next().await {
            if supervisor.is_stopping() {
                continue;
            }
            let failure = match outcome {
                Ok((protocol, Ok(()))) => format!("{protocol} listener stopped unexpectedly"),
                Ok((protocol, Err(error))) => {
                    tracing::error!(%error, protocol, "database listener stopped");
                    format!("{protocol} listener stopped")
                }
                Err(error) => {
                    tracing::error!(%error, "database listener task failed");
                    "database listener task failed".to_string()
                }
            };
            supervisor.fail_and_stop(failure);
            listeners.abort_all();
            while listeners.join_next().await.is_some() {}
            return;
        }
    });
    Ok(())
}

type GatewayProtocolListeners<'a> = (bool, bool, &'a [(GatewayListenerKind, &'a String)]);

pub(super) async fn prepare_gateway_listeners(
    config: &Config,
) -> anyhow::Result<Vec<PreparedGatewayListener>> {
    let mut prepared = Vec::new();
    let protocols: [GatewayProtocolListeners<'_>; 8] = [
        (
            config.postgres.enabled,
            config.postgres.tls,
            &[(GatewayListenerKind::Postgres, &config.postgres.bind)],
        ),
        (
            config.redis.enabled,
            config.redis.tls,
            &[(GatewayListenerKind::Redis, &config.redis.bind)],
        ),
        (
            config.valkey.enabled,
            config.valkey.tls,
            &[(GatewayListenerKind::Valkey, &config.valkey.bind)],
        ),
        (
            config.mariadb.enabled,
            config.mariadb.tls,
            &[(GatewayListenerKind::Mariadb, &config.mariadb.bind)],
        ),
        (
            config.mysql.enabled,
            config.mysql.tls,
            &[(GatewayListenerKind::Mysql, &config.mysql.bind)],
        ),
        (
            config.mongodb.enabled,
            config.mongodb.tls,
            &[(GatewayListenerKind::Mongodb, &config.mongodb.bind)],
        ),
        (
            config.clickhouse.enabled,
            config.clickhouse.tls,
            &[
                (GatewayListenerKind::Clickhouse, &config.clickhouse.bind),
                (
                    GatewayListenerKind::ClickhouseHttp,
                    &config.clickhouse.http_bind,
                ),
            ],
        ),
        (
            config.qdrant.enabled,
            config.qdrant.tls,
            &[(GatewayListenerKind::Qdrant, &config.qdrant.bind)],
        ),
    ];
    for (enabled, tls_enabled, endpoints) in protocols {
        if !enabled {
            continue;
        }
        let tls = listener_tls(tls_enabled, config)?;
        for &(kind, bind) in endpoints {
            prepared.push(PreparedGatewayListener::bind(kind, bind.clone(), tls.clone()).await?);
        }
    }
    Ok(prepared)
}

pub(super) fn listener_tls(
    enabled: bool,
    config: &Config,
) -> anyhow::Result<Option<tokio_rustls::TlsAcceptor>> {
    if !enabled {
        return Ok(None);
    }
    crate::gateway::tls::acceptor(&config.tls.cert, &config.tls.key)
        .map(Some)
        .context("failed to configure database listener tls")
}

pub(super) async fn serve_api(
    config: &Config,
    router: Router,
    import_export_jobs: ImportExportJobs,
    install_progress: InstallProgressStore,
    api_rate_limiter: crate::routes::http::limits::ApiRateLimiter,
    daemon_shutdown: crate::state::DaemonShutdown,
    gateway_supervisor: GatewaySupervisor,
) -> anyhow::Result<()> {
    let socket = ApiSocket::bind(&config.api_socket_path())?;
    let network = if config.api.enabled {
        Some(NetworkApiListener::bind(config).await?)
    } else {
        tracing::warn!(
            socket = %config.api_socket_path(),
            "api.enabled is false: no network API listener is open, so the panel cannot reach this node; manage it with dbev --cli over the API socket"
        );
        None
    };

    let network_handle = Handle::new();
    let socket_handle = Handle::new();
    let (network_shutdown, socket_shutdown) = (network_handle.clone(), socket_handle.clone());
    tokio::spawn(async move {
        shutdown_signal(
            import_export_jobs,
            install_progress,
            api_rate_limiter,
            daemon_shutdown,
            gateway_supervisor,
        )
        .await;
        network_shutdown.graceful_shutdown(Some(API_CONNECTION_DRAIN_TIMEOUT));
        socket_shutdown.graceful_shutdown(Some(API_CONNECTION_DRAIN_TIMEOUT));
    });

    // Both listeners share one connection capacity.
    let admission = ApiConnectionAcceptor::new((), &config.daemon.limits);
    let socket = socket.serve(
        router.clone(),
        admission.sharing(DefaultAcceptor::new()),
        socket_handle,
    );
    match network {
        Some(network) => {
            tokio::try_join!(network.serve(router, &admission, network_handle), socket)?;
            Ok(())
        }
        None => socket.await,
    }
}

/// The network API listener; TLS applies here and never to the socket.
enum NetworkApiListener {
    Plain(std::net::TcpListener),
    Tls(std::net::TcpListener, RustlsConfig),
}

impl NetworkApiListener {
    async fn bind(config: &Config) -> anyhow::Result<Self> {
        let bind = config.api.bind_addr();
        let listener = TcpListener::bind(&bind)
            .await
            .with_context(|| format!("failed to bind API listener on {bind}"))?
            .into_std()
            .context("failed to convert API listener")?;
        if !config.api.ssl.enabled {
            tracing::info!(
                bind = %bind,
                configured_host = %config.api.host,
                port = config.api.port,
                max_active_connections = config.daemon.limits.api_connections,
                max_active_connections_per_peer = config.daemon.limits.api_connections_per_peer,
                header_read_timeout_seconds = API_HEADER_READ_TIMEOUT.as_secs(),
                "api listener started"
            );
            return Ok(Self::Plain(listener));
        }

        let tls = api_rustls_config(config)
            .await
            .context("failed to build API TLS configuration")?;
        tracing::info!(
            cert = %config.api.ssl.cert,
            key = %config.api.ssl.key,
            require_client_cert = config.api.ssl.require_client_cert,
            "api tls configuration loaded"
        );
        tracing::info!(
            bind = %bind,
            configured_host = %config.api.host,
            port = config.api.port,
            max_active_connections = config.daemon.limits.api_connections,
            max_active_connections_per_peer = config.daemon.limits.api_connections_per_peer,
            header_read_timeout_seconds = API_HEADER_READ_TIMEOUT.as_secs(),
            tls_handshake_timeout_seconds = API_TLS_HANDSHAKE_TIMEOUT.as_secs(),
            "api tls listener started"
        );
        Ok(Self::Tls(listener, tls))
    }

    async fn serve(
        self,
        router: Router,
        admission: &ApiConnectionAcceptor<()>,
        handle: Handle<SocketAddr>,
    ) -> anyhow::Result<()> {
        let service = router.into_make_service_with_connect_info::<SocketAddr>();
        match self {
            Self::Plain(listener) => {
                let mut server = axum_server::from_tcp(listener)
                    .context("failed to create API server")?
                    .acceptor(admission.sharing(NoDelayAcceptor::new()));
                configure_api_http(&mut server);
                server
                    .handle(handle)
                    .serve(service)
                    .await
                    .context("api server failed")
            }
            Self::Tls(listener, tls) => {
                let mut server = axum_server::from_tcp_rustls(listener, tls)
                    .context("failed to create API TLS server")?
                    .map(|acceptor| {
                        admission.sharing(
                            acceptor
                                .handshake_timeout(API_TLS_HANDSHAKE_TIMEOUT)
                                .acceptor(NoDelayAcceptor::new()),
                        )
                    });
                configure_api_http(&mut server);
                server
                    .handle(handle)
                    .serve(service)
                    .await
                    .context("api tls server failed")
            }
        }
    }
}

pub(super) fn configure_api_http<A, Acc>(server: &mut axum_server::Server<A, Acc>)
where
    A: axum_server::Address,
{
    server
        .http_builder()
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(API_HEADER_READ_TIMEOUT);
}

pub(super) async fn api_rustls_config(config: &Config) -> anyhow::Result<RustlsConfig> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    if !config.api.ssl.require_client_cert {
        return RustlsConfig::from_pem_file(&config.api.ssl.cert, &config.api.ssl.key)
            .await
            .with_context(|| {
                format!(
                    "failed to load API TLS cert/key from {} and {}",
                    config.api.ssl.cert, config.api.ssl.key
                )
            });
    }

    let cert_pem = tokio::fs::read(&config.api.ssl.cert)
        .await
        .with_context(|| format!("failed to read API TLS cert {}", config.api.ssl.cert))?;
    let key_pem = tokio::fs::read(&config.api.ssl.key)
        .await
        .with_context(|| format!("failed to read API TLS key {}", config.api.ssl.key))?;
    let ca_pem = tokio::fs::read(&config.api.ssl.client_ca)
        .await
        .with_context(|| format!("failed to read API client CA {}", config.api.ssl.client_ca))?;

    tokio::task::spawn_blocking(move || rustls_config_with_client_ca(cert_pem, key_pem, ca_pem))
        .await
        .context("failed to join TLS config builder")?
        .map(RustlsConfig::from_config)
}

pub(super) fn rustls_config_with_client_ca(
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    ca_pem: Vec<u8>,
) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let certs = CertificateDer::pem_reader_iter(cert_pem.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .context("failed to parse API TLS certificate")?;
    let key =
        PrivateKeyDer::from_pem_slice(&key_pem).context("failed to parse API TLS private key")?;

    let mut roots = rustls::RootCertStore::empty();
    let ca_certs = CertificateDer::pem_reader_iter(ca_pem.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .context("failed to parse API client CA certificates")?;
    for cert in ca_certs {
        roots.add(cert).context("failed to add API client CA")?;
    }

    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .context("failed to build API client certificate verifier")?;
    let mut config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .context("failed to build API TLS server config")?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

pub(super) async fn shutdown_signal(
    import_export_jobs: ImportExportJobs,
    install_progress: InstallProgressStore,
    api_rate_limiter: crate::routes::http::limits::ApiRateLimiter,
    daemon_shutdown: crate::state::DaemonShutdown,
    gateway_supervisor: GatewaySupervisor,
) {
    let signal = wait_for_shutdown().await;
    let active_api_requests = api_rate_limiter.active_request_count();
    let active_websockets = api_rate_limiter.active_websocket_count();
    let active_mutations = daemon_shutdown.active_mutation_count();
    let active_gateway_connections = gateway_supervisor.active_connections();
    let active_import_export_jobs = import_export_jobs.active_count();
    let active_instance_creations = install_progress.active_creation_count();
    daemon_shutdown.trigger();
    import_export_jobs.close_admission();
    install_progress.close_creation_admission();
    gateway_supervisor.shutdown();
    tracing::info!(
        signal,
        phase = "admission_closed",
        active_api_requests,
        active_websockets,
        active_mutations,
        active_gateway_connections,
        active_import_export_jobs,
        active_instance_creations,
        "shutdown signal received; new mutations and background operations are no longer accepted"
    );

    let (mutations_drained, websocket_drained, gateway_drain) = tokio::join!(
        daemon_shutdown.wait_for_mutation_drain(API_MUTATION_DRAIN_TIMEOUT),
        api_rate_limiter.wait_for_websocket_drain(WEBSOCKET_DRAIN_TIMEOUT),
        gateway_supervisor.drain_connections(
            GATEWAY_CONNECTION_DRAIN_TIMEOUT,
            GATEWAY_CONNECTION_FORCE_CLOSE_TIMEOUT,
        ),
    );
    if mutations_drained {
        tracing::info!(phase = "mutation_drain", "active API mutations drained");
    } else {
        tracing::warn!(
            phase = "mutation_drain",
            remaining = daemon_shutdown.active_mutation_count(),
            timeout_seconds = API_MUTATION_DRAIN_TIMEOUT.as_secs(),
            "timed out waiting for active API mutations; the API connection deadline will now apply"
        );
    }
    if websocket_drained {
        tracing::info!(
            phase = "websocket_drain",
            active_at_start = active_websockets,
            "websocket clients received the restart close frame"
        );
    } else {
        tracing::warn!(
            phase = "websocket_drain",
            remaining = api_rate_limiter.active_websocket_count(),
            timeout_seconds = WEBSOCKET_DRAIN_TIMEOUT.as_secs(),
            "websocket close deadline elapsed"
        );
    }
    if gateway_drain.gracefully_drained {
        tracing::info!(
            phase = "gateway_drain",
            active_at_start = gateway_drain.active_at_start,
            "database gateway connections drained"
        );
    } else if gateway_drain.remaining == 0 {
        tracing::info!(
            phase = "gateway_drain",
            active_at_start = gateway_drain.active_at_start,
            "database gateway drain deadline elapsed; remaining proxy connections were closed"
        );
    } else {
        tracing::warn!(
            phase = "gateway_drain",
            active_at_start = gateway_drain.active_at_start,
            remaining = gateway_drain.remaining,
            "database gateway tasks did not exit before the forced-close deadline"
        );
    }
    tracing::info!(
        phase = "network_drain_complete",
        "network shutdown drain complete; managed database containers remain running"
    );
}

pub(super) async fn wait_for_shutdown() -> &'static str {
    use tokio::signal::unix::{SignalKind, signal};

    match signal(SignalKind::terminate()) {
        Ok(mut terminate) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => "SIGINT",
                _ = terminate.recv() => "SIGTERM",
            }
        }
        Err(error) => {
            tracing::warn!(%error, "failed to install SIGTERM handler; waiting for SIGINT only");
            let _ = tokio::signal::ctrl_c().await;
            "SIGINT"
        }
    }
}

pub(super) fn startup_banner(tether_enabled: bool) -> String {
    let tether = if tether_enabled {
        "enabled"
    } else {
        "disabled"
    };
    format!(
        r#"     ____    ____    ______  _    __
    / __ \  / __ )  / ____/ | |  / /
   / / / / / __  | / __/    | | / /
  / /_/ / / /_/ / / /___    | |/ /
 /_____/ /_____/ /_____/     |___/

 DATABASES EVERYWHERE
 Isolated database workloads, managed from one control plane.

 RELEASE    {release:<18} API       {api}
 ENGINES    Docker / Podman    NETWORK   private sockets
 TETHER     {tether}
 DATABASES  PostgreSQL / MySQL / MariaDB / MongoDB
            ClickHouse / Redis / Valkey / Qdrant"#,
        release = env!("CARGO_PKG_VERSION"),
        api = crate::subsystems::system::API_VERSION,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_banner_reports_tether_setting() {
        assert!(startup_banner(true).contains("\n TETHER     enabled\n"));
        assert!(startup_banner(false).contains("\n TETHER     disabled\n"));
    }

    fn loopback_config(tether: bool) -> Config {
        let mut config = Config::default();
        for listener in [
            &mut config.postgres,
            &mut config.mariadb,
            &mut config.mysql,
            &mut config.redis,
            &mut config.valkey,
            &mut config.mongodb,
            &mut config.qdrant,
        ] {
            *listener = crate::config::ListenerConfig::disabled("127.0.0.1:0".to_string());
        }
        config.postgres.enabled = true;
        config.redis.enabled = true;
        config.clickhouse = crate::config::ClickhouseConfig::enabled(
            "127.0.0.1:0".to_string(),
            "127.0.0.1:0".to_string(),
        );
        config.tether.enabled = tether;
        config
    }

    #[tokio::test]
    async fn tunnelled_connections_add_no_listening_sockets() -> anyhow::Result<()> {
        // Every TCP listener the gateway binds comes out of this one function; tether adds
        // forward listeners elsewhere and none per protocol, whether enabled or not.
        let plain = prepare_gateway_listeners(&loopback_config(false)).await?;
        let linked = prepare_gateway_listeners(&loopback_config(true)).await?;
        assert_eq!(plain.len(), 4);
        assert_eq!(linked.len(), plain.len());
        let mut names = linked
            .iter()
            .map(|listener| listener.kind.as_str())
            .collect::<Vec<_>>();
        names.sort_unstable();
        assert_eq!(
            names,
            ["clickhouse", "clickhouse_http", "postgres", "redis"]
        );
        for listener in &linked {
            assert!(crate::config::TETHER_PROTOCOLS.contains(&listener.kind.as_str()));
        }
        Ok(())
    }

    /// A tether-enabled config with one peer, one forward and no protocol listeners.
    fn tether_config(
        files: &crate::gateway::tether::test_support::IdentityFiles,
        forward_bind: String,
        udp_bind: String,
    ) -> Config {
        let mut config = loopback_config(true);
        config.postgres.enabled = false;
        config.redis.enabled = false;
        config.clickhouse.enabled = false;
        config.tether.bind = udp_bind;
        config.tether.node = "node-a".to_string();
        config.tether.ca = files.ca.clone();
        config.tether.cert = files.cert.clone();
        config.tether.key = files.key.clone();
        config.tether.peers = vec![crate::config::TetherPeerConfig {
            node: "node-b".to_string(),
            address: "127.0.0.1:7100".to_string(),
            inbound: false,
        }];
        config.tether.forwards = vec![crate::config::TetherForwardConfig {
            bind: forward_bind,
            node: "node-b".to_string(),
            protocol: "postgres".to_string(),
        }];
        config
    }

    async fn start(config: &Config, supervisor: &GatewaySupervisor) -> anyhow::Result<()> {
        start_gateway_listeners(
            config,
            InstanceStore::default(),
            crate::subsystems::monitoring::resources::ResourceCache::default(),
            supervisor.clone(),
        )
        .await
    }

    #[tokio::test]
    async fn expected_listeners_count_public_listeners_forwards_and_the_receiver()
    -> anyhow::Result<()> {
        let authority = crate::gateway::tether::test_support::authority();
        let files = authority.files("node-a", authority.pem());

        // Only a forward: 1.
        let config = tether_config(&files, "127.0.0.1:0".to_string(), "127.0.0.1:0".to_string());
        let supervisor = GatewaySupervisor::new();
        start(&config, &supervisor).await?;
        let snapshot = supervisor.snapshot();
        assert_eq!(snapshot.status, "ready");
        assert_eq!(
            (snapshot.expected_listeners, snapshot.ready_listeners),
            (1, 1)
        );
        supervisor.shutdown();
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            supervisor.wait_background(),
        )
        .await?;

        // Two public listeners, a forward, and an inbound peer (so a receiver): 2 + 1 + 1.
        let mut config =
            tether_config(&files, "127.0.0.1:0".to_string(), "127.0.0.1:0".to_string());
        config.postgres.enabled = true;
        config.redis.enabled = true;
        config.tether.peers[0].inbound = true;
        let supervisor = GatewaySupervisor::new();
        start(&config, &supervisor).await?;
        assert_eq!(supervisor.snapshot().expected_listeners, 4);
        assert!(supervisor.is_ready());
        supervisor.shutdown();
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            supervisor.wait_background(),
        )
        .await?;
        Ok(())
    }

    #[tokio::test]
    async fn a_forward_that_cannot_bind_fails_startup_before_the_endpoint_is_bound()
    -> anyhow::Result<()> {
        let authority = crate::gateway::tether::test_support::authority();
        let files = authority.files("node-a", authority.pem());
        // Both addresses stay held for the whole test. If the endpoint were bound before the
        // forwards, startup would fail on the held UDP address instead, with another message.
        let occupied_tcp = std::net::TcpListener::bind("127.0.0.1:0")?;
        let occupied_udp = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let mut config = tether_config(
            &files,
            occupied_tcp.local_addr()?.to_string(),
            occupied_udp.local_addr()?.to_string(),
        );
        config.postgres.enabled = true;

        let supervisor = GatewaySupervisor::new();
        let error = start(&config, &supervisor)
            .await
            .expect_err("the forward address is taken");
        assert!(format!("{error:#}").contains("tether forward"), "{error:#}");
        assert!(!supervisor.is_ready());
        assert_eq!(supervisor.snapshot().status, "failed");
        assert_eq!(supervisor.snapshot().ready_listeners, 0);

        // With the forward free, the held UDP address is what stops startup.
        config.tether.forwards[0].bind = "127.0.0.1:0".to_string();
        let supervisor = GatewaySupervisor::new();
        let error = start(&config, &supervisor)
            .await
            .expect_err("the endpoint address is taken");
        assert!(
            format!("{error:#}").contains("tether endpoint"),
            "{error:#}"
        );
        assert_eq!(supervisor.snapshot().status, "failed");
        Ok(())
    }
}
