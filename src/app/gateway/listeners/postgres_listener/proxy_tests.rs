//! Replica-proxy logins through the real PostgreSQL listener: plain, TLS and tether-tunnelled
//! admission, cancellation, session accounting and quota exhaustion, against a fake backend
//! that speaks just enough of the protocol.

use std::{path::PathBuf, sync::Arc, time::Duration};

use parking_lot::Mutex;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
};

use super::handle_postgres_client;
use crate::{
    databases::protocol::Protocol,
    gateway::{
        listeners::{ClientSocket, Origin},
        protocols::qdrant::QdrantRouteKey,
        resolver::RouteResolver,
        sessions::TenantSessions,
    },
    server::{
        metadata::InstanceMetadata, placement::DeploymentMode, proxy_routes::ProxyRouteSpec,
        state::InstanceStore, test_support,
    },
    subsystems::monitoring::resources::ResourceCache,
    utils::backend::BackendEndpoint,
};

const PROXY: &str = "6f1d4b0a-6a49-4c3e-9d7e-0a1f6a0b1c01";
const LOGIN: &str = "px_0123456789abcdef0123";
const PRIMARY: &str = "11111111-1111-4111-8111-111111111111";
const CANCEL_CODE: i32 = 80_877_102;

/// The cancellation registry is process-wide, so every fake backend session needs a key no
/// other test (running in parallel) can hold.
static NEXT_KEY: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(1_000);

struct Backend {
    path: PathBuf,
    startups: Arc<Mutex<Vec<Vec<u8>>>>,
    cancels: Arc<Mutex<Vec<Vec<u8>>>>,
    _dir: tempfile::TempDir,
}

/// Answers every startup with AuthenticationOk, a backend key and ReadyForQuery, then holds
/// the connection open until the client leaves. A cancel request is only recorded.
async fn backend() -> anyhow::Result<Backend> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join(".s.PGSQL.5432");
    let listener = UnixListener::bind(&path)?;
    let startups: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let cancels: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let (seen_startups, seen_cancels) = (Arc::clone(&startups), Arc::clone(&cancels));
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let (startups, cancels) = (Arc::clone(&seen_startups), Arc::clone(&seen_cancels));
            tokio::spawn(async move {
                let mut length = [0_u8; 4];
                if stream.read_exact(&mut length).await.is_err() {
                    return;
                }
                let total = u32::from_be_bytes(length) as usize;
                let mut packet = vec![0_u8; total];
                packet[..4].copy_from_slice(&length);
                if stream.read_exact(&mut packet[4..]).await.is_err() {
                    return;
                }
                if i32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]) == CANCEL_CODE {
                    cancels.lock().push(packet);
                    return;
                }
                startups.lock().push(packet);
                let mut reply = Vec::new();
                reply.extend_from_slice(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0]);
                reply.extend_from_slice(&[b'K', 0, 0, 0, 12]);
                let key = NEXT_KEY.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                reply.extend_from_slice(&key.to_be_bytes());
                reply.extend_from_slice(&key.wrapping_mul(7919).to_be_bytes());
                reply.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
                if stream.write_all(&reply).await.is_err() {
                    return;
                }
                let mut sink = [0_u8; 64];
                while stream.read(&mut sink).await.is_ok_and(|read| read > 0) {}
            });
        }
    });
    Ok(Backend {
        path,
        startups,
        cancels,
        _dir: dir,
    })
}

fn primary(backend: &Backend, shared_with_small_quota: bool) -> InstanceMetadata {
    let mut metadata = test_support::metadata(PRIMARY, Protocol::Postgres);
    metadata.runtime_id = PRIMARY.to_string();
    metadata.database.name = "app_db".to_string();
    metadata.database.username = "app_user".to_string();
    metadata.backend = BackendEndpoint::UnixSocket {
        socket_path: backend.path.display().to_string(),
    };
    if shared_with_small_quota {
        // The listener's quota path is the same for any route that carries a limit; a
        // dedicated primary carries none, so exhaustion needs a limited one.
        metadata.deployment_mode = DeploymentMode::Shared;
        metadata.limits.memory_mib = 32;
    }
    metadata
}

struct Gateway {
    address: std::net::SocketAddr,
    sessions: TenantSessions,
    resolver: RouteResolver,
}

async fn gateway(
    backend: &Backend,
    shared_with_small_quota: bool,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> anyhow::Result<Gateway> {
    let store = InstanceStore::default();
    let ownership = store.ownership();
    ownership.insert_member(PRIMARY, PROXY);
    ownership.insert_login(LOGIN, PROXY);
    let metadata = primary(backend, shared_with_small_quota);
    store.upsert(metadata.clone()).await;
    assert!(
        store
            .publish_proxy_route(ProxyRouteSpec {
                proxy_id: PROXY.to_string(),
                epoch: 1,
                login: LOGIN.to_string(),
                database: "app_db".to_string(),
                primary_id: PRIMARY.to_string(),
                generation: metadata.created_at.clone(),
                endpoint: metadata.backend.clone(),
            })
            .await
    );
    let sessions = TenantSessions::default();
    let resolver = RouteResolver::new(
        store,
        ResourceCache::default(),
        QdrantRouteKey::new(b"proxy-listener-test"),
        sessions.clone(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let serving = resolver.clone();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let (resolver, tls) = (serving.clone(), tls.clone());
            tokio::spawn(async move {
                let _ = handle_postgres_client(socket.into(), resolver, tls).await;
            });
        }
    });
    Ok(Gateway {
        address,
        sessions,
        resolver,
    })
}

fn startup_packet(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut bytes = vec![0, 0, 0, 0];
    bytes.extend_from_slice(&196_608_i32.to_be_bytes());
    for (key, value) in fields {
        bytes.extend_from_slice(key.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
    }
    bytes.push(0);
    let len = u32::try_from(bytes.len()).unwrap_or(0);
    bytes[..4].copy_from_slice(&len.to_be_bytes());
    bytes
}

/// Reads backend messages until ReadyForQuery or the end of the stream; returns the types.
async fn read_until_ready<S: AsyncReadExt + Unpin>(stream: &mut S) -> Vec<u8> {
    read_session(stream).await.0
}

/// Message types received, and the backend key if one was sent.
async fn read_session<S: AsyncReadExt + Unpin>(stream: &mut S) -> (Vec<u8>, Option<[u8; 8]>) {
    let mut types = Vec::new();
    let mut key = None;
    loop {
        let mut header = [0_u8; 5];
        let read =
            tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut header)).await;
        let Ok(Ok(_)) = read else {
            return (types, key);
        };
        types.push(header[0]);
        let body = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        let mut rest = vec![0_u8; body.saturating_sub(4)];
        if stream.read_exact(&mut rest).await.is_err() {
            return (types, key);
        }
        if header[0] == b'K' && rest.len() == 8 {
            key = rest.as_slice().try_into().ok();
        }
        if header[0] == b'Z' {
            return (types, key);
        }
    }
}

async fn eventually(mut check: impl FnMut() -> bool) -> bool {
    for _ in 0..300 {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

#[tokio::test]
async fn a_proxy_login_reaches_its_primary_with_the_physical_database_and_primary_accounting()
-> anyhow::Result<()> {
    let backend = backend().await?;
    let gateway = gateway(&backend, false, None).await?;
    let mut stream = TcpStream::connect(gateway.address).await?;
    stream
        .write_all(&startup_packet(&[
            ("user", LOGIN),
            ("application_name", "t"),
        ]))
        .await?;
    assert_eq!(read_until_ready(&mut stream).await, [b'R', b'K', b'Z']);
    // The backend saw the physical database, not the proxy's name or nothing.
    let seen = backend.startups.lock().clone();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].windows(7).any(|part| part == b"app_db\0"));
    // The session is the primary's, authenticated, and ends with the connection.
    assert_eq!(gateway.sessions.active(PRIMARY), 1);
    drop(stream);
    assert!(eventually(|| gateway.sessions.active(PRIMARY) == 0).await);
    Ok(())
}

#[tokio::test]
async fn cancellation_of_a_proxied_session_reaches_the_primary_backend() -> anyhow::Result<()> {
    let backend = backend().await?;
    let gateway = gateway(&backend, false, None).await?;
    let mut stream = TcpStream::connect(gateway.address).await?;
    stream
        .write_all(&startup_packet(&[("user", LOGIN)]))
        .await?;
    let (types, key) = read_session(&mut stream).await;
    assert_eq!(types.last(), Some(&b'Z'));
    let key = key.ok_or_else(|| anyhow::anyhow!("no backend key was relayed"))?;
    // A second connection presents the key the client was given.
    let mut cancel = Vec::new();
    cancel.extend_from_slice(&16_u32.to_be_bytes());
    cancel.extend_from_slice(&CANCEL_CODE.to_be_bytes());
    cancel.extend_from_slice(&key);
    let mut other = TcpStream::connect(gateway.address).await?;
    other.write_all(&cancel).await?;
    assert!(eventually(|| !backend.cancels.lock().is_empty()).await);
    assert_eq!(backend.cancels.lock()[0], cancel);
    // A key nobody holds goes nowhere.
    let mut unknown = cancel.clone();
    unknown[8..12].copy_from_slice(&7_i32.to_be_bytes());
    let mut third = TcpStream::connect(gateway.address).await?;
    third.write_all(&unknown).await?;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(backend.cancels.lock().len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_tether_tunnelled_proxy_connection_is_admitted_like_a_public_one() -> anyhow::Result<()> {
    let backend = backend().await?;
    let gateway = gateway(&backend, false, None).await?;
    let (mut client, server) = UnixStream::pair()?;
    let node: tether::NodeId = "node-a".parse()?;
    let origin = Origin::tunnelled("192.0.2.7:5555".parse()?, node);
    let resolver = gateway.resolver.clone();
    let handler = tokio::spawn(async move {
        handle_postgres_client(ClientSocket::Local(server, origin), resolver, None).await
    });
    client
        .write_all(&startup_packet(&[("user", LOGIN)]))
        .await?;
    assert_eq!(read_until_ready(&mut client).await, [b'R', b'K', b'Z']);
    assert_eq!(gateway.sessions.active(PRIMARY), 1);
    drop(client);
    let _ = handler.await?;
    assert!(eventually(|| gateway.sessions.active(PRIMARY) == 0).await);
    // A tunnelled client cannot use a login that is not an open proxy either.
    let (mut other, server) = UnixStream::pair()?;
    let node: tether::NodeId = "node-a".parse()?;
    let origin = Origin::tunnelled("192.0.2.7:5556".parse()?, node);
    let resolver = gateway.resolver.clone();
    let refused = tokio::spawn(async move {
        handle_postgres_client(ClientSocket::Local(server, origin), resolver, None).await
    });
    other
        .write_all(&startup_packet(&[("user", "px_ffffffffffffffffffff")]))
        .await?;
    let mut reply = Vec::new();
    other.read_to_end(&mut reply).await?;
    assert_eq!(reply.first(), Some(&b'E'));
    assert!(refused.await?.is_err());
    Ok(())
}

#[tokio::test]
async fn a_proxy_connection_works_over_tls_after_an_ssl_request() -> anyhow::Result<()> {
    use rcgen::{CertificateParams, KeyPair};
    let backend = backend().await?;
    let dir = tempfile::tempdir()?;
    let key = KeyPair::generate()?;
    let params = CertificateParams::new(vec!["localhost".to_string()])?;
    let cert = params.self_signed(&key)?;
    let (cert_path, key_path) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&cert_path, cert.pem())?;
    std::fs::write(&key_path, key.serialize_pem())?;
    let acceptor = crate::gateway::tls::acceptor(
        &cert_path.display().to_string(),
        &key_path.display().to_string(),
    )?;
    let gateway = gateway(&backend, false, Some(acceptor)).await?;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone())?;
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));

    let mut raw = TcpStream::connect(gateway.address).await?;
    raw.write_all(&[0, 0, 0, 8, 4, 210, 22, 47]).await?;
    let mut answer = [0_u8; 1];
    raw.read_exact(&mut answer).await?;
    assert_eq!(answer[0], b'S');
    let mut tls = connector
        .connect(rustls::pki_types::ServerName::try_from("localhost")?, raw)
        .await?;
    tls.write_all(&startup_packet(&[("user", LOGIN)])).await?;
    assert_eq!(read_until_ready(&mut tls).await, [b'R', b'K', b'Z']);
    assert_eq!(gateway.sessions.active(PRIMARY), 1);
    // A plaintext startup on a TLS listener is refused before any routing.
    let mut plain = TcpStream::connect(gateway.address).await?;
    plain.write_all(&startup_packet(&[("user", LOGIN)])).await?;
    let mut sink = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), plain.read_to_end(&mut sink)).await;
    assert!(!sink.contains(&b'Z'));
    assert_eq!(backend.startups.lock().len(), 1);
    Ok(())
}

#[tokio::test]
async fn proxied_connections_are_counted_against_the_primarys_quota_and_exhaustion_refuses()
-> anyhow::Result<()> {
    let backend = backend().await?;
    let gateway = gateway(&backend, true, None).await?;
    let mut held = Vec::new();
    // The shared fixture's budget is four connections.
    for _ in 0..4 {
        let mut stream = TcpStream::connect(gateway.address).await?;
        stream
            .write_all(&startup_packet(&[("user", LOGIN)]))
            .await?;
        assert_eq!(read_until_ready(&mut stream).await.last(), Some(&b'Z'));
        held.push(stream);
    }
    assert_eq!(gateway.sessions.active(PRIMARY), 4);
    // The fifth never gets ReadyForQuery and holds no slot afterwards.
    let mut fifth = TcpStream::connect(gateway.address).await?;
    fifth.write_all(&startup_packet(&[("user", LOGIN)])).await?;
    let types = read_until_ready(&mut fifth).await;
    assert!(!types.contains(&b'Z'), "{types:?}");
    assert!(eventually(|| gateway.sessions.active(PRIMARY) == 4).await);
    // Releasing one frees a slot for the next, and a refused handshake spent nothing.
    held.pop();
    assert!(eventually(|| gateway.sessions.active(PRIMARY) == 3).await);
    let mut again = TcpStream::connect(gateway.address).await?;
    again.write_all(&startup_packet(&[("user", LOGIN)])).await?;
    assert_eq!(read_until_ready(&mut again).await.last(), Some(&b'Z'));
    Ok(())
}

#[tokio::test]
async fn startup_packets_with_any_duplicated_key_are_refused_before_the_backend()
-> anyhow::Result<()> {
    let backend = backend().await?;
    let gateway = gateway(&backend, false, None).await?;
    for fields in [
        vec![
            ("user", LOGIN),
            ("options", "-c a=1"),
            ("options", "-c b=2"),
        ],
        vec![
            ("user", LOGIN),
            ("application_name", "a"),
            ("application_name", "b"),
        ],
        vec![("user", LOGIN), ("replication", "true")],
    ] {
        let mut stream = TcpStream::connect(gateway.address).await?;
        stream.write_all(&startup_packet(&fields)).await?;
        let mut reply = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut reply)).await;
        assert_eq!(reply.first(), Some(&b'E'), "{fields:?}");
    }
    assert!(backend.startups.lock().is_empty());
    assert_eq!(gateway.sessions.active(PRIMARY), 0);
    Ok(())
}
