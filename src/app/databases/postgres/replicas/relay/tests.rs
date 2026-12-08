use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

use super::*;

fn config(upstream: &Path) -> RelayConfig {
    RelayConfig {
        role: "dbev_rr_aaaa".to_string(),
        slot: "dbev_s_aaaa".to_string(),
        application: "dbev_a_aaaa".to_string(),
        upstream: upstream.to_path_buf(),
    }
}

fn startup_packet(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut body = PROTOCOL_3_0.to_be_bytes().to_vec();
    for (key, value) in pairs {
        body.extend_from_slice(key.as_bytes());
        body.push(0);
        body.extend_from_slice(value.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut packet = u32::try_from(body.len() + 4)
        .unwrap_or(0)
        .to_be_bytes()
        .to_vec();
    packet.extend_from_slice(&body);
    packet
}

fn query(sql: &str) -> Vec<u8> {
    let mut payload = sql.as_bytes().to_vec();
    payload.push(0);
    let mut frame = vec![b'Q'];
    frame.extend_from_slice(&u32::try_from(payload.len() + 4).unwrap_or(0).to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

#[test]
fn only_the_members_role_in_physical_mode_may_start_a_session() {
    let config = config(Path::new("/nowhere"));
    let body = |pairs: &[(&str, &str)]| startup_packet(pairs)[8..].to_vec();
    let ok = body(&[
        ("user", "dbev_rr_aaaa"),
        ("replication", "true"),
        ("application_name", "x"),
    ]);
    assert!(check_startup(&ok, &config).is_ok());
    for (pairs, refusal) in [
        (
            vec![("user", "dbe_admin"), ("replication", "true")],
            Refusal::Role,
        ),
        (
            vec![("user", "dbev_rr_bbbb"), ("replication", "true")],
            Refusal::Role,
        ),
        (
            vec![("user", "dbev_rr_aaaa"), ("replication", "database")],
            Refusal::Mode,
        ),
        (
            vec![
                ("user", "dbev_rr_aaaa"),
                ("replication", "true"),
                ("options", "-c role=postgres"),
            ],
            Refusal::Parameter,
        ),
        (
            vec![
                ("user", "dbev_rr_aaaa"),
                ("replication", "true"),
                ("search_path", "x"),
            ],
            Refusal::Parameter,
        ),
        (
            vec![
                ("user", "dbev_rr_aaaa"),
                ("user", "dbe_admin"),
                ("replication", "true"),
            ],
            Refusal::Parameter,
        ),
    ] {
        assert_eq!(
            check_startup(&body(&pairs), &config),
            Err(refusal),
            "{pairs:?}"
        );
    }
    // No replication parameter at all is an ordinary SQL session, which the caller refuses.
    let sql = check_startup(&body(&[("user", "dbev_rr_aaaa")]), &config).expect("parsed");
    assert!(sql.replication.is_none());
    // Garbage after the terminator, or none at all, is not a startup message.
    let mut trailing = ok.clone();
    trailing.extend_from_slice(b"x\0y\0\0");
    assert!(check_startup(&trailing, &config).is_err());
    assert!(check_startup(b"user\0dbev_rr_aaaa", &config).is_err());
}

#[test]
fn the_primary_is_told_the_role_and_nothing_else() {
    let packet = canonical_startup(&config(Path::new("/nowhere")));
    let length = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]) as usize;
    assert_eq!(length, packet.len());
    assert_eq!(
        u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]),
        PROTOCOL_3_0
    );
    let parsed = check_startup(&packet[8..], &config(Path::new("/nowhere"))).expect("parsed");
    assert_eq!(parsed.user.as_deref(), Some("dbev_rr_aaaa"));
    let text = String::from_utf8_lossy(&packet[8..]).to_string();
    assert!(!text.contains("options") && !text.contains("database"));
}

#[test]
fn only_a_standbys_commands_and_its_own_slot_are_forwarded() {
    let config = config(Path::new("/nowhere"));
    let accepts = |sql: &str| Policy::new(&config).check(b'Q', format!("{sql}\0").as_bytes());
    for ok in [
        "IDENTIFY_SYSTEM",
        "identify_system",
        "TIMELINE_HISTORY 3",
        "SHOW data_directory_mode",
        "BASE_BACKUP (LABEL 'dbev-op', PROGRESS, CHECKPOINT 'spread', MANIFEST 'yes')",
        "START_REPLICATION SLOT \"dbev_s_aaaa\" 0/3000000 TIMELINE 1",
        "START_REPLICATION SLOT dbev_s_aaaa PHYSICAL 0/3000000",
    ] {
        assert_eq!(accepts(ok), Ok(()), "{ok}");
    }
    for (bad, refusal) in [
        ("SELECT 1", Refusal::Command),
        (
            "CREATE_REPLICATION_SLOT dbev_s_aaaa PHYSICAL",
            Refusal::Command,
        ),
        ("DROP_REPLICATION_SLOT dbev_s_bbbb", Refusal::Command),
        (
            "ALTER_REPLICATION_SLOT dbev_s_aaaa (FAILOVER)",
            Refusal::Command,
        ),
        ("READ_REPLICATION_SLOT dbev_s_aaaa", Refusal::Command),
        ("SHOW all", Refusal::Command),
        ("SHOW primary_conninfo", Refusal::Command),
        ("BASE_BACKUP (TARGET 'server')", Refusal::Command),
        ("BASE_BACKUP (LABEL 'x', FOO)", Refusal::Command),
        ("BASE_BACKUP (MANIFEST_CHECKSUMS 'NONE')", Refusal::Command),
        ("BASE_BACKUP LABEL 'x'", Refusal::Command),
        (
            "START_REPLICATION SLOT dbev_s_aaaa nonsense",
            Refusal::Command,
        ),
        (
            "START_REPLICATION SLOT dbev_s_aaaa 0/0 TIMELINE x",
            Refusal::Command,
        ),
        (
            "START_REPLICATION SLOT dbev_s_aaaa 0/0 TIMELINE 1 extra",
            Refusal::Command,
        ),
        ("START_REPLICATION SLOT dbev_s_bbbb 0/0", Refusal::Slot),
        ("START_REPLICATION SLOT \"dbev_s_BBBB\" 0/0", Refusal::Slot),
        ("START_REPLICATION 0/0 TIMELINE 1", Refusal::Slot),
        (
            "START_REPLICATION SLOT dbev_s_aaaa LOGICAL 0/0",
            Refusal::Mode,
        ),
        ("BASE_BACKUP (INCREMENTAL)", Refusal::Command),
        (
            "IDENTIFY_SYSTEM; DROP_REPLICATION_SLOT dbev_s_bbbb",
            Refusal::Command,
        ),
        ("UPLOAD_MANIFEST", Refusal::Command),
        ("", Refusal::Command),
    ] {
        assert_eq!(accepts(bad), Err(refusal), "{bad}");
    }
    // Copy messages are valid only while streaming, and a stream ends with CopyDone.
    let mut policy = Policy::new(&config);
    assert_eq!(policy.check(b'd', b"x"), Err(Refusal::Message));
    assert_eq!(
        policy.check(b'Q', b"START_REPLICATION SLOT dbev_s_aaaa 0/0\0"),
        Ok(())
    );
    assert_eq!(policy.check(b'd', b"status"), Ok(()));
    assert_eq!(
        policy.check(b'Q', b"IDENTIFY_SYSTEM\0"),
        Err(Refusal::Message)
    );
    assert_eq!(policy.check(b'c', b""), Ok(()));
    assert_eq!(policy.check(b'Q', b"IDENTIFY_SYSTEM\0"), Ok(()));
    // The extended protocol does not exist on a walsender.
    for kind in *b"PBESF" {
        assert_eq!(Policy::new(&config).check(kind, b""), Err(Refusal::Message));
    }
    assert_eq!(
        Policy::new(&config).check(b'Q', &vec![b'a'; MAX_QUERY_BYTES + 2]),
        Err(Refusal::Command)
    );
}

/// A stand-in primary that counts connections and records what each one sent.
struct Upstream {
    connections: Arc<AtomicUsize>,
    received: Arc<tokio::sync::Mutex<Vec<u8>>>,
}

fn fake_primary(path: &Path) -> Upstream {
    let listener = UnixListener::bind(path).expect("bind the stand-in primary");
    let connections = Arc::new(AtomicUsize::new(0));
    let received = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let (counter, log) = (Arc::clone(&connections), Arc::clone(&received));
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut buffer = [0_u8; 4096];
                // Answers like a server that just authenticated the client.
                let _ = stream.write_all(b"R\0\0\0\x08\0\0\0\0").await;
                while let Ok(read) = stream.read(&mut buffer).await {
                    if read == 0 {
                        return;
                    }
                    log.lock().await.extend_from_slice(&buffer[..read]);
                }
            });
        }
    });
    Upstream {
        connections,
        received,
    }
}

async fn connect(socket: &Path) -> UnixStream {
    UnixStream::connect(socket)
        .await
        .expect("connect to the relay")
}

async fn until_closed(stream: &mut UnixStream) -> Vec<u8> {
    let mut everything = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read_to_end(&mut everything),
    )
    .await;
    everything
}

#[tokio::test]
async fn a_replication_session_reaches_the_primary_and_nothing_else_does() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let primary = dir.path().join("primary.sock");
    let socket = dir.path().join("relay").join(".s.PGSQL.5432");
    let upstream = fake_primary(&primary);
    std::fs::create_dir_all(socket.parent().expect("a parent"))?;
    let pinned = Dir::open_root(socket.parent().expect("a parent"))?;
    let relay = open(config(&primary), &pinned, ".s.PGSQL.5432", None)?;

    // An encrypted-session request is answered "no", then the session starts.
    let mut client = connect(&socket).await;
    client
        .write_all(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f])
        .await?;
    let mut answer = [0_u8; 1];
    client.read_exact(&mut answer).await?;
    assert_eq!(&answer, b"N");
    client
        .write_all(&startup_packet(&[
            ("user", "dbev_rr_aaaa"),
            ("replication", "true"),
            ("database", "replication"),
            ("application_name", "walreceiver"),
        ]))
        .await?;
    // The server's authentication answer comes straight back through the relay.
    let mut auth = [0_u8; 9];
    client.read_exact(&mut auth).await?;
    assert_eq!(auth[0], b'R');
    client.write_all(&query("IDENTIFY_SYSTEM")).await?;
    // A command that is not allowed ends the session with an error and never reaches the primary.
    client
        .write_all(&query("DROP_REPLICATION_SLOT dbev_s_bbbb"))
        .await?;
    let rest = until_closed(&mut client).await;
    assert_eq!(rest.first(), Some(&b'E'), "{rest:?}");
    let text = String::from_utf8_lossy(&rest);
    assert!(text.contains("not accepted"), "{text}");
    // The stand-in reads on its own task: wait until it has seen the allowed command.
    let seen_text = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let seen = upstream.received.lock().await.clone();
            let text = String::from_utf8_lossy(&seen).to_string();
            if text.contains("IDENTIFY_SYSTEM") {
                return text;
            }
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert!(seen_text.contains("dbev_rr_aaaa") && seen_text.contains("dbev_a_aaaa"));
    assert!(
        !seen_text.contains("walreceiver"),
        "the client's own application name is not forwarded"
    );
    assert!(seen_text.contains("IDENTIFY_SYSTEM"));
    assert!(!seen_text.contains("DROP_REPLICATION_SLOT"));
    assert_eq!(upstream.connections.load(Ordering::SeqCst), 1);

    // Every other kind of session is refused before the primary is even contacted.
    for packet in [
        startup_packet(&[("user", "dbev_rr_aaaa"), ("database", "postgres")]),
        startup_packet(&[("user", "dbe_admin"), ("replication", "true")]),
        startup_packet(&[("user", "dbev_rr_aaaa"), ("replication", "database")]),
        startup_packet(&[
            ("user", "dbev_rr_aaaa"),
            ("replication", "true"),
            ("options", "-c role=x"),
        ]),
        vec![0, 0, 0, 16, 0x04, 0xd2, 0x16, 0x2e, 0, 0, 0, 1, 0, 0, 0, 2],
    ] {
        let mut stranger = connect(&socket).await;
        stranger.write_all(&packet).await?;
        let reply = until_closed(&mut stranger).await;
        assert!(reply.is_empty() || reply[0] == b'E', "{reply:?}");
    }
    assert_eq!(upstream.connections.load(Ordering::SeqCst), 1);

    // Closing the relay ends the streams still open through it.
    let mut open_stream = connect(&socket).await;
    open_stream
        .write_all(&startup_packet(&[
            ("user", "dbev_rr_aaaa"),
            ("replication", "true"),
        ]))
        .await?;
    let mut auth = [0_u8; 9];
    open_stream.read_exact(&mut auth).await?;
    relay.close().await;
    assert!(until_closed(&mut open_stream).await.is_empty());
    assert!(!socket.exists());
    assert!(UnixStream::connect(&socket).await.is_err());
    Ok(())
}

#[tokio::test]
async fn a_client_that_never_finishes_its_startup_is_dropped() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let primary = dir.path().join("primary.sock");
    let socket = dir.path().join("relay.sock");
    let upstream = fake_primary(&primary);
    let pinned = Dir::open_root(dir.path())?;
    let relay = open(config(&primary), &pinned, "relay.sock", None)?;
    let mut slow = connect(&socket).await;
    slow.write_all(&[0, 0, 0]).await?;
    assert!(until_closed(&mut slow).await.is_empty());
    assert_eq!(upstream.connections.load(Ordering::SeqCst), 0);
    relay.close().await;
    Ok(())
}

#[tokio::test]
async fn a_relay_that_fails_to_set_up_leaves_no_socket_and_no_listener() -> anyhow::Result<()> {
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let primary = dir.path().join("primary.sock");
    let _upstream = fake_primary(&primary);
    let sockets = dir.path().join("relay");
    std::fs::create_dir_all(&sockets)?;
    let pinned = Dir::open_root(&sockets)?;
    // Handing the socket to another user is refused for a daemon that is not root: the setup
    // fails after the bind, and what was bound is removed rather than left listening.
    let failed = open(config(&primary), &pinned, ".s.PGSQL.5432", Some((0, 0)));
    assert!(failed.is_err());
    assert!(!sockets.join(".s.PGSQL.5432").exists());
    assert!(
        tokio::net::UnixStream::connect(sockets.join(".s.PGSQL.5432"))
            .await
            .is_err()
    );
    Ok(())
}
