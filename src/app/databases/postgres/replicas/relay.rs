//! The replication-only relay of one member: a Unix socket the daemon owns, mounted into the
//! standby's own socket directory, that carries exactly one thing to the serving primary's own
//! socket: a physical replication session of the member's fixed role and slot.
//!
//! The relay reads the client's startup message, refuses anything but protocol 3.0 with
//! `replication=true` for the member's role, and sends the primary a startup message it built
//! itself (fixed role, fixed application name, nothing else), so no startup option, role,
//! database or SQL-mode connection can come through. PostgreSQL still performs the
//! SCRAM exchange with the standby (the relay never sees a password). After authentication
//! every client message is framed and checked: only the replication commands a standby needs,
//! only this member's slot, bounded in size. A walsender in physical mode cannot run SQL, and
//! the relay does not let it create or drop slots either.

use std::{path::PathBuf, sync::Arc, time::Duration};

use super::host_fs::Dir;

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::Semaphore,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

const SSL_REQUEST: u32 = 80_877_103;
const GSS_REQUEST: u32 = 80_877_104;
const CANCEL_REQUEST: u32 = 80_877_102;
const PROTOCOL_3_0: u32 = 196_608;
const MAX_STARTUP_BYTES: usize = 4096;
const MAX_FRAME_BYTES: usize = 64 * 1024;
const MAX_QUERY_BYTES: usize = 8 * 1024;
/// pg_basebackup uses two connections and a walreceiver one; a few more are headroom.
const MAX_CONNECTIONS: usize = 4;

#[cfg(not(test))]
const STARTUP_DEADLINE: Duration = Duration::from_secs(5);
#[cfg(test)]
const STARTUP_DEADLINE: Duration = Duration::from_millis(500);
#[cfg(not(test))]
const COMMAND_DEADLINE: Duration = Duration::from_secs(20);
#[cfg(test)]
const COMMAND_DEADLINE: Duration = Duration::from_millis(800);
const UPSTREAM_DEADLINE: Duration = Duration::from_secs(5);

/// What one relay serves.
#[derive(Debug, Clone)]
pub(crate) struct RelayConfig {
    pub(crate) role: String,
    pub(crate) slot: String,
    pub(crate) application: String,
    /// The primary's own socket.
    pub(crate) upstream: PathBuf,
}

/// Why a connection was refused. Never carries client-supplied text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Refusal {
    #[error("only protocol version 3.0 is accepted")]
    Protocol,
    #[error("only the member's replication role may connect here")]
    Role,
    #[error("only physical replication connections are accepted")]
    Mode,
    #[error("startup parameters are not accepted")]
    Parameter,
    #[error("that command is not accepted on this connection")]
    Command,
    #[error("another member's slot cannot be used")]
    Slot,
    #[error("the message is not valid here")]
    Message,
}

/// A decoded startup packet's parameters.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Startup {
    pub(crate) user: Option<String>,
    pub(crate) replication: Option<String>,
}

/// Parses the parameters of a version-3.0 startup packet (everything after the code) and
/// checks them against the member. Duplicate keys, unknown keys and anything that would
/// change what the primary does with the session are refused.
pub(crate) fn check_startup(body: &[u8], config: &RelayConfig) -> Result<Startup, Refusal> {
    let mut startup = Startup::default();
    let mut seen: Vec<&[u8]> = Vec::new();
    let mut parts = body.split(|byte| *byte == 0);
    loop {
        let Some(key) = parts.next() else {
            return Err(Refusal::Message);
        };
        if key.is_empty() {
            // The terminator: nothing may follow it.
            return if parts.all(<[u8]>::is_empty) {
                Ok(startup)
            } else {
                Err(Refusal::Message)
            };
        }
        let value = parts.next().ok_or(Refusal::Message)?;
        if seen.contains(&key) {
            return Err(Refusal::Parameter);
        }
        seen.push(key);
        let value_text = std::str::from_utf8(value).map_err(|_| Refusal::Message)?;
        match key {
            b"user" => {
                if value_text != config.role {
                    return Err(Refusal::Role);
                }
                startup.user = Some(value_text.to_string());
            }
            b"replication" => {
                if !matches!(value_text, "true" | "1" | "on" | "yes") {
                    return Err(Refusal::Mode);
                }
                startup.replication = Some("true".to_string());
            }
            // Harmless and replaced or ignored: the relay builds its own startup message.
            b"database" | b"application_name" | b"client_encoding" => {}
            _ => return Err(Refusal::Parameter),
        }
    }
}

/// The startup message sent to the primary: the member's role and nothing else.
pub(crate) fn canonical_startup(config: &RelayConfig) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&PROTOCOL_3_0.to_be_bytes());
    for (key, value) in [
        ("user", config.role.as_str()),
        ("replication", "true"),
        ("application_name", config.application.as_str()),
    ] {
        body.extend_from_slice(key.as_bytes());
        body.push(0);
        body.extend_from_slice(value.as_bytes());
        body.push(0);
    }
    body.push(0);
    let length = u32::try_from(body.len() + 4).unwrap_or(u32::MAX);
    let mut message = length.to_be_bytes().to_vec();
    message.extend_from_slice(&body);
    message
}

/// What the client may send once authenticated, as a state machine over framed messages.
#[derive(Debug)]
pub(crate) struct Policy<'a> {
    config: &'a RelayConfig,
    /// A `START_REPLICATION` is running: the client speaks copy messages only.
    streaming: bool,
}

impl<'a> Policy<'a> {
    pub(crate) fn new(config: &'a RelayConfig) -> Self {
        Self {
            config,
            streaming: false,
        }
    }

    /// Checks one client message. `Ok(())` forwards it.
    pub(crate) fn check(&mut self, kind: u8, payload: &[u8]) -> Result<(), Refusal> {
        match kind {
            // The password exchange: opaque to the relay and meaningless after it.
            b'p' => Ok(()),
            b'X' => Ok(()),
            b'd' if self.streaming => Ok(()),
            b'c' if self.streaming => {
                self.streaming = false;
                Ok(())
            }
            b'Q' if !self.streaming => {
                if payload.len() > MAX_QUERY_BYTES {
                    return Err(Refusal::Command);
                }
                let text = payload
                    .strip_suffix(&[0])
                    .ok_or(Refusal::Message)
                    .and_then(|text| std::str::from_utf8(text).map_err(|_| Refusal::Message))?;
                self.streaming = self.check_command(text)?;
                Ok(())
            }
            _ => Err(Refusal::Message),
        }
    }

    /// Whether the command starts a stream. A positive allowlist of the exact forms the base
    /// backup and the WAL receiver send; anything else, however harmless it looks, is refused.
    fn check_command(&self, command: &str) -> Result<bool, Refusal> {
        let command = command.trim();
        if command.contains(';') && !command.contains('\'') {
            return Err(Refusal::Command);
        }
        let upper = command.to_ascii_uppercase();
        let tokens: Vec<&str> = command.split_whitespace().collect();
        let Some(first) = tokens.first() else {
            return Err(Refusal::Command);
        };
        match first.to_ascii_uppercase().as_str() {
            "IDENTIFY_SYSTEM" if tokens.len() == 1 => Ok(false),
            "TIMELINE_HISTORY"
                if tokens.len() == 2
                    && tokens[1].len() <= 10
                    && tokens[1].bytes().all(|b| b.is_ascii_digit()) =>
            {
                Ok(false)
            }
            "SHOW"
                if tokens.len() == 2
                    && ["DATA_DIRECTORY_MODE", "WAL_SEGMENT_SIZE"]
                        .contains(&tokens[1].to_ascii_uppercase().as_str()) =>
            {
                Ok(false)
            }
            "BASE_BACKUP" => {
                let options = command["BASE_BACKUP".len()..].trim();
                check_base_backup_options(options)?;
                Ok(false)
            }
            "START_REPLICATION" => {
                if upper.contains("LOGICAL") {
                    return Err(Refusal::Mode);
                }
                // START_REPLICATION SLOT <own> [PHYSICAL] <lsn> [TIMELINE <n>]
                if tokens.len() < 4 || !tokens[1].eq_ignore_ascii_case("SLOT") {
                    return Err(Refusal::Slot);
                }
                self.own_slot(tokens[2])?;
                let mut rest = tokens[3..].iter().peekable();
                if rest
                    .peek()
                    .is_some_and(|t| t.eq_ignore_ascii_case("PHYSICAL"))
                {
                    rest.next();
                }
                let valid_lsn = rest.next().is_some_and(|lsn| {
                    crate::subsystems::replicas::physical::Lsn::parse(lsn).is_some()
                });
                let timeline = match (rest.next(), rest.next(), rest.next()) {
                    (None, ..) => true,
                    (Some(word), Some(n), None) => {
                        word.eq_ignore_ascii_case("TIMELINE")
                            && n.len() <= 10
                            && n.bytes().all(|b| b.is_ascii_digit())
                    }
                    _ => false,
                };
                if valid_lsn && timeline {
                    Ok(true)
                } else {
                    Err(Refusal::Command)
                }
            }
            _ => Err(Refusal::Command),
        }
    }

    fn own_slot(&self, token: &str) -> Result<(), Refusal> {
        let name = match token
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
        {
            Some(quoted) => quoted.to_string(),
            None => token.to_ascii_lowercase(),
        };
        if name == self.config.slot {
            Ok(())
        } else {
            Err(Refusal::Slot)
        }
    }
}

/// The options of `BASE_BACKUP (...)` that `pg_basebackup` sends for a plain streamed copy,
/// with the values it may carry. Nothing else (no incremental backup, no server-side target).
fn check_base_backup_options(options: &str) -> Result<(), Refusal> {
    let inner = options
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
        .ok_or(Refusal::Command)?;
    let mut parts = Vec::new();
    let (mut quoted, mut start) = (false, 0);
    for (index, byte) in inner.bytes().enumerate() {
        match byte {
            b'\'' => quoted = !quoted,
            b',' if !quoted => {
                parts.push(&inner[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    if quoted {
        return Err(Refusal::Command);
    }
    parts.push(&inner[start..]);
    let boolean = |value: &str| matches!(value, "" | "0" | "1" | "true" | "false" | "on" | "off");
    let text = |value: &str| {
        value
            .strip_prefix('\'')
            .and_then(|rest| rest.strip_suffix('\''))
            .map(str::to_string)
    };
    for part in parts {
        let part = part.trim();
        let (key, value) = part.split_once(char::is_whitespace).unwrap_or((part, ""));
        let value = value.trim();
        let allowed = match key.to_ascii_uppercase().as_str() {
            "LABEL" => text(value).is_some_and(|label| {
                !label.is_empty()
                    && label.len() <= 64
                    && label.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b' ')
                    })
            }),
            "PROGRESS" | "WAIT" | "WAL" | "TABLESPACE_MAP" | "VERIFY_CHECKSUMS" => boolean(value),
            "CHECKPOINT" => matches!(text(value).as_deref(), Some("fast" | "spread")),
            "MANIFEST" => matches!(text(value).as_deref(), Some("yes")),
            "MANIFEST_CHECKSUMS" => matches!(text(value).as_deref(), Some("SHA256")),
            "TARGET" => matches!(text(value).as_deref(), Some("client")),
            "MAX_RATE" => {
                !value.is_empty() && value.len() <= 10 && value.bytes().all(|b| b.is_ascii_digit())
            }
            _ => false,
        };
        if !allowed {
            return Err(Refusal::Command);
        }
    }
    Ok(())
}

fn error_response(message: &str) -> Vec<u8> {
    let mut body = Vec::new();
    for (code, text) in [
        (b'S', "FATAL"),
        (b'V', "FATAL"),
        (b'C', "42501"),
        (b'M', message),
    ] {
        body.push(code);
        body.extend_from_slice(text.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut out = vec![b'E'];
    out.extend_from_slice(
        &u32::try_from(body.len() + 4)
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    out.extend_from_slice(&body);
    out
}

/// Reads the client's startup, answering encryption requests with "no".
async fn read_startup<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    config: &RelayConfig,
) -> Result<(), Refusal> {
    for _ in 0..3 {
        let mut header = [0_u8; 8];
        reader
            .read_exact(&mut header)
            .await
            .map_err(|_| Refusal::Message)?;
        let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let code = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        match code {
            SSL_REQUEST | GSS_REQUEST => {
                if length != 8 {
                    return Err(Refusal::Message);
                }
                writer.write_all(b"N").await.map_err(|_| Refusal::Message)?;
            }
            CANCEL_REQUEST => return Err(Refusal::Command),
            PROTOCOL_3_0 => {
                if !(9..=MAX_STARTUP_BYTES).contains(&length) {
                    return Err(Refusal::Message);
                }
                let mut body = vec![0_u8; length - 8];
                reader
                    .read_exact(&mut body)
                    .await
                    .map_err(|_| Refusal::Message)?;
                let startup = check_startup(&body, config)?;
                if startup.user.is_none() {
                    return Err(Refusal::Role);
                }
                if startup.replication.is_none() {
                    return Err(Refusal::Mode);
                }
                return Ok(());
            }
            _ => return Err(Refusal::Protocol),
        }
    }
    Err(Refusal::Message)
}

/// Forwards the client's messages after checking each one.
async fn client_to_server<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    config: &RelayConfig,
) -> Result<(), Refusal> {
    let mut policy = Policy::new(config);
    let mut commanded = false;
    loop {
        let mut head = [0_u8; 5];
        let read = async { reader.read_exact(&mut head).await };
        // Until the first command the client is still authenticating: it may not idle.
        let result = if commanded {
            read.await
        } else {
            tokio::time::timeout(COMMAND_DEADLINE, read)
                .await
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))
                .and_then(|inner| inner)
        };
        if result.is_err() {
            return Ok(());
        }
        let kind = head[0];
        let length = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        if !(4..=MAX_FRAME_BYTES).contains(&length) {
            return Err(Refusal::Message);
        }
        let mut payload = vec![0_u8; length - 4];
        if reader.read_exact(&mut payload).await.is_err() {
            return Ok(());
        }
        policy.check(kind, &payload)?;
        if kind == b'Q' {
            commanded = true;
        }
        let mut frame = Vec::with_capacity(length + 1);
        frame.push(kind);
        frame.extend_from_slice(&head[1..]);
        frame.extend_from_slice(&payload);
        if writer.write_all(&frame).await.is_err() {
            return Ok(());
        }
    }
}

async fn serve(client: UnixStream, config: Arc<RelayConfig>, cancel: CancellationToken) {
    let (mut client_read, mut client_write) = client.into_split();
    let startup = tokio::time::timeout(
        STARTUP_DEADLINE,
        read_startup(&mut client_read, &mut client_write, &config),
    )
    .await;
    match startup {
        Ok(Ok(())) => {}
        Ok(Err(refusal)) => {
            tracing::info!(role = %config.role, %refusal, "a relay connection was refused");
            let _ = client_write
                .write_all(&error_response(&refusal.to_string()))
                .await;
            return;
        }
        Err(_) => return,
    }
    let upstream = match tokio::time::timeout(
        UPSTREAM_DEADLINE,
        UnixStream::connect(&config.upstream),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        _ => {
            let _ = client_write
                .write_all(&error_response("the primary is not reachable"))
                .await;
            return;
        }
    };
    let (mut upstream_read, mut upstream_write) = upstream.into_split();
    if upstream_write
        .write_all(&canonical_startup(&config))
        .await
        .is_err()
    {
        return;
    }
    let refused = {
        let relay_back = tokio::io::copy(&mut upstream_read, &mut client_write);
        let relay_forward = client_to_server(&mut client_read, &mut upstream_write, &config);
        tokio::select! {
            () = cancel.cancelled() => None,
            _ = relay_back => None,
            outcome = relay_forward => outcome.err(),
        }
    };
    if let Some(refusal) = refused {
        tracing::info!(role = %config.role, %refusal, "a relay session was ended for a refused message");
        let _ = client_write
            .write_all(&error_response(&refusal.to_string()))
            .await;
    }
}

/// A running relay: its listener, and every connection through it.
pub(crate) struct RelayHandle {
    pub(crate) config: RelayConfig,
    /// The directory holding the socket, pinned: the socket is named, bound, secured and removed
    /// relative to it, never through a pathname the tenant could redirect.
    dir: Dir,
    name: String,
    cancel: CancellationToken,
    tracker: TaskTracker,
}

impl RelayHandle {
    /// Whether this relay serves exactly this configuration and its socket is still there.
    pub(crate) fn serves(&self, config: &RelayConfig) -> bool {
        self.config.role == config.role
            && self.config.slot == config.slot
            && self.config.application == config.application
            && self.config.upstream == config.upstream
            && !self.cancel.is_cancelled()
            && self.dir.kind(&self.name).ok().flatten() == Some(rustix::fs::FileType::Socket)
    }

    /// Ends the listener and every stream, and waits until all of them are gone.
    pub(crate) async fn close(&self) {
        self.cancel.cancel();
        self.tracker.close();
        self.tracker.wait().await;
        let _ = self.dir.remove_file(&self.name);
    }
}

/// Binds the member's socket `name` inside the pinned `dir` and starts serving. A stale socket is
/// replaced. The bind goes through the descriptor, and the socket is secured through a
/// descriptor opened on the socket itself.
pub(super) fn open(
    config: RelayConfig,
    dir: &Dir,
    name: &str,
    owner: Option<(u32, u32)>,
) -> std::io::Result<RelayHandle> {
    use std::os::fd::AsRawFd;
    // Everything fallible that the handle needs is acquired before anything is bound or
    // spawned, and a failure after the bind removes what was bound: an error never leaves a
    // listener nobody holds a handle to.
    let held = dir.try_clone()?;
    dir.remove_file(name)?;
    let through = format!("/proc/self/fd/{}/{name}", dir.fd().as_raw_fd());
    let listener = UnixListener::bind(&through)?;
    let secure = || -> std::io::Result<()> {
        let pinned = rustix::fs::openat(
            dir.fd(),
            name,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        let by_fd = format!("/proc/self/fd/{}", pinned.as_raw_fd());
        rustix::fs::chmodat(
            rustix::fs::CWD,
            by_fd.as_str(),
            rustix::fs::Mode::from_raw_mode(0o600),
            rustix::fs::AtFlags::empty(),
        )?;
        if let Some((uid, gid)) = owner {
            rustix::fs::chownat(
                &pinned,
                "",
                Some(rustix::fs::Uid::from_raw(uid)),
                Some(rustix::fs::Gid::from_raw(gid)),
                rustix::fs::AtFlags::EMPTY_PATH,
            )?;
        }
        Ok(())
    };
    if let Err(error) = secure() {
        drop(listener);
        let _ = dir.remove_file(name);
        return Err(error);
    }
    let cancel = CancellationToken::new();
    let tracker = TaskTracker::new();
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let shared = Arc::new(config.clone());
    let (accept_cancel, accept_tracker) = (cancel.clone(), tracker.clone());
    tracker.spawn(async move {
        loop {
            tokio::select! {
                () = accept_cancel.cancelled() => return,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                        // Over the bound: closed without a word.
                        continue;
                    };
                    let (config, cancel) = (Arc::clone(&shared), accept_cancel.clone());
                    accept_tracker.spawn(async move {
                        serve(stream, config, cancel).await;
                        drop(permit);
                    });
                }
            }
        }
    });
    Ok(RelayHandle {
        config,
        dir: held,
        name: name.to_string(),
        cancel,
        tracker,
    })
}

#[cfg(test)]
mod tests;
