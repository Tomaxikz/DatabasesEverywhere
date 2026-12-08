//! The host side of physical replication for one member: its container, its data directory
//! and the directories a seed builds beside it, the bounded helper that runs the base backup,
//! and the relay with the passfile the standby reads.
//!
//! A seed works on four directories, all inside the member's data directory so that they share
//! its filesystem and its quota: the live PGDATA, `.dbev-stage-<op>` (the copy being built),
//! `.dbev-old-<op>` (the live data moved aside) and `.dbev-failed-<op>` (what a rollback moved
//! aside). Their names derive from the operation id, never from input. Markers say which
//! operation each belongs to; renames are followed by an fsync of the parent.

use std::{
    ffi::{OsStr, OsString},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use futures::future::BoxFuture;
use rustix::fs::FileType;
use secrecy::{ExposeSecret, SecretString};

use super::{
    DockerPrimaryEngine,
    host_fs::Dir,
    relay::{self, RelayConfig, RelayHandle},
};
use crate::{
    config::PathConfig,
    databases::protocol::Protocol,
    runtime::docker::{
        BackupHelperError, BackupHelperSocket, BackupHelperSpec, DockerContainerStatus, DockerEnv,
        DockerInstanceSpec,
    },
    server::paths::InstancePaths,
    subsystems::replicas::{
        engine::{ContainerIdentity, EngineError},
        physical::{CopyOutcome, CopyRequest, DirInfo, Layout, LinkNames},
    },
    utils::backend::backend_socket_path,
};

/// Where a member's data is, as the daemon sees it, and how much it may hold.
pub(crate) struct DataRoot {
    /// The directory the container's data bind points at.
    pub(crate) path: PathBuf,
    /// The disk limit in bytes; zero means none.
    pub(crate) limit_bytes: u64,
}

pub(crate) trait DataRoots: Send + Sync + 'static {
    fn root<'a>(&'a self, instance_id: &'a str) -> BoxFuture<'a, Result<DataRoot, String>>;
    /// The spec a member's container is recreated from, on its existing volume, from the image
    /// with this content identifier, with the relay directory mounted read-only when `relay` is
    /// given. Everything else (user, limits, binds, project label, credentials) is what the
    /// instance already has.
    fn container_spec<'a>(
        &'a self,
        instance_id: &'a str,
        identity: &'a ContainerIdentity,
        relay: Option<&'a Path>,
    ) -> BoxFuture<'a, Result<DockerInstanceSpec, String>>;
}

/// Everything the host-side operations need beyond Docker.
pub(crate) struct HostContext {
    pub(crate) paths: PathConfig,
    pub(crate) roots: Arc<dyn DataRoots>,
    relays: parking_lot::Mutex<std::collections::HashMap<String, Arc<RelayHandle>>>,
}

impl HostContext {
    pub(crate) fn new(paths: PathConfig, roots: Arc<dyn DataRoots>) -> Self {
        Self {
            paths,
            roots,
            relays: parking_lot::Mutex::default(),
        }
    }
}

/// The settings the daemon itself writes with `ALTER SYSTEM` on a primary (the retention limit
/// and the record of what it replaced); a copy of such a primary carries them.
const MANAGED_SETTINGS: [&str; 2] = ["max_slot_wal_keep_size", "dbev.walcap"];

const SOCKET_NAME: &str = ".s.PGSQL.5432";
/// The daemon-owned directory that holds every member's relay socket and passfile, one
/// subdirectory each, under the metadata root. The tenant cannot write there: the container gets
/// its own subdirectory read-only, at this path.
const RELAY_ROOT: &str = "replica-upstream";
const CONTAINER_UPSTREAM: &str = crate::runtime::docker::RELAY_MOUNT_TARGET;

pub(super) const COPY_SCRIPT: &str = "set -eu
test \"$(stat -c '%d:%i' /dbev/staging)\" = \"$DBE_STAGE_ID\" || { echo 'unexpected staging mount' >&2; exit 1; }
umask 077
printf '%s:%s:%s:%s:%s\\n' /up 5432 replication \"$DBE_LINK_ROLE\" \"$DBE_LINK_SECRET\" > /tmp/upstream.pgpass
chmod 600 /tmp/upstream.pgpass
export PGPASSFILE=/tmp/upstream.pgpass
rm -rf /dbev/staging/pgdata /dbev/staging/verified
pg_basebackup --host=/up --port=5432 --username=\"$DBE_LINK_ROLE\" --pgdata=/dbev/staging/pgdata --format=plain --wal-method=stream --slot=\"$DBE_LINK_SLOT\" --checkpoint=fast --manifest-checksums=SHA256 --label=\"$DBE_LINK_LABEL\" --no-password
pg_verifybackup --exit-on-error /dbev/staging/pgdata
touch /dbev/staging/verified
";

fn unavailable(message: &str) -> EngineError {
    EngineError::unavailable(message)
}

fn io_failure(context: &str, error: &std::io::Error) -> EngineError {
    tracing::warn!(%error, context, "a replica host operation failed");
    EngineError::unavailable(format!("{context} failed"))
}

/// An operation id names directories: only a canonical UUID may.
fn op_hex(op_id: &str) -> Result<String, EngineError> {
    uuid::Uuid::parse_str(op_id)
        .map(|uuid| uuid.simple().to_string())
        .map_err(|_| unavailable("the operation id is not a UUID"))
}

pub(super) fn helper_name(hex: &str) -> String {
    format!("dbev_bk_{hex}_seed")
}

fn stage_name(hex: &str) -> String {
    format!(".dbev-stage-{hex}")
}
fn old_name(hex: &str) -> String {
    format!(".dbev-old-{hex}")
}
fn failed_name(hex: &str) -> String {
    format!(".dbev-failed-{hex}")
}
fn tombstone_name(hex: &str) -> String {
    format!(".dbev-gone-{hex}")
}
fn leaf_name(hex: &str) -> String {
    format!(".dbev-leaf-{hex}")
}

/// Where the live PGDATA is, relative to the root: `<major>/docker`, or `data`. Only real
/// directories count, and the daemon's own hidden ones never do.
fn find_pgdata(root: &Dir) -> std::io::Result<Option<PathBuf>> {
    let mut found = Vec::new();
    for (name, kind) in root.entries()? {
        if name.as_bytes().first() == Some(&b'.') || kind != FileType::Directory {
            continue;
        }
        let Some(dir) = root.sub_opt(&name)? else {
            continue;
        };
        if dir.is_file("PG_VERSION") {
            found.push(PathBuf::from(&name));
        } else if let Some(child) = dir.sub_opt("docker")?
            && child.is_file("PG_VERSION")
        {
            found.push(Path::new(&name).join("docker"));
        }
    }
    match found.len() {
        0 => Ok(None),
        1 => Ok(found.pop()),
        _ => Err(std::io::Error::other("more than one data directory")),
    }
}

/// The cluster's system identifier: the first eight bytes of its control file.
fn read_sysid(pgdata: &Dir) -> Option<String> {
    let control = pgdata.sub("global").ok()?.read("pg_control").ok()?;
    let head: [u8; 8] = control.get(..8)?.try_into().ok()?;
    Some(u64::from_ne_bytes(head).to_string())
}

fn live_dir(root: &Dir) -> Result<Option<(PathBuf, Dir)>, EngineError> {
    let Some(relative) =
        find_pgdata(root).map_err(|error| io_failure("finding the live data directory", &error))?
    else {
        return Ok(None);
    };
    let dir = root
        .walk(&relative)
        .map_err(|error| io_failure("opening the live data directory", &error))?;
    Ok(Some((relative, dir)))
}

/// The parent of the live directory and its own name, from the recorded relative place.
fn split_place(relative: &Path) -> Result<(PathBuf, OsString), EngineError> {
    let leaf = relative
        .file_name()
        .map(OsStr::to_os_string)
        .ok_or_else(|| unavailable("the recorded place of the data directory is invalid"))?;
    let mut count = 0;
    for part in relative.components() {
        if !matches!(part, std::path::Component::Normal(_)) {
            return Err(unavailable(
                "the recorded place of the data directory is invalid",
            ));
        }
        count += 1;
    }
    if count > 4 {
        return Err(unavailable(
            "the recorded place of the data directory is invalid",
        ));
    }
    Ok((
        relative.parent().unwrap_or(Path::new("")).to_path_buf(),
        leaf,
    ))
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, EngineError> + Send + 'static,
) -> Result<T, EngineError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| unavailable("a host task did not finish"))?
}

/// The receiver settings the daemon writes: the header comments of the file it replaces, then
/// exactly these two lines.
fn receiver_settings(header: &str, link: &LinkNames) -> String {
    format!(
        "{header}primary_conninfo = 'host={CONTAINER_UPSTREAM} port=5432 user={} passfile={CONTAINER_UPSTREAM}/pgpass application_name={}'\nprimary_slot_name = '{}'\n",
        link.role, link.application, link.slot
    )
}

/// A text file that may be absent; anything else that stops it being read is an error, never
/// an empty file.
fn read_optional(dir: &Dir, name: &str) -> Result<Option<String>, EngineError> {
    match dir.read_string(name) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_failure(
            "reading a configuration file of the copy",
            &error,
        )),
    }
}

/// Settings that would make a copied cluster follow something else, or recover from somewhere
/// the daemon did not configure. `own_receiver` says the receiver settings found are exactly the
/// ones this operation wrote before it was interrupted: only that file's content and the
/// standby signal it goes with are then exempt, every other check still runs.
fn refuse_foreign_recovery(pgdata: &Dir, own_receiver: bool) -> Result<(), EngineError> {
    let conflict = |what: &str| {
        EngineError::rejected(
            "incompatible_cluster",
            format!("The copied cluster carries {what}, which the daemon does not manage."),
        )
    };
    for file in [
        "recovery.signal",
        "recovery.conf",
        "tablespace_map",
        "standby.signal",
    ] {
        let found = pgdata
            .kind(file)
            .map_err(|error| io_failure("looking for recovery files in the copy", &error))?;
        if own_receiver && file == "standby.signal" && found == Some(FileType::RegularFile) {
            continue;
        }
        if found.is_some() {
            return Err(conflict(file));
        }
    }
    if let Some(tablespaces) = pgdata
        .sub_opt("pg_tblspc")
        .map_err(|error| io_failure("opening the copy's tablespaces", &error))?
        && !tablespaces
            .entries()
            .map_err(|error| io_failure("listing the copy's tablespaces", &error))?
            .is_empty()
    {
        return Err(conflict("a tablespace"));
    }
    const KEYS: [&str; 9] = [
        "primary_conninfo",
        "primary_slot_name",
        "restore_command",
        "recovery_target",
        "recovery_end_command",
        "archive_cleanup_command",
        "hot_standby",
        "include",
        "promote_trigger_file",
    ];
    for file in ["postgresql.conf", "postgresql.auto.conf"] {
        if own_receiver && file == "postgresql.auto.conf" {
            continue;
        }
        let Some(text) = read_optional(pgdata, file)? else {
            continue;
        };
        for line in text.lines() {
            let line = line.trim_start();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let key = line
                .split(|c: char| c == '=' || c.is_whitespace())
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            if KEYS.iter().any(|candidate| key.starts_with(candidate)) {
                return Err(conflict("recovery or include settings"));
            }
            if file == "postgresql.auto.conf" && !MANAGED_SETTINGS.contains(&key.as_str()) {
                return Err(conflict("ALTER SYSTEM settings"));
            }
        }
    }
    Ok(())
}

fn write_passfile(
    upstream: &Dir,
    link: &LinkNames,
    secret: &str,
    owner: (u32, u32),
) -> Result<(), EngineError> {
    // The passfile escapes `:` and `\`; the generated secret has neither.
    let line = format!(
        "{CONTAINER_UPSTREAM}:5432:replication:{}:{}\n",
        link.role,
        secret.replace('\\', "\\\\").replace(':', "\\:")
    );
    upstream
        .write("pgpass", &line, owner)
        .map_err(|error| io_failure("writing the passfile", &error))
}

impl DockerPrimaryEngine {
    fn host(&self) -> Result<&Arc<HostContext>, EngineError> {
        self.host
            .as_ref()
            .ok_or_else(|| unavailable("the host paths are not configured"))
    }

    async fn root(&self, instance_id: &str) -> Result<DataRoot, EngineError> {
        self.host()?
            .roots
            .root(instance_id)
            .await
            .map_err(|reason| {
                tracing::warn!(instance_id, %reason, "a member's data root is unavailable");
                unavailable("the member's data directory is unavailable")
            })
    }

    async fn root_dir(&self, instance_id: &str) -> Result<(PathBuf, u64), EngineError> {
        let root = self.root(instance_id).await?;
        Ok((root.path, root.limit_bytes))
    }

    fn sockets(&self, instance_id: &str) -> Result<PathBuf, EngineError> {
        let host = self.host()?;
        InstancePaths::new(&host.paths, instance_id)
            .map(|paths| paths.sockets)
            .map_err(|_| unavailable("the member's socket directory is unavailable"))
    }

    /// The member's relay directory, created if need be: daemon-owned and not writable by the
    /// member, and the only place its relay socket and passfile ever live.
    fn daemon_dir(&self, instance_id: &str) -> Result<Dir, EngineError> {
        uuid::Uuid::parse_str(instance_id)
            .map_err(|_| unavailable("the member id is not a UUID"))?;
        let host = self.host()?;
        let metadata = Dir::open_root(Path::new(&host.paths.metadata_root()))
            .map_err(|error| io_failure("opening the metadata root", &error))?;
        let owner = metadata
            .owner()
            .map_err(|error| io_failure("reading the metadata root's owner", &error))?;
        metadata
            .mkdir(RELAY_ROOT, 0o755, owner)
            .and_then(|root| root.mkdir(instance_id, 0o755, owner))
            .map_err(|error| io_failure("creating the relay directory", &error))
    }

    /// Where the relay directory is, for mounting; the directory itself is created first.
    fn daemon_dir_path(&self, instance_id: &str) -> Result<PathBuf, EngineError> {
        self.daemon_dir(instance_id)?;
        Ok(Path::new(&self.host()?.paths.metadata_root())
            .join(RELAY_ROOT)
            .join(instance_id))
    }

    pub(super) async fn host_layout(
        &self,
        instance_id: &str,
        op_id: &str,
    ) -> Result<Layout, EngineError> {
        let hex = op_hex(op_id)?;
        let (path, _) = self.root_dir(instance_id).await?;
        blocking(move || {
            let root = Dir::open_root(&path)
                .map_err(|error| io_failure("opening the data root", &error))?;
            let live = live_dir(&root)?.map(|(_, pg)| DirInfo {
                system_identifier: read_sysid(&pg),
                marker: pg.marker(".dbev-op"),
                standby_signal: pg.is_file("standby.signal"),
                verified: false,
            });
            let stage = root
                .sub_opt(stage_name(&hex))
                .map_err(|error| io_failure("opening the stage", &error))?
                .map(|stage| {
                    let pgdata = stage.sub_opt("pgdata").ok().flatten();
                    DirInfo {
                        system_identifier: pgdata.as_ref().and_then(read_sysid),
                        marker: stage.marker("op"),
                        standby_signal: pgdata
                            .as_ref()
                            .is_some_and(|pg| pg.is_file("standby.signal")),
                        verified: stage.is_file("verified"),
                    }
                });
            let old = root
                .sub_opt(old_name(&hex))
                .map_err(|error| io_failure("opening the saved directory", &error))?
                .map(|old| DirInfo {
                    system_identifier: read_sysid(&old),
                    marker: old.marker(".dbev-old-of"),
                    standby_signal: old.is_file("standby.signal"),
                    verified: false,
                });
            Ok(Layout { live, stage, old })
        })
        .await
    }

    pub(super) async fn host_fingerprint(&self, instance_id: &str) -> Result<String, EngineError> {
        let (path, _) = self.root_dir(instance_id).await?;
        blocking(move || {
            let root = Dir::open_root(&path)
                .map_err(|error| io_failure("opening the data root", &error))?;
            let (_, pg) =
                live_dir(&root)?.ok_or_else(|| unavailable("there is no live data directory"))?;
            let bytes = pg
                .sub("global")
                .and_then(|global| global.read("pg_control"))
                .map_err(|error| io_failure("reading the control file", &error))?;
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
            Ok(hex::encode(digest.as_ref()))
        })
        .await
    }

    pub(super) async fn host_prepare_stage(
        &self,
        instance_id: &str,
        op_id: &str,
    ) -> Result<(), EngineError> {
        let hex = op_hex(op_id)?;
        let (path, _) = self.root_dir(instance_id).await?;
        let op_id = op_id.to_string();
        blocking(move || {
            let root = Dir::open_root(&path)
                .map_err(|error| io_failure("opening the data root", &error))?;
            let owner = root
                .owner()
                .map_err(|error| io_failure("reading the data root's owner", &error))?;
            // Where the live data goes back to, recorded before anything moves.
            if !root.exists(leaf_name(&hex)) {
                let (relative, _) = live_dir(&root)?
                    .ok_or_else(|| unavailable("there is no live data directory"))?;
                root.write(leaf_name(&hex), relative.as_os_str().as_bytes(), owner)
                    .map_err(|error| io_failure("recording the data directory's place", &error))?;
            }
            root.remove_tree(stage_name(&hex))
                .map_err(|error| io_failure("clearing the stage", &error))?;
            let stage = root
                .mkdir(stage_name(&hex), 0o700, owner)
                .map_err(|error| io_failure("creating the stage", &error))?;
            stage
                .write("op", &op_id, owner)
                .map_err(|error| io_failure("marking the stage", &error))?;
            root.sync()
                .map_err(|error| io_failure("syncing the data root", &error))
        })
        .await
    }

    pub(super) async fn host_copy_stage(
        &self,
        member_id: &str,
        request: CopyRequest<'_>,
    ) -> Result<CopyOutcome, EngineError> {
        let hex = op_hex(request.op_id)?;
        let (root_path, _) = self.root_dir(member_id).await?;
        let relay_dir = self.daemon_dir_path(member_id)?;
        // The image the member's container was created from, by content identifier: the helper
        // runs exactly that, whatever a tag points to by then.
        let image = self
            .docker
            .container_immutable_image_id(Protocol::Postgres, member_id)
            .await
            .map_err(|_| unavailable("the member's image could not be read"))?
            .ok_or_else(|| unavailable("the member's image could not be read"))?;
        let (check_path, check_hex, op) =
            (root_path.clone(), hex.clone(), request.op_id.to_string());
        // Docker binds a pathname. Keep the directory open and let the helper verify the
        // actual mount against this descriptor before it writes or removes anything.
        let (stage, owner, stage_id) = blocking(move || {
            let root = Dir::open_root(&check_path)
                .map_err(|error| io_failure("opening the data root", &error))?;
            let owner = root
                .owner()
                .map_err(|error| io_failure("reading the data root's owner", &error))?;
            let stage = root
                .sub(stage_name(&check_hex))
                .map_err(|error| io_failure("opening the stage", &error))?;
            if stage.marker("op").as_deref() != Some(op.as_str()) {
                return Err(unavailable("the stage belongs to another operation"));
            }
            if stage.owner().ok() != Some(owner) {
                return Err(unavailable("the stage is not owned by the database user"));
            }
            let (device, inode) = stage
                .identity()
                .map_err(|error| io_failure("reading the stage's identity", &error))?;
            Ok((Arc::new(stage), owner, format!("{device}:{inode}")))
        })
        .await?;
        let label = format!("dbev-{hex}");
        let spec = BackupHelperSpec {
            owner: Some(owner),
            name: helper_name(&hex),
            instance_id: member_id.to_string(),
            image,
            socket: Some(BackupHelperSocket {
                source: relay_dir,
                target: "/up".to_string(),
            }),
            data: None,
            staging_dir: root_path.join(stage_name(&hex)),
            staging_read_only: false,
            script: COPY_SCRIPT.to_string(),
            environment: vec![
                DockerEnv::plain("DBE_STAGE_ID", &stage_id),
                DockerEnv::plain("DBE_LINK_ROLE", &request.link.role),
                DockerEnv::new(
                    "DBE_LINK_SECRET",
                    SecretString::from(request.secret.expose_secret().to_string()),
                ),
                DockerEnv::plain("DBE_LINK_SLOT", &request.link.slot),
                DockerEnv::plain("DBE_LINK_LABEL", &label),
            ],
            timeout: request.deadline,
            max_staging_bytes: request.max_bytes,
        };
        let run = self.docker.run_backup_helper(&spec);
        tokio::pin!(run);
        let mut ticker = tokio::time::interval(Duration::from_secs(2));
        let measure = |stage: Arc<Dir>| async move {
            tokio::task::spawn_blocking(move || stage.tree_bytes())
                .await
                .map_err(|_| unavailable("a host task did not finish"))?
                .map_err(|error| io_failure("measuring the copy", &error))
        };
        let outcome = loop {
            tokio::select! {
                result = &mut run => break Some(result),
                () = request.cancel.cancelled() => break None,
                _ = ticker.tick() => {
                    // A tick that cannot measure leaves the last figure; the final one must.
                    if let Ok(bytes) = measure(Arc::clone(&stage)).await {
                        request.progress.store(bytes, std::sync::atomic::Ordering::SeqCst);
                    }
                }
            }
        };
        match outcome {
            None => Ok(CopyOutcome::Cancelled),
            Some(Ok(_)) => {
                let checked = Arc::clone(&stage);
                let verified = blocking(move || {
                    let pg = checked
                        .sub("pgdata")
                        .map_err(|error| io_failure("opening the copy", &error))?;
                    Ok(checked.is_file("verified") && pg.is_file("PG_VERSION"))
                })
                .await?;
                if verified {
                    request
                        .progress
                        .store(measure(stage).await?, std::sync::atomic::Ordering::SeqCst);
                    Ok(CopyOutcome::Verified)
                } else {
                    Err(unavailable("the base backup did not leave a verified copy"))
                }
            }
            Some(Err(error @ BackupHelperError::RemovalUnconfirmed { .. })) => {
                tracing::warn!(instance_id = member_id, op_id = request.op_id, %error, "a base backup helper could not be removed");
                Err(EngineError::Unsettled(
                    "the base backup helper could not be confirmed gone; the operation stays blocked until it is".to_string(),
                ))
            }
            Some(Err(BackupHelperError::Cancelled)) => Ok(CopyOutcome::Cancelled),
            Some(Err(error)) => {
                tracing::warn!(%error, "a base backup failed");
                Err(unavailable("the base backup failed"))
            }
        }
    }

    pub(super) async fn host_kill_copy(
        &self,
        member_id: &str,
        op_id: &str,
    ) -> Result<(), EngineError> {
        let hex = op_hex(op_id)?;
        self.docker
            .remove_backup_helper(&helper_name(&hex))
            .await
            .map_err(|error| {
                tracing::warn!(instance_id = member_id, %op_id, %error, "a base backup helper could not be removed");
                EngineError::Unsettled(
                    "the base backup helper could not be confirmed gone; the operation stays blocked until it is".to_string(),
                )
            })
    }

    pub(super) async fn host_configure_standby(
        &self,
        instance_id: &str,
        op_id: &str,
        link: &LinkNames,
        secret: &SecretString,
    ) -> Result<(), EngineError> {
        let hex = op_hex(op_id)?;
        let (path, _) = self.root_dir(instance_id).await?;
        let relay_dir = self.daemon_dir(instance_id)?;
        let (op_id, link, secret) = (
            op_id.to_string(),
            link.clone(),
            secret.expose_secret().to_string(),
        );
        blocking(move || {
            let root = Dir::open_root(&path)
                .map_err(|error| io_failure("opening the data root", &error))?;
            let owner = root
                .owner()
                .map_err(|error| io_failure("reading the data root's owner", &error))?;
            let stage = root
                .sub(stage_name(&hex))
                .map_err(|error| io_failure("opening the stage", &error))?;
            if stage.marker("op").as_deref() != Some(op_id.as_str()) || !stage.is_file("verified") {
                return Err(unavailable("the stage is not a verified copy"));
            }
            let pg = stage
                .sub("pgdata")
                .map_err(|error| io_failure("opening the copy", &error))?;
            let current = read_optional(&pg, "postgresql.auto.conf")?.unwrap_or_default();
            let header: String = current
                .lines()
                .filter(|line| {
                    let line = line.trim_start();
                    line.starts_with('#')
                        || line.split_once('=').is_some_and(|(key, _)| {
                            MANAGED_SETTINGS.contains(&key.trim().to_ascii_lowercase().as_str())
                        })
                })
                .map(|line| format!("{line}\n"))
                .collect();
            let settings = receiver_settings(&header, &link);
            // Settings this operation wrote before it was interrupted are its own, not a foreign
            // configuration: exactly its text. Whatever else it had not yet written is written now.
            refuse_foreign_recovery(&pg, current == settings)?;
            pg.write("postgresql.auto.conf", &settings, owner)
                .map_err(|error| io_failure("writing the receiver settings", &error))?;
            pg.write("standby.signal", "", owner)
                .map_err(|error| io_failure("writing the standby signal", &error))?;
            pg.write(".dbev-op", &op_id, owner)
                .map_err(|error| io_failure("marking the standby", &error))?;
            // The passfile: the secret leaves the daemon only for the receiver that reads it, in
            // the daemon-owned directory the container sees read-only.
            write_passfile(&relay_dir, &link, &secret, owner)
        })
        .await
    }

    pub(super) async fn host_save_old(
        &self,
        instance_id: &str,
        op_id: &str,
    ) -> Result<(), EngineError> {
        let hex = op_hex(op_id)?;
        let (path, _) = self.root_dir(instance_id).await?;
        let op_id = op_id.to_string();
        blocking(move || {
            let root = Dir::open_root(&path)
                .map_err(|error| io_failure("opening the data root", &error))?;
            let owner = root
                .owner()
                .map_err(|error| io_failure("reading the data root's owner", &error))?;
            let (relative, live) =
                live_dir(&root)?.ok_or_else(|| unavailable("there is no live data directory"))?;
            if root.exists(old_name(&hex)) {
                return Err(unavailable("a saved directory already exists"));
            }
            live.write(".dbev-old-of", &op_id, owner)
                .map_err(|error| io_failure("marking the saved directory", &error))?;
            let (parent, leaf) = split_place(&relative)?;
            let parent = root
                .walk(&parent)
                .map_err(|error| io_failure("opening the data directory's parent", &error))?;
            parent
                .rename_to(&leaf, &root, old_name(&hex))
                .map_err(|error| io_failure("saving the live directory", &error))
        })
        .await
    }

    pub(super) async fn host_install_stage(
        &self,
        instance_id: &str,
        op_id: &str,
    ) -> Result<(), EngineError> {
        let hex = op_hex(op_id)?;
        let (path, _) = self.root_dir(instance_id).await?;
        let op_id = op_id.to_string();
        blocking(move || {
            let root = Dir::open_root(&path)
                .map_err(|error| io_failure("opening the data root", &error))?;
            let owner = root
                .owner()
                .map_err(|error| io_failure("reading the data root's owner", &error))?;
            let stage = root
                .sub(stage_name(&hex))
                .map_err(|error| io_failure("opening the stage", &error))?;
            if stage.marker("op").as_deref() != Some(op_id.as_str()) {
                return Err(unavailable("the stage belongs to another operation"));
            }
            let leaf = root
                .read_place(leaf_name(&hex))
                .map_err(|error| io_failure("reading the data directory's place", &error))?
                .ok_or_else(|| unavailable("the place of the data directory was not recorded"))?;
            let (parent, leaf) = split_place(&leaf)?;
            if find_pgdata(&root)
                .map_err(|error| io_failure("finding the live data directory", &error))?
                .is_some()
            {
                return Err(unavailable("the live directory is in the way"));
            }
            let pg = stage
                .sub("pgdata")
                .map_err(|error| io_failure("opening the staged data directory", &error))?;
            if !stage.is_file("verified")
                || !pg.is_file("standby.signal")
                || pg.marker(".dbev-op").as_deref() != Some(op_id.as_str())
            {
                return Err(unavailable(
                    "the staged data is not the verified standby for this operation",
                ));
            }
            let mut target = root
                .try_clone()
                .map_err(|error| io_failure("opening the data root", &error))?;
            for part in parent.components() {
                let std::path::Component::Normal(name) = part else {
                    return Err(unavailable(
                        "the recorded place of the data directory is invalid",
                    ));
                };
                target = target
                    .mkdir(name, 0o755, owner)
                    .map_err(|error| io_failure("creating the data directory's parent", &error))?;
            }
            stage
                .rename_to("pgdata", &target, &leaf)
                .map_err(|error| io_failure("installing the stage", &error))
        })
        .await
    }

    pub(super) async fn host_restore_old(
        &self,
        instance_id: &str,
        op_id: &str,
    ) -> Result<(), EngineError> {
        let hex = op_hex(op_id)?;
        let (path, _) = self.root_dir(instance_id).await?;
        let op_id = op_id.to_string();
        blocking(move || {
            let root = Dir::open_root(&path)
                .map_err(|error| io_failure("opening the data root", &error))?;
            let place = root
                .read_place(leaf_name(&hex))
                .map_err(|error| io_failure("reading the data directory's place", &error))?;
            let old = root
                .sub_opt(old_name(&hex))
                .map_err(|error| io_failure("opening the saved directory", &error))?;
            // The place to put it back is checked before anything moves.
            let target = place.as_deref().map(split_place).transpose()?;
            if old.is_some() && target.is_none() {
                return Err(unavailable(
                    "the place of the data directory was not recorded",
                ));
            }
            let installed = live_dir(&root)?
                .filter(|(_, pg)| pg.marker(".dbev-op").as_deref() == Some(op_id.as_str()));
            // Nothing is moved aside unless the saved data to put back is there and is this
            // operation's.
            if installed.is_some()
                && !old.as_ref().is_some_and(|old| {
                    old.marker(".dbev-old-of").as_deref() == Some(op_id.as_str())
                })
            {
                return Err(unavailable("the saved directory to restore is missing"));
            }
            if let Some((relative, _)) = installed {
                let (parent, leaf) = split_place(&relative)?;
                root.remove_tree(failed_name(&hex))
                    .map_err(|error| io_failure("clearing a failed directory", &error))?;
                let parent = root
                    .walk(&parent)
                    .map_err(|error| io_failure("opening the data directory's parent", &error))?;
                parent
                    .rename_to(&leaf, &root, failed_name(&hex))
                    .map_err(|error| io_failure("setting the installed copy aside", &error))?;
            }
            if let Some(old) = old {
                if old.marker(".dbev-old-of").as_deref() != Some(op_id.as_str()) {
                    return Err(unavailable(
                        "the saved directory belongs to another operation",
                    ));
                }
                drop(old);
                let (parent, leaf) = target.ok_or_else(|| {
                    unavailable("the place of the data directory was not recorded")
                })?;
                let owner = root
                    .owner()
                    .map_err(|error| io_failure("reading the data root's owner", &error))?;
                let mut target = root
                    .try_clone()
                    .map_err(|error| io_failure("opening the data root", &error))?;
                for part in parent.components() {
                    let std::path::Component::Normal(name) = part else {
                        return Err(unavailable(
                            "the recorded place of the data directory is invalid",
                        ));
                    };
                    target = target.mkdir(name, 0o755, owner).map_err(|error| {
                        io_failure("creating the data directory's parent", &error)
                    })?;
                }
                // The marker stays through the rename, so an interrupted restore is retried
                // with its evidence intact.
                root.rename_to(old_name(&hex), &target, &leaf)
                    .map_err(|error| io_failure("restoring the saved directory", &error))?;
            }
            if let Some((_, live)) = live_dir(&root)? {
                live.remove_file(".dbev-old-of")
                    .map_err(|error| io_failure("clearing the restore marker", &error))?;
            }
            root.sync()
                .map_err(|error| io_failure("syncing the data root", &error))
        })
        .await
    }

    pub(super) async fn host_discard_stage(
        &self,
        instance_id: &str,
        op_id: &str,
        expect_sysid: Option<&str>,
    ) -> Result<(), EngineError> {
        let hex = op_hex(op_id)?;
        let (path, _) = self.root_dir(instance_id).await?;
        let (op_id, expect) = (op_id.to_string(), expect_sysid.map(str::to_string));
        blocking(move || {
            let root = Dir::open_root(&path)
                .map_err(|error| io_failure("opening the data root", &error))?;
            root.remove_tree(stage_name(&hex))
                .map_err(|error| io_failure("deleting the stage", &error))?;
            // What a rollback set aside is deleted only once the data it replaced is back in
            // place: a live directory that is not this operation's, at the recorded place, and
            // the cluster that was expected there.
            if root.exists(failed_name(&hex)) {
                let place = root
                    .read_place(leaf_name(&hex))
                    .map_err(|error| io_failure("reading the data directory's place", &error))?;
                let restored = match (live_dir(&root)?, place, &expect) {
                    (Some((relative, pg)), Some(place), Some(expect)) => {
                        relative == place
                            && pg.marker(".dbev-op").as_deref() != Some(op_id.as_str())
                            && read_sysid(&pg).as_deref() == Some(expect.as_str())
                    }
                    _ => false,
                };
                if !restored {
                    return Err(unavailable(
                        "the set-aside copy is kept: the original data is not back in place",
                    ));
                }
                root.remove_tree(failed_name(&hex))
                    .map_err(|error| io_failure("deleting the set-aside copy", &error))?;
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn host_delete_old(
        &self,
        instance_id: &str,
        op_id: &str,
    ) -> Result<(), EngineError> {
        let hex = op_hex(op_id)?;
        let (path, _) = self.root_dir(instance_id).await?;
        let op_id = op_id.to_string();
        blocking(move || {
            let root = Dir::open_root(&path)
                .map_err(|error| io_failure("opening the data root", &error))?;
            // The saved directory is renamed, in one step, to a tombstone named for this
            // operation, and only the tombstone is deleted. Its marker is checked before the
            // rename; the tombstone's existence is the durable record that the deletion was
            // started, so an interruption anywhere in the (long) recursive deletion resumes it
            // instead of rejecting a half-deleted tree for lacking its marker.
            if let Some(old) = root
                .sub_opt(old_name(&hex))
                .map_err(|error| io_failure("opening the saved directory", &error))?
            {
                if old.marker(".dbev-old-of").as_deref() != Some(op_id.as_str()) {
                    return Err(unavailable(
                        "the saved directory belongs to another operation",
                    ));
                }
                drop(old);
                root.rename_to(old_name(&hex), &root, tombstone_name(&hex))
                    .map_err(|error| io_failure("retiring the saved directory", &error))?;
            }
            root.remove_tree(tombstone_name(&hex))
                .map_err(|error| io_failure("deleting the saved directory", &error))?;
            root.remove_tree(leaf_name(&hex))
                .map_err(|error| io_failure("deleting the place record", &error))?;
            if let Some((_, live)) = live_dir(&root)? {
                live.remove_file(".dbev-op")
                    .map_err(|error| io_failure("clearing the standby marker", &error))?;
            }
            root.sync()
                .map_err(|error| io_failure("syncing the data root", &error))
        })
        .await
    }

    /// A stopped member's data directory is made a read-only standby with no upstream (`on`) or
    /// back (`off`).
    pub(super) async fn host_park(
        &self,
        instance_id: &str,
        parked: bool,
    ) -> Result<(), EngineError> {
        let (path, _) = self.root_dir(instance_id).await?;
        blocking(move || {
            let root = Dir::open_root(&path)
                .map_err(|error| io_failure("opening the data root", &error))?;
            let owner = root
                .owner()
                .map_err(|error| io_failure("reading the data root's owner", &error))?;
            let (_, live) =
                live_dir(&root)?.ok_or_else(|| unavailable("there is no live data directory"))?;
            if parked {
                live.write("standby.signal", "", owner)
                    .map_err(|error| io_failure("parking the member", &error))
            } else {
                live.remove_file("standby.signal")
                    .map_err(|error| io_failure("unparking the member", &error))
            }
        })
        .await
    }

    pub(super) async fn host_headroom(&self, instance_id: &str) -> Result<u64, EngineError> {
        let (path, limit_bytes) = self.root_dir(instance_id).await?;
        blocking(move || {
            let root = Dir::open_root(&path)
                .map_err(|error| io_failure("opening the data root", &error))?;
            let stat = rustix::fs::fstatvfs(root.fd())
                .map_err(|error| io_failure("reading free space", &std::io::Error::from(error)))?;
            let free = stat.f_bavail.saturating_mul(stat.f_frsize);
            if limit_bytes == 0 {
                return Ok(free);
            }
            let used = root
                .tree_bytes()
                .map_err(|error| io_failure("measuring the data directory", &error))?;
            Ok(free.min(limit_bytes.saturating_sub(used)))
        })
        .await
    }

    pub(super) async fn host_stop(&self, instance_id: &str) -> Result<(), EngineError> {
        match self.docker.stop(Protocol::Postgres, instance_id).await {
            Ok(_) => {}
            Err(error) if error.is_not_found() || error.is_not_running() => {}
            Err(error) => {
                tracing::warn!(%error, "a member could not be stopped");
                return Err(unavailable("the member's database could not be stopped"));
            }
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            match self
                .docker
                .inspect_instance(Protocol::Postgres, instance_id)
                .await
            {
                Ok(inspection) if inspection.status == DockerContainerStatus::Running => {}
                Ok(_) => return Ok(()),
                Err(error) if error.is_not_found() => return Ok(()),
                Err(_) => return Err(unavailable("the member's state could not be read")),
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(unavailable("the member's database is still running"));
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    pub(super) async fn host_relay_open(
        &self,
        member_id: &str,
        serving_id: &str,
        link: &LinkNames,
        secret: &SecretString,
    ) -> Result<(), EngineError> {
        let host = self.host()?;
        let config = RelayConfig {
            role: link.role.clone(),
            slot: link.slot.clone(),
            application: link.application.clone(),
            upstream: backend_socket_path(&self.sockets(serving_id)?, Protocol::Postgres),
        };
        let (root_path, _) = self.root_dir(member_id).await?;
        let owner = {
            let path = root_path.clone();
            blocking(move || {
                Dir::open_root(&path)
                    .and_then(|root| root.owner())
                    .map_err(|error| io_failure("reading the data root's owner", &error))
            })
            .await?
        };
        // Socket and passfile live in the member's daemon-owned relay directory, which the
        // container sees read-only. The socket belongs to the database user so it can connect.
        let dir = self.daemon_dir(member_id)?;
        let pinned = dir
            .try_clone()
            .map_err(|error| io_failure("pinning the relay directory", &error))?;
        let (link, secret) = (link.clone(), secret.expose_secret().to_string());
        blocking(move || write_passfile(&pinned, &link, &secret, owner)).await?;
        let existing = host.relays.lock().get(member_id).cloned();
        if existing.as_ref().is_some_and(|relay| relay.serves(&config)) {
            return Ok(());
        }
        let stale = host.relays.lock().remove(member_id);
        if let Some(old) = stale {
            old.close().await;
        }
        let handle = relay::open(config, &dir, SOCKET_NAME, Some(owner))
            .map_err(|error| io_failure("opening the relay", &error))?;
        host.relays
            .lock()
            .insert(member_id.to_string(), Arc::new(handle));
        Ok(())
    }

    pub(super) async fn host_relay_close(&self, member_id: &str) -> Result<(), EngineError> {
        let host = self.host()?;
        let handle = host.relays.lock().remove(member_id);
        if let Some(handle) = handle {
            handle.close().await;
        }
        // With no upstream the passfile has no reader: the secret does not stay on disk.
        let dir = self.daemon_dir(member_id)?;
        blocking(move || {
            dir.remove_file("pgpass")
                .map_err(|error| io_failure("removing the passfile", &error))
        })
        .await
    }

    /// The identity of the member's container as it is now, if it exists.
    pub(super) async fn host_container_identity(
        &self,
        member_id: &str,
    ) -> Result<Option<ContainerIdentity>, EngineError> {
        let current = self
            .docker
            .container_recreation_state(Protocol::Postgres, member_id, CONTAINER_UPSTREAM, None)
            .await
            .map_err(|_| unavailable("the member's container could not be inspected"))?;
        Ok(current.map(|container| ContainerIdentity {
            image_id: container.image_id,
            project_id: container.project_id,
        }))
    }

    /// Makes the member's container what the persisted state says: present, running the
    /// recorded image, and with the relay directory bound read-only from the daemon's own
    /// directory exactly when `mounted`. Existence, bind source and access mode are compared
    /// together, and an absent container is a different case from an absent mount. Whatever
    /// differs is recreated on the existing volume from the persisted identity (never from the
    /// container, which may be gone) and left stopped. Idempotent, so an interrupted
    /// recreation is simply run again.
    pub(super) async fn host_reconcile_container(
        &self,
        member_id: &str,
        identity: &ContainerIdentity,
        mounted: bool,
    ) -> Result<(), EngineError> {
        let host = self.host()?;
        let wanted = if mounted {
            Some(self.daemon_dir_path(member_id)?)
        } else {
            None
        };
        let inspect = || async {
            self.docker
                .container_recreation_state(
                    Protocol::Postgres,
                    member_id,
                    CONTAINER_UPSTREAM,
                    wanted.as_deref(),
                )
                .await
                .map_err(|_| unavailable("the member's container could not be inspected"))
        };
        let project_id = identity.project_id.as_deref();
        if let Some(current) = inspect().await? {
            if current.matches(&identity.image_id, project_id) {
                return Ok(());
            }
            self.host_stop(member_id).await?;
        }
        let spec = host
            .roots
            .container_spec(member_id, identity, wanted.as_deref())
            .await
            .map_err(|reason| {
                tracing::warn!(instance_id = member_id, %reason, "a member's container spec could not be built");
                unavailable("the member's container could not be described")
            })?;
        match self.docker.delete(Protocol::Postgres, member_id).await {
            Ok(_) => {}
            Err(error) if error.is_not_found() => {}
            Err(error) => {
                tracing::warn!(%error, "a member's container could not be removed");
                return Err(unavailable("the member's container could not be removed"));
            }
        }
        self.docker.create(&spec).await.map_err(|error| {
            tracing::warn!(%error, "a member's container could not be created");
            unavailable("the member's container could not be recreated")
        })?;
        if !inspect()
            .await?
            .is_some_and(|created| created.matches(&identity.image_id, project_id))
        {
            return Err(unavailable(
                "the recreated container does not match the recorded image, project and relay bind",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
