//! What the replica service needs from a database engine, kept behind one object-safe
//! trait so the journal and recovery logic is testable without a server and the PostgreSQL
//! specifics (SQL, psql scripts, catalogs) stay in `databases::postgres::replicas`.

use futures::future::BoxFuture;
use secrecy::SecretString;

use super::physical::{
    Barrier, Capacity, ConversionPlan, CopyOutcome, CopyRequest, Emptiness, Layout, LinkInstall,
    LinkNames, LinkState, SenderStatus, SlotInfo, StandbyStatus,
};
use crate::{
    databases::postgres::replicas::identity::ClusterIdentity, server::metadata::InstanceMetadata,
};

/// What a container is rebuilt from: the immutable image it runs and the project label it
/// carries. Recorded when the member is enrolled, so a container that is gone can be created
/// again from persisted data alone.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct ContainerIdentity {
    pub(crate) image_id: String,
    #[serde(default)]
    pub(crate) project_id: Option<String>,
}

/// The database being driven: its stored identity and the credentials the daemon already
/// holds for it. Nothing here is created for the proxy.
#[derive(Clone)]
pub(crate) struct MemberTarget {
    pub(crate) instance_id: String,
    pub(crate) database: String,
    /// The tenant login that owns the database.
    pub(crate) owner: String,
    pub(crate) admin_password: SecretString,
    pub(crate) tenant_password: SecretString,
}

impl std::fmt::Debug for MemberTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MemberTarget")
            .field("instance_id", &self.instance_id)
            .field("database", &self.database)
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

impl MemberTarget {
    pub(crate) fn from_metadata(metadata: &InstanceMetadata) -> Result<Self, EngineError> {
        let secret = |value: &Option<String>| {
            value
                .as_deref()
                .filter(|value| !value.is_empty())
                .map(|value| SecretString::from(value.to_string()))
        };
        match (
            secret(&metadata.postgres_admin_password),
            secret(&metadata.tenant_password),
        ) {
            (Some(admin_password), Some(tenant_password)) => Ok(Self {
                instance_id: metadata.instance_id.clone(),
                database: metadata.database.name.clone(),
                owner: metadata.database.username.clone(),
                admin_password,
                tenant_password,
            }),
            _ => Err(EngineError::rejected(
                "member_credentials_unavailable",
                "The database's stored credentials are incomplete; reset its password first.",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoginState {
    Missing,
    /// A role carrying this proxy's ownership marker.
    Managed,
    /// A role of the same name that the daemon did not create.
    Foreign,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum EngineError {
    /// The database answered and the answer is a definite no. Nothing further is pending.
    #[error("{message}")]
    Rejected { code: &'static str, message: String },
    /// The outcome is unknown: the runtime was unreachable, timed out or answered
    /// something unrecognisable. The caller keeps its fences and retries or rolls back.
    #[error("{0}")]
    Unavailable(String),
    /// The database reached is not the one the operation was recorded against. Nothing was
    /// changed, and nothing may be: the operation blocks until an operator resolves it.
    #[error("{0}")]
    Mismatch(String),
    /// A privileged execution ended ambiguously and its backend could not be confirmed gone.
    /// Nothing may be decided, rolled back or retried until a later check confirms it ended.
    #[error("{0}")]
    Unsettled(String),
}

impl EngineError {
    pub(crate) fn rejected(code: &'static str, message: impl Into<String>) -> Self {
        Self::Rejected {
            code,
            message: message.into(),
        }
    }

    pub(crate) fn unavailable(message: impl Into<String>) -> Self {
        Self::Unavailable(message.into())
    }

    pub(crate) fn mismatch() -> Self {
        Self::Mismatch(
            "The database is no longer the cluster this proxy enrolled; nothing was changed."
                .to_string(),
        )
    }
}

pub(crate) type EngineResult<'a, T> = BoxFuture<'a, Result<T, EngineError>>;

/// Every operation is idempotent: repeating it after a crash reaches the same state. Every
/// operation that changes the database takes the identity the operation was recorded against
/// and refuses, inside the same database session as the change, if the database it reached
/// is a different one.
pub(crate) trait ReplicaEngine: PhysicalEngine {
    /// Whether the member's container is running.
    fn is_running<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, bool>;
    /// Reads and validates the cluster's identity against the instance's stored one.
    fn inspect<'a>(&'a self, member: &'a MemberTarget) -> EngineResult<'a, ClusterIdentity>;
    fn login_state<'a>(
        &'a self,
        member: &'a MemberTarget,
        login: &'a str,
        marker: &'a str,
    ) -> EngineResult<'a, LoginState>;
    /// Creates the restricted proxy login or adopts the one this proxy already created,
    /// repairs it to exactly the allowed attributes and memberships, verifies that, and
    /// returns the role's OID. A foreign role of the same name is a rejection.
    fn install_login<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        login: &'a str,
        marker: &'a str,
        password: &'a SecretString,
    ) -> EngineResult<'a, u32>;
    /// Checks that the login is still the role that was installed (`role_oid`), carries the
    /// marker, has exactly the restricted attributes, belongs to no role but the tenant
    /// role, has no members, owns nothing and has no settings but its session role.
    fn verify_login<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        login: &'a str,
        marker: &'a str,
        role_oid: u32,
    ) -> EngineResult<'a, ()>;
    /// Logs in as the proxy login and checks its identity. `false` means the password was
    /// rejected; a login that works but is not the restricted identity is an error.
    fn probe_login<'a>(
        &'a self,
        member: &'a MemberTarget,
        login: &'a str,
        password: &'a SecretString,
    ) -> EngineResult<'a, bool>;
    /// Changes the password of the managed role with this OID (which must still bear the marker).
    fn set_password<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        login: &'a str,
        marker: &'a str,
        role_oid: u32,
        password: &'a SecretString,
    ) -> EngineResult<'a, ()>;
    /// Ends every maintenance backend a previous execution left behind (a supervisor that is
    /// gone, a daemon that restarted) and confirms none remains. Run before an operation
    /// resumes anything.
    fn settle_orphans<'a>(&'a self, member: &'a MemberTarget) -> EngineResult<'a, ()>;
    /// Ends the login's sessions, hands anything it owns to the tenant role and drops it.
    /// Tenant-local cleanup is proven possible before the login is closed.
    /// `role_oid` is the managed role's recorded OID: a role with another identity is never
    /// touched, however it is named.
    fn remove_login<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        login: &'a str,
        marker: &'a str,
        role_oid: Option<u32>,
    ) -> EngineResult<'a, ()>;
    /// Sets the authoritative original tenant credential on the verified owner role. The
    /// application may have changed it through the proxy; this undoes that.
    fn restore_original<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
    ) -> EngineResult<'a, ()>;
    /// Whether the member's original tenant credential still logs in.
    fn probe_original<'a>(&'a self, member: &'a MemberTarget) -> EngineResult<'a, bool>;
}

/// What physical replication needs from the engine: the primary's side of a link, standbys,
/// the member's container and data directories, and the relay. Like `ReplicaEngine`, every
/// operation is idempotent and every one that changes a database takes the identity it was
/// recorded against.
pub(crate) trait PhysicalEngine: Send + Sync + 'static {
    // ---- What a replica add needs to know before it fences anything ----

    /// Whether the member's own database holds nothing but what a fresh dedicated cluster
    /// holds. Read-only; a check that cannot complete is an error, never "empty".
    fn emptiness<'a>(&'a self, member: &'a MemberTarget) -> EngineResult<'a, Emptiness>;
    /// What the serving primary has to offer a new link: sender and slot capacity, WAL level,
    /// database size, prepared transactions and unlogged relations.
    fn capacity<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
    ) -> EngineResult<'a, Capacity>;

    // ---- The serving primary's side of a member's link ----

    fn link_state<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        link: &'a LinkNames,
        marker: &'a str,
    ) -> EngineResult<'a, LinkState>;
    /// Creates or adopts the member's replication role (marked, restricted, with this
    /// client-computed verifier) and its physical slot (recreated if its WAL was lost), makes the
    /// primary's HBA name exactly the `active` links, caps the WAL any slot may retain at
    /// `wal_keep_bytes` (never raising an existing smaller cap), and verifies all three.
    fn install_link<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        link: &'a LinkNames,
        marker: &'a str,
        install: LinkInstall<'a>,
    ) -> EngineResult<'a, ()>;
    /// Ends the link's stream, drops its slot (and confirms it is gone), drops its role if it
    /// carries the marker, and leaves the HBA naming exactly `remaining`.
    fn remove_link<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        link: &'a LinkNames,
        marker: &'a str,
        remaining: &'a [LinkNames],
    ) -> EngineResult<'a, ()>;
    /// Every slot of the daemon's naming, to find one nothing owns.
    fn slots<'a>(&'a self, serving: &'a MemberTarget) -> EngineResult<'a, Vec<SlotInfo>>;
    fn sender_status<'a>(
        &'a self,
        serving: &'a MemberTarget,
        link: &'a LinkNames,
    ) -> EngineResult<'a, SenderStatus>;
    /// Writes a WAL record on the primary, flushes, and returns the flush position with the
    /// cluster and timeline it belongs to.
    fn barrier<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
    ) -> EngineResult<'a, Barrier>;
    /// Ends every session of the proxy login and the tenant role and confirms none remains.
    /// A prepared transaction makes it a rejection.
    fn drain_clients<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        roles: &'a [String],
    ) -> EngineResult<'a, ()>;

    // ---- A standby ----

    fn standby_status<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        link: &'a LinkNames,
    ) -> EngineResult<'a, StandbyStatus>;
    /// Promotes the standby. An outcome the caller did not see is possible: it inspects before
    /// trying again, and promoting a server that is already writable is a no-op.
    fn promote<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
    ) -> EngineResult<'a, ()>;
    /// Removes the receiver settings and the link's passfile from a member that no longer
    /// follows anything.
    fn clear_recovery<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
    ) -> EngineResult<'a, ()>;
    /// Turns a writable clone of the group's cluster back into the member's own database:
    /// renames the database and its owner (by OID), restores the original tenant and
    /// maintenance credentials, and drops every role the group installed. The maintenance
    /// credential changes last, so a crash before it leaves the cluster's own still working.
    fn convert_identity<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        plan: &'a ConversionPlan,
        original_admin: &'a SecretString,
        original_tenant: &'a SecretString,
    ) -> EngineResult<'a, ()>;
    /// Whether this maintenance credential logs in.
    fn probe_admin<'a>(
        &'a self,
        member: &'a MemberTarget,
        password: &'a SecretString,
    ) -> EngineResult<'a, bool>;

    // ---- The member's container and data directory ----

    /// Stops the container and confirms it is stopped.
    fn stop<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, ()>;
    /// Scripted engines have no Docker runtime. Real fixtures use normal lifecycle activation.
    #[cfg(test)]
    fn simulated_start<'a>(&'a self, _instance_id: &'a str) -> Option<EngineResult<'a, ()>> {
        None
    }
    /// Which of the seed's directories exist and which operation each belongs to.
    fn layout<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, Layout>;
    /// A digest of the stopped live cluster's control file: it changes if the server ran.
    fn fingerprint<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, String>;
    /// Creates the operation's empty stage, removing one a failed attempt left.
    fn prepare_stage<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()>;
    /// Copies the serving primary's cluster into the stage and verifies it. Bounded by the
    /// request's deadline and byte budget and ended by its cancellation; the helper it ran is
    /// confirmed gone whatever the outcome.
    fn copy_stage<'a>(
        &'a self,
        member: &'a MemberTarget,
        request: CopyRequest<'a>,
    ) -> EngineResult<'a, CopyOutcome>;
    /// Ends the operation's helper and confirms it no longer exists.
    fn kill_copy<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()>;
    /// Makes the verified stage a standby of the link: signal file, receiver settings and
    /// passfile, written and read back.
    fn configure_standby<'a>(
        &'a self,
        instance_id: &'a str,
        op_id: &'a str,
        link: &'a LinkNames,
        secret: &'a SecretString,
    ) -> EngineResult<'a, ()>;
    /// Renames the live directory aside, marked with the operation.
    fn save_old<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()>;
    /// Renames the stage into place.
    fn install_stage<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()>;
    /// Puts the saved directory back and moves whatever was installed aside, for a rollback.
    fn restore_old<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()>;
    /// Deletes the stage, and what a rollback moved aside once the cluster with this system
    /// identifier is back in the recorded place.
    fn discard_stage<'a>(
        &'a self,
        instance_id: &'a str,
        op_id: &'a str,
        expect_sysid: Option<&'a str>,
    ) -> EngineResult<'a, ()>;
    /// The identity of the member's container as it is now, if it exists.
    fn container_identity<'a>(
        &'a self,
        instance_id: &'a str,
    ) -> EngineResult<'a, Option<ContainerIdentity>>;
    /// Makes the member's container what its persisted state says it is: it exists, runs the
    /// recorded image, and has the daemon-owned relay directory mounted read-only exactly when
    /// `mounted`. The container, its bind source and its read-only flag are compared together;
    /// anything that differs, or an absent container, is recreated on the existing volume and
    /// left stopped. Idempotent.
    fn reconcile_container<'a>(
        &'a self,
        instance_id: &'a str,
        identity: &'a ContainerIdentity,
        mounted: bool,
    ) -> EngineResult<'a, ()>;
    /// Deletes the saved directory. Only after the standby is committed.
    fn delete_old<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()>;
    /// Makes the stopped member a read-only standby with no upstream, so a restart of its
    /// container can never make it a writer.
    fn park_as_standby<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, ()>;
    /// Undoes `park_as_standby` on a member that was never promoted away from.
    fn unpark<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, ()>;
    /// How many bytes the member's data directory may still grow by: the smaller of the free
    /// space of its filesystem and what its disk limit leaves.
    fn headroom<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, u64>;
    /// The content identifier of the image the member's container was created from.
    fn image_id<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, String>;
    /// Gives a database that is standalone again the ordinary hardening of any dedicated
    /// instance: its own HBA rules and its own backup role and credential.
    fn harden_standalone<'a>(&'a self, member: &'a MemberTarget) -> EngineResult<'a, ()>;

    // ---- The relay ----

    /// Opens (or confirms) the member's replication-only socket, serving the link's role
    /// against `serving_id`'s socket, and writes the passfile its receiver reads. Everything
    /// but a physical replication session of that role and slot is refused.
    fn relay_open<'a>(
        &'a self,
        member_id: &'a str,
        serving_id: &'a str,
        link: &'a LinkNames,
        secret: &'a SecretString,
    ) -> EngineResult<'a, ()>;
    /// Closes the member's socket and ends every stream through it.
    fn relay_close<'a>(&'a self, member_id: &'a str) -> EngineResult<'a, ()>;
}

/// The engine the state carries; tests substitute their own.
#[derive(Clone)]
pub(crate) struct EngineHandle(std::sync::Arc<dyn ReplicaEngine>);

impl EngineHandle {
    pub(crate) fn new(engine: impl ReplicaEngine) -> Self {
        Self(std::sync::Arc::new(engine))
    }
}

impl std::ops::Deref for EngineHandle {
    type Target = dyn ReplicaEngine;

    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}

impl std::fmt::Debug for EngineHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EngineHandle")
            .finish_non_exhaustive()
    }
}
