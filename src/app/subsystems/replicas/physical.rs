//! The vocabulary of physical replication shared by the service and the engines: the names of
//! a member's replication link, log sequence numbers, what a standby reports, and how the
//! directories of a seed are described. Nothing here holds a secret.

use std::fmt;

use serde::{Deserialize, Serialize};

/// A write-ahead-log position, `X/Y` in PostgreSQL's text form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct Lsn(pub(crate) u64);

impl Lsn {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (high, low) = text.trim().split_once('/')?;
        let high = u32::from_str_radix(high, 16).ok()?;
        let low = u32::from_str_radix(low, 16).ok()?;
        Some(Self((u64::from(high) << 32) | u64::from(low)))
    }
}

impl fmt::Display for Lsn {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:X}/{:X}", self.0 >> 32, self.0 & 0xFFFF_FFFF)
    }
}

impl TryFrom<String> for Lsn {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value).ok_or_else(|| format!("{value} is not a log sequence number"))
    }
}

impl From<Lsn> for String {
    fn from(value: Lsn) -> Self {
        value.to_string()
    }
}

/// What installing a member's link on the primary needs besides who it is for.
pub(crate) struct LinkInstall<'a> {
    pub(crate) secret: &'a secrecy::SecretString,
    /// Every link the HBA must name.
    pub(crate) active: &'a [LinkNames],
    /// The most WAL any slot may make the primary keep.
    pub(crate) wal_keep_bytes: u64,
}

/// The generated names of one member's replication link. They derive from the member's UUID,
/// so a retry finds exactly what an earlier attempt created, and none can be chosen by a
/// client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkNames {
    pub(crate) role: String,
    pub(crate) slot: String,
    pub(crate) application: String,
}

impl LinkNames {
    pub(crate) fn for_member(instance_id: &str) -> Self {
        let hex: String = instance_id
            .chars()
            .filter(char::is_ascii_hexdigit)
            .collect();
        let hex = hex.to_ascii_lowercase();
        Self {
            role: format!("dbev_rr_{hex}"),
            slot: format!("dbev_s_{hex}"),
            application: format!("dbev_a_{hex}"),
        }
    }
}

pub(crate) const LINK_SLOT_PREFIX: &str = "dbev_s_";

/// The marker on a link role, so a role the daemon did not create is never touched.
pub(crate) fn link_marker(proxy_id: &str, instance_id: &str) -> String {
    format!("dbev-replica-link:{proxy_id}:{instance_id}")
}

/// The prefix every link marker of a proxy starts with.
pub(crate) fn link_marker_prefix(proxy_id: &str) -> String {
    format!("dbev-replica-link:{proxy_id}:")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RoleState {
    Missing,
    /// The role carries this link's marker and the attributes of a link role.
    Managed,
    /// A role of the same name the daemon did not create, or a marked role that is not
    /// exactly a link role.
    Foreign,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlotState {
    Missing,
    Present {
        active: bool,
    },
    /// A physical slot of the name that has lost its WAL.
    Lost,
    /// A slot of the name that is not a physical, permanent one.
    WrongType,
}

/// What the serving primary holds for one member's link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LinkState {
    pub(crate) role: RoleState,
    pub(crate) slot: SlotState,
    /// The primary's HBA names exactly the active links, ahead of the general rule.
    pub(crate) hba_current: bool,
}

/// A slot of the daemon's naming on a cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SlotInfo {
    pub(crate) name: String,
    pub(crate) active: bool,
    pub(crate) retained_bytes: u64,
    pub(crate) lost: bool,
}

/// A position on a timeline of one cluster's history. An LSN of another history means nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Barrier {
    pub(crate) system_identifier: String,
    pub(crate) timeline: u32,
    pub(crate) lsn: Lsn,
}

/// What a standby reports about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StandbyStatus {
    pub(crate) in_recovery: bool,
    pub(crate) system_identifier: String,
    pub(crate) timeline: u32,
    pub(crate) replay: Lsn,
    pub(crate) receive: Option<Lsn>,
    /// The WAL receiver is connected and streaming from the member's own slot.
    pub(crate) streaming: bool,
    /// For a server that is no longer recovering: the timeline its own timeline forked from and
    /// the position it switched at, from the timeline history.
    pub(crate) fork: Option<(u32, Lsn)>,
}

/// What the serving primary says about one member's stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SenderStatus {
    pub(crate) streaming: bool,
    pub(crate) flush: Option<Lsn>,
    pub(crate) replay: Option<Lsn>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirInfo {
    pub(crate) system_identifier: Option<String>,
    /// The operation that built or retired this directory.
    pub(crate) marker: Option<String>,
    pub(crate) standby_signal: bool,
    /// `pg_verifybackup` succeeded on it.
    pub(crate) verified: bool,
}

/// Which of a seed's directories exist. Exactly one of them is the member's live data at any
/// time; the markers say which rename happened.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Layout {
    pub(crate) live: Option<DirInfo>,
    pub(crate) stage: Option<DirInfo>,
    pub(crate) old: Option<DirInfo>,
}

/// What a physical copy needs; none of it secret except through `secret`.
pub(crate) struct CopyRequest<'a> {
    pub(crate) op_id: &'a str,
    pub(crate) link: &'a LinkNames,
    pub(crate) secret: &'a secrecy::SecretString,
    /// How long the helper may run at most.
    pub(crate) deadline: std::time::Duration,
    /// Bytes the stage may grow to.
    pub(crate) max_bytes: u64,
    /// Ends the copy and removes its helper.
    pub(crate) cancel: tokio_util::sync::CancellationToken,
    /// Bytes the stage holds, updated while the copy runs.
    pub(crate) progress: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

/// How a physical copy ended, as far as the engine can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CopyOutcome {
    /// The tool exited cleanly and the copy verified.
    Verified,
    /// The caller's cancellation arrived; the helper is confirmed gone.
    Cancelled,
}

/// What the preflight found about a member's contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Emptiness {
    Empty,
    /// The target holds something; the names are the categories, never contents.
    Holds(Vec<String>),
}

/// What an enrollment needs from the cluster and the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Capacity {
    pub(crate) database_bytes: u64,
    pub(crate) wal_level_ok: bool,
    pub(crate) free_senders: i64,
    pub(crate) free_slots: i64,
    pub(crate) prepared_transactions: u64,
    /// Unlogged relations in every database that takes connections.
    pub(crate) unlogged_relations: u64,
    /// The effective `max_slot_wal_keep_size` in MB, -1 when unlimited.
    pub(crate) wal_keep_mb: i64,
    /// The daemon recorded that it set that limit.
    pub(crate) wal_cap_managed: bool,
    /// All server slots. Only the exact link currently being installed can be discounted.
    pub(crate) slot_count: u64,
}

/// How a standalone conversion identifies the database and roles it renames: the cluster's
/// canonical (primary) names and OIDs, and what they must become.
#[derive(Debug, Clone)]
pub(crate) struct ConversionPlan {
    pub(crate) database_oid: u32,
    pub(crate) owner_oid: u32,
    pub(crate) canonical_database: String,
    pub(crate) canonical_owner: String,
    pub(crate) original_database: String,
    pub(crate) original_owner: String,
    pub(crate) proxy_marker: String,
    pub(crate) link_marker_prefix: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsns_round_trip_and_order_numerically() {
        let low = Lsn::parse("0/2000028").expect("a position");
        let high = Lsn::parse("1/0").expect("a position");
        assert!(low < high);
        assert_eq!(low.to_string(), "0/2000028");
        assert_eq!(
            Lsn::parse("A/FF").map(|lsn| lsn.to_string()).as_deref(),
            Some("A/FF")
        );
        assert!(Lsn::parse("nonsense").is_none());
        assert!(Lsn::parse("0/ZZ").is_none());
    }

    #[test]
    fn link_names_derive_from_the_member_and_never_collide_across_members() {
        let first = LinkNames::for_member("11111111-1111-4111-8111-111111111111");
        let second = LinkNames::for_member("22222222-2222-4222-8222-222222222222");
        assert_eq!(first.role, "dbev_rr_11111111111141118111111111111111");
        assert_ne!(first.role, second.role);
        assert_ne!(first.slot, second.slot);
        assert!(first.role.len() <= 63 && first.slot.len() <= 63);
        assert_eq!(
            first,
            LinkNames::for_member("11111111-1111-4111-8111-111111111111")
        );
    }
}
