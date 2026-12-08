//! Adding a replica, and rebuilding a follower after a switchover: one journaled operation
//! that builds the standby next to the member's data and swaps it in only when it is verified.
//!
//! Every step is idempotent and its journal entry is written only after its effect has been
//! checked. What is durable at each step, and what a resume does from it:
//!
//! | step | durable | resume |
//! |---|---|---|
//! | `reserved` | member row (syncing, direct route fenced), journal, link secret | fence again, check the contents again (a restart cannot prove the fence held), stop the database |
//! | `target_stopped` | contents approved, control-file digest of the stopped target | nothing is repeated: the database is stopped and unchanged |
//! | `source_prepared` | link role, slot and HBA on the serving primary, the relay | adopt role and slot by marker, verify, open the relay again |
//! | `copying` | helper identity (derived from the operation), attempt count | end the helper and confirm it is gone, start the stage again from nothing |
//! | `copy_verified` | a verified stage directory | configure the stage as a standby |
//! | `standby_configured` | the stage is a standby of the link | save the live directory aside, if the digest still matches |
//! | `old_saved` | live data renamed aside (marked with the operation) | the layout says whether the rename happened; install the stage |
//! | `stage_installed` | the stage is the live directory; the member's data is now a clone | recreate the stopped container on its volume with the relay directory mounted read-only (a no-op once it is) |
//! | `container_ready` | the container has the mount | start the database as a standby |
//! | `standby_started` | the catch-up barrier | wait for replay past the barrier on the group's cluster |
//! | `replay_verified` | the standby streamed past the barrier | commit |
//! | `committed` | member `ready` | delete the saved directory |
//! | `cleanup_done` | the saved directory is gone | nothing |
//!
//! Before `committed` the saved directory is the member's data of record and a rollback puts
//! it back; the layout (which directory carries this operation's marker) is the evidence of
//! which rename happened, never the journal alone.

use std::{sync::Arc, sync::atomic::AtomicU64, time::Duration};

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use super::{
    engine::MemberTarget,
    operations::{StepError, instance_of, reached},
    physical::{Barrier, CopyOutcome, CopyRequest, Emptiness, LinkNames, Lsn, link_marker},
    routes, seed_install,
    topology::{self, Effective, Phase, lock_members},
};
use crate::{
    databases::postgres::replicas::identity::ClusterIdentity,
    routes::http::router::AppState,
    storage::repositories::{MemberDetail, MemberState, OperationRecord, StepWrite},
};

/// Bounds of the WAL a replication slot may make the primary keep: a quarter of the primary's
/// disk headroom, within these. Beyond it the slot is invalidated and the follower reseeded.
pub(super) const WAL_KEEP_MIN: u64 = 256 << 20;
const WAL_KEEP_MAX: u64 = 64 << 30;

pub(super) const SEED_STEPS: [&str; 13] = [
    "reserved",
    "target_stopped",
    "source_prepared",
    "copying",
    "copy_verified",
    "standby_configured",
    "old_saved",
    "stage_installed",
    "container_ready",
    "standby_started",
    "replay_verified",
    "committed",
    "cleanup_done",
];

#[cfg(not(test))]
pub(super) const CATCHUP_WAIT: Duration = Duration::from_secs(600);
#[cfg(test)]
pub(super) const CATCHUP_WAIT: Duration = Duration::from_millis(200);
#[cfg(not(test))]
const POLL: Duration = Duration::from_secs(1);
#[cfg(test)]
const POLL: Duration = Duration::from_millis(5);
/// The longest one base backup may run.
#[cfg(not(test))]
const COPY_DEADLINE: Duration = Duration::from_secs(6 * 3600);
#[cfg(test)]
const COPY_DEADLINE: Duration = Duration::from_secs(30);
/// How often the member's message reports the copy's progress.
#[cfg(not(test))]
const PROGRESS_EVERY: Duration = Duration::from_secs(5);
#[cfg(test)]
const PROGRESS_EVERY: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum SeedKind {
    /// A new replica: its own data is replaced, after the contents decision.
    Add,
    /// A follower of the group rebuilt from the current primary after a switchover.
    Rebuild,
    /// A follower whose slot was lost, replaced after its condition was read again under the
    /// group's locks: it must still be a recovering follower of this cluster.
    Repair,
}

/// What a seed is about, fixed when it starts and carrying no secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct SeedPlan {
    pub(super) v: u32,
    pub(super) kind: SeedKind,
    pub(super) login: String,
    pub(super) instance_id: String,
    #[serde(default)]
    pub(super) approved: bool,
    /// A repair's eligibility was decided under the fence and journaled before the follower
    /// was stopped.
    #[serde(default)]
    pub(super) eligible: bool,
    #[serde(default)]
    pub(super) fingerprint: Option<String>,
    #[serde(default)]
    pub(super) db_bytes: u64,
    #[serde(default)]
    pub(super) attempts: u32,
    #[serde(default)]
    pub(super) barrier: Option<Barrier>,
    /// Enrollment state of the saved data, recorded atomically with installing the clone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) previous_engine: Option<super::topology::MemberEngine>,
    /// The reason a rollback is under way; once set, recovery finishes the rollback.
    #[serde(default)]
    pub(super) rollback: Option<String>,
}

impl SeedPlan {
    pub(super) fn new(kind: SeedKind, login: &str, instance_id: &str) -> Self {
        Self {
            v: 1,
            kind,
            login: login.to_string(),
            instance_id: instance_id.to_string(),
            approved: false,
            eligible: false,
            fingerprint: None,
            db_bytes: 0,
            attempts: 0,
            barrier: None,
            rollback: None,
            previous_engine: None,
        }
    }

    pub(super) fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    pub(super) fn parse(json: &str) -> Option<Self> {
        serde_json::from_str::<Self>(json)
            .ok()
            .filter(|plan| plan.v == 1)
    }
}

/// What the member's own database was when it was enrolled.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct OriginalRecord {
    pub(super) v: u32,
    pub(super) database: String,
    pub(super) username: String,
    pub(super) generation: String,
    /// The member's own cluster, observed at admission.
    #[serde(default)]
    pub(super) cluster: Option<ClusterIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) image: Option<String>,
    /// What the member's container is rebuilt from, as observed when it was enrolled.
    #[serde(default)]
    pub(super) identity: Option<super::engine::ContainerIdentity>,
}

impl OriginalRecord {
    pub(super) fn parse(json: &str) -> Option<Self> {
        serde_json::from_str::<Self>(json)
            .ok()
            .filter(|record| record.v == 1)
    }
}

/// The result of driving a seed as far as it can go without waiting on someone else.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum SeedEnd {
    Done,
    /// The caller cancelled it; the journal says where it stands.
    Cancelled,
}

/// A fresh replication secret: 244 bits from the system's random source.
pub(super) fn random_secret() -> secrecy::SecretString {
    secrecy::SecretString::from(format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    ))
}

pub(super) fn link_of(instance_id: &str) -> LinkNames {
    LinkNames::for_member(instance_id)
}

/// Loads the plan the journal holds for the operation.
pub(super) async fn plan_of(state: &AppState, op: &OperationRecord) -> Result<SeedPlan, StepError> {
    let plan = state
        .replicas
        .plan(&op.op_id)
        .await?
        .as_deref()
        .and_then(SeedPlan::parse)
        .filter(|plan| op.instance_id.as_deref() == Some(plan.instance_id.as_str()))
        .ok_or_else(|| {
            StepError::mismatch("The operation's plan is missing or unreadable; it is blocked.")
        })?;
    if op.step != crate::storage::repositories::PENDING_HANDOFF_STEP
        && !state
            .replicas
            .member(&plan.instance_id)
            .await?
            .is_some_and(|member| {
                member.proxy_id == op.proxy_id
                    && member.role == crate::storage::repositories::MemberRole::Replica
            })
    {
        return Err(StepError::mismatch(
            "The seed target is not a replica of this proxy.",
        ));
    }
    Ok(plan)
}

pub(super) async fn save_plan(
    state: &AppState,
    op: &mut OperationRecord,
    step: &str,
    plan: &SeedPlan,
    message: Option<&str>,
) -> Result<(), StepError> {
    let json = plan.to_json();
    op.seq = state
        .replicas
        .advance_with(
            op,
            step,
            &StepWrite {
                plan_json: Some(&json),
                message,
                ..StepWrite::default()
            },
        )
        .await?;
    op.step = step.to_string();
    Ok(())
}

/// The primary that serves the group, with how its database answers today.
pub(super) async fn serving_of(
    state: &AppState,
    proxy_id: &str,
) -> Result<(MemberDetail, Effective), StepError> {
    let members = state.replicas.member_details(proxy_id).await?;
    let primary = members
        .into_iter()
        .find(|member| member.primary)
        .ok_or_else(|| {
            StepError::refused("primary_required", "The proxy has no primary to copy from.")
        })?;
    let effective = topology::effective(state, proxy_id, &primary.instance_id).await?;
    Ok((primary, effective))
}

pub(super) async fn replica_links(
    state: &AppState,
    proxy_id: &str,
) -> Result<Vec<LinkNames>, StepError> {
    Ok(state
        .replicas
        .member_details(proxy_id)
        .await?
        .iter()
        .filter(|member| !member.primary)
        .map(|member| link_of(&member.instance_id))
        .collect())
}

/// Opens the member's relay against the serving primary and writes its passfile from the
/// member's stored replication secret.
pub(super) async fn open_relay(
    state: &AppState,
    proxy_id: &str,
    instance_id: &str,
    serving_id: &str,
) -> Result<(), StepError> {
    let secret = state
        .replicas
        .replication_secret(proxy_id, instance_id)
        .await?;
    state
        .replica_engine
        .relay_open(instance_id, serving_id, &link_of(instance_id), &secret)
        .await?;
    Ok(())
}

/// Tells the panel what the member is doing.
pub(super) async fn progress_message(state: &AppState, op: &OperationRecord, message: &str) {
    // Once committed the replica is ready; a stuck cleanup does not change what it reports.
    if matches!(op.step.as_str(), "committed" | "cleanup_done") {
        return;
    }
    if let Err(error) = state
        .replicas
        .set_member_state(
            instance_of(op),
            &op.proxy_id,
            MemberState::Syncing,
            Some(message),
        )
        .await
    {
        tracing::warn!(%error, "could not record a seed's progress");
    }
}

/// The group's locks for one short step: topology, then the target and the serving primary.
pub(super) struct StepLocks {
    _topology: tokio::sync::OwnedMutexGuard<()>,
    _members: Vec<tokio::sync::OwnedMutexGuard<()>>,
}

pub(super) async fn lock_step(
    state: &AppState,
    op: &OperationRecord,
) -> Result<StepLocks, StepError> {
    let topology = super::operations::lock_proxy(state, &op.proxy_id).await;
    let active = state.replicas.open_operation(&op.proxy_id).await?;
    if !active.is_some_and(|active| active.op_id == op.op_id && active.seq == op.seq) {
        return Err(StepError::unknown(
            "the seed journal advanced before the step acquired its lock",
        ));
    }
    let serving = state
        .replicas
        .member_details(&op.proxy_id)
        .await?
        .into_iter()
        .find(|member| member.primary)
        .map(|member| member.instance_id);
    let mut ids = vec![instance_of(op).to_string()];
    ids.extend(serving);
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    Ok(StepLocks {
        _topology: topology,
        _members: lock_members(state, &refs).await,
    })
}

/// Drives the seed from wherever the journal stands. The long steps hold no lock; each short
/// step takes the group's locks and re-verifies before it acts.
pub(super) async fn run(
    state: &AppState,
    op: &mut OperationRecord,
    cancel: &CancellationToken,
) -> Result<SeedEnd, StepError> {
    if matches!(op.step.as_str(), "standby_started" | "replay_verified") && !cancel.is_cancelled() {
        let _locks = lock_step(state, op).await?;
        if plan_of(state, op).await?.rollback.is_none() {
            seed_install::ensure_standby(state, op).await?;
        }
    }
    loop {
        if cancel.is_cancelled() {
            return Ok(SeedEnd::Cancelled);
        }
        let plan = plan_of(state, op).await?;
        if op.step == crate::storage::repositories::PENDING_HANDOFF_STEP {
            let _locks = lock_step(state, op).await?;
            super::handoff::finish(state, op).await?;
            return Ok(SeedEnd::Done);
        }
        if plan.rollback.is_some() {
            let _locks = lock_step(state, op).await?;
            seed_install::rollback(state, op, &plan).await?;
            return Ok(SeedEnd::Done);
        }
        match op.step.as_str() {
            "reserved" => {
                let _locks = lock_step(state, op).await?;
                let mut plan = plan;
                if plan.kind == SeedKind::Repair {
                    // A journaled approval is only evidence that the stop was started: the
                    // condition is read again, live and under the locks, on every attempt, and a
                    // follower that is already stopped with no live reading to show for it is
                    // not replaced on the strength of an earlier one.
                    let instance_id = instance_of(op).to_string();
                    let found =
                        super::repair::eligibility(state, &op.proxy_id, &instance_id).await?;
                    match found {
                        super::repair::Eligibility::LostSlot => {
                            if !plan.eligible {
                                plan.eligible = true;
                                let step = op.step.clone();
                                save_plan(state, op, &step, &plan, None).await?;
                            }
                        }
                        super::repair::Eligibility::NotRunning if plan.eligible => {
                            return Err(StepError::mismatch(
                                "The repair was interrupted after the follower was stopped, so its state can no longer be read; remove the replica and add it again.",
                            ));
                        }
                        other => {
                            // Nothing was touched: the member stays as it is, reported as it
                            // really is now.
                            super::repair::record_abandoned(state, op, &instance_id, other).await?;
                            state
                                .replicas
                                .finish_operation(op, "abandoned", "repair_refused")
                                .await?;
                            return Ok(SeedEnd::Done);
                        }
                    }
                }
                stop_target(state, op, plan).await?;
            }
            "target_stopped" => {
                let _locks = lock_step(state, op).await?;
                let mut plan = plan;
                if let Err(error) = prepare_source(state, op, &mut plan).await {
                    if error.code() != "wal_retention_unsafe" {
                        return Err(error);
                    }
                    // Older installs reserved WAL before the cap was durable. Release their
                    // owned slot through the journal, including after a crash during rollback.
                    plan.rollback = Some(error.code().to_owned());
                    seed_install::rollback(state, op, &plan).await?;
                    return Ok(SeedEnd::Done);
                }
            }
            "source_prepared" | "copying" => {
                if copy(state, op, plan, cancel).await? == CopyOutcome::Cancelled {
                    return Ok(SeedEnd::Cancelled);
                }
            }
            "copy_verified" => {
                let _locks = lock_step(state, op).await?;
                seed_install::configure(state, op, plan).await?;
            }
            "standby_configured" => {
                let _locks = lock_step(state, op).await?;
                seed_install::save_old(state, op, plan).await?;
            }
            "old_saved" => {
                let _locks = lock_step(state, op).await?;
                seed_install::install(state, op, plan).await?;
            }
            "stage_installed" => {
                let _locks = lock_step(state, op).await?;
                seed_install::prepare_container(state, op, plan).await?;
            }
            "container_ready" => {
                let _locks = lock_step(state, op).await?;
                seed_install::start_standby(state, op, plan).await?;
            }
            "standby_started" => {
                if !seed_install::catch_up(state, op, plan, cancel).await? {
                    return Ok(SeedEnd::Cancelled);
                }
            }
            "replay_verified" => {
                let _locks = lock_step(state, op).await?;
                seed_install::commit(state, op, plan).await?;
            }
            "committed" => {
                let _locks = lock_step(state, op).await?;
                seed_install::cleanup(state, op, plan).await?;
                return Ok(SeedEnd::Done);
            }
            other => {
                return Err(StepError::mismatch(&format!(
                    "The operation is at an unknown step ({other}); it is blocked."
                )));
            }
        }
        debug_assert!(reached(&SEED_STEPS, &op.step, "reserved"));
    }
}

/// A refusal that is decided from facts about the primary: its code and its message.
pub(super) type Refusal = (&'static str, &'static str);

/// What the primary already holds under a member's link name decides whether the daemon may
/// touch it: a role it did not create, or any slot of the name without the role that proves
/// the daemon made it (or a slot that is not a physical one) is never adopted, replaced or
/// dropped.
pub(super) fn link_refusal(existing: &super::physical::LinkState) -> Option<Refusal> {
    use super::physical::{RoleState, SlotState};
    match (existing.role, existing.slot) {
        (RoleState::Foreign, _) => Some((
            "link_role_foreign",
            "A role with the replica's replication name exists on the primary and is not the daemon's.",
        )),
        (RoleState::Missing, slot) if slot != SlotState::Missing => Some((
            "slot_in_use",
            "A replication slot with the replica's name exists on the primary and is not the daemon's.",
        )),
        (_, SlotState::WrongType) => Some((
            "slot_in_use",
            "A slot with the replica's name exists on the primary and is not a physical replication slot.",
        )),
        _ => None,
    }
}

/// The room a link still needs on the primary. A lost slot of the daemon's own is dropped and
/// recreated, so it needs no additional slot; the copy itself needs its three sender
/// connections whether or not the role already exists, because a role reserves none.
pub(super) fn link_capacity_refusal(
    capacity: &super::physical::Capacity,
    existing: &super::physical::LinkState,
) -> Option<Refusal> {
    let slot_growth = i64::from(existing.slot == super::physical::SlotState::Missing);
    (capacity.free_senders < 3 || capacity.free_slots < slot_growth).then_some((
        "replica_capacity_insufficient",
        "The primary has no free replication slots or senders for another replica.",
    ))
}

/// The WAL a primary may be made to keep for its slots. A limit someone set is never touched.
/// An unlimited primary is limited only when no slot of another owner would be exposed by it,
/// and only to a bound its free space can hold; otherwise the member is refused rather than
/// the cluster's policy changed silently.
pub(super) fn wal_keep_for(
    capacity: &super::physical::Capacity,
    existing: &super::physical::LinkState,
    headroom: u64,
) -> Result<u64, Refusal> {
    use super::physical::{RoleState, SlotState};
    if capacity.wal_keep_mb != -1 {
        return Ok(WAL_KEEP_MIN);
    }
    let own_slot = existing.role == RoleState::Managed
        && matches!(existing.slot, SlotState::Present { .. } | SlotState::Lost);
    if capacity.slot_count > u64::from(own_slot) {
        return Err((
            "wal_retention_unsafe",
            "The primary has an existing WAL retention policy or another slot. Set a finite max_slot_wal_keep_size before adding this link.",
        ));
    }
    if capacity.wal_cap_managed {
        // The installer can only reload the value in its receipt or refuse and roll back.
        return Ok(WAL_KEEP_MIN);
    }
    let keep = (headroom / 4).min(WAL_KEEP_MAX);
    if keep < WAL_KEEP_MIN {
        return Err((
            "replica_capacity_insufficient",
            "The primary has too little free space to bound the WAL its replication slots keep.",
        ));
    }
    Ok(keep)
}

/// The first step, run by the request that reserved the member (which holds the group's
/// locks) so the answer follows the target's fence.
pub(super) async fn begin(state: &AppState, op: &mut OperationRecord) -> Result<(), StepError> {
    let plan = plan_of(state, op).await?;
    stop_target(state, op, plan).await
}

/// `reserved → target_stopped`: with every writer fenced, decide whether the contents may be
/// replaced, then stop the database and record what it looked like when it stopped.
async fn stop_target(
    state: &AppState,
    op: &mut OperationRecord,
    mut plan: SeedPlan,
) -> Result<(), StepError> {
    let instance_id = instance_of(op).to_string();
    // The member's direct route first, on admission and on every resume.
    routes::fence_direct(state, &instance_id).await?;
    let engine = &state.replica_engine;
    let cluster = topology::cluster_of(state, &op.proxy_id).await?;
    match plan.kind {
        SeedKind::Add => {
            let metadata = state.instances.get(&instance_id).await.ok_or_else(|| {
                StepError::refused("member_missing", "The member database no longer exists.")
            })?;
            let target = MemberTarget::from_metadata(&metadata)?;
            let original = original_of(state, &instance_id).await?;
            let recorded = original.cluster.clone().ok_or_else(|| {
                StepError::mismatch(
                    "The member's own cluster identity was never recorded; it is blocked.",
                )
            })?;
            super::operations::verify_generation(state, &instance_id, &metadata.created_at).await?;
            // A target that stopped while it waited is started under the fence and inspected
            // like any other: its data may have changed since admission.
            if !engine.is_running(&instance_id).await? {
                super::member_start::start_member(state, &instance_id, Some(&op.op_id), true)
                    .await?;
            }
            {
                // The target is its own cluster until its data is replaced.
                super::operations::settle_target(state, &target).await?;
                let live = engine.inspect(&target).await?;
                if !live.same_target(&recorded) {
                    return Err(StepError::mismatch(
                        "The database is no longer the cluster that was enrolled; the operation is blocked.",
                    ));
                }
                if live.system_identifier == cluster.system_identifier {
                    return Err(StepError::refused(
                        "incompatible_cluster",
                        "The database is already a copy of the proxy's cluster.",
                    ));
                }
                if !plan.approved {
                    let wiped = state.replicas.operation_wipe(&op.op_id).await?;
                    match engine.emptiness(&target).await? {
                        Emptiness::Empty => {}
                        Emptiness::Holds(_) if wiped => {}
                        Emptiness::Holds(what) => {
                            plan.rollback = Some(format!("wipe_required:{}", what.join(",")));
                            let step = op.step.clone();
                            save_plan(state, op, &step, &plan, None).await?;
                            seed_install::rollback(state, op, &plan).await?;
                            return Err(StepError::refused(
                                "wipe_required",
                                "The database already holds data; repeat the request with wipe to replace it.",
                            ));
                        }
                    }
                }
                engine.stop(&instance_id).await?;
            }
        }
        SeedKind::Rebuild | SeedKind::Repair => {
            // The former primary was parked as a standby at switchover. Both it and an
            // existing follower must still be this enrollment's standby before replacement.
            let metadata = state
                .instances
                .snapshot(&instance_id)
                .await
                .ok_or_else(|| StepError::mismatch("The enrolled replica instance is missing."))?;
            super::operations::verify_generation(state, &instance_id, &metadata.created_at).await?;
            let layout = engine.layout(&instance_id, &op.op_id).await?;
            if !layout.live.is_some_and(|live| {
                live.standby_signal
                    && live.system_identifier.as_deref() == Some(cluster.system_identifier.as_str())
            }) {
                return Err(StepError::mismatch(
                    "The data to rebuild is no longer a standby of the enrolled cluster.",
                ));
            }
            if engine.is_running(&instance_id).await? {
                let effective = topology::effective(state, &op.proxy_id, &instance_id).await?;
                let status = engine
                    .standby_status(&effective.target, &cluster, &link_of(&instance_id))
                    .await?;
                if !status.in_recovery || status.system_identifier != cluster.system_identifier {
                    return Err(StepError::mismatch(
                        "The running database is no longer a standby of the enrolled cluster.",
                    ));
                }
                engine.stop(&instance_id).await?;
            }
        }
    }
    if engine.is_running(&instance_id).await? {
        return Err(StepError::unknown("the database is still running"));
    }
    // The digest of the stopped control file: it changes if the database runs again.
    let fingerprint = engine.fingerprint(&instance_id).await?;
    plan.approved = true;
    plan.fingerprint = Some(fingerprint);
    save_plan(
        state,
        op,
        "target_stopped",
        &plan,
        Some("Preparing the primary"),
    )
    .await
}

pub(super) async fn original_of(
    state: &AppState,
    instance_id: &str,
) -> Result<OriginalRecord, StepError> {
    state
        .replicas
        .member_original(instance_id)
        .await?
        .as_deref()
        .and_then(OriginalRecord::parse)
        .ok_or_else(|| {
            StepError::mismatch(
                "The member's enrollment record is missing or unreadable; it is blocked.",
            )
        })
}

/// `target_stopped → source_prepared`: the serving primary gets this member's role, slot and
/// HBA entry, and the member gets its relay.
async fn prepare_source(
    state: &AppState,
    op: &mut OperationRecord,
    plan: &mut SeedPlan,
) -> Result<(), StepError> {
    let instance_id = instance_of(op).to_string();
    let (_, serving) = serving_of(state, &op.proxy_id).await?;
    let cluster = topology::cluster_of(state, &op.proxy_id).await?;
    let engine = &state.replica_engine;
    super::member_start::start_member(state, &serving.target.instance_id, Some(&op.op_id), false)
        .await?;
    super::operations::settle_target(state, &serving.target).await?;
    let live = engine.inspect(&serving.target).await?;
    if !live.same_target(&cluster) {
        return Err(StepError::mismatch(
            "The primary is no longer the cluster this proxy enrolled; the operation is blocked.",
        ));
    }
    // The cluster's maintenance credential is recorded before any clone exists, from the
    // primary that is still the original and proven to log in.
    if serving.engine.phase == Phase::Original {
        if !engine
            .probe_admin(&serving.target, &serving.target.admin_password)
            .await?
        {
            return Err(StepError::refused(
                "member_credentials_unavailable",
                "The primary's stored maintenance credential does not log in.",
            ));
        }
        state
            .replicas
            .set_cluster_admin(&op.proxy_id, &serving.target.admin_password)
            .await?;
    }
    let capacity = engine.capacity(&serving.target, &cluster).await?;
    if !capacity.wal_level_ok {
        return Err(StepError::refused(
            "incompatible_cluster",
            "The primary's wal_level does not allow replication.",
        ));
    }
    if capacity.unlogged_relations > 0 {
        return Err(StepError::refused(
            "unlogged_data_unsupported",
            "The primary holds unlogged tables, whose contents a standby cannot have.",
        ));
    }
    plan.db_bytes = capacity.database_bytes;
    let link = link_of(&instance_id);
    let secret = state
        .replicas
        .replication_secret(&op.proxy_id, &instance_id)
        .await?;
    let marker = link_marker(&op.proxy_id, &instance_id);
    let active = replica_links(state, &op.proxy_id).await?;
    // What this operation already installed is inspected first: only resources still to be
    // allocated need free capacity, so a retry after using the last slot is not refused.
    let existing = engine
        .link_state(&serving.target, &cluster, &link, &marker)
        .await?;
    if let Some((code, message)) = link_refusal(&existing) {
        return Err(StepError::refused(code, message));
    }
    if let Some((code, message)) = link_capacity_refusal(&capacity, &existing) {
        return Err(StepError::refused(code, message));
    }
    let headroom = engine.headroom(&serving.target.instance_id).await?;
    let wal_keep = wal_keep_for(&capacity, &existing, headroom)
        .map_err(|(code, message)| StepError::refused(code, message))?;
    engine
        .install_link(
            &serving.target,
            &cluster,
            &link,
            &marker,
            super::physical::LinkInstall {
                secret: &secret,
                active: &active,
                wal_keep_bytes: wal_keep,
            },
        )
        .await?;
    let link_state = engine
        .link_state(&serving.target, &cluster, &link, &marker)
        .await?;
    if link_state.role != super::physical::RoleState::Managed
        || !matches!(link_state.slot, super::physical::SlotState::Present { .. })
    {
        return Err(StepError::refused(
            "link_failed",
            "The replication role or slot could not be verified on the primary.",
        ));
    }
    open_relay(
        state,
        &op.proxy_id,
        &instance_id,
        &serving.target.instance_id,
    )
    .await?;
    save_plan(
        state,
        op,
        "source_prepared",
        plan,
        Some("Copying the primary's data"),
    )
    .await
}

/// `source_prepared → copying → copy_verified`: the base backup, bounded and cancellable. No
/// lock is held while it runs.
async fn copy(
    state: &AppState,
    op: &mut OperationRecord,
    mut plan: SeedPlan,
    cancel: &CancellationToken,
) -> Result<CopyOutcome, StepError> {
    let instance_id = instance_of(op).to_string();
    let engine = &state.replica_engine;
    let link = link_of(&instance_id);
    let (secret, member) = {
        let _locks = lock_step(state, op).await?;
        let metadata = state.instances.get(&instance_id).await.ok_or_else(|| {
            StepError::refused("member_missing", "The member database no longer exists.")
        })?;
        let member = MemberTarget::from_metadata(&metadata)?;
        // Every attempt, not only the first: the copy writes into a directory only the stopped
        // database's user could otherwise change, so the database must still be stopped.
        if engine.is_running(&instance_id).await? {
            return Err(StepError::unknown(
                "the database is running again; its data is not copied into",
            ));
        }
        // The previous attempt's helper is ended and confirmed gone before anything restarts,
        // and the attempt is journaled before its helper exists.
        engine.kill_copy(&instance_id, &op.op_id).await?;
        plan.attempts += 1;
        save_plan(
            state,
            op,
            "copying",
            &plan,
            Some("Copying the primary's data"),
        )
        .await?;
        engine.prepare_stage(&instance_id, &op.op_id).await?;
        // Whatever the relay and link look like now, the copy is only as good as they are.
        let (_, serving) = serving_of(state, &op.proxy_id).await?;
        open_relay(
            state,
            &op.proxy_id,
            &instance_id,
            &serving.target.instance_id,
        )
        .await?;
        let secret = state
            .replicas
            .replication_secret(&op.proxy_id, &instance_id)
            .await?;
        (secret, member)
    };
    let progress = Arc::new(AtomicU64::new(0));
    let op_id = op.op_id.clone();
    let request = CopyRequest {
        op_id: &op_id,
        link: &link,
        secret: &secret,
        deadline: COPY_DEADLINE,
        max_bytes: plan.db_bytes.saturating_mul(2).saturating_add(1 << 30),
        cancel: cancel.clone(),
        progress: Arc::clone(&progress),
    };
    let total = plan.db_bytes;
    let outcome = {
        let copying = engine.copy_stage(&member, request);
        tokio::pin!(copying);
        let mut ticker = tokio::time::interval(PROGRESS_EVERY);
        loop {
            tokio::select! {
                result = &mut copying => break result,
                _ = ticker.tick() => {
                    let done = progress.load(std::sync::atomic::Ordering::SeqCst);
                    progress_message(state, op, &format!("Copying the primary's data ({} of about {})", human(done), human(total))).await;
                }
            }
        }
    };
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            // A failed copy is not retried until its helper is confirmed gone.
            engine.kill_copy(&instance_id, &op.op_id).await?;
            return Err(error.into());
        }
    };
    if outcome == CopyOutcome::Cancelled {
        engine.kill_copy(&instance_id, &op.op_id).await?;
        return Ok(outcome);
    }
    let _locks = lock_step(state, op).await?;
    // The stage is the copy of this cluster, and verified, or it is not used.
    let layout = engine.layout(&instance_id, &op.op_id).await?;
    let cluster = topology::cluster_of(state, &op.proxy_id).await?;
    let stage_ok = layout.stage.as_ref().is_some_and(|stage| {
        stage.verified
            && stage.marker.as_deref() == Some(op.op_id.as_str())
            && stage.system_identifier.as_deref() == Some(cluster.system_identifier.as_str())
    });
    if !stage_ok {
        return Err(StepError::unknown(
            "the copy did not verify as this cluster",
        ));
    }
    save_plan(
        state,
        op,
        "copy_verified",
        &plan,
        Some("Configuring the standby"),
    )
    .await?;
    Ok(CopyOutcome::Verified)
}

fn human(bytes: u64) -> String {
    const MIB: u64 = 1 << 20;
    if bytes >= 1 << 30 {
        format!("{:.1} GiB", bytes as f64 / f64::from(1_u32 << 30))
    } else {
        format!("{} MiB", bytes / MIB)
    }
}

/// How long to wait between looks while catching up.
pub(super) fn poll_interval() -> Duration {
    POLL
}

pub(super) fn lsn_reached(replay: Lsn, barrier: &Barrier) -> bool {
    replay >= barrier.lsn
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plan_round_trips_and_an_unknown_version_is_refused() {
        let plan = SeedPlan::new(SeedKind::Add, "px_0123456789abcdef0123", "inst");
        let parsed = SeedPlan::parse(&plan.to_json()).expect("a plan");
        assert_eq!(parsed.kind, SeedKind::Add);
        assert!(!parsed.approved && parsed.rollback.is_none());
        assert!(SeedPlan::parse(r#"{"v":2,"kind":"add","login":"x","instance_id":"y"}"#).is_none());
        assert!(SeedPlan::parse("{}").is_none());
    }

    #[test]
    fn the_steps_are_in_the_order_the_documentation_gives() {
        assert!(reached(&SEED_STEPS, "old_saved", "standby_configured"));
        assert!(!reached(&SEED_STEPS, "copying", "copy_verified"));
        assert_eq!(
            super::topology::MemberEngine::default().phase,
            Phase::Original
        );
    }
}
