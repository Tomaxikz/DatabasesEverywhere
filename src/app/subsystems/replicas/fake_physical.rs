//! The physical half of the scripted database: data directories (live, stage, saved, set
//! aside), replication links, a relay per member and streaming that either flows or does not.
//! Each instance is its own cluster, and cloning one into another copies its identity, its
//! data and its credentials exactly as a base backup would.

use secrecy::ExposeSecret;

use super::{
    engine::{EngineError, EngineResult, MemberTarget, PhysicalEngine},
    fake_engine::{Cluster, FakeEngine, FakeState, LinkRole},
    physical::{
        Barrier, Capacity, ConversionPlan, CopyOutcome, CopyRequest, DirInfo, Emptiness, Layout,
        LinkInstall, LinkNames, LinkState, Lsn, RoleState, SenderStatus, SlotInfo, SlotState,
        StandbyStatus,
    },
};
use crate::databases::postgres::replicas::identity::ClusterIdentity;

const WAL_BASE: u64 = 0x300_0000;

/// The directories a seed leaves beside the live one.
#[derive(Default)]
pub(crate) struct Dirs {
    pub(crate) stage: Option<(Cluster, String)>,
    pub(crate) old: Option<(Cluster, String)>,
    pub(crate) failed: Option<(Cluster, String)>,
}

fn slot_of(role: &str) -> String {
    role.replacen("dbev_rr_", "dbev_s_", 1)
}

impl FakeState {
    /// Whether the member's receiver can reach its upstream right now.
    fn flows(&mut self, member_id: &str) -> bool {
        let member = self.cluster(member_id).clone();
        let (Some((serving_id, role)), Some((conf_role, secret))) =
            (member.relay.clone(), member.recovery.clone())
        else {
            return false;
        };
        if !(member.running && member.present && member.in_recovery && conf_role == role) {
            return false;
        }
        let serving = self.cluster(&serving_id);
        serving.running
            && serving.present
            && !serving.in_recovery
            && serving
                .roles
                .get(&role)
                .is_some_and(|link| link.secret == secret)
            && serving.slots.contains_key(&slot_of(&role))
            && !serving.lost_slots.contains(&slot_of(&role))
            && serving.hba.contains(&role)
    }

    /// Delivers the serving cluster's WAL to a standby that can reach it.
    fn stream(&mut self, member_id: &str) {
        if !self.flows(member_id) {
            return;
        }
        let member = self.cluster(member_id).clone();
        if member.hold_stream {
            return;
        }
        let Some((serving_id, role)) = member.relay.clone() else {
            return;
        };
        let serving = self.cluster(&serving_id).clone();
        let standby = self.cluster(member_id);
        standby.rows = serving.rows.clone();
        standby.login = serving.login.clone();
        standby.roles = serving.roles.clone();
        standby.timeline = serving.timeline;
        let slot = slot_of(&role);
        if let Some(active) = self.cluster(&serving_id).slots.get_mut(&slot) {
            *active = true;
        }
    }
}

fn lsn_of(cluster: &Cluster) -> Lsn {
    Lsn(WAL_BASE + cluster.rows.len() as u64)
}

fn identity_of(cluster: &Cluster) -> Result<ClusterIdentity, EngineError> {
    cluster.inspect.clone()
}

impl FakeEngine {
    fn guard_identity(
        &self,
        instance_id: &str,
        expect: &ClusterIdentity,
    ) -> Result<(), EngineError> {
        match &self.0.lock().cluster(instance_id).inspect {
            // Like the SQL guard: the cluster and the OIDs, with the names the caller addresses.
            Ok(live)
                if live.system_identifier == expect.system_identifier
                    && live.database_oid == expect.database_oid
                    && live.owner_oid == expect.owner_oid =>
            {
                Ok(())
            }
            Ok(_) => Err(EngineError::mismatch()),
            Err(error) => Err(error.clone()),
        }
    }

    /// A call that logs in as the maintenance role: it fails if the credential it carries is
    /// not the one the cluster has.
    fn admin(&self, member: &MemberTarget) -> Result<(), EngineError> {
        let mut state = self.0.lock();
        match &state.cluster(&member.instance_id).admin {
            Some(admin) if admin != member.admin_password.expose_secret() => Err(
                EngineError::unavailable("the maintenance login was refused"),
            ),
            _ => Ok(()),
        }
    }

    /// Test access to one instance's live cluster.
    pub(crate) fn with_cluster<T>(
        &self,
        instance_id: &str,
        f: impl FnOnce(&mut Cluster) -> T,
    ) -> T {
        f(self.0.lock().cluster(instance_id))
    }

    /// Test access to the directories beside the live one.
    pub(crate) fn dirs_of<T>(&self, instance_id: &str, f: impl FnOnce(&mut Dirs) -> T) -> T {
        f(self
            .0
            .lock()
            .dirs
            .entry(instance_id.to_string())
            .or_default())
    }

    /// An application write on the cluster, reaching standbys on the next stream.
    pub(crate) fn write_row(&self, instance_id: &str, row: &str) {
        self.0
            .lock()
            .cluster(instance_id)
            .rows
            .push(row.to_string());
    }

    pub(crate) fn rows(&self, instance_id: &str) -> Vec<String> {
        self.0.lock().cluster(instance_id).rows.clone()
    }
}

fn finish(after: Option<EngineError>) -> Result<(), EngineError> {
    after.map_or(Ok(()), Err)
}

impl PhysicalEngine for FakeEngine {
    fn emptiness<'a>(&'a self, member: &'a MemberTarget) -> EngineResult<'a, Emptiness> {
        Box::pin(async move {
            finish(self.enter("emptiness", &member.instance_id)?)?;
            self.gate("emptiness").await;
            self.admin(member)?;
            let holds = self.0.lock().cluster(&member.instance_id).holds.clone();
            Ok(if holds.is_empty() {
                Emptiness::Empty
            } else {
                Emptiness::Holds(holds)
            })
        })
    }

    fn capacity<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
    ) -> EngineResult<'a, Capacity> {
        Box::pin(async move {
            finish(self.enter("capacity", &serving.instance_id)?)?;
            self.admin(serving)?;
            self.guard_identity(&serving.instance_id, expect)?;
            let mut state = self.0.lock();
            let cluster = state.cluster(&serving.instance_id);
            // A role reserves no sender; only a connected standby does.
            let used = i64::try_from(cluster.slots.values().filter(|active| **active).count())
                .unwrap_or(i64::MAX);
            Ok(Capacity {
                database_bytes: 1000 * cluster.rows.len() as u64,
                wal_level_ok: true,
                free_senders: cluster.max_links.0 - used,
                free_slots: cluster.max_links.1
                    - i64::try_from(cluster.slots.len()).unwrap_or(i64::MAX),
                prepared_transactions: cluster.prepared,
                unlogged_relations: cluster.unlogged,
                wal_keep_mb: cluster.wal_keep_mb,
                wal_cap_managed: cluster.wal_note.is_some(),
                slot_count: cluster.foreign_slots + cluster.slots.len() as u64,
            })
        })
    }

    fn link_state<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        link: &'a LinkNames,
        marker: &'a str,
    ) -> EngineResult<'a, LinkState> {
        Box::pin(async move {
            finish(self.enter("link_state", &serving.instance_id)?)?;
            self.admin(serving)?;
            self.guard_identity(&serving.instance_id, expect)?;
            let mut state = self.0.lock();
            let cluster = state.cluster(&serving.instance_id);
            let role = match cluster.roles.get(&link.role) {
                None => RoleState::Missing,
                Some(role) if role.marker == marker => RoleState::Managed,
                Some(_) => RoleState::Foreign,
            };
            let slot = match cluster.slots.get(&link.slot) {
                None => SlotState::Missing,
                Some(_) if cluster.wrong_slots.contains(&link.slot) => SlotState::WrongType,
                Some(_) if cluster.lost_slots.contains(&link.slot) => SlotState::Lost,
                Some(active) => SlotState::Present { active: *active },
            };
            Ok(LinkState {
                role,
                slot,
                hba_current: cluster.hba.contains(&link.role) || role == RoleState::Missing,
            })
        })
    }

    fn install_link<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        link: &'a LinkNames,
        marker: &'a str,
        install: LinkInstall<'a>,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let LinkInstall {
                secret,
                active,
                wal_keep_bytes,
            } = install;
            let after = self.enter("install_link", &serving.instance_id)?;
            self.gate("install_link").await;
            self.admin(serving)?;
            self.guard_identity(&serving.instance_id, expect)?;
            {
                let mut state = self.0.lock();
                let cluster = state.cluster(&serving.instance_id);
                if cluster.in_recovery {
                    return Err(EngineError::rejected(
                        "not_primary",
                        "the server is a standby",
                    ));
                }
                if cluster
                    .roles
                    .get(&link.role)
                    .is_some_and(|role| role.marker != marker)
                {
                    return Err(EngineError::rejected("link_role_foreign", "foreign role"));
                }
                let owned = cluster.roles.contains_key(&link.role);
                let slot_exists = cluster.slots.contains_key(&link.slot);
                if slot_exists && (!owned || cluster.wrong_slots.contains(&link.slot)) {
                    return Err(EngineError::rejected("slot_in_use", "an unowned slot"));
                }
                let keep_mb = i64::try_from((wal_keep_bytes >> 20).max(1)).unwrap_or(i64::MAX);
                if cluster.wal_keep_mb == -1 {
                    if cluster.wal_note.is_some()
                        || cluster.foreign_slots > 0
                        || cluster.slots.keys().any(|name| name != &link.slot)
                    {
                        return Err(EngineError::rejected(
                            "wal_retention_unsafe",
                            "slots of another owner would be exposed",
                        ));
                    }
                    if cluster.wal_note.is_none() {
                        cluster.wal_note = Some(-1);
                        cluster.wal_installed = keep_mb;
                        cluster.wal_keep_mb = keep_mb;
                    }
                }
                cluster.roles.insert(
                    link.role.clone(),
                    LinkRole {
                        secret: secret.expose_secret().to_string(),
                        marker: marker.to_string(),
                    },
                );
                if cluster.lost_slots.remove(&link.slot) {
                    cluster.slots.remove(&link.slot);
                }
                cluster.slots.entry(link.slot.clone()).or_insert(false);
                cluster.hba = active.iter().map(|names| names.role.clone()).collect();
            }
            finish(after)
        })
    }

    fn remove_link<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        link: &'a LinkNames,
        marker: &'a str,
        remaining: &'a [LinkNames],
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter("remove_link", &serving.instance_id)?;
            self.gate("remove_link").await;
            self.admin(serving)?;
            self.guard_identity(&serving.instance_id, expect)?;
            {
                let mut state = self.0.lock();
                let cluster = state.cluster(&serving.instance_id);
                if cluster
                    .roles
                    .get(&link.role)
                    .is_some_and(|role| role.marker != marker)
                {
                    return Err(EngineError::rejected("link_role_foreign", "foreign role"));
                }
                // A slot is the daemon's only through the role that was installed first.
                if cluster.slots.contains_key(&link.slot)
                    && (!cluster.roles.contains_key(&link.role)
                        || cluster.wrong_slots.contains(&link.slot))
                {
                    return Err(EngineError::rejected(
                        "link_slot_unowned",
                        "a slot without the daemon's role",
                    ));
                }
                cluster.slots.remove(&link.slot);
                cluster.roles.remove(&link.role);
                cluster.hba = remaining.iter().map(|names| names.role.clone()).collect();
                if remaining.is_empty()
                    && let Some(prior) = cluster.wal_note.take()
                {
                    // A limit someone changed since is theirs: only the record is released.
                    if cluster.wal_keep_mb == cluster.wal_installed {
                        cluster.wal_keep_mb = prior;
                    }
                }
            }
            finish(after)
        })
    }

    fn slots<'a>(&'a self, serving: &'a MemberTarget) -> EngineResult<'a, Vec<SlotInfo>> {
        Box::pin(async move {
            finish(self.enter("slots", &serving.instance_id)?)?;
            self.admin(serving)?;
            let mut state = self.0.lock();
            let lost = state.cluster(&serving.instance_id).lost_slots.clone();
            Ok(state
                .cluster(&serving.instance_id)
                .slots
                .iter()
                .map(|(name, active)| SlotInfo {
                    name: name.clone(),
                    active: *active,
                    retained_bytes: 0,
                    lost: lost.contains(name),
                })
                .collect())
        })
    }

    fn sender_status<'a>(
        &'a self,
        serving: &'a MemberTarget,
        link: &'a LinkNames,
    ) -> EngineResult<'a, SenderStatus> {
        Box::pin(async move {
            finish(self.enter("sender_status", &serving.instance_id)?)?;
            self.admin(serving)?;
            let mut state = self.0.lock();
            let members: Vec<String> = state.others.keys().cloned().collect();
            let mut streaming = false;
            let mut replay = None;
            let flush = Some(lsn_of(&state.cluster(&serving.instance_id).clone()));
            for id in members {
                let cluster = state.cluster(&id).clone();
                if cluster
                    .relay
                    .as_ref()
                    .map(|(s, r)| (s.as_str(), r.as_str()))
                    == Some((serving.instance_id.as_str(), link.role.as_str()))
                    && state.flows(&id)
                {
                    streaming = true;
                    replay = Some(lsn_of(&cluster));
                }
            }
            Ok(SenderStatus {
                streaming,
                flush,
                replay,
            })
        })
    }

    fn barrier<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
    ) -> EngineResult<'a, Barrier> {
        Box::pin(async move {
            let after = self.enter("barrier", &serving.instance_id)?;
            self.gate("barrier").await;
            self.admin(serving)?;
            self.guard_identity(&serving.instance_id, expect)?;
            let barrier = {
                let mut state = self.0.lock();
                let cluster = state.cluster(&serving.instance_id);
                if cluster.in_recovery {
                    return Err(EngineError::rejected(
                        "not_primary",
                        "the server is a standby",
                    ));
                }
                cluster.rows.push("__barrier".to_string());
                Barrier {
                    system_identifier: identity_of(cluster)?.system_identifier,
                    timeline: cluster.timeline,
                    lsn: lsn_of(cluster),
                }
            };
            finish(after)?;
            Ok(barrier)
        })
    }

    fn drain_clients<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        _roles: &'a [String],
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter("drain_clients", &serving.instance_id)?;
            self.gate("drain_clients").await;
            self.admin(serving)?;
            self.guard_identity(&serving.instance_id, expect)?;
            if self.0.lock().cluster(&serving.instance_id).prepared > 0 {
                return Err(EngineError::rejected(
                    "prepared_transactions_present",
                    "prepared transactions are open",
                ));
            }
            finish(after)
        })
    }

    fn standby_status<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        _link: &'a LinkNames,
    ) -> EngineResult<'a, StandbyStatus> {
        Box::pin(async move {
            finish(self.enter("standby_status", &member.instance_id)?)?;
            self.admin(member)?;
            self.guard_identity(&member.instance_id, expect)?;
            let mut state = self.0.lock();
            state.stream(&member.instance_id);
            let streaming = state.flows(&member.instance_id);
            let cluster = state.cluster(&member.instance_id);
            let identity = identity_of(cluster)?;
            Ok(StandbyStatus {
                in_recovery: cluster.in_recovery,
                system_identifier: identity.system_identifier,
                timeline: cluster.pin_timeline.unwrap_or(cluster.timeline),
                replay: lsn_of(cluster),
                receive: Some(lsn_of(cluster)),
                streaming,
                fork: if cluster.in_recovery {
                    None
                } else {
                    cluster.fork.map(|(parent, at)| (parent, Lsn(at)))
                },
            })
        })
    }

    fn promote<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter("promote", &member.instance_id)?;
            self.gate("promote").await;
            self.admin(member)?;
            self.guard_identity(&member.instance_id, expect)?;
            {
                let mut state = self.0.lock();
                let cluster = state.cluster(&member.instance_id);
                if cluster.in_recovery {
                    cluster.fork = Some((cluster.timeline, lsn_of(cluster).0));
                    cluster.in_recovery = false;
                    cluster.timeline += 1;
                }
            }
            finish(after)
        })
    }

    fn clear_recovery<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter("clear_recovery", &member.instance_id)?;
            self.admin(member)?;
            self.guard_identity(&member.instance_id, expect)?;
            {
                let mut state = self.0.lock();
                let cluster = state.cluster(&member.instance_id);
                if cluster.in_recovery {
                    return Err(EngineError::rejected(
                        "not_primary",
                        "the server is a standby",
                    ));
                }
                cluster.recovery = None;
                cluster.passfile = false;
            }
            finish(after)
        })
    }

    fn convert_identity<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        plan: &'a ConversionPlan,
        original_admin: &'a secrecy::SecretString,
        _original_tenant: &'a secrecy::SecretString,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter("convert_identity", &member.instance_id)?;
            self.gate("convert_identity").await;
            self.admin(member)?;
            {
                let mut state = self.0.lock();
                let cluster = state.cluster(&member.instance_id);
                let live = identity_of(cluster)?;
                let names_ok = |db: &str, owner: &str| live.database == db && live.owner == owner;
                if live.system_identifier != expect.system_identifier
                    || live.database_oid != plan.database_oid
                    || live.owner_oid != plan.owner_oid
                    || !(names_ok(&plan.canonical_database, &plan.canonical_owner)
                        || names_ok(&plan.original_database, &plan.original_owner))
                {
                    return Err(EngineError::mismatch());
                }
                if cluster.in_recovery {
                    return Err(EngineError::rejected(
                        "not_primary",
                        "the server is a standby",
                    ));
                }
                cluster.inspect = Ok(ClusterIdentity {
                    database: plan.original_database.clone(),
                    owner: plan.original_owner.clone(),
                    ..live
                });
                cluster.roles.clear();
                cluster.slots.clear();
                cluster.hba.clear();
                cluster.login = super::fake_engine::Login::Missing;
                cluster.original_ok = true;
                // The maintenance credential changes last.
                cluster.admin = Some(original_admin.expose_secret().to_string());
            }
            finish(after)
        })
    }

    fn probe_admin<'a>(
        &'a self,
        member: &'a MemberTarget,
        password: &'a secrecy::SecretString,
    ) -> EngineResult<'a, bool> {
        Box::pin(async move {
            finish(self.enter("probe_admin", &member.instance_id)?)?;
            let mut state = self.0.lock();
            Ok(state
                .cluster(&member.instance_id)
                .admin
                .as_deref()
                .is_none_or(|admin| admin == password.expose_secret()))
        })
    }

    fn stop<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter_host("stop", instance_id)?;
            self.0.lock().cluster(instance_id).running = false;
            finish(after)
        })
    }

    #[cfg(test)]
    fn simulated_start<'a>(&'a self, instance_id: &'a str) -> Option<EngineResult<'a, ()>> {
        Some(Box::pin(async move {
            let after = self.enter_host("start", instance_id)?;
            self.gate("start").await;
            {
                let mut state = self.0.lock();
                let cluster = state.cluster(instance_id);
                if !cluster.present {
                    return Err(EngineError::unavailable("the data directory is missing"));
                }
                if !cluster.container {
                    return Err(EngineError::unavailable("the container is missing"));
                }
                cluster.running = true;
            }
            finish(after)
        }))
    }

    fn layout<'a>(&'a self, instance_id: &'a str, _op_id: &'a str) -> EngineResult<'a, Layout> {
        Box::pin(async move {
            finish(self.enter_host("layout", instance_id)?)?;
            let mut state = self.0.lock();
            let describe = |cluster: &Cluster, marker: Option<String>| DirInfo {
                system_identifier: cluster
                    .inspect
                    .as_ref()
                    .ok()
                    .map(|i| i.system_identifier.clone()),
                marker,
                standby_signal: cluster.in_recovery,
                verified: cluster.verified,
            };
            let live_cluster = state.cluster(instance_id).clone();
            let live = live_cluster
                .present
                .then(|| describe(&live_cluster, live_cluster.live_marker.clone()));
            let dirs = state.dirs.entry(instance_id.to_string()).or_default();
            Ok(Layout {
                live,
                stage: dirs
                    .stage
                    .as_ref()
                    .map(|(cluster, marker)| describe(cluster, Some(marker.clone()))),
                old: dirs
                    .old
                    .as_ref()
                    .map(|(cluster, marker)| describe(cluster, Some(marker.clone()))),
            })
        })
    }

    fn fingerprint<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, String> {
        Box::pin(async move {
            finish(self.enter_host("fingerprint", instance_id)?)?;
            let mut state = self.0.lock();
            let cluster = state.cluster(instance_id);
            if !cluster.present {
                return Err(EngineError::unavailable("the data directory is missing"));
            }
            Ok(format!("fp-{}-{}", cluster.fingerprint, cluster.rows.len()))
        })
    }

    fn prepare_stage<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter_host("prepare_stage", instance_id)?;
            {
                let mut state = self.0.lock();
                let mut empty = Cluster::new(None, super::fake_engine::cluster());
                empty.present = true;
                empty.running = false;
                empty.verified = false;
                state.dirs.entry(instance_id.to_string()).or_default().stage =
                    Some((empty, op_id.to_string()));
            }
            finish(after)
        })
    }

    fn copy_stage<'a>(
        &'a self,
        member: &'a MemberTarget,
        request: CopyRequest<'a>,
    ) -> EngineResult<'a, CopyOutcome> {
        Box::pin(async move {
            let after = self.enter_host("copy_stage", &member.instance_id)?;
            tokio::select! {
                () = self.gate("copy_stage") => {}
                () = request.cancel.cancelled() => {}
            }
            if request.cancel.is_cancelled() {
                return Ok(CopyOutcome::Cancelled);
            }
            {
                let mut state = self.0.lock();
                let (serving_id, role) = state
                    .cluster(&member.instance_id)
                    .relay
                    .clone()
                    .ok_or_else(|| EngineError::unavailable("the relay is not open"))?;
                if role != request.link.role {
                    return Err(EngineError::unavailable("the relay serves another link"));
                }
                let serving = state.cluster(&serving_id).clone();
                let allowed = serving.running
                    && serving.present
                    && !serving.in_recovery
                    && serving
                        .roles
                        .get(&role)
                        .is_some_and(|link| link.secret == request.secret.expose_secret())
                    && serving.slots.contains_key(&request.link.slot)
                    && serving.hba.contains(&role);
                if !allowed {
                    return Err(EngineError::unavailable("the base backup was refused"));
                }
                let dirs = state.dirs.entry(member.instance_id.clone()).or_default();
                let Some((stage, marker)) = dirs.stage.as_mut() else {
                    return Err(EngineError::unavailable("there is no stage"));
                };
                if marker != request.op_id {
                    return Err(EngineError::unavailable(
                        "the stage belongs to another operation",
                    ));
                }
                let mut copy = serving.clone();
                copy.running = false;
                copy.relay = None;
                copy.slots.clear();
                copy.hba.clear();
                copy.passfile = false;
                copy.recovery = None;
                copy.verified = true;
                copy.original_ok = false;
                copy.live_marker = Some(request.op_id.to_string());
                *stage = copy;
                request.progress.store(
                    1000 * stage.rows.len() as u64,
                    std::sync::atomic::Ordering::SeqCst,
                );
            }
            finish(after)?;
            Ok(CopyOutcome::Verified)
        })
    }

    fn kill_copy<'a>(&'a self, instance_id: &'a str, _op_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move { finish(self.enter_host("kill_copy", instance_id)?) })
    }

    fn configure_standby<'a>(
        &'a self,
        instance_id: &'a str,
        op_id: &'a str,
        link: &'a LinkNames,
        secret: &'a secrecy::SecretString,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter_host("configure_standby", instance_id)?;
            {
                let mut state = self.0.lock();
                let dirs = state.dirs.entry(instance_id.to_string()).or_default();
                let Some((stage, marker)) = dirs.stage.as_mut() else {
                    return Err(EngineError::unavailable("there is no stage"));
                };
                if marker != op_id || !stage.verified {
                    return Err(EngineError::unavailable("the stage is not a verified copy"));
                }
                stage.in_recovery = true;
                stage.recovery = Some((link.role.clone(), secret.expose_secret().to_string()));
                stage.passfile = true;
            }
            finish(after)
        })
    }

    fn save_old<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter_host("save_old", instance_id)?;
            {
                let mut state = self.0.lock();
                if state
                    .dirs
                    .entry(instance_id.to_string())
                    .or_default()
                    .old
                    .is_some()
                {
                    return Err(EngineError::unavailable("a saved directory already exists"));
                }
                let live = state.cluster(instance_id);
                if !live.present {
                    return Err(EngineError::unavailable("there is no live directory"));
                }
                if live.running {
                    return Err(EngineError::unavailable("the cluster is running"));
                }
                let saved = live.clone();
                live.present = false;
                state.dirs.entry(instance_id.to_string()).or_default().old =
                    Some((saved, op_id.to_string()));
            }
            finish(after)
        })
    }

    fn install_stage<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter_host("install_stage", instance_id)?;
            {
                let mut state = self.0.lock();
                if state.cluster(instance_id).present {
                    return Err(EngineError::unavailable("the live directory is in the way"));
                }
                let dirs = state.dirs.entry(instance_id.to_string()).or_default();
                let Some((stage, marker)) = dirs.stage.take() else {
                    return Err(EngineError::unavailable("there is no stage"));
                };
                if marker != op_id {
                    dirs.stage = Some((stage, marker));
                    return Err(EngineError::unavailable(
                        "the stage belongs to another operation",
                    ));
                }
                let live = state.cluster(instance_id);
                let keep_label = live.label.clone();
                let keep_restore = live.restore_works;
                *live = stage;
                live.label = keep_label;
                live.restore_works = keep_restore;
                live.present = true;
                live.running = false;
                live.live_marker = Some(op_id.to_string());
            }
            finish(after)
        })
    }

    fn restore_old<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter_host("restore_old", instance_id)?;
            {
                let mut state = self.0.lock();
                let live_is_new = {
                    let live = state.cluster(instance_id);
                    live.present && live.live_marker.as_deref() == Some(op_id)
                };
                if live_is_new {
                    let moved = state.cluster(instance_id).clone();
                    state
                        .dirs
                        .entry(instance_id.to_string())
                        .or_default()
                        .failed = Some((moved, op_id.to_string()));
                    state.cluster(instance_id).present = false;
                }
                let dirs = state.dirs.entry(instance_id.to_string()).or_default();
                match dirs.old.take() {
                    Some((old, marker)) if marker == op_id => {
                        let live = state.cluster(instance_id);
                        if !live.present {
                            let keep_label = live.label.clone();
                            *live = old;
                            live.label = keep_label;
                            live.present = true;
                            live.running = false;
                            live.live_marker = None;
                        } else {
                            state.dirs.entry(instance_id.to_string()).or_default().old =
                                Some((old, marker));
                            return Err(EngineError::unavailable("a live directory is in the way"));
                        }
                    }
                    other => {
                        dirs.old = other;
                        if !state.cluster(instance_id).present {
                            return Err(EngineError::unavailable("there is nothing to restore"));
                        }
                    }
                }
            }
            finish(after)
        })
    }

    fn discard_stage<'a>(
        &'a self,
        instance_id: &'a str,
        op_id: &'a str,
        expect_sysid: Option<&'a str>,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter_host("discard_stage", instance_id)?;
            {
                let mut state = self.0.lock();
                let live = state.cluster(instance_id).clone();
                let dirs = state.dirs.entry(instance_id.to_string()).or_default();
                if dirs
                    .stage
                    .as_ref()
                    .is_some_and(|(_, marker)| marker == op_id)
                {
                    dirs.stage = None;
                }
                if dirs
                    .failed
                    .as_ref()
                    .is_some_and(|(_, marker)| marker == op_id)
                {
                    // Kept until the cluster that was expected is back in place, not marked as
                    // this operation's.
                    let restored = live.present
                        && live.live_marker.as_deref() != Some(op_id)
                        && expect_sysid.is_some_and(|expect| {
                            live.inspect
                                .as_ref()
                                .is_ok_and(|id| id.system_identifier == expect)
                        });
                    if !restored {
                        return Err(EngineError::unavailable(
                            "the set-aside copy is kept: the original data is not back in place",
                        ));
                    }
                    dirs.failed = None;
                }
            }
            finish(after)
        })
    }

    fn container_identity<'a>(
        &'a self,
        instance_id: &'a str,
    ) -> EngineResult<'a, Option<super::engine::ContainerIdentity>> {
        Box::pin(async move {
            finish(self.enter_host("container_identity", instance_id)?)?;
            let mut state = self.0.lock();
            let cluster = state.cluster(instance_id);
            Ok(cluster.container.then(|| {
                cluster
                    .built_from
                    .clone()
                    .unwrap_or(super::engine::ContainerIdentity {
                        image_id: cluster.image.clone(),
                        project_id: cluster.label.clone(),
                    })
            }))
        })
    }

    fn reconcile_container<'a>(
        &'a self,
        instance_id: &'a str,
        identity: &'a super::engine::ContainerIdentity,
        mounted: bool,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter_host("reconcile_container", instance_id)?;
            self.gate("reconcile_container").await;
            {
                let mut state = self.0.lock();
                let cluster = state.cluster(instance_id);
                if !cluster.container || cluster.mounted != mounted {
                    // The container is recreated from the persisted identity, and left stopped.
                    cluster.container = true;
                    cluster.mounted = mounted;
                    cluster.running = false;
                    cluster.built_from = Some(identity.clone());
                }
            }
            finish(after)
        })
    }

    fn delete_old<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter_host("delete_old", instance_id)?;
            {
                let mut state = self.0.lock();
                let dirs = state.dirs.entry(instance_id.to_string()).or_default();
                if dirs.old.as_ref().is_some_and(|(_, marker)| marker == op_id) {
                    dirs.old = None;
                }
            }
            finish(after)
        })
    }

    fn park_as_standby<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter_host("park_as_standby", instance_id)?;
            {
                let mut state = self.0.lock();
                let cluster = state.cluster(instance_id);
                if cluster.running {
                    return Err(EngineError::unavailable("the cluster is running"));
                }
                cluster.in_recovery = true;
                cluster.recovery = None;
            }
            finish(after)
        })
    }

    fn unpark<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter_host("unpark", instance_id)?;
            {
                let mut state = self.0.lock();
                let cluster = state.cluster(instance_id);
                if cluster.running {
                    return Err(EngineError::unavailable("the cluster is running"));
                }
                cluster.in_recovery = false;
            }
            finish(after)
        })
    }

    fn headroom<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, u64> {
        Box::pin(async move {
            finish(self.enter_host("headroom", instance_id)?)?;
            Ok(self.0.lock().cluster(instance_id).headroom)
        })
    }

    fn image_id<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, String> {
        Box::pin(async move {
            finish(self.enter_host("image_id", instance_id)?)?;
            Ok(self.0.lock().cluster(instance_id).image.clone())
        })
    }

    fn harden_standalone<'a>(&'a self, member: &'a MemberTarget) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter("harden_standalone", &member.instance_id)?;
            self.admin(member)?;
            {
                let mut state = self.0.lock();
                let cluster = state.cluster(&member.instance_id);
                cluster.hba.clear();
            }
            finish(after)
        })
    }

    fn relay_open<'a>(
        &'a self,
        member_id: &'a str,
        serving_id: &'a str,
        link: &'a LinkNames,
        _secret: &'a secrecy::SecretString,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter_host("relay_open", member_id)?;
            self.0.lock().cluster(member_id).relay =
                Some((serving_id.to_string(), link.role.clone()));
            finish(after)
        })
    }

    fn relay_close<'a>(&'a self, member_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter_host("relay_close", member_id)?;
            self.0.lock().cluster(member_id).relay = None;
            finish(after)
        })
    }
}
