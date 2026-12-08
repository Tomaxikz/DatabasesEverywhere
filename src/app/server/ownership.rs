//! In-memory record of which instances a replica group owns and which logins its proxies
//! reserve. It is loaded once at startup (startup fails if it cannot be) and from then on
//! every lifecycle guard, login check and route publication answers from memory, so
//! ordinary operations never wait on replica storage and an empty index costs nothing.
//!
//! The durable writers in `ReplicaRepository` update it in the same critical section as
//! their SQLite write. A write whose outcome is unknown marks the index unavailable:
//! guards then refuse instead of guessing, until the daemon restarts and reloads it.
//!
//! Every query answers from one atomic population counter first. While it is zero (no replica
//! row, reservation or unresolved write exists) no query takes the lock, so a node without
//! proxies pays one atomic load on every lifecycle, creation, backup and gateway path.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

use parking_lot::{Mutex, RwLock};
use tokio::sync::Notify;

use crate::{
    server::proxy_routes::{DirectFence, ProxyRoute},
    storage::repositories::MemberState,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("replica ownership is unavailable; restart the daemon so it can be reloaded")]
pub(crate) struct OwnershipUnavailable;

/// A member-state write that has not reached storage yet. There is at most one per member:
/// a newer observation replaces it, and any membership change or successful write drops it,
/// so a retry can never carry an old observation onto a newer membership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingState {
    pub(crate) seq: u64,
    pub(crate) proxy_id: String,
    pub(crate) state: MemberState,
    pub(crate) message: String,
}

/// A write whose commit outcome is unknown, with what was closed for it, so background
/// reconciliation can decide authoritatively and then restore or resume.
#[derive(Debug, Clone)]
pub(crate) struct AmbiguousCommit {
    pub(crate) op_id: String,
    pub(crate) proxy_id: String,
    /// The member whose instance lock the decision takes.
    pub(crate) instance_id: Option<String>,
    /// The proxy route that was serving and was closed for the reservation.
    pub(crate) taken_route: Option<ProxyRoute>,
    /// The member's direct route as it was before enrollment fenced it.
    pub(crate) direct: Option<DirectFence>,
}

#[derive(Default)]
struct Inner {
    /// Enrolled instance id to its proxy id.
    members: HashMap<String, String>,
    /// Released instances whose handoff claim is open, to the proxy that released them.
    claims: HashMap<String, String>,
    /// Reserved proxy login to its proxy id.
    logins: HashMap<String, String>,
    /// Identities touched by a write whose outcome is unknown. Until the index is reloaded
    /// from storage they count as owned and reserved, so nothing publishes them.
    uncertain_members: HashSet<String>,
    uncertain_logins: HashSet<String>,
}

#[derive(Default)]
pub(crate) struct OwnershipIndex {
    inner: RwLock<Inner>,
    /// Entries in `members` plus `logins` plus unresolved uncertain identities. While it is
    /// zero (no replica rows at all) the gateway and the route store skip the lock.
    population: AtomicUsize,
    unavailable: AtomicBool,
    /// Disabled members that must still be stopped, retried until verified.
    pending_stops: Mutex<BTreeSet<String>>,
    pending_wake: Notify,
    /// Member-state writes that failed and are retried by one background worker.
    pending_states: Mutex<HashMap<String, PendingState>>,
    /// Members whose container event could not be decided and must be handled again.
    pending_events: Mutex<BTreeSet<String>>,
    /// Commits whose outcome is unknown, by proxy.
    ambiguous: Mutex<HashMap<String, AmbiguousCommit>>,
    state_seq: AtomicU64,
    state_worker: AtomicBool,
    /// Test hook: the worker waits here after its last pass, still holding its claim.
    #[cfg(test)]
    pub(crate) worker_exit_gate: Mutex<Option<(std::sync::Arc<Notify>, std::sync::Arc<Notify>)>>,
    #[cfg(test)]
    workers_active: AtomicUsize,
    #[cfg(test)]
    workers_peak: AtomicUsize,
    /// How many times a retry worker was started, to show that failures coalesce into one.
    #[cfg(test)]
    state_workers_started: AtomicUsize,
}

impl std::fmt::Debug for OwnershipIndex {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OwnershipIndex")
            .finish_non_exhaustive()
    }
}

impl OwnershipIndex {
    fn check(&self) -> Result<(), OwnershipUnavailable> {
        if self.unavailable.load(Ordering::Acquire) {
            Err(OwnershipUnavailable)
        } else {
            Ok(())
        }
    }

    pub(crate) fn ensure_available(&self) -> Result<(), OwnershipUnavailable> {
        self.check()
    }

    /// The proxy owning `instance_id`, if any.
    pub(crate) fn owner_of(
        &self,
        instance_id: &str,
    ) -> Result<Option<String>, OwnershipUnavailable> {
        self.check()?;
        if self.is_empty() {
            return Ok(None);
        }
        Ok(self.inner.read().members.get(instance_id).cloned())
    }

    /// Route publication and background skips use this: they cannot return an error, and an
    /// unavailable index keeps the members it already knows owned.
    pub(crate) fn is_owned(&self, instance_id: &str) -> bool {
        if self.population.load(Ordering::Acquire) == 0 {
            return false;
        }
        let inner = self.inner.read();
        inner.members.contains_key(instance_id) || inner.uncertain_members.contains(instance_id)
    }

    /// No replica row, reservation or uncertain write exists: nothing needs recovery.
    pub(crate) fn is_empty(&self) -> bool {
        self.population.load(Ordering::Acquire) == 0
    }

    fn recount(&self, inner: &Inner) {
        self.population.store(
            inner.members.len()
                + inner.claims.len()
                + inner.logins.len()
                + inner.uncertain_members.len()
                + inner.uncertain_logins.len(),
            Ordering::Release,
        );
    }

    pub(crate) fn login_owner(
        &self,
        username: &str,
    ) -> Result<Option<String>, OwnershipUnavailable> {
        self.check()?;
        if self.is_empty() {
            return Ok(None);
        }
        Ok(self.inner.read().logins.get(username).cloned())
    }

    /// `(instance id, proxy id)` for every member.
    pub(crate) fn members(&self) -> Result<Vec<(String, String)>, OwnershipUnavailable> {
        self.check()?;
        if self.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self
            .inner
            .read()
            .members
            .iter()
            .map(|(instance, proxy)| (instance.clone(), proxy.clone()))
            .collect())
    }

    pub(crate) fn replace(
        &self,
        members: HashMap<String, String>,
        logins: HashMap<String, String>,
        claims: HashMap<String, String>,
    ) {
        let mut inner = self.inner.write();
        *inner = Inner {
            members,
            logins,
            claims,
            ..Inner::default()
        };
        self.recount(&inner);
        self.unavailable.store(false, Ordering::Release);
        // A reload keeps the observations whose membership is unchanged: it is evidence about
        // which memberships exist, not about what a pending observation was about.
        let members = &inner.members;
        self.pending_states
            .lock()
            .retain(|id, pending| members.get(id) == Some(&pending.proxy_id));
    }

    pub(crate) fn insert_claim(&self, instance_id: &str, proxy_id: &str) {
        let mut inner = self.inner.write();
        inner
            .claims
            .insert(instance_id.to_string(), proxy_id.to_string());
        self.recount(&inner);
    }

    pub(crate) fn remove_claim(&self, instance_id: &str) {
        let mut inner = self.inner.write();
        inner.claims.remove(instance_id);
        self.recount(&inner);
    }

    /// The proxy whose handoff claim holds `instance_id`, if one is open.
    pub(crate) fn claim_of(&self, instance_id: &str) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        self.inner.read().claims.get(instance_id).cloned()
    }

    /// `(instance id, proxy id)` for every open handoff claim.
    pub(crate) fn claims(&self) -> Vec<(String, String)> {
        if self.is_empty() {
            return Vec::new();
        }
        self.inner
            .read()
            .claims
            .iter()
            .map(|(instance, proxy)| (instance.clone(), proxy.clone()))
            .collect()
    }

    pub(crate) fn insert_member(&self, instance_id: &str, proxy_id: &str) {
        let mut inner = self.inner.write();
        inner
            .members
            .insert(instance_id.to_string(), proxy_id.to_string());
        self.recount(&inner);
        drop(inner);
        self.pending_states.lock().remove(instance_id);
    }

    pub(crate) fn remove_member(&self, instance_id: &str) {
        let mut inner = self.inner.write();
        inner.members.remove(instance_id);
        self.recount(&inner);
        drop(inner);
        self.pending_states.lock().remove(instance_id);
    }

    pub(crate) fn insert_login(&self, username: &str, proxy_id: &str) {
        let mut inner = self.inner.write();
        inner
            .logins
            .insert(username.to_string(), proxy_id.to_string());
        self.recount(&inner);
    }

    pub(crate) fn remove_login(&self, username: &str) {
        let mut inner = self.inner.write();
        inner.logins.remove(username);
        self.recount(&inner);
    }

    /// A write's commit outcome is unknown: the identities it touched stay owned and
    /// reserved, whatever the map says, until `replace` reloads storage.
    pub(crate) fn mark_uncertain(&self, instances: &[String], logins: &[String]) {
        let mut inner = self.inner.write();
        inner.uncertain_members.extend(instances.iter().cloned());
        inner.uncertain_logins.extend(logins.iter().cloned());
        self.recount(&inner);
        self.unavailable.store(true, Ordering::Release);
    }

    /// Whether `username` is a reserved proxy login. The gateway asks this for every
    /// PostgreSQL startup, so it is one in-memory lookup with no I/O and no error path: an
    /// unavailable index keeps the logins it already knows reserved.
    pub(crate) fn is_proxy_login(&self, username: &str) -> bool {
        if self.population.load(Ordering::Acquire) == 0 {
            return false;
        }
        let inner = self.inner.read();
        inner.logins.contains_key(username) || inner.uncertain_logins.contains(username)
    }

    #[cfg(test)]
    pub(crate) fn mark_unavailable(&self) {
        self.unavailable.store(true, Ordering::Release);
    }

    pub(crate) fn add_pending_stop(&self, instance_id: &str) {
        self.pending_stops.lock().insert(instance_id.to_string());
        self.pending_wake.notify_one();
    }

    pub(crate) fn pending_stops(&self) -> Vec<String> {
        self.pending_stops.lock().iter().cloned().collect()
    }

    pub(crate) fn clear_pending_stop(&self, instance_id: &str) {
        self.pending_stops.lock().remove(instance_id);
    }

    pub(crate) async fn wait_for_pending_stop(&self) {
        self.pending_wake.notified().await;
    }

    /// Remembers a state write that failed. Replaces any earlier pending write of the same
    /// member and returns the revision the worker must still find when it retries.
    pub(crate) fn queue_state(
        &self,
        instance_id: &str,
        proxy_id: &str,
        state: MemberState,
        message: &str,
    ) -> u64 {
        let seq = self.state_seq.fetch_add(1, Ordering::AcqRel) + 1;
        self.pending_states.lock().insert(
            instance_id.to_string(),
            PendingState {
                seq,
                proxy_id: proxy_id.to_string(),
                state,
                message: message.to_string(),
            },
        );
        seq
    }

    pub(crate) fn pending_states(&self) -> Vec<(String, PendingState)> {
        self.pending_states
            .lock()
            .iter()
            .map(|(id, pending)| (id.clone(), pending.clone()))
            .collect()
    }

    pub(crate) fn pending_state(&self, instance_id: &str) -> Option<PendingState> {
        self.pending_states.lock().get(instance_id).cloned()
    }

    /// A successful write of the member's state supersedes anything still waiting.
    pub(crate) fn clear_state(&self, instance_id: &str) {
        self.pending_states.lock().remove(instance_id);
    }

    /// Drops the pending write only if it is still the one the caller applied.
    pub(crate) fn clear_state_if(&self, instance_id: &str, seq: u64) -> bool {
        let mut pending = self.pending_states.lock();
        if pending
            .get(instance_id)
            .is_some_and(|state| state.seq == seq)
        {
            pending.remove(instance_id);
            true
        } else {
            false
        }
    }

    /// Whether this caller becomes the single background worker. Whoever gets `true` is the only
    /// one that may release the claim.
    pub(crate) fn claim_state_worker(&self) -> bool {
        let claimed = !self.state_worker.swap(true, Ordering::AcqRel);
        #[cfg(test)]
        if claimed {
            self.state_workers_started.fetch_add(1, Ordering::AcqRel);
            let active = self.workers_active.fetch_add(1, Ordering::AcqRel) + 1;
            self.workers_peak.fetch_max(active, Ordering::AcqRel);
        }
        claimed
    }

    #[cfg(test)]
    pub(crate) fn workers_peak(&self) -> usize {
        self.workers_peak.load(Ordering::Acquire)
    }

    /// Whether anything is waiting for the background worker.
    pub(crate) fn has_background_work(&self) -> bool {
        !self.pending_states.lock().is_empty()
            || !self.pending_events.lock().is_empty()
            || !self.ambiguous.lock().is_empty()
    }

    pub(crate) fn queue_event(&self, instance_id: &str) {
        self.pending_events.lock().insert(instance_id.to_string());
    }

    pub(crate) fn pending_events(&self) -> Vec<String> {
        self.pending_events.lock().iter().cloned().collect()
    }

    pub(crate) fn clear_event(&self, instance_id: &str) {
        self.pending_events.lock().remove(instance_id);
    }

    /// Keep each reservation until its exact journal row has been resolved.
    pub(crate) fn queue_ambiguous(&self, commit: AmbiguousCommit) {
        self.ambiguous
            .lock()
            .entry(commit.op_id.clone())
            .or_insert(commit);
    }

    pub(crate) fn pending_ambiguous(&self) -> Vec<AmbiguousCommit> {
        self.ambiguous.lock().values().cloned().collect()
    }

    pub(crate) fn clear_ambiguous(&self, op_id: &str) {
        self.ambiguous.lock().remove(op_id);
    }

    #[cfg(test)]
    pub(crate) fn state_workers_started(&self) -> usize {
        self.state_workers_started.load(Ordering::Acquire)
    }

    pub(crate) fn release_state_worker(&self) {
        #[cfg(test)]
        self.workers_active.fetch_sub(1, Ordering::AcqRel);
        self.state_worker.store(false, Ordering::Release);
    }

    /// Test hook: runs `check` while a writer holds the index lock, on another thread, and
    /// reports whether it finished within the wait. A query that takes the lock cannot.
    #[cfg(test)]
    pub(crate) fn finishes_while_write_locked<T: Send + 'static>(
        &self,
        check: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let guard = self.inner.write();
        let (sender, receiver) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let _ = sender.send(check());
        });
        let result = receiver
            .recv_timeout(std::time::Duration::from_millis(1500))
            .ok();
        drop(guard);
        let _ = handle.join();
        result
    }
}
