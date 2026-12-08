//! The one background worker of the replica service. It retries what could not be decided on the
//! spot, until it can be: member status writes that failed, container events whose group could
//! not be read, and commits whose outcome is unknown. Everything it does is decided under the
//! proxy's topology lock and the member's instance lock, from storage, never from what was queued.
//!
//! Exactly one task holds the worker claim at a time and only that task releases it, once per
//! claim, after its last pass; if work arrived meanwhile it claims again itself.

use std::{sync::Arc, time::Duration};

use super::{boot::run_kind, operations::lock_proxy, recovery};
use crate::{routes::http::router::AppState, server::ownership::AmbiguousCommit};

#[cfg(not(test))]
const RETRY_INITIAL: Duration = Duration::from_secs(1);
#[cfg(test)]
const RETRY_INITIAL: Duration = Duration::from_millis(10);

/// Starts the worker unless one is running.
pub(super) fn ensure_worker(state: &AppState) {
    let ownership = Arc::clone(state.replicas.ownership());
    if !ownership.claim_state_worker() {
        return;
    }
    let state = state.clone();
    let mut shutdown = state.daemon_shutdown.subscribe();
    tokio::spawn(async move {
        loop {
            let stopping = run_until_idle(&state, &mut shutdown).await;
            #[cfg(test)]
            {
                let gate = ownership.worker_exit_gate.lock().take();
                if let Some((reached, release)) = gate {
                    reached.notify_one();
                    release.notified().await;
                }
            }
            // The only release of this claim. Work queued since the last pass is picked up by
            // claiming again; nobody else can have claimed in between and then be released twice.
            ownership.release_state_worker();
            if stopping || !ownership.has_background_work() || !ownership.claim_state_worker() {
                break;
            }
        }
    });
}

/// Queues a container event for an enrolled member to be handled again.
pub(super) fn schedule_event(state: &AppState, instance_id: &str) {
    state.replicas.ownership().queue_event(instance_id);
    ensure_worker(state);
}

/// Queues the authoritative resolution of a commit whose outcome is unknown. Service stays
/// closed until it is decided.
pub(crate) fn schedule_ambiguous(state: &AppState, commit: AmbiguousCommit) {
    state.replicas.ownership().queue_ambiguous(commit);
    ensure_worker(state);
}

/// Returns true if the daemon is shutting down.
async fn run_until_idle(
    state: &AppState,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> bool {
    let mut delay = RETRY_INITIAL;
    while state.replicas.ownership().has_background_work() {
        if *shutdown.borrow() {
            return true;
        }
        if pass(state).await {
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                _ = shutdown.changed() => return true,
            }
            delay = delay.saturating_mul(2).min(Duration::from_secs(60));
        } else {
            delay = RETRY_INITIAL;
        }
    }
    false
}

/// One pass over everything queued. Returns true if some of it could not be finished.
pub(super) async fn pass(state: &AppState) -> bool {
    let ownership = Arc::clone(state.replicas.ownership());
    let mut remaining = false;
    for (instance_id, pending) in ownership.pending_states() {
        if !recovery::retry_state(state, &instance_id, &pending).await {
            remaining = true;
        }
    }
    for instance_id in ownership.pending_events() {
        ownership.clear_event(&instance_id);
        // The whole dispatcher, not only the group's half: an instance whose handoff finished
        // since the event was queued is an ordinary database again and is reconciled as one.
        let handled = crate::daemon::reconcile_container_state(state, &instance_id, None)
            .await
            .is_ok();
        if !handled {
            ownership.queue_event(&instance_id);
        }
        // An event that put itself back (its group could not be read) is still waiting: that
        // counts as unfinished work, so the loop backs off instead of repeating at once.
        if !handled || ownership.pending_events().contains(&instance_id) {
            remaining = true;
        }
    }
    for commit in ownership.pending_ambiguous() {
        if resolve_ambiguous(state, &commit).await {
            ownership.clear_ambiguous(&commit.op_id);
        } else {
            remaining = true;
        }
    }
    remaining
}

/// Decides a commit of unknown outcome from storage. The ownership index is reloaded first; then,
/// under the locks, an operation that did land is driven from its journal (it stays blocked as
/// usual if it cannot finish), and one that did not gives back exactly what was closed for it.
async fn resolve_ambiguous(state: &AppState, commit: &AmbiguousCommit) -> bool {
    if state.replicas.reload().await.is_err() {
        return false;
    }
    let _topology = lock_proxy(state, &commit.proxy_id).await;
    let reserved = match state.replicas.operation(&commit.op_id).await {
        Ok(reserved) => reserved,
        Err(_) => return false,
    };
    if let Some(mut op) = reserved {
        use crate::storage::repositories::{OpKind, OpOutcome};
        if matches!(op.outcome, OpOutcome::Done | OpOutcome::RolledBack) {
            return true;
        }
        if op.kind == OpKind::Seed {
            super::worker::ensure(state, &commit.proxy_id, true);
            return true;
        }
        let _instances = match super::boot::lock_operation_members(state, &op).await {
            Ok(guards) => guards,
            Err(_) => return false,
        };
        if let Err(error) = run_kind(state, &mut op).await {
            tracing::warn!(op_id = %op.op_id, %error, "an operation whose commit was ambiguous could not finish; it stays blocked");
        }
        return true;
    }
    let _instance = match &commit.instance_id {
        Some(id) => Some(state.instance_locks.lock(id).await),
        None => None,
    };
    // This reservation did not land. Restore only routes that still belong to this version
    // of the proxy and members that have neither an owner nor a pending handoff.
    if let Some(route) = &commit.taken_route {
        match state.replicas.proxy(&commit.proxy_id).await {
            Ok(Some(proxy)) if !proxy.fenced && proxy.epoch == route.spec.epoch => {
                state.instances.restore_proxy_route(route.clone()).await;
            }
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    if let (Some(id), Some(prior)) = (&commit.instance_id, commit.direct) {
        match state.replicas.member(id).await {
            Ok(None) => match state.replicas.handoff_claim(id).await {
                Ok(None) => {
                    state
                        .instances
                        .restore_after_refused_enrollment(id, prior)
                        .await
                }
                Ok(Some(_)) => {}
                Err(_) => return false,
            },
            Ok(Some(_)) => {}
            Err(_) => return false,
        }
    }
    true
}
