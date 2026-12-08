//! The background driver of a proxy's accepted additions and rebuilds. One task per proxy
//! runs operations one after another: it resumes the running one, otherwise starts the oldest
//! queued one. A step that fails for a reason that may pass is retried with backoff up to a
//! limit; after that the operation is blocked, with its fences, until it is repeated by an
//! identical request, resumed at the next start, or removed.
//!
//! The worker admits itself as a daemon mutation only for the moment of each step, never for
//! the hours a base backup takes: a daemon that is shutting down cancels the copy and leaves
//! the journal where it stands.

use std::{collections::HashMap, time::Duration};

use super::{
    operations::StepError,
    seed::{self, SeedEnd},
};
use crate::{
    routes::http::router::AppState,
    storage::repositories::{OpKind, OpOutcome, OperationRecord, WorkerSlot},
};

#[cfg(not(test))]
const BACKOFF_INITIAL: Duration = Duration::from_secs(5);
#[cfg(test)]
const BACKOFF_INITIAL: Duration = Duration::from_millis(2);
#[cfg(not(test))]
const BACKOFF_MAX: Duration = Duration::from_secs(120);
#[cfg(test)]
const BACKOFF_MAX: Duration = Duration::from_millis(10);
/// Consecutive failures of one operation before it blocks.
const MAX_FAILURES: u32 = 6;

static NEXT_WORKER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Asks for the proxy's worker to look at its queue again, starting one if none runs. Safe to
/// call whenever work may exist. If a worker is running (even one that has just decided it is
/// idle) the request is recorded under the registration lock, and the worker takes it only after
/// a successful read of its queue; so it is never lost to a worker that was about to exit.
pub(crate) fn ensure(state: &AppState, proxy_id: &str, retry_blocked: bool) {
    dispatch(state, proxy_id, retry_blocked);
}

/// The receiver belongs to this worker even if it finishes before its caller starts waiting.
fn dispatch(
    state: &AppState,
    proxy_id: &str,
    retry_blocked: bool,
) -> tokio::sync::watch::Receiver<bool> {
    let mut workers = state.replicas.workers.lock();
    if let Some(slot) = workers.get_mut(proxy_id)
        && !slot.handle.is_finished()
    {
        slot.wake = Some(slot.wake.unwrap_or(false) || retry_blocked);
        return slot.done.clone();
    }
    let id = NEXT_WORKER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let task_state = state.clone();
    let proxy = proxy_id.to_string();
    let (ended, done) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(async move {
        // Whatever way the task ends, waiters are told.
        let _ended = Ended(ended);
        run(&task_state, &proxy, id, retry_blocked).await;
    });
    workers.insert(
        proxy_id.to_string(),
        WorkerSlot {
            id,
            handle,
            wake: None,
            done: done.clone(),
        },
    );
    done
}

/// The worker's only way out after it has looked at its queue: under the registration lock it
/// either finds a request made since (and carries on, as that request asked) or removes itself.
fn retire(state: &AppState, proxy_id: &str, id: u64) -> Option<bool> {
    let mut workers = state.replicas.workers.lock();
    match workers.get_mut(proxy_id) {
        Some(slot) if slot.id == id => match slot.wake.take() {
            Some(retry_blocked) => Some(retry_blocked),
            None => {
                workers.remove(proxy_id);
                None
            }
        },
        _ => None,
    }
}

#[cfg(test)]
pub(super) fn retire_for_test(state: &AppState, proxy_id: &str, id: u64) -> Option<bool> {
    retire(state, proxy_id, id)
}

/// Tells waiters, when dropped, that the worker has ended.
struct Ended(tokio::sync::watch::Sender<bool>);

impl Drop for Ended {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
}

/// Waits until the proxy's worker has nothing left to do. The worker's registration stays
/// until it retires itself: a request made while it is still finishing a step is recorded
/// against it, and no second driver can be started beside it.
#[cfg(test)]
pub(crate) async fn wait_idle(state: &AppState, proxy_id: &str) {
    loop {
        let mut done = {
            let mut workers = state.replicas.workers.lock();
            match workers.get(proxy_id) {
                None => return,
                Some(slot) if slot.handle.is_finished() => {
                    workers.remove(proxy_id);
                    return;
                }
                Some(slot) => slot.done.clone(),
            }
        };
        let _ = done.wait_for(|ended| *ended).await;
    }
}

/// Takes the topology lock for removal with no worker driving the target. A worker can be
/// requested while we wait for its predecessor, so check again after reacquiring the lock.
pub(super) async fn lock_for_removal(
    state: &AppState,
    proxy_id: &str,
    target: Option<&str>,
) -> Result<tokio::sync::OwnedMutexGuard<()>, crate::routes::http::response::ApiError> {
    let task_state = state.clone();
    let proxy_id = proxy_id.to_owned();
    let target = target.map(str::to_owned);
    // Dropping the HTTP request halfway through quiescing must not strand a cancelled seed.
    super::exec::owned(state, (), async move {
        quiesce(&task_state, &proxy_id, target.as_deref()).await
    })
    .await
}

async fn quiesce(
    state: &AppState,
    proxy_id: &str,
    target: Option<&str>,
) -> Result<tokio::sync::OwnedMutexGuard<()>, crate::routes::http::response::ApiError> {
    use super::replica_remove::{self, RemovalWork};
    let mut interrupted = false;
    let mut attempted = None;
    let mut restored = None;
    loop {
        let topology = super::operations::lock_proxy(state, proxy_id).await;
        let worker = state
            .replicas
            .workers
            .lock()
            .get(proxy_id)
            .filter(|slot| !slot.handle.is_finished())
            .map(|slot| slot.done.clone());
        let open = state
            .replicas
            .open_operation(proxy_id)
            .await
            .map_err(super::handlers::storage)?;
        match replica_remove::work_before_removal(state, proxy_id, target, open.as_ref())
            .await
            .map_err(|error| error.api)?
        {
            RemovalWork::FinishRebuild(rebuild) => {
                if attempted.as_ref() == Some(&rebuild.op_id) {
                    let member = state
                        .replicas
                        .member(super::operations::instance_of(&rebuild))
                        .await
                        .map_err(super::handlers::storage)?;
                    let message = member.and_then(|m| m.message).unwrap_or_else(|| {
                        "The accepted rebuild has not completed; the replica stays enrolled."
                            .to_owned()
                    });
                    return Err(super::admission::conflict("rebuild_pending", &message));
                }
                attempted = Some(rebuild.op_id);
                let mut done = dispatch(state, proxy_id, true);
                drop(topology);
                let _ = done.wait_for(|ended| *ended).await;
                continue;
            }
            RemovalWork::RestoreRebuild(mut rebuild) => {
                if attempted.as_ref() == Some(&rebuild.op_id)
                    || restored.as_ref() == Some(&rebuild.op_id)
                {
                    return Err(super::admission::conflict(
                        "rebuild_pending",
                        "The accepted rebuild rolled back again; its data was kept.",
                    ));
                }
                if let Some(mut done) = worker {
                    drop(topology);
                    let _ = done.wait_for(|ended| *ended).await;
                } else {
                    replica_remove::restore_approved_rebuild(state, &mut rebuild)
                        .await
                        .map_err(|error| error.api)?;
                    restored = Some(rebuild.op_id);
                }
                continue;
            }
            RemovalWork::SettleAddition(mut addition) if worker.is_none() => {
                replica_remove::settle_addition_before_rebuild(state, &mut addition)
                    .await
                    .map_err(|error| error.api)?;
                continue;
            }
            RemovalWork::SettleAddition(_) | RemovalWork::Ready => {}
        }
        let Some(mut done) = worker else {
            if interrupted {
                // Dispatch behind this lock: a successful removal changes the journal first.
                // If the request was dropped or removal fails, the accepted seed can resume.
                ensure(state, proxy_id, false);
            }
            return Ok(topology);
        };
        let Some(op) = open.filter(|op| {
            op.kind == OpKind::Seed && (target.is_none() || op.instance_id.as_deref() == target)
        }) else {
            // A worker that has yet to select its operation needs this same lock to do so.
            return Ok(topology);
        };
        state.replicas.control(&op.op_id).cancel();
        drop(topology);
        let _ = done.wait_for(|ended| *ended).await;
        state.replicas.forget_control(&op.op_id);
        interrupted = true;
    }
}

/// Simulates an interrupted operation without starting its removal.
#[cfg(test)]
pub(crate) async fn stop_operation(state: &AppState, proxy_id: &str, op_id: &str) {
    state.replicas.control(op_id).cancel();
    wait_idle(state, proxy_id).await;
    state.replicas.forget_control(op_id);
}

async fn next(
    state: &AppState,
    proxy_id: &str,
    retry_blocked: bool,
) -> Result<Option<OperationRecord>, StepError> {
    let _topology = super::operations::lock_proxy(state, proxy_id).await;
    match state.replicas.open_operation(proxy_id).await? {
        Some(op) if op.kind == OpKind::Seed => {
            if op.outcome == OpOutcome::Blocked && !retry_blocked {
                return Ok(None);
            }
            Ok(Some(op))
        }
        Some(_) => Ok(None),
        None => Ok(state.replicas.start_queued(proxy_id).await?),
    }
}

async fn run(state: &AppState, proxy_id: &str, id: u64, mut retry_blocked: bool) {
    let mut failures: HashMap<String, u32> = HashMap::new();
    let mut delay = BACKOFF_INITIAL;
    loop {
        if state.daemon_shutdown.is_triggered() {
            return;
        }
        let mut op = match next(state, proxy_id, retry_blocked).await {
            Ok(Some(op)) => op,
            Ok(None) => match retire(state, proxy_id, id) {
                Some(retry) => {
                    retry_blocked = retry;
                    continue;
                }
                None => return,
            },
            Err(error) => {
                // The queue cannot be read, so nothing is known about what is waiting: the
                // worker stays and tries again rather than leave accepted work undriven.
                tracing::warn!(%proxy_id, error = %error.api, "the replica queue could not be read; trying again");
                let mut shutdown = state.daemon_shutdown.subscribe();
                tokio::select! {
                    () = tokio::time::sleep(delay) => {}
                    _ = shutdown.changed() => return,
                }
                delay = delay.saturating_mul(2).min(BACKOFF_MAX);
                continue;
            }
        };
        retry_blocked = false;
        let token = state.replicas.control(&op.op_id);
        let Some(_permit) = state.daemon_shutdown.try_admit_background_mutation() else {
            return;
        };
        let mut shutdown = state.daemon_shutdown.subscribe();
        let result = tokio::select! {
            result = seed::run(state, &mut op, &token) => Some(result),
            _ = shutdown.changed() => {
                token.cancel();
                None
            }
        };
        drop(_permit);
        match result {
            None => return,
            Some(Ok(SeedEnd::Cancelled)) => match retire(state, proxy_id, id) {
                Some(retry) => retry_blocked = retry,
                None => return,
            },
            Some(Ok(SeedEnd::Done)) => {
                failures.remove(&op.op_id);
                state.replicas.forget_control(&op.op_id);
                delay = BACKOFF_INITIAL;
            }
            Some(Err(error)) => {
                let count = failures.entry(op.op_id.clone()).or_default();
                *count += 1;
                tracing::warn!(op_id = %op.op_id, attempt = *count, error = %error.api, "a replica seed step failed");
                if error.blocking || *count >= MAX_FAILURES {
                    let message = format!("Replica setup is blocked: {}", error.api);
                    if let Err(storage) = state.replicas.block_operation(&op, &message).await {
                        tracing::error!(op_id = %op.op_id, %storage, "could not record a blocked seed");
                    }
                    // Whatever was requested meanwhile is looked at; a blocked operation is
                    // only retried if that request asked for it.
                    retry_blocked = false;
                    continue;
                }
                let text = format!("Retrying after: {}", error.api);
                seed::progress_message(state, &op, &text).await;
                tokio::select! {
                    () = tokio::time::sleep(delay) => {}
                    () = token.cancelled() => return,
                    _ = shutdown.changed() => return,
                }
                delay = delay.saturating_mul(2).min(BACKOFF_MAX);
            }
        }
    }
}
