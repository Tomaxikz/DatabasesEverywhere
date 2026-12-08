//! Boot admission and containment for replica groups. Admission runs before anything that
//! can start, upgrade, harden or republish an instance, so a member is never touched as an
//! ordinary database.
//!
//! Replication does not exist yet, so a group has nothing to recover: members are fenced,
//! kept out of every generic boot component, and left as they are. With the feature off
//! they are also stopped, because "off" must mean the replicated databases do not run. A
//! stop that fails is not forgotten: it stays a pending intent that a background worker
//! retries with backoff until the container is verified stopped, and a member that is
//! restarted from outside is queued the same way.

use std::{collections::BTreeSet, time::Duration};

use crate::{
    databases::protocol::Protocol,
    runtime::docker::{DockerContainerStatus, DockerRuntime},
    server::metadata::InstanceStatus,
    state::AppState,
    storage::repositories::{AuditEvent, MemberState},
};

pub(crate) const DISABLED_MESSAGE: &str =
    "Stopped because replica proxies are disabled on this node.";
const STOP_FAILED_MESSAGE: &str =
    "Could not be stopped while replica proxies are disabled; retrying.";

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct BootAdmission {
    pub(crate) members: usize,
    pub(crate) fenced: usize,
    pub(crate) stopped: usize,
    pub(crate) stop_failed: usize,
}

/// The container operations containment needs, so tests can script failures.
pub(crate) trait MemberRuntime: Send + Sync {
    /// Stops the container. Already stopped or absent is success.
    async fn stop(&self, instance_id: &str) -> Result<(), String>;
    /// Whether the container is running (or starting). Absent is not running.
    async fn running(&self, instance_id: &str) -> Result<bool, String>;
}

pub(crate) struct DockerMembers(pub(crate) DockerRuntime);

impl MemberRuntime for DockerMembers {
    async fn stop(&self, instance_id: &str) -> Result<(), String> {
        match self.0.stop(Protocol::Postgres, instance_id).await {
            Ok(_) => Ok(()),
            Err(error) if error.is_not_found() || error.is_not_running() => Ok(()),
            Err(error) => Err(error.to_string()),
        }
    }

    async fn running(&self, instance_id: &str) -> Result<bool, String> {
        match self
            .0
            .inspect_instance(Protocol::Postgres, instance_id)
            .await
        {
            Ok(inspection) => Ok(matches!(
                inspection.status,
                DockerContainerStatus::Running | DockerContainerStatus::Starting
            )),
            Err(error) if error.is_not_found() => Ok(false),
            Err(error) => Err(error.to_string()),
        }
    }
}

/// Fences every enrolled instance's direct routes and, when the feature is off, stops
/// them. Records are always preserved. Without members this is a memory read.
pub(crate) async fn admit_at_boot(state: &AppState) -> anyhow::Result<BootAdmission> {
    admit_with(state, &DockerMembers(state.docker.clone())).await
}

pub(crate) async fn admit_with<R: MemberRuntime>(
    state: &AppState,
    runtime: &R,
) -> anyhow::Result<BootAdmission> {
    let members = state.replicas.ownership().members()?;
    let mut summary = BootAdmission {
        members: members.len(),
        ..BootAdmission::default()
    };
    let enabled = state.config.replicas.enabled;
    // A released instance whose handoff is not confirmed stays fenced through boot, so the
    // generic start-up cannot publish it before its handoff has verified it. With the feature
    // off nothing completes a handoff, so those instances serve as ordinary ones and the claim
    // waits for the feature to be switched on again.
    if enabled {
        for (id, _) in state.replicas.ownership().claims() {
            let _operation = state.instance_locks.lock(&id).await;
            state.instances.pin_routes_fenced(&id).await;
        }
    }
    if members.is_empty() {
        return Ok(summary);
    }
    for (id, proxy_id) in &members {
        let _operation = state.instance_locks.lock(id).await;
        if state.instances.pin_routes_fenced(id).await {
            summary.fenced += 1;
        } else {
            tracing::error!(instance_id = %id, proxy_id = %proxy_id,
                "replica member has no loaded instance record; its routes cannot be fenced");
        }
        crate::server::sessions::fence(
            &state.instances,
            &state.gateway_supervisor.tenant_sessions(),
            id,
        )
        .await;
        if enabled {
            continue;
        }
        let stopped = stop_and_record(state, runtime, id).await;
        let event = if stopped {
            summary.stopped += 1;
            "boot_stopped"
        } else {
            summary.stop_failed += 1;
            state.replicas.ownership().add_pending_stop(id);
            record_member_state(
                state,
                id,
                proxy_id,
                MemberState::Failed,
                STOP_FAILED_MESSAGE,
            )
            .await;
            "boot_stop_failed"
        };
        super::guards::audit(
            state,
            &AuditEvent {
                op_id: None,
                proxy_id,
                instance_id: Some(id),
                actor: "daemon",
                event,
                detail_code: Some("replicas_disabled"),
                refusal: false,
            },
        )
        .await;
    }
    tracing::warn!(
        event = "audit replica_boot_admission",
        replicas_enabled = enabled,
        members = summary.members,
        fenced = summary.fenced,
        stopped = summary.stopped,
        stop_failed = summary.stop_failed,
        "enrolled databases are fenced and owned by their replica groups"
    );
    Ok(summary)
}

/// Stops the member, verifies it is no longer running, then records that. The instance
/// record is only moved from a running state to `Stopped`: a quarantine or any other
/// recovery status stays exactly as it is, and the stop is recorded on the member row.
/// Returns true only once everything is verified and persisted, so a failure is retried.
/// The caller holds the instance lock.
async fn stop_and_record<R: MemberRuntime>(
    state: &AppState,
    runtime: &R,
    instance_id: &str,
) -> bool {
    if let Err(error) = runtime.stop(instance_id).await {
        tracing::error!(%instance_id, %error, "could not stop a replica member");
        return false;
    }
    match runtime.running(instance_id).await {
        Ok(false) => {}
        Ok(true) => {
            tracing::error!(%instance_id, "a replica member is still running after its stop");
            return false;
        }
        Err(error) => {
            tracing::error!(%instance_id, %error, "could not verify a replica member stopped");
            return false;
        }
    }
    if let Some(mut metadata) = state.instances.get(instance_id).await
        && matches!(
            metadata.status,
            InstanceStatus::Running | InstanceStatus::Booting
        )
    {
        metadata.status = InstanceStatus::Stopped;
        metadata.updated_at = crate::utils::time::now_rfc3339();
        if let Err(error) = state.manager.upsert_fenced(metadata).await {
            tracing::error!(%instance_id, %error, "could not persist a stopped replica member");
            return false;
        }
    }
    // A member that was released meanwhile has no state left to record.
    let Ok(Some(proxy_id)) = state.replicas.ownership().owner_of(instance_id) else {
        return true;
    };
    match state
        .replicas
        .set_member_state(
            instance_id,
            &proxy_id,
            MemberState::NotRunning,
            Some(DISABLED_MESSAGE),
        )
        .await
    {
        Ok(_) => true,
        Err(error) => {
            tracing::error!(%instance_id, %error, "could not record a stopped replica member");
            false
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Backoff {
    pub(crate) initial: Duration,
    pub(crate) max: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(60),
        }
    }
}

/// Queues a member for containment if the feature is off. Called for container events of
/// owned instances, which hold the instance lock, so the stop itself runs in the worker.
pub(crate) fn queue_if_disabled(state: &AppState, instance_id: &str) {
    if !state.config.replicas.enabled {
        state.replicas.ownership().add_pending_stop(instance_id);
    }
}

/// Retries pending stops until each member is verified stopped, then waits for more.
/// Unrelated instances are never touched, and it holds an instance lock only for that
/// instance's own attempt.
pub(crate) async fn run_containment<R: MemberRuntime>(
    state: AppState,
    runtime: R,
    backoff: Backoff,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let ownership = std::sync::Arc::clone(state.replicas.ownership());
    let mut delay = backoff.initial;
    loop {
        if *shutdown.borrow() {
            return;
        }
        let pending: BTreeSet<String> = ownership.pending_stops().into_iter().collect();
        if pending.is_empty() {
            delay = backoff.initial;
            tokio::select! {
                () = ownership.wait_for_pending_stop() => {}
                _ = shutdown.changed() => {}
            }
            continue;
        }
        let mut remaining = false;
        for id in pending {
            let done = {
                let _operation = state.instance_locks.lock(&id).await;
                stop_and_record(&state, &runtime, &id).await
            };
            if done {
                ownership.clear_pending_stop(&id);
                if let Some((_, proxy_id)) = ownership
                    .members()
                    .ok()
                    .and_then(|members| members.into_iter().find(|(member, _)| *member == id))
                {
                    super::guards::audit(
                        &state,
                        &AuditEvent {
                            op_id: None,
                            proxy_id: &proxy_id,
                            instance_id: Some(&id),
                            actor: "daemon",
                            event: "contained",
                            detail_code: Some("replicas_disabled"),
                            refusal: false,
                        },
                    )
                    .await;
                }
            } else {
                remaining = true;
            }
        }
        if remaining {
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                _ = shutdown.changed() => {}
            }
            delay = delay.saturating_mul(2).min(backoff.max);
        } else {
            delay = backoff.initial;
        }
    }
}

/// Starts the containment worker when the feature is off and members exist.
pub(crate) fn spawn_containment(state: &AppState) {
    if state.config.replicas.enabled
        || state
            .replicas
            .ownership()
            .members()
            .map(|members| members.is_empty())
            // Membership that cannot be read is not "no members": containment still runs.
            .unwrap_or(false)
    {
        return;
    }
    let state = state.clone();
    let shutdown = state.daemon_shutdown.subscribe();
    tokio::spawn(async move {
        let runtime = DockerMembers(state.docker.clone());
        run_containment(state, runtime, Backoff::default(), shutdown).await;
    });
}

/// Records that a member's container was stopped for another reason (an emergency disk
/// stop), so the API does not keep reporting it ready. A no-op for every other instance.
/// A failed write is retried in the background until it lands: the panel must not keep
/// seeing `ready` for a database that is down. The caller may hold the instance lock, so
/// this takes no topology lock; the retry reconciles under the locks before it writes.
pub(crate) async fn note_member_stopped(state: &AppState, instance_id: &str, message: &str) {
    if !state.instances.is_lifecycle_owned(instance_id) {
        return;
    }
    let Ok(Some(proxy_id)) = state.replicas.ownership().owner_of(instance_id) else {
        return;
    };
    record_member_state(
        state,
        instance_id,
        &proxy_id,
        MemberState::NotRunning,
        message,
    )
    .await;
}

/// Writes a member's observed state for the membership it was observed on. A write that
/// fails is not forgotten: it becomes the member's one pending write (a newer observation
/// replaces it) and a single background worker retries it.
pub(super) async fn record_member_state(
    state: &AppState,
    instance_id: &str,
    proxy_id: &str,
    new_state: MemberState,
    message: &str,
) {
    if state
        .replicas
        .set_member_state(instance_id, proxy_id, new_state, Some(message))
        .await
        .is_ok()
    {
        return;
    }
    tracing::error!(%instance_id, "could not record a member's state; retrying in the background");
    state
        .replicas
        .ownership()
        .queue_state(instance_id, proxy_id, new_state, message);
    super::reconcile::ensure_worker(state);
}

/// One retry of a pending write, decided under the proxy's topology lock and the member's
/// instance lock. Returns true when the write is finished or no longer applies: the
/// membership ended or moved, an operation owns the member's reported state, the pending write
/// was superseded, or a stop note finds the database running again (the next container
/// event verifies it).
pub(super) async fn retry_state(
    state: &AppState,
    instance_id: &str,
    pending: &crate::server::ownership::PendingState,
) -> bool {
    let ownership = state.replicas.ownership();
    let finished = || {
        ownership.clear_state_if(instance_id, pending.seq);
        true
    };
    if !matches!(ownership.owner_of(instance_id), Ok(Some(owner)) if owner == pending.proxy_id) {
        return finished();
    }
    let _topology = super::operations::lock_proxy(state, &pending.proxy_id).await;
    let _operation = state.instance_locks.lock(instance_id).await;
    if ownership
        .pending_state(instance_id)
        .map(|current| current.seq)
        != Some(pending.seq)
    {
        return true;
    }
    if !matches!(ownership.owner_of(instance_id), Ok(Some(owner)) if owner == pending.proxy_id) {
        return finished();
    }
    match state.replicas.open_operation(&pending.proxy_id).await {
        Ok(None) => {}
        Ok(Some(_)) => return finished(),
        Err(_) => return false,
    }
    if pending.state == MemberState::NotRunning {
        match state.replica_engine.is_running(instance_id).await {
            Ok(true) => return finished(),
            Ok(false) => {}
            Err(_) => return false,
        }
    }
    match state
        .replicas
        .write_member_state(
            instance_id,
            &pending.proxy_id,
            pending.state,
            Some(&pending.message),
        )
        .await
    {
        Ok(_) => finished(),
        Err(_) => false,
    }
}

/// Queues a container event for an enrolled member to be handled again by the background worker.
pub(crate) fn schedule_event(state: &AppState, instance_id: &str) {
    super::reconcile::schedule_event(state, instance_id);
}

/// What a container event for an enrolled member came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EventOutcome {
    /// The group's own recovery dealt with it.
    Handled,
    /// The instance is not (or no longer) owned by the group the event was routed to; the
    /// dispatcher decides again, with no guard held.
    NotOwned,
    /// The group could not be read; the event was queued for the background worker, which
    /// handles it again until it can be decided.
    Retry,
}

/// A container event for an enrolled member while the feature is on. The proxy route goes
/// first; then everything is decided under the topology and instance locks, from the exact
/// owner and fence at that moment; the route reopens only after the database is running and
/// its identity, login role and password have been verified again. Disabled nodes queue
/// containment instead.
pub(crate) async fn member_event(state: &AppState, instance_id: &str) -> EventOutcome {
    let outcome = member_event_once(state, instance_id).await;
    if outcome == EventOutcome::Retry {
        super::reconcile::schedule_event(state, instance_id);
    }
    outcome
}

async fn member_event_once(state: &AppState, instance_id: &str) -> EventOutcome {
    if !state.config.replicas.enabled {
        queue_if_disabled(state, instance_id);
        return EventOutcome::Handled;
    }
    // Withdraw before taking any lock that an in-flight operation may hold.
    state.instances.withdraw_proxy_routes_for(instance_id).await;
    let proxy_id = match state.replicas.ownership().owner_of(instance_id) {
        Ok(Some(proxy_id)) => proxy_id,
        Ok(None) => return EventOutcome::NotOwned,
        Err(_) => return EventOutcome::Retry,
    };
    let _topology = super::operations::lock_proxy(state, &proxy_id).await;
    let _operation = state.instance_locks.lock(instance_id).await;
    // The owner may have changed while the locks were awaited; only the exact one counts.
    match state.replicas.ownership().owner_of(instance_id) {
        Ok(Some(owner)) if owner == proxy_id => {}
        Ok(_) => return EventOutcome::NotOwned,
        Err(_) => return EventOutcome::Retry,
    }
    let group = async {
        let proxy = state.replicas.proxy(&proxy_id).await?;
        let open = state.replicas.open_operation(&proxy_id).await?;
        let member = state.replicas.member(instance_id).await?;
        Ok::<_, crate::storage::repositories::RepositoryError>((proxy, open, member))
    }
    .await;
    let (proxy, open, member) = match group {
        Ok(group) => group,
        Err(error) => {
            tracing::warn!(%instance_id, %error, "the replica group could not be read for a container event; it is queued to be handled again");
            return EventOutcome::Retry;
        }
    };
    // An unfinished operation owns the member and its route; a fenced proxy is driven by
    // its operation or by boot recovery, never by an event.
    let leaves_primary = match &open {
        None => true,
        Some(op) => match super::boot::leaves_primary_serving(state, op).await {
            Ok(leaves) => leaves,
            Err(error) => {
                tracing::warn!(%instance_id, error = %error.api, "the open operation's plan could not be read for a container event; it is queued to be handled again");
                return EventOutcome::Retry;
            }
        },
    };
    let Some(proxy) = proxy.filter(|proxy| !proxy.fenced && leaves_primary) else {
        return EventOutcome::Handled;
    };
    // A replica follows the primary through its own relay, which a container event does not
    // touch; its reported state is read again from the database, or says it is stopped.
    if let Some(replica) = member.as_ref().filter(|member| {
        member.proxy_id == proxy_id
            && member.role == crate::storage::repositories::MemberRole::Replica
    }) {
        // A seed owns the target's progress, including the stop during its copy.
        if open
            .as_ref()
            .is_some_and(|op| op.instance_id.as_deref() == Some(instance_id))
        {
            return EventOutcome::Handled;
        }
        match state.replicas.queued_operations(&proxy_id).await {
            Ok(queued)
                if queued
                    .iter()
                    .any(|op| op.instance_id.as_deref() == Some(instance_id)) =>
            {
                return EventOutcome::Handled;
            }
            Err(_) => return EventOutcome::Retry,
            Ok(_) => {}
        }
        match state.replica_engine.is_running(instance_id).await {
            Ok(true) => {
                let (live, message) = super::status::observe(state, &proxy, replica).await;
                record_member_state(
                    state,
                    instance_id,
                    &proxy.proxy_id,
                    live,
                    message.as_deref().unwrap_or("Following the primary."),
                )
                .await;
            }
            Err(_) => return EventOutcome::Retry,
            Ok(false) => {
                record_member_state(
                    state,
                    instance_id,
                    &proxy.proxy_id,
                    MemberState::NotRunning,
                    "The replica's database stopped.",
                )
                .await;
            }
        }
        return EventOutcome::Handled;
    }
    let primary = member.is_some_and(|member| {
        member.proxy_id == proxy_id
            && member.role == crate::storage::repositories::MemberRole::Primary
            && member.state != MemberState::Syncing
    });
    if !primary {
        return EventOutcome::Handled;
    }
    match state.replica_engine.is_running(instance_id).await {
        Ok(true) => {
            if let Err(error) =
                super::serving::activate_primary(state, &proxy.proxy_id, instance_id, None).await
            {
                // activate_primary left the route withdrawn.
                let message = format!("The proxy could not reopen: {}", error.api);
                record_member_state(
                    state,
                    instance_id,
                    &proxy.proxy_id,
                    MemberState::Failed,
                    &message,
                )
                .await;
            }
        }
        Err(_) => return EventOutcome::Retry,
        Ok(false) => {
            record_member_state(
                state,
                instance_id,
                &proxy.proxy_id,
                MemberState::NotRunning,
                "The database stopped; the proxy is closed until it runs again.",
            )
            .await;
        }
    }
    EventOutcome::Handled
}
