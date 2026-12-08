//! Boot recovery for replica groups, run after the generic instance start and before the
//! gateways open. Operations that were interrupted are resumed or rolled back from their
//! journal, then every ready primary is started if needed, verified and published. Nothing
//! here infers state from which container happens to be running.

use super::{
    attach, detach, detach_replica, operations::lock_proxy, promote, rotate, serving, topology,
    worker,
};
use crate::{
    routes::http::router::AppState,
    storage::repositories::{MemberRole, MemberState, OpKind, OperationRecord},
};

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct GroupRecovery {
    pub(crate) resumed: usize,
    pub(crate) blocked: usize,
    pub(crate) routes_opened: usize,
    pub(crate) failed: usize,
    /// Operations whose journal row could not be read even after retrying. They stay fenced
    /// and are resumed by the next request for their proxy or the next start.
    pub(crate) unreadable_operations: Vec<String>,
}

/// Reads of a journal row that fail are retried this many times before the operation is
/// reported as unreadable.
const READ_ATTEMPTS: u32 = 3;
#[cfg(not(test))]
const READ_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(500);
#[cfg(test)]
const READ_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(5);

/// Does nothing while the feature is off: members stay stopped and fenced under their
/// journals, and re-enabling resumes recovery before any route opens.
pub(crate) async fn recover_groups(state: &AppState) -> GroupRecovery {
    let mut summary = GroupRecovery::default();
    // No proxy login and no member means no replica row exists, so there is nothing to
    // read: an enabled node without proxies never queries the replica tables here.
    if !state.config.replicas.enabled || state.replicas.ownership().is_empty() {
        return summary;
    }
    match state.replicas.open_operations().await {
        Ok(operations) => {
            if !operations.is_empty() {
                tokio::time::sleep(ORPHAN_GRACE).await;
            }
            for op in operations {
                recover_operation(state, op, &mut summary).await;
            }
        }
        Err(error) => {
            tracing::error!(%error, "could not read the replica journal; groups stay fenced");
            summary.failed += 1;
            return summary;
        }
    }
    let proxies = match state.replicas.proxies().await {
        Ok(proxies) => {
            for proxy in &proxies {
                activate_proxy(state, &proxy.proxy_id, &mut summary).await;
            }
            proxies
        }
        Err(error) => {
            tracing::error!(%error, "could not list replica proxies; their routes stay closed");
            summary.failed += 1;
            Vec::new()
        }
    };
    // Accepted additions waiting behind an operation that finished resume on their worker.
    match state.replicas.proxies_with_queue().await {
        Ok(queued) => {
            for proxy_id in queued {
                worker::ensure(state, &proxy_id, true);
            }
        }
        Err(error) => {
            // Each worker retries its own queue read, including proxies with only queued work.
            summary.failed += 1;
            tracing::warn!(%error, "could not list queued additions; checking every proxy");
            for proxy in proxies {
                worker::ensure(state, &proxy.proxy_id, true);
            }
        }
    }
    tracing::info!(
        event = "audit replica_group_recovery",
        resumed = summary.resumed,
        blocked = summary.blocked,
        routes_opened = summary.routes_opened,
        failed = summary.failed,
        unreadable_operations = ?summary.unreadable_operations,
        "replica groups recovered"
    );
    summary
}

/// Drives an open operation from its journal, whatever its kind. The caller holds the topology
/// lock and the member's instance lock.
pub(super) async fn run_kind(
    state: &AppState,
    op: &mut OperationRecord,
) -> Result<(), crate::routes::http::response::ApiError> {
    match op.kind {
        OpKind::AttachPrimary => attach::run(state, op).await,
        OpKind::Detach | OpKind::Delete => detach::run(state, op).await,
        OpKind::Rotate => rotate::run(state, op).await,
        OpKind::Promote => promote::run(state, op).await,
        OpKind::Seed => Err(crate::routes::http::response::ApiError::Runtime(
            "a seed is driven by its proxy's worker".to_string(),
        )),
    }
}

/// A seed leaves the primary serving. A detaching replica must first disconnect at a fenced cut.
/// A plan that cannot be read is an error: it never reads as "no".
pub(super) async fn leaves_primary_serving(
    state: &AppState,
    op: &OperationRecord,
) -> Result<bool, super::operations::StepError> {
    Ok(match op.kind {
        OpKind::Seed => {
            super::seed::plan_of(state, op).await?;
            true
        }
        OpKind::Detach => {
            detach_replica::plan_of(state, op).await?.is_some()
                && detach_replica::relay_closed(&op.step)
        }
        _ => false,
    })
}

/// A switchover and a replica detach touch multiple members. Include the operation target
/// even after it has left the roster, while its standalone handoff still owns the instance.
pub(super) async fn lock_operation_members(
    state: &AppState,
    op: &OperationRecord,
) -> Result<Vec<tokio::sync::OwnedMutexGuard<()>>, super::operations::StepError> {
    let members = if matches!(op.kind, OpKind::Promote | OpKind::Detach) {
        state.replicas.member_details(&op.proxy_id).await?
    } else {
        Vec::new()
    };
    let mut ids: Vec<_> = members
        .iter()
        .map(|member| member.instance_id.as_str())
        .collect();
    ids.extend(op.instance_id.as_deref());
    Ok(topology::lock_members(state, &ids).await)
}

/// How long a restarted daemon waits before it sweeps for backends an earlier execution left
/// behind: the longest an orphaned script may still start a stage after its supervisor died.
#[cfg(not(test))]
const ORPHAN_GRACE: std::time::Duration = std::time::Duration::from_secs(9);
#[cfg(test)]
const ORPHAN_GRACE: std::time::Duration = std::time::Duration::ZERO;

async fn recover_operation(state: &AppState, op: OperationRecord, summary: &mut GroupRecovery) {
    if op.instance_id.is_none() {
        tracing::error!(op_id = %op.op_id, "a replica operation has no target; it stays fenced");
        summary.failed += 1;
        summary.unreadable_operations.push(op.op_id.clone());
        return;
    }
    // A seed is driven by its proxy's worker, never inline: a base backup takes hours.
    if op.kind == OpKind::Seed {
        worker::ensure(state, &op.proxy_id, true);
        return;
    }
    let _topology = lock_proxy(state, &op.proxy_id).await;
    let _members = match lock_operation_members(state, &op).await {
        Ok(guards) => guards,
        Err(error) => {
            tracing::warn!(op_id = %op.op_id, error = %error.api, "could not lock the complete group for recovery");
            summary.failed += 1;
            summary.unreadable_operations.push(op.op_id.clone());
            return;
        }
    };
    // Another request may have finished it while this waited for the lock. A row that has
    // vanished is that; a row that cannot be read is not, and is never silently skipped.
    let mut attempt = 0;
    let reread = loop {
        match state.replicas.operation(&op.op_id).await {
            Ok(row) => break row,
            Err(error) => {
                attempt += 1;
                tracing::warn!(op_id = %op.op_id, %error, attempt, "an open replica operation could not be read at boot");
                if attempt >= READ_ATTEMPTS {
                    tracing::error!(op_id = %op.op_id, "an open replica operation is unreadable; its group stays fenced until a retry or the next start");
                    summary.failed += 1;
                    summary.unreadable_operations.push(op.op_id.clone());
                    return;
                }
                tokio::time::sleep(READ_RETRY_DELAY).await;
            }
        }
    };
    let Some(mut op) = reread else {
        return;
    };
    if !matches!(
        op.outcome,
        crate::storage::repositories::OpOutcome::Running
            | crate::storage::repositories::OpOutcome::Blocked
    ) {
        return;
    }
    // Each driver fences first and then starts the database if it is down; a database
    // that cannot start blocks the operation with every fence in place.
    match run_kind(state, &mut op).await {
        Ok(()) => summary.resumed += 1,
        Err(error) => {
            tracing::warn!(op_id = %op.op_id, kind = op.kind.as_str(), %error, "an interrupted replica operation could not finish at boot");
            summary.blocked += 1;
        }
    }
}

async fn activate_proxy(state: &AppState, proxy_id: &str, summary: &mut GroupRecovery) {
    let _topology = lock_proxy(state, proxy_id).await;
    // Everything is read under the topology lock, and a failed read stops the activation:
    // an unreadable journal or membership is never treated as "nothing is going on".
    let group = async {
        let proxy = state.replicas.proxy(proxy_id).await?;
        let members = state.replicas.members(proxy_id).await?;
        Ok::<_, crate::storage::repositories::RepositoryError>((proxy, members))
    }
    .await;
    let Ok((Some(proxy), members)) = group else {
        summary.failed += 1;
        tracing::warn!(%proxy_id, "a proxy's group could not be read at boot; its route stays closed");
        return;
    };
    if proxy.fenced {
        // A fence with no operation behind it (a delete that stopped between two members) is
        // lifted: the group is whole and serving it again is what the journal says is true.
        let has_primary = members.iter().any(|m| m.role == MemberRole::Primary);
        let lifted = has_primary
            && match state.replicas.unfence_idle(proxy_id).await {
                Ok(lifted) => lifted,
                Err(error) => {
                    summary.failed += 1;
                    tracing::warn!(%proxy_id, %error, "an idle fence could not be lifted; the proxy stays closed");
                    false
                }
            };
        if !lifted {
            return;
        }
    }
    let Some(primary) = members
        .into_iter()
        .find(|member| member.role == MemberRole::Primary && member.state != MemberState::Syncing)
    else {
        return;
    };
    let operation_lock = state.instance_locks.lock(&primary.instance_id).await;
    match state.replicas.open_operation(proxy_id).await {
        Ok(None) => {}
        Ok(Some(op)) => match leaves_primary_serving(state, &op).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                summary.failed += 1;
                tracing::warn!(%proxy_id, error = %error.api, "the open operation's plan could not be read; the proxy stays closed");
                return;
            }
        },
        Err(error) => {
            summary.failed += 1;
            tracing::warn!(%proxy_id, %error, "the replica journal could not be read; the proxy stays closed");
            return;
        }
    }
    // Still the primary of this proxy under the instance lock, at the epoch just read.
    match state.replicas.member(&primary.instance_id).await {
        Ok(Some(member)) if member.proxy_id == proxy_id && member.role == MemberRole::Primary => {}
        Ok(_) => return,
        Err(error) => {
            summary.failed += 1;
            tracing::warn!(%proxy_id, %error, "membership could not be re-read; the proxy stays closed");
            return;
        }
    }
    match serving::activate_primary(state, proxy_id, &primary.instance_id, None).await {
        Ok(()) => {
            summary.routes_opened += 1;
            // The primary serves and is verified: the standbys follow it, in that order. Their
            // locks are taken in instance order, so the primary's is let go first.
            drop(operation_lock);
            if let Err(error) =
                super::replica_activate::activate_replicas(state, proxy_id, &primary.instance_id)
                    .await
            {
                summary.failed += 1;
                tracing::warn!(%proxy_id, error = %error.api, "a proxy's replicas could not be activated at boot; they stay stopped");
            }
        }
        Err(error) => {
            summary.failed += 1;
            tracing::warn!(%proxy_id, instance_id = %primary.instance_id, error = %error.api, "a proxy's primary could not be activated at boot; its route stays closed");
            let message = format!("The proxy could not open at startup: {}", error.api);
            super::recovery::record_member_state(
                state,
                &primary.instance_id,
                proxy_id,
                MemberState::NotRunning,
                &message,
            )
            .await;
        }
    }
}
