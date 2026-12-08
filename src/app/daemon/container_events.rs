use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use futures::{FutureExt, StreamExt};

use crate::{
    daemon::{CONTAINER_EVENT_RECONNECT_INITIAL_DELAY, CONTAINER_EVENT_RECONNECT_MAX_DELAY},
    databases::engine::TenantAuthHardening,
    runtime::docker::{DockerContainerStatus, ManagedContainerEvent},
    server::{
        metadata::InstanceStatus,
        placement::lifecycle::{reconcile_shared_event, reconcile_shared_snapshot},
        reconcile,
    },
    state::AppState,
    utils::{constants::MANAGED_INSTANCE_LIFECYCLE_CONCURRENCY, time::now_rfc3339},
};

const EVENT_ACTIVATION_READY_TIMEOUT: Duration = Duration::from_secs(120);
const MIN_CONTAINER_ID_PREFIX_LEN: usize = 12;

pub(super) async fn monitor_container_events(state: AppState) {
    let mut shutdown = state.daemon_shutdown.subscribe();
    let mut reconnect_delay = CONTAINER_EVENT_RECONNECT_INITIAL_DELAY;
    let mut first_subscription = true;

    loop {
        if *shutdown.borrow() {
            return;
        }

        let docker = state.docker.clone();
        let mut events = docker.managed_container_events();
        if first_subscription {
            tracing::info!(
                engine = %docker.engine_name(),
                "subscribed to managed container lifecycle events"
            );
            first_subscription = false;
        } else {
            tracing::debug!(
                engine = %docker.engine_name(),
                "resubscribed to managed container lifecycle events"
            );
        }

        let mut reconciliations = tokio::task::JoinSet::new();
        let mut active_instances = HashSet::new();
        let mut pending_events = HashMap::new();
        let stream_error = loop {
            if reconciliations.len() >= MANAGED_INSTANCE_LIFECYCLE_CONCURRENCY {
                if let Err(error) = wait_for_event_reconcile(
                    &state,
                    &mut reconciliations,
                    &mut active_instances,
                    &mut pending_events,
                )
                .await
                {
                    break Some(error);
                }
                continue;
            }
            let next = tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        drain_event_tasks(
                            &state,
                            &mut reconciliations,
                            &mut active_instances,
                            &mut pending_events,
                        ).await;
                        return;
                    }
                    continue;
                }
                completed = reconciliations.join_next(), if !reconciliations.is_empty() => {
                    if let Some(result) = completed
                        && let Err(error) = finish_event_reconcile(
                            &state,
                            &mut reconciliations,
                            &mut active_instances,
                            &mut pending_events,
                            result,
                        )
                    {
                        break Some(error);
                    }
                    continue;
                }
                next = events.next() => next,
            };
            match next {
                Some(Ok(event)) => {
                    reconnect_delay = CONTAINER_EVENT_RECONNECT_INITIAL_DELAY;
                    schedule_event_reconcile(
                        &state,
                        &mut reconciliations,
                        &mut active_instances,
                        &mut pending_events,
                        event,
                    );
                }
                Some(Err(error)) => break Some(error.to_string()),
                None => break None,
            }
        };
        drain_event_tasks(
            &state,
            &mut reconciliations,
            &mut active_instances,
            &mut pending_events,
        )
        .await;

        match stream_error {
            Some(error) => tracing::warn!(
                %error,
                reconnect_delay_seconds = reconnect_delay.as_secs(),
                "managed container event stream failed; reconciling a runtime snapshot before reconnecting"
            ),
            None => tracing::warn!(
                reconnect_delay_seconds = reconnect_delay.as_secs(),
                "managed container event stream ended; reconciling a runtime snapshot before reconnecting"
            ),
        }
        reconcile_snapshot(&state).await;

        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            _ = tokio::time::sleep(reconnect_delay) => {}
        }
        reconnect_delay = reconnect_delay
            .saturating_mul(2)
            .min(CONTAINER_EVENT_RECONNECT_MAX_DELAY);
    }
}

fn schedule_event_reconcile(
    state: &AppState,
    reconciliations: &mut tokio::task::JoinSet<String>,
    active_instances: &mut HashSet<String>,
    pending_events: &mut HashMap<String, ManagedContainerEvent>,
    event: ManagedContainerEvent,
) {
    let instance_id = event.instance_id.clone();
    if !active_instances.insert(instance_id.clone()) {
        // Every reconciliation inspects the current Docker state. Retaining
        // only the newest queued event for one busy instance preserves the
        // final transition without allowing an event storm to grow memory.
        pending_events.insert(instance_id, event);
        return;
    }
    spawn_event_reconcile(state, reconciliations, event);
}

fn spawn_event_reconcile(
    state: &AppState,
    reconciliations: &mut tokio::task::JoinSet<String>,
    event: ManagedContainerEvent,
) {
    let event_state = state.clone();
    let instance_id = event.instance_id.clone();
    reconciliations.spawn(async move {
        match std::panic::AssertUnwindSafe(reconcile_container_event(&event_state, event))
            .catch_unwind()
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::error!(
                %error,
                "failed to reconcile a managed container lifecycle event"
            ),
            Err(_) => tracing::error!(
                instance_id,
                "managed container event reconciliation task panicked"
            ),
        }
        instance_id
    });
}

async fn wait_for_event_reconcile(
    state: &AppState,
    reconciliations: &mut tokio::task::JoinSet<String>,
    active_instances: &mut HashSet<String>,
    pending_events: &mut HashMap<String, ManagedContainerEvent>,
) -> Result<(), String> {
    let Some(result) = reconciliations.join_next().await else {
        return Ok(());
    };
    finish_event_reconcile(
        state,
        reconciliations,
        active_instances,
        pending_events,
        result,
    )
}

fn finish_event_reconcile(
    state: &AppState,
    reconciliations: &mut tokio::task::JoinSet<String>,
    active_instances: &mut HashSet<String>,
    pending_events: &mut HashMap<String, ManagedContainerEvent>,
    result: Result<String, tokio::task::JoinError>,
) -> Result<(), String> {
    let instance_id = result.map_err(|error| {
        tracing::error!(
            %error,
            "managed container event reconciliation task stopped unexpectedly"
        );
        error.to_string()
    })?;
    if let Some(event) = pending_events.remove(&instance_id) {
        spawn_event_reconcile(state, reconciliations, event);
    } else {
        active_instances.remove(&instance_id);
    }
    Ok(())
}

async fn drain_event_tasks(
    state: &AppState,
    reconciliations: &mut tokio::task::JoinSet<String>,
    active_instances: &mut HashSet<String>,
    pending_events: &mut HashMap<String, ManagedContainerEvent>,
) {
    while !reconciliations.is_empty() {
        if wait_for_event_reconcile(state, reconciliations, active_instances, pending_events)
            .await
            .is_err()
        {
            reconciliations.abort_all();
            while reconciliations.join_next().await.is_some() {}
            break;
        }
    }
    active_instances.clear();
    pending_events.clear();
}

pub(super) async fn reconcile_container_event(
    state: &AppState,
    event: ManagedContainerEvent,
) -> anyhow::Result<()> {
    if state
        .placements
        .get(&event.instance_id)
        .await?
        .is_some_and(|runtime| {
            runtime.deployment_mode == crate::server::placement::DeploymentMode::Shared
        })
    {
        return reconcile_shared_event(state, event).await;
    }
    let instance_id = event.instance_id.clone();
    reconcile_container_state(state, &instance_id, Some(event)).await
}

pub(super) async fn reconcile_snapshot(state: &AppState) {
    let instances = state.instances.list().await.into_iter().filter(|metadata| {
        metadata.deployment_mode == crate::server::placement::DeploymentMode::Dedicated
    });
    let outcomes = futures::stream::iter(instances)
        .map(|metadata| async move {
            reconcile_container_state(state, &metadata.instance_id, None).await
        })
        .buffer_unordered(MANAGED_INSTANCE_LIFECYCLE_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    for outcome in outcomes {
        if let Err(error) = outcome {
            tracing::error!(
                %error,
                "failed to reconcile managed container runtime snapshot"
            );
        }
    }
    reconcile_shared_snapshot(state).await;
}

pub(crate) async fn reconcile_container_state(
    state: &AppState,
    instance_id: &str,
    event: Option<ManagedContainerEvent>,
) -> anyhow::Result<()> {
    let Some(_mutation) = state.daemon_shutdown.try_admit_background_mutation() else {
        return Ok(());
    };
    // A replica group's own recovery owns its members' runtimes, and takes the proxy's
    // topology lock before the instance's, so an owned instance is handed to it with no
    // instance lock held. Enrollment can happen while this waits for the lock; then the guard
    // is released and the event is dispatched again as the group's, never dropped.
    let mut attempts = 0;
    let _operation = loop {
        if state.instances.is_lifecycle_owned(instance_id) {
            use crate::subsystems::replicas::recovery::EventOutcome;
            // `Retry` is already queued for the background worker; either way this event is done.
            if matches!(
                crate::subsystems::replicas::recovery::member_event(state, instance_id).await,
                EventOutcome::Handled | EventOutcome::Retry
            ) {
                return Ok(());
            }
        }
        let guard = state.instance_locks.lock(instance_id).await;
        if !state.instances.is_lifecycle_owned(instance_id) {
            break guard;
        }
        drop(guard);
        attempts += 1;
        if attempts >= 5 {
            tracing::warn!(%instance_id, "an instance keeps changing owners; the container event is queued to be handled again");
            crate::subsystems::replicas::recovery::schedule_event(state, instance_id);
            return Ok(());
        }
    };
    let Some(metadata) = state.instances.get(instance_id).await else {
        return Ok(());
    };
    if metadata.deployment_mode == crate::server::placement::DeploymentMode::Shared {
        tracing::error!(
            event = "audit shared_tenant_container_reconcile_blocked",
            instance_id,
            runtime_id = %metadata.runtime_id(),
            "refused to reconcile a shared tenant as though it owned a container"
        );
        return Ok(());
    }

    if let Some(event) = event.as_ref()
        && metadata.protocol != event.protocol
    {
        tracing::error!(
            event = "audit managed_container_event_label_mismatch",
            instance_id,
            stored_protocol = %metadata.protocol,
            event_protocol = %event.protocol,
            "ignored a managed container event whose ownership labels disagree with durable metadata"
        );
        return Ok(());
    }

    if metadata.status == InstanceStatus::Deleting {
        return Ok(());
    }

    if metadata.status == InstanceStatus::Quarantined {
        let should_stop = event
            .as_ref()
            .is_none_or(|event| event.action.activates_container());
        if should_stop {
            stop_active_quarantined_instance(state, &metadata).await?;
        }
        invalidate_instance_caches(state, &metadata.instance_id).await;
        return Ok(());
    }

    if metadata.desired_state == crate::server::metadata::DesiredInstanceState::Stopped {
        return enforce_stopped_state(state, metadata, event).await;
    }

    if let Some(event) = event.as_ref()
        && event.container_id.is_some()
    {
        let current_container_id = state
            .docker
            .verified_managed_container_id(metadata.protocol, &metadata.instance_id)
            .await?;
        if targets_old_container(event, current_container_id.as_deref()) {
            tracing::debug!(
                instance_id = %metadata.instance_id,
                protocol = %metadata.protocol,
                event_action = event.action.as_str(),
                event_container_id = event.container_id.as_deref().unwrap_or("unknown"),
                current_container_id = current_container_id.as_deref().unwrap_or("unknown"),
                "ignored a delayed lifecycle event emitted by a replaced managed container"
            );
            return Ok(());
        }
    }

    let previous_status = metadata.status;
    let activation_observed =
        container_activation_observed(state, &metadata, event.as_ref()).await?;
    let mut activation_error = if activation_observed {
        prepare_activated_instance(state, &metadata).await
    } else {
        None
    };
    if activation_error.is_none() && !activation_observed {
        match state
            .docker
            .inspect_instance(metadata.protocol, &metadata.instance_id)
            .await
        {
            Ok(inspection) if inspection.status == DockerContainerStatus::Running => {
                activation_error = probe_after_activation(state, &metadata).await.err();
            }
            Ok(_) => {}
            Err(error) if error.is_not_found() => {}
            Err(error) => activation_error = Some(error.to_string()),
        }
    }
    if activation_error.is_some()
        && let Err(error) = state
            .docker
            .stop(metadata.protocol, &metadata.instance_id)
            .await
        && !error.is_not_running()
        && !error.is_not_found()
    {
        tracing::error!(
            event = "audit event_readiness_cleanup_failed",
            instance_id = %metadata.instance_id,
            protocol = %metadata.protocol,
            %error,
            "an externally activated database failed startup readiness and could not be stopped"
        );
    }

    let mut reconciled = reconcile::reconcile_one(metadata, &state.docker).await;
    let unexpected_failure = event.as_ref().is_some_and(|event| {
        event.action.indicates_unexpected_failure()
            && matches!(
                previous_status,
                InstanceStatus::Booting | InstanceStatus::Running | InstanceStatus::Failed
            )
    });
    let preserve_failure = previous_status == InstanceStatus::Failed
        && event
            .as_ref()
            .is_some_and(|event| event.action.deactivates_container());
    if activation_error.is_some() || unexpected_failure || preserve_failure {
        reconciled.status = InstanceStatus::Failed;
        reconciled.updated_at = now_rfc3339();
    }
    let current_status = reconciled.status;
    reconcile::persist_reconciled(&state.manager, previous_status, reconciled.clone()).await?;
    invalidate_instance_caches(state, &reconciled.instance_id).await;

    let Some(event) = event else {
        return Ok(());
    };
    if let Some(readiness_error) = activation_error {
        tracing::error!(
            event = "audit managed_container_startup_readiness_failed",
            instance_id = %reconciled.instance_id,
            protocol = %reconciled.protocol,
            event_action = event.action.as_str(),
            previous_status = previous_status.as_str(),
            observed_status = current_status.as_str(),
            error = %readiness_error,
            "managed database container activation failed readiness or authentication hardening and was stopped"
        );
    } else if unexpected_failure {
        tracing::error!(
            event = "audit managed_container_runtime_failure",
            instance_id = %reconciled.instance_id,
            protocol = %reconciled.protocol,
            event_action = event.action.as_str(),
            previous_status = previous_status.as_str(),
            observed_status = current_status.as_str(),
            "managed database container stopped unexpectedly; inspect its container logs and resource limits"
        );
    } else {
        tracing::info!(
            instance_id = %reconciled.instance_id,
            protocol = %reconciled.protocol,
            event_action = event.action.as_str(),
            previous_status = previous_status.as_str(),
            observed_status = current_status.as_str(),
            "reconciled current runtime state after a queued container event; observed status may already supersede the event"
        );
    }
    Ok(())
}

async fn invalidate_instance_caches(state: &AppState, instance_id: &str) {
    state.instance_runtime_cache.remove(instance_id).await;
    state.resource_cache.invalidate_runtime(instance_id).await;
}

async fn stop_active_quarantined_instance(
    state: &AppState,
    metadata: &crate::server::metadata::InstanceMetadata,
) -> anyhow::Result<()> {
    match state
        .docker
        .inspect_instance(metadata.protocol, &metadata.instance_id)
        .await
    {
        Ok(inspection) if is_active_container_status(inspection.status) => {
            state
                .docker
                .stop(metadata.protocol, &metadata.instance_id)
                .await?;
            tracing::warn!(
                event = "audit quarantined_instance_event_stopped",
                instance_id = %metadata.instance_id,
                protocol = %metadata.protocol,
                "stopped an externally activated quarantined instance"
            );
        }
        Ok(_) => {}
        Err(error) if error.is_not_found() => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

async fn enforce_stopped_state(
    state: &AppState,
    metadata: crate::server::metadata::InstanceMetadata,
    event: Option<ManagedContainerEvent>,
) -> anyhow::Result<()> {
    let previous_status = metadata.status;
    let reconciled = reconcile::reconcile_one(metadata, &state.docker).await;
    let current_status = reconciled.status;
    reconcile::persist_reconciled(&state.manager, previous_status, reconciled.clone()).await?;
    invalidate_instance_caches(state, &reconciled.instance_id).await;
    if let Some(event) = event {
        tracing::info!(
            instance_id = %reconciled.instance_id,
            protocol = %reconciled.protocol,
            event_action = event.action.as_str(),
            previous_status = previous_status.as_str(),
            observed_status = current_status.as_str(),
            "enforced durable stopped state after a managed container lifecycle event"
        );
    }
    Ok(())
}

async fn container_activation_observed(
    state: &AppState,
    metadata: &crate::server::metadata::InstanceMetadata,
    event: Option<&ManagedContainerEvent>,
) -> anyhow::Result<bool> {
    if let Some(event) = event {
        return Ok(event.action.activates_container());
    }
    if metadata.status == InstanceStatus::Running {
        return Ok(false);
    }
    match state
        .docker
        .inspect_instance(metadata.protocol, &metadata.instance_id)
        .await
    {
        Ok(inspection) => Ok(is_active_container_status(inspection.status)),
        Err(error) if error.is_not_found() => Ok(false),
        Err(error) => Err(error.into()),
    }
}

async fn prepare_activated_instance(
    state: &AppState,
    metadata: &crate::server::metadata::InstanceMetadata,
) -> Option<String> {
    crate::server::sessions::fence(
        &state.instances,
        &state.gateway_supervisor.tenant_sessions(),
        &metadata.instance_id,
    )
    .await;
    state
        .docker
        .enforce_cpu_burst_policy(metadata.protocol, &metadata.instance_id)
        .await;
    if let Err(error) = state
        .docker
        .wait_until_ready(
            metadata.protocol,
            &metadata.instance_id,
            EVENT_ACTIVATION_READY_TIMEOUT,
        )
        .await
    {
        return Some(error.to_string());
    }
    if let Err(error) = harden_instance_auth(state, metadata).await {
        return Some(error);
    }
    probe_after_activation(state, metadata).await.err()
}

fn is_active_container_status(status: DockerContainerStatus) -> bool {
    matches!(
        status,
        DockerContainerStatus::Running | DockerContainerStatus::Starting
    )
}

async fn probe_after_activation(
    state: &AppState,
    metadata: &crate::server::metadata::InstanceMetadata,
) -> Result<(), String> {
    let outcome = crate::server::compatibility::probe_instance_compatibility(
        &state.manager,
        &state.docker,
        metadata,
        false,
    )
    .await
    .map_err(|error| error.to_string())?;
    if outcome.compatible {
        Ok(())
    } else {
        Err(outcome
            .diagnostic
            .unwrap_or_else(|| "database engine version is unsupported".to_string()))
    }
}

async fn harden_instance_auth(
    state: &AppState,
    metadata: &crate::server::metadata::InstanceMetadata,
) -> Result<(), String> {
    match metadata.protocol.engine().tenant_auth_hardening() {
        TenantAuthHardening::Postgres => {
            let password = metadata.tenant_password.as_deref().ok_or_else(|| {
                "the encrypted PostgreSQL tenant credential is missing".to_string()
            })?;
            let admin_password = metadata.postgres_admin_password.as_deref().ok_or_else(|| {
                "the encrypted PostgreSQL administrator credential is missing".to_string()
            })?;
            crate::subsystems::instances::create::harden_postgres_instance_auth(
                state,
                &metadata.instance_id,
                &metadata.database.name,
                &metadata.database.username,
                password,
                admin_password,
            )
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
        }
        TenantAuthHardening::Mysql => {
            let password = metadata
                .tenant_password
                .as_deref()
                .ok_or_else(|| "the encrypted MySQL tenant credential is missing".to_string())?;
            let root_password = metadata.mysql_root_password.as_deref().ok_or_else(|| {
                "the encrypted MySQL maintenance credential is missing".to_string()
            })?;
            crate::subsystems::instances::create::harden_mysql_tenant_auth(
                state,
                &metadata.instance_id,
                &metadata.database.username,
                password,
                root_password,
            )
            .await
            .map_err(|error| error.to_string())
        }
        TenantAuthHardening::None => Ok(()),
    }
}

fn targets_old_container(
    event: &ManagedContainerEvent,
    current_container_id: Option<&str>,
) -> bool {
    event
        .container_id
        .as_deref()
        .zip(current_container_id)
        .is_some_and(|(event_id, current_id)| !container_ids_match(event_id, current_id))
}

fn container_ids_match(left: &str, right: &str) -> bool {
    let left = left.trim().strip_prefix("sha256:").unwrap_or(left.trim());
    let right = right.trim().strip_prefix("sha256:").unwrap_or(right.trim());
    left == right
        || (left.len().min(right.len()) >= MIN_CONTAINER_ID_PREFIX_LEN
            && (left.starts_with(right) || right.starts_with(left)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::databases::protocol::Protocol;
    use crate::runtime::docker::ManagedContainerAction;

    fn event(
        protocol: Protocol,
        action: ManagedContainerAction,
        container_id: Option<&str>,
    ) -> ManagedContainerEvent {
        ManagedContainerEvent {
            container_id: container_id.map(str::to_string),
            instance_id: "inst_password_rotation".to_string(),
            protocol,
            action,
        }
    }

    #[test]
    fn a_failure_from_the_current_container_is_not_suppressed() {
        let event = event(
            Protocol::Redis,
            ManagedContainerAction::Exited {
                exit_code: Some(137),
            },
            Some("0123456789abcdef"),
        );

        assert!(!targets_old_container(&event, Some("0123456789abcdef")));
        assert!(!targets_old_container(
            &event,
            Some("0123456789abcdef0123456789abcdef")
        ));
    }

    #[test]
    fn missing_identity_is_not_suppressed_but_stale_activation_is() {
        let unidentified = event(Protocol::Qdrant, ManagedContainerAction::Destroyed, None);
        let activation = event(
            Protocol::Qdrant,
            ManagedContainerAction::Started,
            Some("old-container-id"),
        );

        assert!(!targets_old_container(
            &unidentified,
            Some("new-container-id")
        ));
        assert!(targets_old_container(&activation, Some("new-container-id")));
        assert!(!targets_old_container(
            &activation,
            Some("old-container-id")
        ));
    }
}
