//! Restores the enrolled container shape and checks lifecycle policy before starting a member.

use super::{
    operations::StepError,
    seed::original_of,
    topology::{MemberEngine, Phase},
};
use crate::{
    routes::http::router::AppState,
    server::metadata::{DesiredInstanceState, InstanceStatus},
    utils::time::now_rfc3339,
};

/// A legacy enrollment can recover its identity from a surviving container.
pub(super) async fn reconcile(state: &AppState, instance_id: &str) -> Result<(), StepError> {
    let original = original_of(state, instance_id).await?;
    if !state
        .instances
        .snapshot(instance_id)
        .await
        .is_some_and(|instance| instance.created_at == original.generation)
    {
        return Err(StepError::mismatch(
            "The database was replaced since it was enrolled.",
        ));
    }
    let identity = match original.identity {
        Some(identity) => identity,
        None => {
            let member = state
                .replicas
                .member(instance_id)
                .await?
                .ok_or_else(|| StepError::mismatch("The enrollment is missing."))?;
            let proxy = state
                .replicas
                .proxy(&member.proxy_id)
                .await?
                .ok_or_else(|| StepError::mismatch("The member's proxy is missing."))?;
            let legacy =
                super::admission::enrollment_identity(state, instance_id, &proxy.server_id)
                    .await
                    .map_err(|api| StepError {
                        api,
                        blocking: true,
                    })?;
            if original
                .image
                .as_ref()
                .is_some_and(|image| image != &legacy.image_id)
            {
                return Err(StepError::mismatch(
                    "The current container no longer has the enrolled image.",
                ));
            }
            // Recreation may delete the only container that still carries this evidence.
            state
                .replicas
                .record_legacy_container_identity(
                    instance_id,
                    &member.proxy_id,
                    &original.generation,
                    &legacy.image_id,
                    legacy.project_id.as_deref(),
                )
                .await?;
            legacy
        }
    };
    let record = state.replicas.member_engine(instance_id).await?;
    let mounted = MemberEngine::read(record.as_deref())?.phase == Phase::Cloned;
    state
        .replica_engine
        .reconcile_container(instance_id, &identity, mounted)
        .await?;
    Ok(())
}

/// An explicit retry may release a soft-quota stop after a fresh scan. The caller holds the
/// instance lock. Boot and container events leave the durable stop in place.
pub(super) async fn recover_disk_stop(
    state: &AppState,
    instance_id: &str,
) -> Result<bool, StepError> {
    let Some(mut metadata) = state.instances.get(instance_id).await else {
        return Err(StepError::mismatch("The enrolled instance is missing."));
    };
    if !metadata.disk_limit_blocked {
        return Ok(false);
    }
    // An enrolled member's stop event updates the group before instance status catches up.
    if !matches!(
        metadata.status,
        InstanceStatus::Stopped | InstanceStatus::Running | InstanceStatus::Booting
    ) || metadata.desired_state != DesiredInstanceState::Stopped
        || metadata.limits.disk_enforcement_method
            != crate::config::DiskLimitMode::SoftScanner.method()
        || state.replica_engine.is_running(instance_id).await?
    {
        return Err(StepError::refused(
            "disk_limit_blocked",
            "The member has an unresolved disk enforcement failure.",
        ));
    }
    if original_of(state, instance_id).await?.generation != metadata.created_at {
        return Err(StepError::mismatch(
            "The database was replaced since it was enrolled.",
        ));
    }
    let paths = crate::server::paths::InstancePaths::new(&state.config.paths, instance_id)
        .map_err(|error| StepError::unknown(&error.to_string()))?;
    state
        .soft_disk_limiter
        .ensure_start_allowed(&crate::server::disk::soft::SoftDiskTarget {
            instance_id: instance_id.to_owned(),
            created_at: metadata.created_at.clone(),
            protocol: metadata.protocol,
            data_path: paths.data,
            limit_bytes: crate::utils::limits::mib_to_bytes(metadata.limits.disk_mib),
            durable_blocked: true,
        })
        .await
        .map_err(|message| StepError::refused("disk_limit_blocked", &message))?;
    metadata.disk_limit_blocked = false;
    metadata.desired_state = DesiredInstanceState::Running;
    metadata.updated_at = now_rfc3339();
    state.manager.upsert_fenced(metadata).await?;
    Ok(true)
}

/// Starts the member's database. `owner` is the operation that is driving the member, if any:
/// a member another operation owns is never started from here (a copy may be writing into its
/// stopped data). `requested` says an operator asked for what is being done, which overrides a
/// stop the operator made; it never overrides a durable disk block.
pub(super) async fn start_member(
    state: &AppState,
    instance_id: &str,
    owner: Option<&str>,
    requested: bool,
) -> Result<(), StepError> {
    if let Some(member) = state.replicas.member(instance_id).await? {
        let open = state.replicas.open_operation(&member.proxy_id).await?;
        let queued = state.replicas.queued_operations(&member.proxy_id).await?;
        let foreign = open.iter().chain(queued.iter()).any(|op| {
            op.instance_id.as_deref() == Some(instance_id) && Some(op.op_id.as_str()) != owner
        });
        if foreign {
            return Err(StepError::refused(
                "member_busy",
                "An operation owns this replica; its database is not started from elsewhere.",
            ));
        }
    }
    let mut metadata = state.instances.get(instance_id).await.ok_or_else(|| {
        StepError::refused("member_missing", "The member database no longer exists.")
    })?;
    if matches!(
        metadata.status,
        InstanceStatus::Creating | InstanceStatus::Deleting | InstanceStatus::Quarantined
    ) {
        return Err(StepError::refused(
            "member_unavailable",
            "The member's lifecycle state prevents activation.",
        ));
    }
    if metadata.disk_limit_blocked {
        return Err(StepError::refused(
            "disk_limit_blocked",
            "The database is stopped because its data is over its disk limit.",
        ));
    }
    let resume_stopped = metadata.desired_state == DesiredInstanceState::Stopped;
    if resume_stopped
        && (!requested || owner.is_none() || metadata.status != InstanceStatus::Stopped)
    {
        return Err(StepError::refused(
            "member_stopped",
            "The database has a durable stop intent.",
        ));
    }
    reconcile(state, instance_id).await?;
    if resume_stopped {
        metadata.desired_state = DesiredInstanceState::Running;
        metadata.updated_at = now_rfc3339();
        state.manager.upsert_fenced(metadata.clone()).await?;
    }
    if metadata.status == InstanceStatus::Running
        && state.replica_engine.is_running(instance_id).await?
    {
        return Ok(());
    }
    #[cfg(test)]
    if let Some(start) = state.replica_engine.simulated_start(instance_id) {
        start.await?;
        metadata.status = InstanceStatus::Running;
        state.manager.upsert_fenced(metadata).await?;
        return Ok(());
    }
    crate::daemon::start_enrolled_member(state, instance_id)
        .await
        .map_err(|error| {
            tracing::warn!(%instance_id, %error, "an enrolled member could not be started");
            StepError::unknown("the member's database could not be started")
        })?;
    let recorded_running = state
        .instances
        .snapshot(instance_id)
        .await
        .is_some_and(|metadata| metadata.status == InstanceStatus::Running);
    if recorded_running && state.replica_engine.is_running(instance_id).await? {
        Ok(())
    } else {
        Err(StepError::refused(
            "member_start_blocked",
            "The database did not pass its start and disk enforcement checks.",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subsystems::replicas::{
        lifecycle_tests::rig,
        tests::{PRIMARY, REPLICA},
    };
    use axum::http::StatusCode;

    #[tokio::test]
    async fn explicit_member_retry_requires_a_fresh_below_limit_measurement() -> anyhow::Result<()>
    {
        let rig = rig().await?;
        rig.ready_group(false).await?;
        let state = &rig.fixture.state;
        for id in [PRIMARY, REPLICA] {
            let mut metadata = state.instances.get(id).await.expect("enrolled member");
            metadata.disk_limit_blocked = true;
            metadata.desired_state = DesiredInstanceState::Stopped;
            metadata.limits.disk_enforcement_method = "soft_scanner".into();
            metadata.limits.disk_mib = 1;
            state.manager.upsert_fenced(metadata).await?;
            rig.engine.with_cluster(id, |c| c.running = false);
            let data = crate::server::paths::InstancePaths::new(&state.config.paths, id)?.data;
            tokio::fs::create_dir_all(&data).await?;
            let payload = data.join("over-limit");
            let mut bytes = vec![0; 2 * 1024 * 1024];
            aws_lc_rs::rand::fill(&mut bytes).expect("test data");
            tokio::fs::write(&payload, bytes).await?;
            let retry = async || {
                if id == PRIMARY {
                    rig.promote(id).await
                } else {
                    rig.add_replica(id, false).await
                }
            };
            let (status, body) = retry().await;
            assert_eq!(
                (status, body["code"].as_str()),
                (StatusCode::CONFLICT, Some("disk_limit_blocked"))
            );
            tokio::fs::remove_file(payload).await?;
            assert!(start_member(state, id, None, false).await.is_err());
            assert!(!rig.engine.with_cluster(id, |c| c.running));
            let (status, body) = retry().await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert!(rig.engine.with_cluster(id, |c| c.running));
            assert!(
                !state
                    .instances
                    .get(id)
                    .await
                    .expect("member")
                    .disk_limit_blocked
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_detach_cannot_start_a_disk_blocked_or_failed_member() -> anyhow::Result<()> {
        let rig = rig().await?;
        rig.ready_group(false).await?;
        let state = &rig.fixture.state;
        let mut metadata = state
            .instances
            .get(REPLICA)
            .await
            .expect("enrolled replica");
        metadata.desired_state = DesiredInstanceState::Stopped;

        for (blocked, status) in [
            (true, InstanceStatus::Stopped),
            (false, InstanceStatus::Failed),
            (false, InstanceStatus::Quarantined),
        ] {
            metadata.disk_limit_blocked = blocked;
            metadata.status = status;
            state.manager.upsert_fenced(metadata.clone()).await?;
            let calls = rig.engine.calls_on(REPLICA, "reconcile_container");
            assert!(
                start_member(state, REPLICA, Some("detach"), true)
                    .await
                    .is_err()
            );
            assert_eq!(calls, rig.engine.calls_on(REPLICA, "reconcile_container"));
            assert_eq!(
                state
                    .instances
                    .snapshot(REPLICA)
                    .await
                    .expect("enrolled replica")
                    .desired_state,
                DesiredInstanceState::Stopped,
            );
        }
        Ok(())
    }
}
