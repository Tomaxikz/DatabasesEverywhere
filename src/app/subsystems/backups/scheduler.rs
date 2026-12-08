use super::run::backup_instance;
use super::types::{BackupAttempt, BackupIssue, RunBackupResponse};
use crate::routes::http::router::AppState;
use crate::routes::http::{diagnostics::PublicDiagnostic, response::ApiError};
use std::time::Duration;
use tokio::time::sleep;

/// One backup pass. Membership is decided per instance, under that instance's backup
/// permit, so a database enrolled during the pass is skipped rather than captured.
/// Errors only when replica ownership is unavailable, never by quietly doing nothing.
pub(crate) async fn backup_all_instances(
    state: &AppState,
    actor: &str,
) -> Result<RunBackupResponse, ApiError> {
    state
        .replicas
        .ownership()
        .ensure_available()
        .map_err(crate::subsystems::replicas::guards::unavailable)?;
    let mut response = RunBackupResponse::default();
    for metadata in state.instances.list().await {
        let result = match backup_instance(state, &metadata.instance_id, None, actor).await {
            Err(ApiError::Coded { code, message, .. })
                if code == crate::subsystems::replicas::guards::DETACH_REQUIRED =>
            {
                Ok(BackupAttempt::Skipped(BackupIssue {
                    instance_id: metadata.instance_id.clone(),
                    protocol: metadata.protocol,
                    reason: PublicDiagnostic::public(code, message),
                }))
            }
            other => other,
        };
        response.record(&metadata, result);
    }
    if response.failed.is_empty() {
        tracing::info!(
            event = "audit backup_pass_finished",
            status = response.status(),
            backups = response.backups.len(),
            skipped = response.skipped.len(),
            failed = response.failed.len(),
        );
    } else {
        tracing::error!(
            event = "audit backup_pass_finished",
            status = response.status(),
            backups = response.backups.len(),
            skipped = response.skipped.len(),
            failed = response.failed.len(),
            "backup pass finished with failures; not every instance has a new backup"
        );
    }
    Ok(response)
}

/// Runs one pass for the scheduler and records a pass that could not run as failed.
/// True when the pass ran.
pub(super) async fn scheduled_pass(state: &AppState) -> bool {
    match backup_all_instances(state, "daemon").await {
        Ok(_) => true,
        Err(error) => {
            tracing::error!(
                event = "audit backup_pass_finished",
                status = "failed",
                %error,
                "backup pass could not run; no instance has a new backup"
            );
            false
        }
    }
}

pub fn start_scheduler(state: AppState) {
    if !state.config.backups.enabled {
        tracing::info!("automatic backups disabled");
        return;
    }
    let interval = Duration::from_secs(state.config.backups.interval_minutes.saturating_mul(60));
    let run_on_startup = state.config.backups.run_on_startup;
    let mut shutdown = state.gateway_supervisor.subscribe_shutdown();
    tokio::spawn(async move {
        tracing::info!(
            interval_minutes = state.config.backups.interval_minutes,
            run_on_startup,
            storage = state.config.backups.storage.driver.as_str(),
            "automatic backups enabled"
        );
        if run_on_startup && !*shutdown.borrow() {
            let _ = scheduled_pass(&state).await;
        }
        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        tracing::info!("automatic backup scheduler stopped");
                        break;
                    }
                }
                () = sleep(interval) => { let _ = scheduled_pass(&state).await; },
            }
        }
    });
}
