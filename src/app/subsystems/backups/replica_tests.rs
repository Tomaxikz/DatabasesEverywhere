//! Backups and replica ownership: the decisive check, the bulk pass, and an unavailable
//! ownership index.

use axum::http::{Method, StatusCode};
use serde_json::json;

use super::{
    run::backup_instance,
    scheduler::{backup_all_instances, scheduled_pass},
};
use crate::{
    databases::protocol::Protocol,
    server::placement::DeploymentMode,
    storage::repositories::{MemberRole, MemberState, NewMember},
    subsystems::replicas::{
        guards,
        tests::{NOW, PRIMARY, PROXY, REPLICA, fixture},
    },
};

#[tokio::test]
async fn a_backup_that_passed_the_http_check_is_refused_once_enrollment_commits()
-> anyhow::Result<()> {
    let fixture = fixture(true).await?;
    fixture
        .instance(PRIMARY, Protocol::Postgres, DeploymentMode::Dedicated)
        .await;
    fixture.proxy().await?;
    guards::ensure_not_member(&fixture.state, PRIMARY, "panel", "taking a new backup").await?;
    fixture
        .state
        .replicas
        .insert_member(&NewMember {
            instance_id: PRIMARY,
            proxy_id: PROXY,
            role: MemberRole::Primary,
            state: MemberState::Ready,
            joined_at: NOW,
        })
        .await?;
    let error = match backup_instance(&fixture.state, PRIMARY, None, "panel").await {
        Err(error) => error,
        Ok(_) => anyhow::bail!("the permit-held check must refuse"),
    };
    assert_eq!(error.status(), StatusCode::CONFLICT);
    assert!(error.to_string().contains(PROXY));
    // The permit was released, so enrollment-style exclusive admission is possible.
    drop(
        fixture
            .state
            .import_export_jobs
            .try_admit_exclusive(PRIMARY)
            .expect("no leaked permit"),
    );
    Ok(())
}

#[tokio::test]
async fn the_bulk_pass_skips_members_found_under_their_own_permit() -> anyhow::Result<()> {
    let fixture = fixture(true).await?;
    fixture.proxy().await?;
    fixture
        .member(PRIMARY, MemberRole::Primary, MemberState::Ready)
        .await?;
    fixture
        .member(REPLICA, MemberRole::Replica, MemberState::Ready)
        .await?;
    let response = backup_all_instances(&fixture.state, "panel").await?;
    assert!(response.backups.is_empty() && response.failed.is_empty());
    assert_eq!(response.skipped.len(), 2);
    assert!(response.skipped.iter().all(
        |issue| issue.reason.code == "detach_required" && issue.reason.message.contains(PROXY)
    ));
    Ok(())
}

#[tokio::test]
async fn an_unavailable_ownership_index_fails_the_pass_visibly() -> anyhow::Result<()> {
    let fixture = fixture(true).await?;
    fixture
        .instance(PRIMARY, Protocol::Postgres, DeploymentMode::Dedicated)
        .await;
    fixture.state.replicas.ownership().mark_unavailable();

    let error = backup_all_instances(&fixture.state, "panel")
        .await
        .expect_err("a pass must not silently do nothing");
    assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
    let (status, body) = fixture
        .call(Method::POST, "/api/admin/backups/run", None)
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        !scheduled_pass(&fixture.state).await,
        "the scheduler records a failed pass"
    );
    Ok(())
}

#[tokio::test]
async fn with_an_empty_index_the_pass_handles_every_instance_as_before() -> anyhow::Result<()> {
    let fixture = fixture(false).await?;
    fixture
        .instance(PRIMARY, Protocol::Postgres, DeploymentMode::Dedicated)
        .await;
    let (status, body) = fixture
        .call(Method::POST, "/api/admin/backups/run", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The instance is attempted like any other: it ends up in exactly one list, and
    // never as a replica refusal.
    let attempted = ["backups", "skipped", "failed"]
        .iter()
        .map(|list| body[list].as_array().map_or(0, Vec::len))
        .sum::<usize>();
    assert_eq!(attempted, 1, "{body}");
    assert!(!body.to_string().contains("detach_required"));
    assert!(scheduled_pass(&fixture.state).await);
    let _ = json!({});
    Ok(())
}
