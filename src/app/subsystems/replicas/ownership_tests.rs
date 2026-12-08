//! Audit bounds, stored-secret strictness, and the race between enrollment and jobs.

use axum::http::{Method, StatusCode};
use serde_json::json;

use super::{
    guards,
    tests::{LOGIN, NOW, PRIMARY, PROXY, REPLICA, fixture},
};
use crate::{
    databases::protocol::Protocol,
    server::{jobs::import_export::ImportExportAction, placement::DeploymentMode},
    storage::repositories::{AuditEvent, MemberRole, MemberState, NewMember},
};

#[tokio::test]
async fn refusal_audit_rows_are_coalesced_capped_and_never_prune_accepted_records()
-> anyhow::Result<()> {
    let fixture = fixture(true).await?;
    fixture.proxy().await?;
    let repository = &fixture.state.replicas;
    let refusal = |actor: &'static str, instance: &'static str| AuditEvent {
        op_id: None,
        proxy_id: PROXY,
        instance_id: Some(instance),
        actor,
        event: "refused",
        detail_code: Some("detach_required"),
        refusal: true,
    };
    for _ in 0..5 {
        repository.record_audit(&refusal("panel", PRIMARY)).await?;
    }
    let rows = repository.audit_events(PROXY).await?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].3, 5);
    repository.record_audit(&refusal("other", PRIMARY)).await?;
    repository.record_audit(&refusal("panel", REPLICA)).await?;
    assert_eq!(repository.audit_events(PROXY).await?.len(), 3);

    let accepted = AuditEvent {
        refusal: false,
        event: "boot_stopped",
        ..refusal("daemon", PRIMARY)
    };
    repository.record_audit(&accepted).await?;
    repository.record_audit(&accepted).await?;
    for index in 0..10 {
        let actor: &'static str = Box::leak(format!("actor{index}").into_boxed_str());
        repository
            .record_audit_with_cap(&refusal(actor, PRIMARY), 3)
            .await?;
    }
    let rows = repository.audit_events(PROXY).await?;
    let refusals = rows.iter().filter(|row| row.0 == "refused").count();
    let accepted = rows.iter().filter(|row| row.0 == "boot_stopped").count();
    assert_eq!(refusals, 3, "oldest refusals are pruned first");
    assert_eq!(accepted, 2, "accepted records are kept as separate rows");
    assert!(
        rows.iter().any(|row| row.2 == "actor9"),
        "the newest survive"
    );
    assert!(!rows.iter().any(|row| row.2 == "actor0"));
    Ok(())
}

#[tokio::test]
async fn a_stored_password_without_an_encrypted_envelope_is_never_accepted() -> anyhow::Result<()> {
    let fixture = fixture(true).await?;
    fixture.proxy().await?;
    let password = "a long enough proxy password";
    assert!(
        fixture
            .state
            .replicas
            .proxy_password_matches(PROXY, password)
            .await?
    );

    for stored in [password.to_string(), "dbev1:AAAA:AAAA".to_string()] {
        sqlx::query("UPDATE replica_proxies SET password_enc = ?1")
            .bind(&stored)
            .execute(&fixture.pool)
            .await?;
        let error = fixture
            .state
            .replicas
            .proxy_password_matches(PROXY, password)
            .await
            .expect_err("unreadable, not a match");
        assert!(error.to_string().contains("needs recovery"), "{stored}");
        let (status, body) = fixture
            .call(
                Method::POST,
                "/api/proxies",
                Some(json!({
                    "proxy_id": PROXY,
                    "server_id": "0b5c7f1e-3d0a-4e0a-8b8d-5d1d2b9a0c02",
                    "protocol": "postgres",
                    "username": LOGIN,
                    "password": password,
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["code"], "proxy_secret_unrecoverable");
    }
    Ok(())
}

#[tokio::test]
async fn an_import_that_passed_the_http_check_is_refused_once_enrollment_commits()
-> anyhow::Result<()> {
    let fixture = fixture(true).await?;
    fixture
        .instance(PRIMARY, Protocol::Postgres, DeploymentMode::Dedicated)
        .await;
    fixture.proxy().await?;
    // The fast refusal at the HTTP entry point passes: it is not a member yet.
    guards::ensure_not_member(&fixture.state, PRIMARY, "panel", "importing into it").await?;
    // Enrollment commits before the job reaches admission.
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
    let error = crate::subsystems::import_export::jobs::enqueue_job(
        &fixture.state,
        PRIMARY.to_string(),
        ImportExportAction::Import,
        None,
        None,
    )
    .await
    .expect_err("the decisive check refuses");
    assert_eq!(error.status(), StatusCode::CONFLICT);
    assert!(error.to_string().contains(PROXY));
    // Nothing was queued and no permit leaked: enrollment-style exclusive admission works.
    drop(
        fixture
            .state
            .import_export_jobs
            .try_admit_exclusive(PRIMARY)
            .expect("no leaked permit"),
    );
    Ok(())
}
