//! Lifecycle ownership: members are refused every independent change, non-members are not
//! touched, and boot admission fences and stops groups as the node's configuration says.

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{
    guards,
    recovery::{BootAdmission, admit_at_boot},
    tests::{Fixture, LOGIN, NOW, PRIMARY, PROXY, REPLICA, fixture},
};
use crate::{
    databases::protocol::Protocol,
    server::metadata::InstanceStatus,
    storage::{
        backup_jobs::{BackupJobRecord, BackupJobState},
        repositories::{MemberRole, MemberState},
    },
};

type Request = (&'static str, Method, String, Option<Value>);

fn guarded(id: &str) -> Vec<Request> {
    let confirm = json!({"confirm": true, "reason": "test"});
    vec![
        (
            "power",
            Method::POST,
            format!("/api/instances/{id}/power"),
            Some(json!({"action": "stop"})),
        ),
        (
            "delete",
            Method::DELETE,
            format!("/api/instances/{id}?confirm=true&reason=test"),
            None,
        ),
        (
            "limits",
            Method::PATCH,
            format!("/api/instances/{id}/limits"),
            Some(json!({"cpu_cores": 1.0, "memory_mib": 512, "disk_mib": 1024})),
        ),
        (
            "image",
            Method::PATCH,
            format!("/api/instances/{id}/image"),
            Some(json!({"image": "postgres:18.4"})),
        ),
        (
            "password",
            Method::PATCH,
            format!("/api/instances/{id}/password"),
            Some(json!({"password": "a brand new password"})),
        ),
        (
            "reconcile",
            Method::POST,
            format!("/api/instances/{id}/reconcile"),
            None,
        ),
        (
            "migration",
            Method::POST,
            format!("/api/instances/{id}/deployment-migrations"),
            Some(json!({"target_mode": "shared", "pool_id": "pool", "server_id": PROXY})),
        ),
        (
            "backup",
            Method::POST,
            format!("/api/instances/{id}/backups"),
            None,
        ),
        (
            "restore backup",
            Method::POST,
            format!("/api/instances/{id}/backups/b1/restore"),
            Some(confirm.clone()),
        ),
        (
            "export",
            Method::POST,
            format!("/api/instances/{id}/export"),
            None,
        ),
        (
            "import",
            Method::POST,
            format!("/api/instances/{id}/import"),
            Some(json!({"source": {"type": "artifact", "artifact_id": "a1"}})),
        ),
        (
            "recovery restore",
            Method::POST,
            format!("/api/instances/{id}/recovery/restore"),
            Some(json!({"artifact_id": "a1", "confirm": true, "reason": "test"})),
        ),
    ]
}

async fn enrolled(enabled: bool) -> anyhow::Result<Fixture> {
    let fixture = fixture(enabled).await?;
    fixture.proxy().await?;
    fixture
        .member(PRIMARY, MemberRole::Primary, MemberState::Ready)
        .await?;
    fixture
        .member(REPLICA, MemberRole::Replica, MemberState::Ready)
        .await?;
    Ok(fixture)
}

#[tokio::test]
async fn every_guarded_operation_is_refused_for_a_member_naming_its_proxy() -> anyhow::Result<()> {
    let fixture = enrolled(true).await?;
    fixture.state.gateway_supervisor.mark_ready();
    let requests = guarded(PRIMARY);
    for (name, method, uri, body) in &requests {
        let (status, body) = fixture.call(method.clone(), uri, body.clone()).await;
        assert_eq!(status, StatusCode::CONFLICT, "{name}: {body}");
        assert_eq!(body["code"], "detach_required", "{name}: {body}");
        let message = body["error"].as_str().unwrap_or_default();
        assert!(message.contains(PROXY), "{name}: {message}");
        assert!(message.contains("detach"), "{name}: {message}");
    }
    let events = fixture.state.replicas.audit_events(PROXY).await?;
    // Repeated refusals coalesce into one row with a count.
    assert_eq!(events.len(), 1);
    let (event, code, actor, count) = &events[0];
    assert_eq!(event, "refused");
    assert_eq!(code.as_deref(), Some("detach_required"));
    assert_eq!(actor, "panel");
    assert_eq!(*count, i64::try_from(requests.len())?);
    // Nothing about the member changed.
    let members = fixture.state.replicas.members(PROXY).await?;
    assert_eq!(members.len(), 2);
    assert!(
        members
            .iter()
            .all(|member| member.state == MemberState::Ready)
    );
    let instance = fixture
        .state
        .instances
        .get(PRIMARY)
        .await
        .expect("instance");
    assert_eq!(instance.status, InstanceStatus::Running);
    Ok(())
}

#[tokio::test]
async fn non_members_pass_every_guard_without_any_write() -> anyhow::Result<()> {
    let fixture = fixture(true).await?;
    fixture.proxy().await?;
    for (name, _, _, _) in guarded(PRIMARY) {
        guards::ensure_not_member(&fixture.state, PRIMARY, "panel", name).await?;
    }

    // Through the real routes, for the operations that only fail on the offline engine.
    fixture
        .instance(
            PRIMARY,
            Protocol::Postgres,
            crate::server::placement::DeploymentMode::Dedicated,
        )
        .await;
    for (name, method, uri, body) in guarded(PRIMARY) {
        if matches!(
            name,
            "power" | "reconcile" | "restore backup" | "import" | "recovery restore"
        ) {
            let (_, body) = fixture.call(method, &uri, body).await;
            assert_ne!(body["code"], "detach_required", "{name}: {body}");
        }
    }
    assert!(fixture.state.replicas.audit_events(PROXY).await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn guards_refuse_with_the_proxy_of_the_member_not_another() -> anyhow::Result<()> {
    let fixture = enrolled(false).await?;
    // Replicas disabled does not release members: ownership is durable.
    let error = guards::ensure_not_member(&fixture.state, REPLICA, "panel", "deleting it")
        .await
        .expect_err("a member is refused");
    assert_eq!(error.status(), StatusCode::CONFLICT);
    assert!(error.to_string().contains(PROXY));
    Ok(())
}

#[tokio::test]
async fn bulk_and_scheduled_backups_skip_members_with_a_visible_reason() -> anyhow::Result<()> {
    let fixture = enrolled(true).await?;
    let (status, body) = fixture
        .call(Method::POST, "/api/admin/backups/run", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["backups"].as_array().is_some_and(Vec::is_empty));
    assert!(body["failed"].as_array().is_some_and(Vec::is_empty));
    let skipped = body["skipped"].as_array().expect("skipped list");
    assert_eq!(skipped.len(), 2);
    for issue in skipped {
        assert_eq!(issue["reason"]["code"], "detach_required");
        assert!(
            issue["reason"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains(PROXY)
        );
    }
    Ok(())
}

#[tokio::test]
async fn read_only_backup_and_artifact_routes_stay_available_for_members() -> anyhow::Result<()> {
    let fixture = enrolled(true).await?;
    for uri in [
        format!("/api/instances/{PRIMARY}/backups"),
        format!("/api/instances/{PRIMARY}/artifacts"),
    ] {
        let (status, body) = fixture.call(Method::GET, &uri, None).await;
        assert_ne!(body["code"], "detach_required", "{uri}: {body}");
        assert_ne!(status, StatusCode::CONFLICT, "{uri}");
    }
    Ok(())
}

#[tokio::test]
async fn boot_without_members_changes_nothing() -> anyhow::Result<()> {
    for enabled in [false, true] {
        let fixture = fixture(enabled).await?;
        fixture
            .instance(
                PRIMARY,
                Protocol::Postgres,
                crate::server::placement::DeploymentMode::Dedicated,
            )
            .await;
        assert_eq!(
            admit_at_boot(&fixture.state).await?,
            BootAdmission::default()
        );
        assert!(!fixture.state.instances.is_lifecycle_owned(PRIMARY));
        assert!(!fixture.state.instances.routes_fenced(PRIMARY).await);
        assert_eq!(fixture.state.instances.list_unowned().await.len(), 1);
        let instance = fixture
            .state
            .instances
            .get(PRIMARY)
            .await
            .expect("instance");
        assert_eq!(instance.status, InstanceStatus::Running);
    }
    Ok(())
}

#[tokio::test]
async fn boot_with_the_feature_on_fences_and_claims_members_without_stopping_them()
-> anyhow::Result<()> {
    let fixture = enrolled(true).await?;
    fixture
        .instance(
            "33333333-3333-4333-8333-333333333333",
            Protocol::Postgres,
            crate::server::placement::DeploymentMode::Dedicated,
        )
        .await;
    let summary = admit_at_boot(&fixture.state).await?;
    assert_eq!(
        summary,
        BootAdmission {
            members: 2,
            fenced: 2,
            stopped: 0,
            stop_failed: 0
        }
    );
    for id in [PRIMARY, REPLICA] {
        assert!(fixture.state.instances.is_lifecycle_owned(id));
        assert!(fixture.state.instances.routes_fenced(id).await);
        // A later ordinary republish cannot reopen the route.
        let instance = fixture.state.instances.get(id).await.expect("instance");
        fixture.state.manager.upsert(instance).await?;
        assert!(fixture.state.instances.routes_fenced(id).await);
        assert_eq!(
            fixture
                .state
                .instances
                .get(id)
                .await
                .expect("instance")
                .status,
            InstanceStatus::Running
        );
    }
    // An unrelated database is untouched.
    let other = "33333333-3333-4333-8333-333333333333";
    assert!(!fixture.state.instances.is_lifecycle_owned(other));
    assert!(!fixture.state.instances.routes_fenced(other).await);
    let unowned: Vec<_> = fixture
        .state
        .instances
        .list_unowned()
        .await
        .into_iter()
        .map(|instance| instance.instance_id)
        .collect();
    assert_eq!(unowned, vec![other.to_string()]);
    assert!(fixture.state.replicas.audit_events(PROXY).await?.is_empty());
    for member in fixture.state.replicas.members(PROXY).await? {
        assert_eq!(member.state, MemberState::Ready);
    }
    Ok(())
}

#[tokio::test]
async fn boot_with_the_feature_off_stops_members_but_keeps_every_record() -> anyhow::Result<()> {
    let fixture = enrolled(false).await?;
    let summary = admit_at_boot(&fixture.state).await?;
    assert_eq!(summary.members, 2);
    assert_eq!(summary.fenced, 2);
    // The engine is offline in tests, so the stop outcome is the failure path; either
    // way every member is accounted for and reported.
    assert_eq!(summary.stopped + summary.stop_failed, 2);
    for id in [PRIMARY, REPLICA] {
        assert!(fixture.state.instances.routes_fenced(id).await);
        assert!(fixture.state.instances.is_lifecycle_owned(id));
    }
    let members = fixture.state.replicas.members(PROXY).await?;
    assert_eq!(members.len(), 2, "rows are preserved");
    for member in &members {
        let expected = if summary.stop_failed == 0 {
            MemberState::NotRunning
        } else {
            MemberState::Failed
        };
        assert_eq!(member.state, expected);
        assert!(
            member
                .message
                .as_deref()
                .is_some_and(|m| m.contains("disabled"))
        );
    }
    assert!(fixture.state.replicas.proxy(PROXY).await?.is_some());
    let events = fixture.state.replicas.audit_events(PROXY).await?;
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|(_, code, actor, _)| {
        code.as_deref() == Some("replicas_disabled") && actor == "daemon"
    }));
    Ok(())
}

#[tokio::test]
async fn the_owned_set_survives_a_store_rebuild() -> anyhow::Result<()> {
    let fixture = enrolled(true).await?;
    admit_at_boot(&fixture.state).await?;
    let all = fixture.state.instances.list().await;
    fixture.state.instances.replace_all(all).await;
    assert!(fixture.state.instances.is_lifecycle_owned(PRIMARY));
    assert!(fixture.state.instances.list_unowned().await.is_empty());
    Ok(())
}

#[tokio::test]
async fn proxy_logins_are_reserved_against_ordinary_instances() -> anyhow::Result<()> {
    // Off and no proxy: every login keeps working, including the proxy shape.
    let off = fixture(false).await?;
    guards::ensure_login_available(&off.state, Protocol::Postgres, LOGIN).await?;

    // On: the generated namespace is reserved for PostgreSQL only.
    let on = fixture(true).await?;
    let error = guards::ensure_login_available(&on.state, Protocol::Postgres, LOGIN)
        .await
        .expect_err("reserved");
    assert_eq!(error.status(), StatusCode::CONFLICT);
    guards::ensure_login_available(&on.state, Protocol::Postgres, "app_user").await?;
    guards::ensure_login_available(&on.state, Protocol::Postgres, "px_short").await?;
    guards::ensure_login_available(&on.state, Protocol::Mysql, LOGIN).await?;

    // An existing proxy keeps its login reserved even after the feature is turned off.
    off.proxy().await?;
    assert!(
        guards::ensure_login_available(&off.state, Protocol::Postgres, LOGIN)
            .await
            .is_err()
    );
    guards::ensure_login_available(&off.state, Protocol::Postgres, "px_ffffffffffffffffffff")
        .await?;
    Ok(())
}

#[tokio::test]
async fn enrollment_requires_an_idle_running_or_stopped_instance() -> anyhow::Result<()> {
    let fixture = fixture(true).await?;
    fixture
        .instance(
            PRIMARY,
            Protocol::Postgres,
            crate::server::placement::DeploymentMode::Dedicated,
        )
        .await;
    let refused = |result: Result<_, crate::routes::http::response::ApiError>| {
        let error = result.expect_err("should be refused");
        assert_eq!(error.status(), StatusCode::CONFLICT);
        error.to_string()
    };

    for status in [InstanceStatus::Running, InstanceStatus::Stopped] {
        guards::ensure_enrollable(&fixture.state, PRIMARY, status).await?;
    }
    for status in [
        InstanceStatus::Creating,
        InstanceStatus::Deleting,
        InstanceStatus::Quarantined,
        InstanceStatus::Failed,
    ] {
        refused(guards::ensure_enrollable(&fixture.state, PRIMARY, status).await);
    }

    // A running data operation owns the instance; the permit is released afterwards.
    let job = fixture
        .state
        .import_export_jobs
        .try_admit(PRIMARY)
        .expect("admit");
    assert!(
        refused(guards::ensure_enrollable(&fixture.state, PRIMARY, InstanceStatus::Running).await)
            .contains("running")
    );
    drop(job);
    guards::ensure_enrollable(&fixture.state, PRIMARY, InstanceStatus::Running).await?;

    // An unfinished online backup journal does too.
    fixture
        .state
        .backup_jobs
        .admit(&BackupJobRecord {
            job_id: "job1".into(),
            instance_id: PRIMARY.into(),
            backup_id: "b1".into(),
            strategy: "postgres.pg_basebackup".into(),
            runtime_generation: "g".into(),
            source_identity: "{}".into(),
            staging_path: "/s".into(),
            state: BackupJobState::Admitted,
            error: None,
            created_at: NOW.into(),
            updated_at: NOW.into(),
        })
        .await?;
    assert!(
        refused(guards::ensure_enrollable(&fixture.state, PRIMARY, InstanceStatus::Running).await)
            .contains("backup")
    );
    Ok(())
}
