//! The ownership index, containment of disabled members, the route fence, audit bounds and
//! the races between enrollment and data operations.

use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::http::{Method, StatusCode};
use parking_lot::Mutex;
use serde_json::json;

use super::{
    guards,
    recovery::{
        Backoff, DISABLED_MESSAGE, MemberRuntime, admit_with, note_member_stopped,
        queue_if_disabled, run_containment,
    },
    tests::{Fixture, LOGIN, NOW, PRIMARY, PROXY, REPLICA, fixture},
};
use crate::{
    databases::protocol::Protocol,
    server::{metadata::InstanceStatus, ownership::OwnershipIndex, placement::DeploymentMode},
    storage::{
        repositories::{InstanceRepository, MemberRole, MemberState, NewMember, ReplicaRepository},
        secrets::SecretStore,
    },
};

/// A container engine that fails and recovers on command.
#[derive(Default)]
struct Scripted {
    running: Mutex<HashSet<String>>,
    fail_next_stop: Mutex<HashSet<String>>,
    stops: Mutex<Vec<String>>,
}

impl Scripted {
    fn running(ids: &[&str]) -> Arc<Self> {
        let scripted = Self::default();
        scripted
            .running
            .lock()
            .extend(ids.iter().map(ToString::to_string));
        Arc::new(scripted)
    }
}

impl MemberRuntime for Arc<Scripted> {
    async fn stop(&self, instance_id: &str) -> Result<(), String> {
        self.stops.lock().push(instance_id.to_string());
        if self.fail_next_stop.lock().remove(instance_id) {
            return Err("engine unavailable".to_string());
        }
        self.running.lock().remove(instance_id);
        Ok(())
    }

    async fn running(&self, instance_id: &str) -> Result<bool, String> {
        Ok(self.running.lock().contains(instance_id))
    }
}

async fn enrolled(enabled: bool) -> anyhow::Result<Fixture> {
    let fixture = fixture(enabled).await?;
    fixture.proxy().await?;
    for (id, role) in [
        (PRIMARY, MemberRole::Primary),
        (REPLICA, MemberRole::Replica),
    ] {
        fixture.member(id, role, MemberState::Ready).await?;
        // The seeded row is stopped; make the durable record match a running member.
        let running = fixture.state.instances.get(id).await.expect("instance");
        fixture.state.manager.upsert(running).await?;
    }
    Ok(fixture)
}

async fn reopened(fixture: &Fixture) -> anyhow::Result<ReplicaRepository> {
    Ok(ReplicaRepository::load(
        fixture.pool.clone(),
        SecretStore::ephemeral()?,
        Arc::new(OwnershipIndex::default()),
    )
    .await?)
}

async fn durable_status(fixture: &Fixture, id: &str) -> anyhow::Result<InstanceStatus> {
    Ok(InstanceRepository::new(fixture.pool.clone())
        .get(id)
        .await?
        .map(|metadata| metadata.status)
        .expect("instance row"))
}

async fn eventually(mut done: impl AsyncFnMut() -> bool) -> anyhow::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done().await {
        anyhow::ensure!(Instant::now() < deadline, "condition not reached in time");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Ok(())
}

const UNKNOWN: &str = "99999999-9999-4999-8999-999999999999";

fn unknown_instance_requests() -> Vec<(&'static str, Method, String, Option<serde_json::Value>)> {
    let id = UNKNOWN;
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
    ]
}

#[tokio::test]
async fn ordinary_operations_never_touch_replica_storage_when_nothing_is_enrolled()
-> anyhow::Result<()> {
    let fixture = fixture(false).await?;
    fixture.state.gateway_supervisor.mark_ready();
    let mut before = Vec::new();
    for (name, method, uri, body) in unknown_instance_requests() {
        let (status, body) = fixture.call(method, &uri, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{name}: {body}");
        assert_eq!(
            body,
            json!({"error": "not found", "code": "not_found"}),
            "{name}"
        );
        before.push((status, body));
    }

    // Replica storage disappears after the empty index was established. Nothing that is
    // answered in memory may notice.
    fixture.pool.close().await;
    for ((name, method, uri, body), expected) in unknown_instance_requests().into_iter().zip(before)
    {
        assert_eq!(fixture.call(method, &uri, body).await, expected, "{name}");
    }
    for action in ["power", "delete", "backup", "export", "import"] {
        guards::ensure_not_member(&fixture.state, PRIMARY, "panel", action).await?;
    }
    guards::ensure_login_available(&fixture.state, Protocol::Postgres, "app_user").await?;
    guards::ensure_login_available(&fixture.state, Protocol::Postgres, LOGIN).await?;
    note_member_stopped(&fixture.state, PRIMARY, "x").await;
    Ok(())
}

#[tokio::test]
async fn an_existing_non_member_is_unaffected_by_every_guard() -> anyhow::Result<()> {
    let fixture = fixture(false).await?;
    fixture
        .instance(PRIMARY, Protocol::Postgres, DeploymentMode::Dedicated)
        .await;
    let (status, body) = fixture
        .call(
            Method::POST,
            &format!("/api/instances/{PRIMARY}/power"),
            Some(json!({"action": "stop"})),
        )
        .await;
    // The offline engine is the only thing that can fail it, exactly as without replicas.
    assert_ne!(status, StatusCode::CONFLICT, "{body}");
    assert_ne!(body["code"], "detach_required");
    let (status, body) = fixture
        .call(Method::GET, &format!("/api/instances/{PRIMARY}"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(())
}

#[tokio::test]
async fn an_unavailable_index_refuses_instead_of_guessing() -> anyhow::Result<()> {
    let fixture = fixture(true).await?;
    fixture.state.replicas.ownership().mark_unavailable();
    let error = guards::ensure_not_member(&fixture.state, PRIMARY, "panel", "deleting it")
        .await
        .expect_err("fails closed");
    assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        guards::ensure_login_available(&fixture.state, Protocol::Postgres, "a")
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn the_index_is_loaded_from_storage_and_startup_fails_without_it() -> anyhow::Result<()> {
    let fixture = enrolled(true).await?;
    let index = Arc::new(OwnershipIndex::default());
    ReplicaRepository::load(
        fixture.pool.clone(),
        SecretStore::ephemeral()?,
        Arc::clone(&index),
    )
    .await?;
    assert_eq!(index.owner_of(PRIMARY)?.as_deref(), Some(PROXY));
    assert_eq!(index.owner_of(REPLICA)?.as_deref(), Some(PROXY));
    assert_eq!(index.owner_of(UNKNOWN)?, None);
    assert_eq!(index.login_owner(LOGIN)?.as_deref(), Some(PROXY));

    fixture.pool.close().await;
    assert!(
        ReplicaRepository::load(
            fixture.pool.clone(),
            SecretStore::ephemeral()?,
            Arc::default()
        )
        .await
        .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn a_write_that_never_began_leaves_the_index_usable() -> anyhow::Result<()> {
    let fixture = fixture(true).await?;
    fixture
        .instance(PRIMARY, Protocol::Postgres, DeploymentMode::Dedicated)
        .await;
    fixture.proxy().await?;
    // A constraint violation proves nothing was written; the index stays usable.
    let duplicate = NewMember {
        instance_id: "missing",
        proxy_id: PROXY,
        role: MemberRole::Primary,
        state: MemberState::Ready,
        joined_at: NOW,
    };
    assert!(
        fixture
            .state
            .replicas
            .insert_member(&duplicate)
            .await
            .is_err()
    );
    assert!(fixture.state.replicas.ownership().owner_of(PRIMARY).is_ok());
    // A pool that cannot even begin a transaction proves nothing was written.
    fixture.pool.close().await;
    let member = NewMember {
        instance_id: PRIMARY,
        proxy_id: PROXY,
        role: MemberRole::Primary,
        state: MemberState::Ready,
        joined_at: NOW,
    };
    assert!(fixture.state.replicas.insert_member(&member).await.is_err());
    assert!(fixture.state.replicas.ownership().owner_of(PRIMARY).is_ok());
    Ok(())
}

#[tokio::test]
async fn a_disabled_stop_is_verified_and_survives_reopening_storage() -> anyhow::Result<()> {
    let fixture = enrolled(false).await?;
    let engine = Scripted::running(&[PRIMARY, REPLICA]);
    let summary = admit_with(&fixture.state, &engine).await?;
    assert_eq!(
        (summary.members, summary.stopped, summary.stop_failed),
        (2, 2, 0)
    );
    assert!(engine.running.lock().is_empty());
    for id in [PRIMARY, REPLICA] {
        assert_eq!(durable_status(&fixture, id).await?, InstanceStatus::Stopped);
        assert!(fixture.state.instances.routes_fenced(id).await);
    }
    let reopened = reopened(&fixture).await?;
    for member in reopened.members(PROXY).await? {
        assert_eq!(member.state, MemberState::NotRunning);
        assert_eq!(member.message.as_deref(), Some(DISABLED_MESSAGE));
    }
    assert!(
        fixture
            .state
            .replicas
            .ownership()
            .pending_stops()
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn a_failed_stop_is_retried_until_the_member_is_verified_stopped() -> anyhow::Result<()> {
    let fixture = enrolled(false).await?;
    let engine = Scripted::running(&[PRIMARY, REPLICA]);
    engine.fail_next_stop.lock().insert(REPLICA.to_string());
    let summary = admit_with(&fixture.state, &engine).await?;
    assert_eq!((summary.stopped, summary.stop_failed), (1, 1));
    assert_eq!(
        fixture.state.replicas.ownership().pending_stops(),
        vec![REPLICA.to_string()]
    );
    let failed = fixture
        .state
        .replicas
        .member(REPLICA)
        .await?
        .expect("member");
    assert_eq!(failed.state, MemberState::Failed);
    // The container really is still running, and the instance record still says so.
    assert!(engine.running.lock().contains(REPLICA));
    assert_eq!(
        durable_status(&fixture, REPLICA).await?,
        InstanceStatus::Running
    );

    let (shutdown, signal) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(run_containment(
        fixture.state.clone(),
        Arc::clone(&engine),
        Backoff {
            initial: Duration::from_millis(5),
            max: Duration::from_millis(20),
        },
        signal,
    ));
    eventually(async || {
        fixture
            .state
            .replicas
            .ownership()
            .pending_stops()
            .is_empty()
    })
    .await?;
    assert!(!engine.running.lock().contains(REPLICA));
    assert_eq!(
        durable_status(&fixture, REPLICA).await?,
        InstanceStatus::Stopped
    );
    assert_eq!(
        reopened(&fixture)
            .await?
            .member(REPLICA)
            .await?
            .expect("member")
            .state,
        MemberState::NotRunning
    );

    // A member restarted from outside is queued and stopped again; an unrelated
    // instance is never touched.
    fixture
        .instance(
            "33333333-3333-4333-8333-333333333333",
            Protocol::Postgres,
            DeploymentMode::Dedicated,
        )
        .await;
    engine.running.lock().insert(REPLICA.to_string());
    engine
        .running
        .lock()
        .insert("33333333-3333-4333-8333-333333333333".to_string());
    queue_if_disabled(&fixture.state, REPLICA);
    eventually(async || !engine.running.lock().contains(REPLICA)).await?;
    assert!(
        engine
            .running
            .lock()
            .contains("33333333-3333-4333-8333-333333333333")
    );
    assert!(
        !engine
            .stops
            .lock()
            .contains(&"33333333-3333-4333-8333-333333333333".to_string())
    );
    shutdown.send(true)?;
    worker.await?;
    Ok(())
}

#[tokio::test]
async fn events_do_not_queue_containment_while_the_feature_is_on() -> anyhow::Result<()> {
    let fixture = enrolled(true).await?;
    queue_if_disabled(&fixture.state, PRIMARY);
    assert!(
        fixture
            .state
            .replicas
            .ownership()
            .pending_stops()
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn a_quarantine_survives_the_disabled_stop() -> anyhow::Result<()> {
    let fixture = enrolled(false).await?;
    let mut quarantined = fixture
        .state
        .instances
        .get(PRIMARY)
        .await
        .expect("instance");
    quarantined.status = InstanceStatus::Quarantined;
    fixture.state.manager.upsert(quarantined).await?;

    let engine = Scripted::running(&[PRIMARY, REPLICA]);
    let summary = admit_with(&fixture.state, &engine).await?;
    assert_eq!(summary.stopped, 2);
    assert_eq!(
        durable_status(&fixture, PRIMARY).await?,
        InstanceStatus::Quarantined
    );
    assert_eq!(
        durable_status(&fixture, REPLICA).await?,
        InstanceStatus::Stopped
    );
    let reopened = reopened(&fixture).await?;
    assert_eq!(
        reopened.member(PRIMARY).await?.expect("member").state,
        MemberState::NotRunning,
        "the stop is recorded on the member row instead"
    );
    Ok(())
}

#[tokio::test]
async fn a_persistence_failure_is_not_a_successful_stop() -> anyhow::Result<()> {
    let fixture = enrolled(false).await?;
    let engine = Scripted::running(&[PRIMARY, REPLICA]);
    fixture.pool.close().await;
    let summary = admit_with(&fixture.state, &engine).await?;
    assert_eq!((summary.stopped, summary.stop_failed), (0, 2));
    let mut pending = fixture.state.replicas.ownership().pending_stops();
    pending.sort();
    assert_eq!(pending, vec![PRIMARY.to_string(), REPLICA.to_string()]);
    Ok(())
}

#[tokio::test]
async fn an_emergency_disk_stop_is_recorded_on_the_member_only() -> anyhow::Result<()> {
    let fixture = enrolled(true).await?;
    note_member_stopped(
        &fixture.state,
        PRIMARY,
        "Stopped because its disk limit was reached.",
    )
    .await;
    let member = reopened(&fixture)
        .await?
        .member(PRIMARY)
        .await?
        .expect("member");
    assert_eq!(member.state, MemberState::NotRunning);
    assert!(
        member
            .message
            .as_deref()
            .is_some_and(|m| m.contains("disk limit"))
    );
    assert_eq!(
        reopened(&fixture)
            .await?
            .member(REPLICA)
            .await?
            .expect("member")
            .state,
        MemberState::Ready
    );
    Ok(())
}

#[tokio::test]
async fn ownership_alone_keeps_a_member_route_closed_through_every_store_update()
-> anyhow::Result<()> {
    let fixture = fixture(true).await?;
    fixture.proxy().await?;
    let other = "33333333-3333-4333-8333-333333333333";
    fixture
        .instance(other, Protocol::Postgres, DeploymentMode::Dedicated)
        .await;
    fixture
        .member(PRIMARY, MemberRole::Primary, MemberState::Ready)
        .await?;
    let resolves = async |id: &str| {
        let user = format!("user_{id}");
        matches!(
            fixture
                .state
                .instances
                .resolve_postgres(&user, Some("database"))
                .await,
            crate::server::state::DatabaseRouteResolution::Found { .. }
        )
    };
    // Enrollment committed: the writer fences the route it had published.
    assert!(resolves(PRIMARY).await);
    assert!(fixture.state.instances.fence_routes(PRIMARY).await);
    assert!(!resolves(PRIMARY).await);

    let store = &fixture.state.instances;
    store.replace_all(store.list().await).await;
    assert!(!resolves(PRIMARY).await, "replace_all");
    let metadata = store.get(PRIMARY).await.expect("instance");
    store.upsert(metadata.clone()).await;
    assert!(!resolves(PRIMARY).await, "upsert");
    store.upsert_preserving_fence(metadata.clone()).await;
    assert!(!resolves(PRIMARY).await, "upsert_preserving_fence");
    store.open_routes(metadata).await;
    assert!(!resolves(PRIMARY).await, "open_routes");
    assert!(store.routes_fenced(PRIMARY).await);

    // An unrelated database is published as always.
    assert!(resolves(other).await);
    store.replace_all(store.list().await).await;
    assert!(resolves(other).await);
    Ok(())
}

#[tokio::test]
async fn backup_recovery_leaves_a_member_alone() -> anyhow::Result<()> {
    use crate::storage::backup_jobs::{BackupJobRecord, BackupJobState};
    let fixture = enrolled(true).await?;
    let other = "33333333-3333-4333-8333-333333333333";
    fixture
        .instance(other, Protocol::Postgres, DeploymentMode::Dedicated)
        .await;
    for (job_id, instance_id) in [
        ("44444444-4444-4444-8444-444444444441", PRIMARY),
        ("44444444-4444-4444-8444-444444444442", other),
    ] {
        fixture
            .state
            .backup_jobs
            .admit(&BackupJobRecord {
                job_id: job_id.into(),
                instance_id: instance_id.into(),
                backup_id: format!("{job_id}.physical.tar.gz"),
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
    }
    // The staging sweep afterwards needs host paths; only the per-job step matters here.
    let _ = crate::subsystems::backups::recover_interrupted_backups(&fixture.state).await;
    let state_of = async |id: &str| -> anyhow::Result<Option<BackupJobState>> {
        Ok(fixture
            .state
            .backup_jobs
            .needing_recovery(Some(id))
            .await?
            .first()
            .map(|job| job.state))
    };
    assert_eq!(
        state_of(PRIMARY).await?,
        Some(BackupJobState::Admitted),
        "member untouched"
    );
    assert_ne!(
        state_of(other).await?,
        Some(BackupJobState::Admitted),
        "control is recovered"
    );
    Ok(())
}
