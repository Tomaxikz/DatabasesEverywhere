use std::{sync::Arc, time::Duration};

use sqlx::SqlitePool;

use super::{
    replicas::{CommitFault, CommitGate},
    *,
};
use crate::{
    server::ownership::OwnershipIndex,
    storage::{secrets::SecretStore, sqlite, test_support::seed_dedicated_instance},
};

const PROXY: &str = "6f1d4b0a-6a49-4c3e-9d7e-0a1f6a0b1c01";
const SERVER: &str = "0b5c7f1e-3d0a-4e0a-8b8d-5d1d2b9a0c02";
const LOGIN: &str = "px_aaaaaaaaaaaaaaaaaaaa";
const NOW: &str = "2026-11-27T12:00:00Z";
const PASSWORD: &str = "correct horse battery staple";
const CLUSTER: &str = "{\"v\":1,\"system_identifier\":\"1\"}";

struct Rig {
    repository: ReplicaRepository,
    pool: SqlitePool,
    ownership: Arc<OwnershipIndex>,
    _dir: tempfile::TempDir,
}

async fn rig() -> anyhow::Result<Rig> {
    let dir = tempfile::tempdir()?;
    let pool = sqlite::connect(dir.path()).await?;
    let ownership = Arc::new(OwnershipIndex::default());
    let repository = ReplicaRepository::unloaded(
        pool.clone(),
        SecretStore::ephemeral()?,
        Arc::clone(&ownership),
    );
    for id in ["inst_a", "inst_b"] {
        seed_dedicated_instance(&pool, id, NOW).await;
        sqlx::query("UPDATE instance_metadata SET status = 'running' WHERE instance_id = ?1")
            .bind(id)
            .execute(&pool)
            .await?;
    }
    repository
        .create_proxy(
            &NewProxy {
                proxy_id: PROXY,
                server_id: SERVER,
                protocol: "postgres",
                username: LOGIN,
                password: PASSWORD,
                public_host: "db.example.com",
                public_port: 5432,
                created_at: NOW,
            },
            "panel",
        )
        .await?;
    Ok(Rig {
        repository,
        pool,
        ownership,
        _dir: dir,
    })
}

fn operation<'a>(op_id: &'a str, instance: &'a str, kind: OpKind) -> NewOperation<'a> {
    NewOperation {
        op_id,
        proxy_id: PROXY,
        instance_id: Some(instance),
        kind,
        actor: "panel",
        plan_json: "{}",
        pending_secret: None,
        // The topology a handler would have admitted this against.
        expect: Expect {
            epoch: 1,
            primary: (kind != OpKind::AttachPrimary).then_some(instance),
        },
    }
}

fn reservation<'a>(
    op_id: &'a str,
    instance: &'a str,
    updated_at: &'a str,
) -> PrimaryReservation<'a> {
    PrimaryReservation {
        operation: operation(op_id, instance, OpKind::AttachPrimary),
        original_json: "{\"v\":1,\"generation\":\"g1\"}",
        cluster_json: CLUSTER,
        expected_updated_at: updated_at,
    }
}

async fn count(pool: &SqlitePool, table: &str) -> anyhow::Result<i64> {
    let sql: &'static str = match table {
        "members" => "SELECT count(*) FROM replica_members",
        "operations" => "SELECT count(*) FROM replica_operations",
        _ => "SELECT count(*) FROM replica_audit",
    };
    Ok(sqlx::query_scalar(sql).fetch_one(pool).await?)
}

async fn attached(rig: &Rig, op_id: &str, instance: &str) -> anyhow::Result<()> {
    rig.repository
        .reserve_primary(&reservation(op_id, instance, NOW))
        .await?;
    let op = rig.repository.operation(op_id).await?.expect("op");
    rig.repository.publish_primary(&op).await?;
    Ok(())
}

#[tokio::test]
async fn a_reservation_commits_member_journal_audit_fence_and_index_together() -> anyhow::Result<()>
{
    let rig = rig().await?;
    sqlx::query("UPDATE replica_proxies SET fenced = 0")
        .execute(&rig.pool)
        .await?;
    rig.repository
        .reserve_primary(&reservation("op1", "inst_a", NOW))
        .await?;

    assert_eq!(rig.ownership.owner_of("inst_a")?, Some(PROXY.to_string()));
    let member = rig.repository.member("inst_a").await?.expect("member");
    assert_eq!(
        (member.role, member.state),
        (MemberRole::Primary, MemberState::Syncing)
    );
    let op = rig
        .repository
        .open_operation(PROXY)
        .await?
        .expect("operation");
    assert_eq!(
        (op.kind, op.step.as_str(), op.seq),
        (OpKind::AttachPrimary, "reserved", 0)
    );
    assert!(rig.repository.proxy(PROXY).await?.expect("proxy").fenced);
    let events = rig.repository.audit_events(PROXY).await?;
    let names: Vec<_> = events.iter().map(|event| event.0.as_str()).collect();
    assert_eq!(names, ["create_proxy", "attach_primary_started"]);
    Ok(())
}

#[tokio::test]
async fn a_refused_reservation_writes_nothing_and_leaves_the_index_alone() -> anyhow::Result<()> {
    let rig = rig().await?;
    let stale = rig
        .repository
        .reserve_primary(&reservation("op1", "inst_a", "2026-01-01T00:00:00Z"))
        .await;
    assert!(matches!(
        stale,
        Err(RepositoryError::ReplicaInstanceChanged { .. })
    ));
    sqlx::query("UPDATE instance_metadata SET status = 'stopped' WHERE instance_id = 'inst_b'")
        .execute(&rig.pool)
        .await?;
    let stopped = rig
        .repository
        .reserve_primary(&reservation("op2", "inst_b", NOW))
        .await;
    assert!(matches!(
        stopped,
        Err(RepositoryError::ReplicaInstanceChanged { .. })
    ));
    assert_eq!(count(&rig.pool, "members").await?, 0);
    assert_eq!(count(&rig.pool, "operations").await?, 0);
    assert_eq!(
        count(&rig.pool, "audit").await?,
        1,
        "only the proxy's creation"
    );
    assert!(rig.ownership.owner_of("inst_a")?.is_none());

    rig.repository
        .reserve_primary(&reservation("op3", "inst_a", NOW))
        .await?;
    sqlx::query("UPDATE instance_metadata SET status = 'running' WHERE instance_id = 'inst_b'")
        .execute(&rig.pool)
        .await?;
    let busy = rig
        .repository
        .reserve_primary(&reservation("op4", "inst_b", NOW))
        .await;
    assert!(matches!(
        busy,
        Err(RepositoryError::ReplicaOperationInProgress { .. })
    ));
    assert_eq!(count(&rig.pool, "members").await?, 1);
    assert!(rig.ownership.owner_of("inst_b")?.is_none());
    Ok(())
}

#[tokio::test]
async fn an_operation_admitted_against_a_stale_topology_is_refused_inside_the_transaction()
-> anyhow::Result<()> {
    let rig = rig().await?;
    attached(&rig, "op1", "inst_a").await?;
    let expecting = |op_id, kind, epoch, primary| NewOperation {
        expect: Expect { epoch, primary },
        ..operation(op_id, "inst_a", kind)
    };
    // Admitted when the proxy had no member: it has one now.
    let stale = rig
        .repository
        .begin_operation(&expecting("op2", OpKind::Rotate, 1, None))
        .await;
    assert!(matches!(
        stale,
        Err(RepositoryError::ReplicaTopologyChanged { .. })
    ));
    // Admitted against another primary.
    let wrong = rig
        .repository
        .begin_operation(&expecting("op3", OpKind::Delete, 1, Some("inst_b")))
        .await;
    assert!(matches!(
        wrong,
        Err(RepositoryError::ReplicaTopologyChanged { .. })
    ));
    // Admitted against an older epoch.
    let old = rig
        .repository
        .begin_operation(&expecting("op4", OpKind::Delete, 7, Some("inst_a")))
        .await;
    assert!(matches!(
        old,
        Err(RepositoryError::ReplicaTopologyChanged { .. })
    ));
    assert_eq!(count(&rig.pool, "operations").await?, 1);
    assert!(!rig.repository.proxy(PROXY).await?.expect("proxy").fenced);
    // The matching topology is admitted.
    rig.repository
        .begin_operation(&expecting("op5", OpKind::Delete, 1, Some("inst_a")))
        .await?;
    Ok(())
}

#[tokio::test]
async fn an_empty_rotation_is_refused_once_a_primary_has_been_attached() -> anyhow::Result<()> {
    let rig = rig().await?;
    // The caller saw no member at epoch 1; a primary attaches before the rotation commits.
    attached(&rig, "op1", "inst_a").await?;
    let stale = rig
        .repository
        .rotate_empty(PROXY, "a rotated proxy password", "panel", 1)
        .await;
    assert!(matches!(
        stale,
        Err(RepositoryError::ReplicaTopologyChanged { .. })
    ));
    assert!(
        rig.repository
            .proxy_password_matches(PROXY, PASSWORD)
            .await?,
        "the password nothing else knows about was not replaced"
    );
    assert_eq!(rig.repository.proxy(PROXY).await?.expect("proxy").epoch, 1);
    Ok(())
}

#[tokio::test]
async fn steps_compare_and_swap_on_seq_and_terminal_steps_free_the_proxy() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.repository
        .reserve_primary(&reservation("op1", "inst_a", NOW))
        .await?;
    let op = rig.repository.operation("op1").await?.expect("op");
    // The admission identity was stored with the reservation itself.
    assert_eq!(
        rig.repository.proxy_cluster(PROXY).await?.as_deref(),
        Some(CLUSTER)
    );
    let seq = rig
        .repository
        .advance_operation(&op, "identity_verified", Some("{\"v\":1,\"role_oid\":7}"))
        .await?;
    assert_eq!(seq, 1);
    assert_eq!(
        rig.repository.member_engine("inst_a").await?.as_deref(),
        Some("{\"v\":1,\"role_oid\":7}")
    );
    let stale = rig
        .repository
        .advance_operation(&op, "role_installed", None)
        .await;
    assert!(matches!(
        stale,
        Err(RepositoryError::ReplicaOperationStale { .. })
    ));
    let current = rig.repository.operation("op1").await?.expect("op");
    assert_eq!(current.step, "identity_verified");

    let blocked_seq = rig.repository.block_operation(&current, "waiting").await?;
    let member = rig.repository.member("inst_a").await?.expect("member");
    assert_eq!(
        (member.state, member.message.as_deref()),
        (MemberState::Failed, Some("waiting"))
    );
    let blocked = rig.repository.operation("op1").await?.expect("op");
    assert_eq!(
        (blocked.outcome, blocked.seq),
        (OpOutcome::Blocked, blocked_seq)
    );
    assert!(rig.repository.open_operation(PROXY).await?.is_some());
    rig.repository
        .advance_operation(&blocked, "role_installed", None)
        .await?;
    assert_eq!(
        rig.repository.operation("op1").await?.expect("op").outcome,
        OpOutcome::Running
    );

    let op = rig.repository.operation("op1").await?.expect("op");
    rig.repository.publish_primary(&op).await?;
    assert!(rig.repository.open_operation(PROXY).await?.is_none());
    let member = rig.repository.member("inst_a").await?.expect("member");
    assert_eq!((member.state, member.message), (MemberState::Ready, None));
    assert!(!rig.repository.proxy(PROXY).await?.expect("proxy").fenced);
    let done = rig.repository.operation("op1").await?.expect("op");
    assert!(
        rig.repository
            .advance_operation(&done, "x", None)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn rollback_detach_and_delete_release_first_and_finish_at_the_handoff() -> anyhow::Result<()>
{
    let rig = rig().await?;
    let reserved = rig
        .repository
        .reserve_primary(&reservation("op1", "inst_a", NOW))
        .await?;
    assert_eq!(
        (reserved.step.as_str(), reserved.seq, reserved.outcome),
        ("reserved", 0, OpOutcome::Running),
        "the reservation returns the journal entry it wrote"
    );
    rig.repository
        .release_member(&reserved, Some("proxy_login_failed"))
        .await?;
    // Released, not finished: the member is free, the operation still open at the handoff.
    assert!(rig.ownership.owner_of("inst_a")?.is_none());
    assert!(rig.repository.member("inst_a").await?.is_none());
    let released = rig.repository.operation("op1").await?.expect("op");
    assert_eq!(
        (released.step.as_str(), released.outcome),
        (PENDING_HANDOFF_STEP, OpOutcome::Running)
    );
    assert!(rig.repository.open_operation(PROXY).await?.is_some());
    rig.repository
        .complete_handoff(&released, "standalone_published")
        .await?;
    assert_eq!(
        rig.repository.operation("op1").await?.expect("op").outcome,
        OpOutcome::RolledBack
    );
    assert!(rig.repository.open_operation(PROXY).await?.is_none());

    attached(&rig, "op2", "inst_a").await?;
    let detach = rig
        .repository
        .begin_operation(&operation("op3", "inst_a", OpKind::Detach))
        .await?;
    assert!(rig.repository.proxy(PROXY).await?.expect("proxy").fenced);
    rig.repository.release_member(&detach, None).await?;
    assert!(rig.ownership.owner_of("inst_a")?.is_none());
    assert!(rig.repository.members(PROXY).await?.is_empty());
    assert!(
        rig.ownership.login_owner(LOGIN)?.is_some(),
        "the proxy keeps its login"
    );
    let released = rig.repository.operation("op3").await?.expect("op");
    rig.repository
        .complete_handoff(&released, "standalone_withheld_instance_stopped")
        .await?;
    let events = rig.repository.audit_events(PROXY).await?;
    assert!(
        events.contains(&(
            "detach_done".to_string(),
            Some("standalone_withheld_instance_stopped".to_string()),
            "panel".to_string(),
            1
        )),
        "the audit trail says the handoff completed without publishing"
    );

    attached(&rig, "op4", "inst_a").await?;
    let delete = rig
        .repository
        .begin_operation(&operation("op5", "inst_a", OpKind::Delete))
        .await?;
    rig.repository.release_member(&delete, None).await?;
    // The proxy and its login are kept until the handoff is confirmed.
    assert!(rig.repository.proxy(PROXY).await?.is_some());
    assert!(rig.ownership.login_owner(LOGIN)?.is_some());
    let released = rig.repository.operation("op5").await?.expect("op");
    rig.repository
        .complete_handoff(&released, "standalone_published")
        .await?;
    assert!(rig.repository.proxy(PROXY).await?.is_none());
    assert!(rig.ownership.owner_of("inst_a")?.is_none());
    assert!(rig.ownership.login_owner(LOGIN)?.is_none());
    assert!(count(&rig.pool, "audit").await? >= 8);
    assert_eq!(count(&rig.pool, "operations").await?, 5);
    Ok(())
}

#[tokio::test]
async fn the_journal_target_comes_from_the_validated_topology() -> anyhow::Result<()> {
    let rig = rig().await?;
    attached(&rig, "op1", "inst_a").await?;
    // A delete naming a different instance than the topology's primary is refused outright.
    let wrong_target = NewOperation {
        expect: Expect {
            epoch: 1,
            primary: Some("inst_a"),
        },
        ..operation("op2", "inst_b", OpKind::Delete)
    };
    assert!(matches!(
        rig.repository.begin_operation(&wrong_target).await,
        Err(RepositoryError::ReplicaTopologyChanged { .. })
    ));
    assert_eq!(count(&rig.pool, "operations").await?, 1);
    assert!(!rig.repository.proxy(PROXY).await?.expect("proxy").fenced);
    // Without a named instance, the target is the sole primary.
    let derived = NewOperation {
        instance_id: None,
        ..operation("op3", "inst_a", OpKind::Delete)
    };
    let op = rig.repository.begin_operation(&derived).await?;
    assert_eq!(op.instance_id.as_deref(), Some("inst_a"));
    let stored = rig.repository.operation("op3").await?.expect("op");
    assert_eq!(stored.instance_id.as_deref(), Some("inst_a"));
    // An attachment is reserved only on an empty proxy, and a kind this version cannot run
    // is not journaled at all.
    let seed = NewOperation {
        expect: Expect {
            epoch: 1,
            primary: Some("inst_a"),
        },
        ..operation("op4", "inst_a", OpKind::Seed)
    };
    assert!(rig.repository.begin_operation(&seed).await.is_err());
    Ok(())
}

#[tokio::test]
async fn a_release_must_delete_exactly_its_member_and_changes_nothing_otherwise()
-> anyhow::Result<()> {
    let rig = rig().await?;
    attached(&rig, "op1", "inst_a").await?;
    let delete = rig
        .repository
        .begin_operation(&operation("op2", "inst_a", OpKind::Delete))
        .await?;
    // The member row vanished behind the operation's back: a release would delete zero rows.
    sqlx::query("DELETE FROM replica_members WHERE instance_id = 'inst_a'")
        .execute(&rig.pool)
        .await?;
    assert!(matches!(
        rig.repository.release_member(&delete, None).await,
        Err(RepositoryError::ReplicaTopologyChanged { .. })
    ));
    assert_eq!(
        rig.repository.operation("op2").await?.expect("op").step,
        "reserved",
        "the operation did not move"
    );
    assert!(rig.repository.proxy(PROXY).await?.is_some());
    assert_eq!(rig.ownership.login_owner(LOGIN)?, Some(PROXY.to_string()));
    assert_eq!(
        rig.ownership.owner_of("inst_a")?,
        Some(PROXY.to_string()),
        "the index change is derived from a deleted row, and none was deleted"
    );
    Ok(())
}

#[tokio::test]
async fn a_rotation_keeps_its_secret_encrypted_until_it_commits_and_then_erases_it()
-> anyhow::Result<()> {
    let rig = rig().await?;
    attached(&rig, "op1", "inst_a").await?;
    let mut rotation = operation("op2", "inst_a", OpKind::Rotate);
    rotation.pending_secret = Some("the new proxy password");
    rig.repository.begin_operation(&rotation).await?;

    let stored: Option<String> =
        sqlx::query_scalar("SELECT pending_secret_enc FROM replica_operations WHERE op_id = 'op2'")
            .fetch_one(&rig.pool)
            .await?;
    let stored = stored.expect("pending ciphertext");
    assert!(crate::storage::secrets::is_encrypted(&stored));
    assert!(!stored.contains("new proxy"));
    let op = rig.repository.operation("op2").await?.expect("op");
    use secrecy::ExposeSecret;
    assert_eq!(
        rig.repository
            .pending_secret(&op)
            .await?
            .expect("secret")
            .expose_secret(),
        "the new proxy password"
    );
    assert!(
        rig.repository
            .proxy_password_matches(PROXY, PASSWORD)
            .await?
    );

    // A ciphertext moved to another operation does not authenticate.
    let mut other = op.clone();
    other.op_id = "other".to_string();
    sqlx::query("UPDATE replica_operations SET op_id = 'other' WHERE op_id = 'op2'")
        .execute(&rig.pool)
        .await?;
    assert!(rig.repository.pending_secret(&other).await.is_err());
    // Plaintext in the column is never accepted as the password.
    sqlx::query("UPDATE replica_operations SET pending_secret_enc = 'plaintext password' WHERE op_id = 'other'")
        .execute(&rig.pool)
        .await?;
    assert!(
        rig.repository.pending_secret(&other).await.is_err(),
        "an unprefixed value is unreadable, not a password"
    );
    sqlx::query("UPDATE replica_operations SET op_id = 'op2', pending_secret_enc = ?1 WHERE op_id = 'other'")
        .bind(&stored)
        .execute(&rig.pool)
        .await?;

    // A blocked rotation marked the member failed; the commit returns it to ready.
    let blocked = rig.repository.block_operation(&op, "stuck").await?;
    assert_eq!(
        rig.repository
            .member("inst_a")
            .await?
            .expect("member")
            .state,
        MemberState::Failed
    );
    let mut op = rig.repository.operation("op2").await?.expect("op");
    assert_eq!(op.seq, blocked);
    let epoch = rig.repository.commit_rotation(&op).await?;
    assert_eq!(epoch, 2);
    let member = rig.repository.member("inst_a").await?.expect("member");
    assert_eq!((member.state, member.message), (MemberState::Ready, None));
    assert!(
        rig.repository
            .proxy_password_matches(PROXY, "the new proxy password")
            .await?
    );
    assert!(
        !rig.repository
            .proxy_password_matches(PROXY, PASSWORD)
            .await?
    );
    let left: Option<String> =
        sqlx::query_scalar("SELECT pending_secret_enc FROM replica_operations WHERE op_id = 'op2'")
            .fetch_one(&rig.pool)
            .await?;
    assert!(left.is_none());
    op.seq = 0;
    assert!(!rig.repository.proxy(PROXY).await?.expect("proxy").fenced);
    Ok(())
}

#[tokio::test]
async fn empty_proxies_rotate_and_delete_only_without_open_operations() -> anyhow::Result<()> {
    let rig = rig().await?;
    assert_eq!(
        rig.repository
            .rotate_empty(PROXY, "a rotated proxy password", "panel", 1)
            .await?,
        2
    );
    // The proxy is at epoch 2 after the rotation.
    let mut after_rotation = reservation("op1", "inst_a", NOW);
    after_rotation.operation.expect.epoch = 2;
    rig.repository.reserve_primary(&after_rotation).await?;
    assert!(matches!(
        rig.repository
            .rotate_empty(PROXY, "another proxy password", "panel", 2)
            .await,
        Err(RepositoryError::ReplicaOperationInProgress { .. })
    ));
    assert!(matches!(
        rig.repository.delete_empty_proxy(PROXY, "panel").await,
        Err(RepositoryError::ReplicaOperationInProgress { .. })
    ));
    let op = rig.repository.operation("op1").await?.expect("op");
    rig.repository.release_member(&op, Some("x")).await?;
    assert!(matches!(
        rig.repository.delete_empty_proxy(PROXY, "panel").await,
        Err(RepositoryError::ReplicaOperationInProgress { .. })
    ));
    let released = rig.repository.operation("op1").await?.expect("op");
    rig.repository.complete_handoff(&released, "x").await?;
    rig.repository.delete_empty_proxy(PROXY, "panel").await?;
    assert!(rig.ownership.login_owner(LOGIN)?.is_none());
    Ok(())
}

#[tokio::test]
async fn a_request_dropped_right_after_commit_still_updates_the_index() -> anyhow::Result<()> {
    let rig = rig().await?;
    let gate = CommitGate {
        reached: Arc::default(),
        release: Arc::default(),
    };
    let (reached, release) = (Arc::clone(&gate.reached), Arc::clone(&gate.release));
    *rig.repository.commit_gate.lock() = Some(gate);
    let repository = rig.repository.clone();
    let request = tokio::spawn(async move {
        repository
            .reserve_primary(&reservation("op1", "inst_a", NOW))
            .await
    });
    // SQLite has committed; the index has not been told yet.
    reached.notified().await;
    assert!(rig.repository.member("inst_a").await?.is_some());
    assert!(rig.ownership.owner_of("inst_a")?.is_none());
    // The client gives up exactly here.
    request.abort();
    assert!(request.await.is_err(), "the request future was dropped");
    release.notify_one();
    let mut indexed = false;
    for _ in 0..200 {
        if rig.ownership.owner_of("inst_a")?.is_some() {
            indexed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(indexed, "the detached commit task applied the index update");
    // The writer lock was held until then and is free again: the next writer runs, and
    // sees the operation the detached commit made durable.
    let again = rig
        .repository
        .begin_operation(&operation("op2", "inst_a", OpKind::Detach))
        .await;
    assert!(matches!(
        again,
        Err(RepositoryError::ReplicaOperationInProgress { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn a_failed_commit_keeps_the_touched_identities_owned_and_then_reloads_storage()
-> anyhow::Result<()> {
    let rig = rig().await?;
    let duplicate = rig
        .repository
        .create_proxy(
            &NewProxy {
                proxy_id: "7a2e5c1b-1b2c-4d3e-8f4a-5b6c7d8e9f03",
                server_id: SERVER,
                protocol: "postgres",
                username: LOGIN,
                password: PASSWORD,
                public_host: "db.example.com",
                public_port: 5432,
                created_at: NOW,
            },
            "panel",
        )
        .await;
    assert!(duplicate.is_err());
    assert!(rig.ownership.owner_of("inst_a").is_ok());
    assert_eq!(count(&rig.pool, "audit").await?, 1);

    // A commit that fails (a deferred foreign key) leaves the outcome unknown.
    let mut transaction = rig.pool.begin().await?;
    sqlx::query("PRAGMA defer_foreign_keys = ON")
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        "INSERT INTO replica_members (instance_id, proxy_id, role, state, original_json, engine_json, joined_at) \
         VALUES ('ghost', ?1, 'primary', 'syncing', '{}', '{}', ?2)",
    )
    .bind(PROXY)
    .bind(NOW)
    .execute(&mut *transaction)
    .await?;
    let writer = rig.repository.writer.clone().lock_owned().await;
    let failed = rig
        .repository
        .commit_apply(
            writer,
            transaction,
            replicas::Touched::member("ghost"),
            |ownership| ownership.insert_member("ghost", PROXY),
        )
        .await;
    assert!(failed.is_err());
    // Storage was reloaded: the ghost never existed, and the index agrees.
    assert!(rig.ownership.owner_of("ghost")?.is_none());
    assert!(!rig.ownership.is_owned("ghost"));

    // While a reload cannot happen, the identities stay owned and reserved.
    rig.ownership
        .mark_uncertain(&["inst_a".to_string()], &[LOGIN.to_string()]);
    assert!(rig.ownership.owner_of("inst_a").is_err());
    assert!(
        rig.ownership.is_owned("inst_a"),
        "a stale map is not trusted"
    );
    assert!(rig.ownership.is_proxy_login(LOGIN));
    assert!(!rig.ownership.is_owned("inst_b"));
    rig.repository.reload().await?;
    assert!(!rig.ownership.is_owned("inst_a"));
    assert!(rig.ownership.owner_of("inst_a").is_ok());
    Ok(())
}

#[tokio::test]
async fn the_empty_index_reports_empty_and_answers_negatively() -> anyhow::Result<()> {
    let index = OwnershipIndex::default();
    assert!(index.is_empty());
    index.insert_login("x", "p");
    assert!(!index.is_empty());
    index.remove_login("x");
    assert!(index.is_empty());
    assert!(!index.is_owned("anything"));
    assert!(!index.is_proxy_login("anything"));
    Ok(())
}

#[tokio::test]
async fn a_commit_that_landed_but_reported_an_error_with_a_failed_reload_stays_owned()
-> anyhow::Result<()> {
    let rig = rig().await?;
    *rig.repository.commit_fault.lock() = Some(CommitFault { reload_fails: true });
    let uncertain = rig
        .repository
        .reserve_primary(&reservation("op1", "inst_a", NOW))
        .await;
    let error = uncertain.expect_err("the commit reported an error");
    assert!(!error.is_definite(), "it may have landed: {error}");
    // It did land, the reload failed, and the index must neither trust its map nor let go.
    assert!(rig.repository.member("inst_a").await?.is_some());
    assert!(rig.ownership.owner_of("inst_a").is_err());
    assert!(
        rig.ownership.is_owned("inst_a"),
        "uncertain counts as owned"
    );
    assert!(!rig.ownership.is_empty());
    // A definite failure, by contrast, is known not to have happened.
    let rig = self::rig().await?;
    let stale = rig
        .repository
        .reserve_primary(&reservation("op1", "inst_a", "2026-01-01T00:00:00Z"))
        .await
        .expect_err("stale instance");
    assert!(stale.is_definite());
    // Once storage can be read again, the index equals it.
    let rig = self::rig().await?;
    *rig.repository.commit_fault.lock() = Some(CommitFault::default());
    let _ = rig
        .repository
        .reserve_primary(&reservation("op1", "inst_a", NOW))
        .await;
    assert_eq!(
        rig.ownership.owner_of("inst_a")?,
        Some(PROXY.to_string()),
        "a reload that works resolves the uncertainty from storage"
    );
    Ok(())
}

#[tokio::test]
async fn a_member_state_is_written_only_for_the_membership_it_was_observed_on() -> anyhow::Result<()>
{
    let rig = rig().await?;
    attached(&rig, "op1", "inst_a").await?;
    assert!(
        rig.repository
            .set_member_state("inst_a", PROXY, MemberState::NotRunning, Some("stopped"))
            .await?
    );
    assert!(
        !rig.repository
            .set_member_state("inst_a", "another-proxy", MemberState::Failed, Some("old"))
            .await?,
        "a write naming another proxy changes nothing"
    );
    assert!(
        !rig.repository
            .set_member_state("inst_b", PROXY, MemberState::Failed, Some("old"))
            .await?
    );
    let member = rig.repository.member("inst_a").await?.expect("member");
    assert_eq!(
        (member.state, member.message.as_deref()),
        (MemberState::NotRunning, Some("stopped"))
    );
    // A fresh observation supersedes a retry that is still waiting; membership changes drop it.
    rig.ownership
        .queue_state("inst_a", PROXY, MemberState::Failed, "older");
    rig.repository
        .set_member_state("inst_a", PROXY, MemberState::Ready, None)
        .await?;
    assert!(rig.ownership.pending_state("inst_a").is_none());
    rig.ownership
        .queue_state("inst_a", PROXY, MemberState::Failed, "older");
    rig.ownership.remove_member("inst_a");
    assert!(rig.ownership.pending_state("inst_a").is_none());
    Ok(())
}

#[tokio::test]
async fn the_ownership_load_is_one_snapshot_and_all_or_nothing() -> anyhow::Result<()> {
    let rig = rig().await?;
    attached(&rig, "op1", "inst_a").await?;
    rig.repository.reload().await?;
    assert_eq!(rig.ownership.owner_of("inst_a")?, Some(PROXY.to_string()));
    assert_eq!(rig.ownership.login_owner(LOGIN)?, Some(PROXY.to_string()));
    // A reload that cannot read one of the two tables changes nothing: no half-replaced index.
    sqlx::query("ALTER TABLE replica_proxies RENAME TO replica_proxies_away")
        .execute(&rig.pool)
        .await?;
    assert!(rig.repository.reload().await.is_err());
    assert_eq!(rig.ownership.owner_of("inst_a")?, Some(PROXY.to_string()));
    assert_eq!(rig.ownership.login_owner(LOGIN)?, Some(PROXY.to_string()));
    Ok(())
}

#[tokio::test]
async fn a_reload_keeps_the_observations_of_unchanged_memberships_only() -> anyhow::Result<()> {
    let rig = rig().await?;
    attached(&rig, "op1", "inst_a").await?;
    rig.ownership
        .queue_state("inst_a", PROXY, MemberState::NotRunning, "emergency stop");
    // An unrelated reload (here: of an unchanged index) does not lose it.
    rig.repository.reload().await?;
    assert_eq!(
        rig.ownership
            .pending_state("inst_a")
            .map(|pending| pending.message),
        Some("emergency stop".to_string())
    );
    // One naming another proxy, or a member that no longer exists, is dropped.
    rig.ownership
        .queue_state("inst_a", "another-proxy", MemberState::Failed, "stale");
    rig.repository.reload().await?;
    assert!(rig.ownership.pending_state("inst_a").is_none());
    rig.ownership
        .queue_state("inst_a", PROXY, MemberState::Failed, "gone");
    sqlx::query("DELETE FROM replica_members")
        .execute(&rig.pool)
        .await?;
    rig.repository.reload().await?;
    assert!(rig.ownership.pending_state("inst_a").is_none());
    Ok(())
}

#[tokio::test]
async fn a_handoff_cannot_complete_before_its_member_was_released() -> anyhow::Result<()> {
    let rig = rig().await?;
    attached(&rig, "op1", "inst_a").await?;
    for kind in [OpKind::Detach, OpKind::Delete] {
        let op = rig
            .repository
            .begin_operation(&operation("op2", "inst_a", kind))
            .await?;
        // Straight from `reserved`: refused, and nothing changed.
        assert!(rig.repository.complete_handoff(&op, "x").await.is_err());
        let after = rig.repository.operation("op2").await?.expect("op");
        assert_eq!(
            (after.step.as_str(), after.outcome),
            ("reserved", OpOutcome::Running)
        );
        assert!(rig.repository.member("inst_a").await?.is_some());
        assert!(rig.repository.proxy(PROXY).await?.is_some());
        // Not even from a later step that is not the release.
        let seq = rig
            .repository
            .advance_operation(&op, "sessions_drained", None)
            .await?;
        let mut moved = rig.repository.operation("op2").await?.expect("op");
        assert_eq!(moved.seq, seq);
        assert!(rig.repository.complete_handoff(&moved, "x").await.is_err());
        // Release it, and finish: that works exactly once.
        rig.repository.release_member(&moved, None).await?;
        moved = rig.repository.operation("op2").await?.expect("op");
        rig.repository
            .complete_handoff(&moved, "standalone_published")
            .await?;
        assert!(rig.repository.complete_handoff(&moved, "x").await.is_err());
        if kind == OpKind::Detach {
            attached(&rig, "op3", "inst_a").await?;
            sqlx::query("DELETE FROM replica_operations WHERE op_id = 'op2'")
                .execute(&rig.pool)
                .await?;
        }
    }
    // A rotation has no handoff at all.
    let rig = self::rig().await?;
    attached(&rig, "op1", "inst_a").await?;
    let rotation = rig
        .repository
        .begin_operation(&operation("op2", "inst_a", OpKind::Rotate))
        .await?;
    assert!(
        rig.repository
            .complete_handoff(&rotation, "x")
            .await
            .is_err()
    );
    Ok(())
}
