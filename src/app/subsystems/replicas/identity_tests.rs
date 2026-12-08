//! What an operation may trust about the database it is about to change: the identity it was
//! recorded against (admission, resume, replay and the changing statement itself), the live
//! credentials (checked again right before every release or publication), the proxy role's
//! exact privileges, and the tenant credential that must be handed back.

use std::sync::Arc;

use axum::http::{Method, StatusCode};

use super::{
    boot::recover_groups,
    crash_tests::{assert_attached, operation, staged_attach, staged_detach, staged_rotation},
    fake_engine::{Login, cluster},
    lifecycle_tests::{Rig, member_metadata, rig},
    tests::{LOGIN, PASSWORD, PRIMARY, PROXY, assert_refused, member_path},
};
use crate::{server::proxy_routes::ProxyResolution, storage::repositories::OpKind};

const OLDER_PASSWORD: &str = "a proxy password from an older copy";

#[tokio::test]
async fn a_legacy_member_can_resume_after_recreation_removed_its_container() -> anyhow::Result<()> {
    use super::{member_start, seed::original_of, tests::REPLICA};

    let rig = rig().await?;
    rig.ready_group(false).await?;
    let state = &rig.fixture.state;
    let expected = original_of(state, REPLICA)
        .await
        .expect("enrollment")
        .identity;
    assert!(expected.is_some());
    sqlx::query("UPDATE replica_members SET original_json = json_remove(original_json, '$.identity') WHERE instance_id = ?1")
        .bind(REPLICA)
        .execute(&rig.fixture.pool)
        .await?;

    let engine = rig.engine.clone();
    rig.engine.0.lock().on_call = Some(Arc::new(move |method| {
        if method == "reconcile_container" {
            engine.with_cluster(REPLICA, |cluster| {
                cluster.container = false;
                cluster.built_from = None;
            });
        }
    }));
    rig.engine.fail("reconcile_container", false);
    assert!(member_start::reconcile(state, REPLICA).await.is_err());
    rig.engine.0.lock().on_call = None;

    member_start::reconcile(state, REPLICA)
        .await
        .expect("recreated");
    rig.engine.with_cluster(REPLICA, |cluster| {
        assert!(cluster.container && cluster.mounted);
        assert_eq!(cluster.built_from, expected);
    });
    Ok(())
}

/// Replaces the default cluster's identity as seen from now on.
fn replace_cluster(rig: &Rig) {
    let mut replaced = cluster();
    replaced.database_oid = 99_999;
    rig.engine.0.lock().inspect = Ok(replaced);
}

async fn blocked_and_closed(rig: &Rig, op_id: &str, step: &str, context: &str) {
    let op = operation(rig, op_id).await.expect("operation");
    assert_eq!(format!("{:?}", op.outcome), "Blocked", "{context}");
    assert_eq!(op.step, step, "{context}: the journal did not move");
    assert!(
        matches!(rig.proxy_resolution().await, ProxyResolution::Closed),
        "{context}"
    );
    assert!(!rig.direct_resolves().await, "{context}: stays fenced");
}

fn mutations(rig: &Rig) -> usize {
    [
        "install_login",
        "set_password",
        "remove_login",
        "restore_original",
    ]
    .iter()
    .map(|method| rig.engine.calls(method))
    .sum()
}

#[tokio::test]
async fn a_target_replaced_between_inspection_and_mutation_is_refused_by_the_changing_call()
-> anyhow::Result<()> {
    for method in ["install_login", "set_password", "remove_login"] {
        let rig = rig().await?;
        if method == "install_login" {
            rig.instance(PRIMARY).await?;
            rig.create_proxy().await;
        } else {
            rig.attached().await?;
        }
        // The driver's own identity check passes; the cluster is swapped just before the
        // changing call, as a restored or recreated runtime could be.
        let engine = rig.engine.clone();
        rig.engine.0.lock().on_call = Some(Arc::new(move |called| {
            if called == method {
                let mut replaced = cluster();
                replaced.system_identifier = "7599999999999999999".to_string();
                engine.0.lock().inspect = Ok(replaced);
            }
        }));
        let login_before = rig.engine.login();
        let (status, body) = match method {
            "install_login" => rig.attach(PRIMARY).await,
            "set_password" => super::fencing_tests::request(&rig, "rotate").await,
            _ => super::fencing_tests::request(&rig, "detach").await,
        };
        assert_eq!(status, StatusCode::CONFLICT, "{method}: {body}");
        assert_eq!(body["code"], "identity_mismatch", "{method}");
        // Nothing was changed by the refused call, nothing was rolled back, everything is
        // fenced and the operation waits for an operator.
        match method {
            "install_login" => assert_eq!(rig.engine.login(), Login::Missing),
            _ => assert_eq!(rig.engine.login(), login_before, "{method}"),
        }
        assert_eq!(
            rig.engine.calls("remove_login"),
            usize::from(method == "remove_login")
        );
        let open = rig
            .open_operation()
            .await?
            .expect("the operation is still open");
        assert_ne!(open.1, "published");
        let op = rig
            .fixture
            .state
            .replicas
            .open_operation(PROXY)
            .await?
            .expect("operation");
        assert_eq!(format!("{:?}", op.outcome), "Blocked", "{method}");
        assert!(matches!(
            rig.proxy_resolution().await,
            ProxyResolution::Closed
        ));
        assert!(!rig.direct_resolves().await, "{method}");
    }
    Ok(())
}

#[tokio::test]
async fn a_recorded_identity_that_is_missing_unreadable_or_unsupported_blocks_every_kind()
-> anyhow::Result<()> {
    let corruptions: [(&str, Option<String>); 5] = [
        ("missing", None),
        ("not json", Some("not json".to_string())),
        ("empty object", Some("{}".to_string())),
        (
            "unsupported version",
            Some(
                serde_json::json!({"v": 2, "system_identifier": "7500000000000000001"}).to_string(),
            ),
        ),
        (
            "another cluster",
            Some({
                let mut other = cluster();
                other.system_identifier = "7599999999999999999".to_string();
                other.to_json()
            }),
        ),
    ];
    for (what, recorded) in corruptions {
        for kind in ["attach", "detach", "delete", "rotate"] {
            let rig = rig().await?;
            let (op_id, step) = match kind {
                "attach" => (
                    staged_attach(&rig, "role_installed", false).await?,
                    "role_installed",
                ),
                "detach" => (
                    staged_detach(&rig, OpKind::Detach, "sessions_drained", false).await?,
                    "sessions_drained",
                ),
                "delete" => (
                    staged_detach(&rig, OpKind::Delete, "sessions_drained", false).await?,
                    "sessions_drained",
                ),
                _ => (staged_rotation(&rig, "fenced", PASSWORD).await?, "fenced"),
            };
            sqlx::query("UPDATE replica_proxies SET cluster_json = ?1 WHERE proxy_id = ?2")
                .bind(recorded.as_deref())
                .bind(PROXY)
                .execute(&rig.fixture.pool)
                .await?;
            let before = mutations(&rig);
            let summary = recover_groups(&rig.fixture.state).await;
            let context = format!("{kind}, {what}");
            assert_eq!((summary.resumed, summary.blocked), (0, 1), "{context}");
            blocked_and_closed(&rig, &op_id, step, &context).await;
            assert_eq!(
                mutations(&rig),
                before,
                "{context}: a database the journal cannot identify is never changed"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_restart_against_a_replaced_runtime_generation_blocks_every_operation_kind()
-> anyhow::Result<()> {
    let mut replaced = member_metadata(PRIMARY);
    replaced.created_at = "2027-01-01T00:00:00Z".to_string();
    for kind in ["attach", "detach", "delete", "rotate"] {
        let rig = rig().await?;
        let (op_id, step) = match kind {
            "attach" => (
                staged_attach(&rig, "role_installed", false).await?,
                "role_installed",
            ),
            "detach" => (
                staged_detach(&rig, OpKind::Detach, "reserved", false).await?,
                "reserved",
            ),
            "delete" => (
                staged_detach(&rig, OpKind::Delete, "reserved", false).await?,
                "reserved",
            ),
            _ => (
                staged_rotation(&rig, "reserved", PASSWORD).await?,
                "reserved",
            ),
        };
        rig.fixture.state.manager.upsert(replaced.clone()).await?;
        let before = mutations(&rig);
        let summary = recover_groups(&rig.fixture.state).await;
        assert_eq!((summary.resumed, summary.blocked), (0, 1), "{kind}");
        blocked_and_closed(&rig, &op_id, step, kind).await;
        assert_eq!(mutations(&rig), before, "{kind}");
        assert!(rig.fixture.state.replicas.member(PRIMARY).await?.is_some());
    }
    Ok(())
}

#[tokio::test]
async fn a_database_with_the_same_identity_but_reverted_credentials_is_repaired_or_refused_on_resume()
-> anyhow::Result<()> {
    // Attach journaled at `login_verified`, but the database came back from an older copy of
    // the same cluster: the proxy password it holds is the old one. Boot recovery reapplies
    // the authoritative password before publishing.
    let rig = rig().await?;
    let op_id = staged_attach(&rig, "login_verified", false).await?;
    rig.engine
        .set_login(Login::Managed(OLDER_PASSWORD.to_string()));
    let summary = recover_groups(&rig.fixture.state).await;
    assert_eq!(summary.resumed, 1);
    assert_attached(&rig, &op_id).await?;
    assert_eq!(rig.engine.calls("set_password"), 1);

    // The same, resumed through the HTTP entry point by the panel's identical request.
    let rig = self::rig().await?;
    let op_id = staged_attach(&rig, "login_verified", false).await?;
    rig.engine
        .set_login(Login::Managed(OLDER_PASSWORD.to_string()));
    let (status, body) = rig.attach(PRIMARY).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_attached(&rig, &op_id).await?;

    // The role itself is gone from the restored copy: the attachment is rolled back cleanly.
    let rig = self::rig().await?;
    let op_id = staged_attach(&rig, "login_verified", false).await?;
    rig.engine.set_login(Login::Missing);
    recover_groups(&rig.fixture.state).await;
    assert_eq!(
        format!("{:?}", operation(&rig, &op_id).await?.outcome),
        "RolledBack"
    );
    assert!(rig.direct_resolves().await);
    assert!(rig.fixture.state.replicas.member(PRIMARY).await?.is_none());

    // Detach (and delete) journaled at `credentials_verified`, the restored database has
    // lost the original credential: the release restores it first.
    for kind in [OpKind::Detach, OpKind::Delete] {
        let rig = self::rig().await?;
        let op_id = staged_detach(&rig, kind, "credentials_verified", true).await?;
        rig.engine.0.lock().original_ok = false;
        let summary = recover_groups(&rig.fixture.state).await;
        assert_eq!(summary.resumed, 1, "{kind:?}");
        assert!(rig.engine.0.lock().original_ok, "{kind:?}");
        assert_eq!(
            format!("{:?}", operation(&rig, &op_id).await?.outcome),
            "Done"
        );
        assert!(rig.direct_resolves().await);
    }

    // And if restoring cannot make it work, nothing is released.
    let rig = self::rig().await?;
    let op_id = staged_detach(&rig, OpKind::Detach, "credentials_verified", true).await?;
    {
        let mut engine = rig.engine.0.lock();
        engine.original_ok = false;
        engine.restore_works = false;
    }
    recover_groups(&rig.fixture.state).await;
    assert_eq!(
        format!("{:?}", operation(&rig, &op_id).await?.outcome),
        "Blocked"
    );
    assert!(rig.fixture.state.replicas.member(PRIMARY).await?.is_some());
    assert!(!rig.direct_resolves().await);

    // Rotation journaled past the point where the new password was applied, but the restored
    // database holds the older one: the pending verifier is applied again, then committed.
    for step in ["password_applied", "password_verified"] {
        let rig = self::rig().await?;
        let op_id = staged_rotation(&rig, step, OLDER_PASSWORD).await?;
        let summary = recover_groups(&rig.fixture.state).await;
        assert_eq!(summary.resumed, 1, "{step}");
        assert_eq!(
            format!("{:?}", operation(&rig, &op_id).await?.outcome),
            "Done"
        );
        assert_eq!(
            rig.engine.login(),
            Login::Managed(super::crash_tests::NEW_PASSWORD.to_string()),
            "{step}"
        );
        assert!(matches!(
            rig.proxy_resolution().await,
            ProxyResolution::Found(_)
        ));
    }

    // A ready primary whose password reverted does not open: boot fails closed and says why.
    let rig = self::rig().await?;
    rig.attached().await?;
    rig.fixture.store.withdraw_proxy_route(LOGIN).await;
    rig.engine
        .set_login(Login::Managed(OLDER_PASSWORD.to_string()));
    let summary = recover_groups(&rig.fixture.state).await;
    assert_eq!(summary.failed, 1);
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    assert_eq!(rig.engine.calls("set_password"), 0);
    let member = rig
        .fixture
        .state
        .replicas
        .member(PRIMARY)
        .await?
        .expect("member");
    assert_eq!(format!("{:?}", member.state), "NotRunning");
    Ok(())
}

#[tokio::test]
async fn an_idempotent_replay_checks_the_physical_identity_too() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    replace_cluster(&rig);
    let result = rig.attach(PRIMARY).await;
    assert_refused(result, StatusCode::CONFLICT, "identity_mismatch");
    // A claim of success is withdrawn with the route: the proxy no longer serves the
    // database that is not the one it enrolled.
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    let result = rig
        .fixture
        .call(
            Method::POST,
            &member_path(&format!("/{PRIMARY}/primary")),
            Some(serde_json::json!({})),
        )
        .await;
    assert_refused(result, StatusCode::CONFLICT, "identity_mismatch");
    Ok(())
}

#[tokio::test]
async fn an_adopted_proxy_role_is_repaired_to_the_restricted_identity_and_its_oid_recorded()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.instance(PRIMARY).await?;
    rig.create_proxy().await;
    // A role of the proxy's own marker that holds a grant it must not have.
    rig.engine
        .set_login(Login::Managed(OLDER_PASSWORD.to_string()));
    rig.engine.0.lock().extra_grant = true;
    let (status, body) = rig.attach(PRIMARY).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        !rig.engine.0.lock().extra_grant,
        "the extra grant was revoked"
    );
    assert_eq!(
        rig.fixture
            .state
            .replicas
            .member_engine(PRIMARY)
            .await?
            .as_deref(),
        Some(r#"{"role_oid":24576,"v":1}"#),
        "the managed role's OID is stored with the member"
    );
    assert!(rig.engine.calls("verify_login") >= 2);

    // The role is dropped and recreated behind the daemon's back: a replay does not claim
    // success and the route closes.
    rig.engine.0.lock().role_oid = 1;
    let result = rig.attach(PRIMARY).await;
    assert_refused(result, StatusCode::CONFLICT, "proxy_login_privileges");
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    Ok(())
}

#[tokio::test]
async fn a_grant_that_appears_before_publication_rolls_the_attachment_back() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.instance(PRIMARY).await?;
    rig.create_proxy().await;
    // After the login was verified and before the route opens, something grants the role more.
    let engine = rig.engine.clone();
    let once = Arc::new(std::sync::atomic::AtomicBool::new(false));
    rig.engine.0.lock().on_call = Some(Arc::new(move |called| {
        if called == "probe_login" && !once.swap(true, std::sync::atomic::Ordering::SeqCst) {
            engine.0.lock().extra_grant = true;
        }
    }));
    let result = rig.attach(PRIMARY).await;
    assert_refused(result, StatusCode::CONFLICT, "proxy_login_privileges");
    assert_eq!(rig.engine.login(), Login::Missing, "the role was removed");
    assert!(rig.direct_resolves().await);
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    assert!(rig.fixture.state.replicas.member(PRIMARY).await?.is_none());
    Ok(())
}

#[tokio::test]
async fn enrollment_refuses_a_tenant_credential_that_does_not_log_in_before_any_mutation()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.instance(PRIMARY).await?;
    rig.create_proxy().await;
    rig.engine.0.lock().original_ok = false;
    let result = rig.attach(PRIMARY).await;
    assert_refused(result, StatusCode::CONFLICT, "original_credentials_invalid");
    assert!(rig.direct_resolves().await);
    assert!(rig.fixture.state.replicas.member(PRIMARY).await?.is_none());
    assert!(rig.open_operation().await?.is_none());
    assert_eq!(rig.events().await?, ["create_proxy"]);
    assert_eq!(mutations(&rig), 0);
    assert_eq!(rig.engine.login(), Login::Missing);
    Ok(())
}
