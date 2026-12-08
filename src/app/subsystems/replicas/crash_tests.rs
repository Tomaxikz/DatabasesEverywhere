//! Crash safety: every journaled operation is staged at each step boundary, as a daemon
//! that died there would have left it (including "the database changed, the journal did
//! not"), and boot recovery must finish it or roll it back to a consistent group.

use axum::http::Method;
use serde_json::json;

use super::{
    boot::recover_groups,
    fake_engine::{Login, cluster},
    lifecycle_tests::{Rig, member_metadata, rig},
    operations::Plan,
    routes,
    tests::{LOGIN, PASSWORD, PRIMARY, PROXY},
};
use crate::{
    server::proxy_routes::ProxyResolution,
    storage::repositories::{
        Expect, MemberRole, MemberState, NewOperation, OpKind, OperationRecord, PrimaryReservation,
    },
};

pub(super) const NEW_PASSWORD: &str = "the rotated proxy password";

pub(super) fn original_json(generation: &str) -> String {
    json!({"v": 1, "generation": generation, "database": super::lifecycle_tests::DATABASE,
           "username": super::lifecycle_tests::OWNER})
    .to_string()
}

pub(super) async fn operation(rig: &Rig, op_id: &str) -> anyhow::Result<OperationRecord> {
    rig.fixture
        .state
        .replicas
        .operation(op_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("operation {op_id} is missing"))
}

/// A daemon restart: no proxy route survives in memory, members are fenced again.
async fn restart(rig: &Rig) {
    rig.fixture.store.withdraw_proxy_route(LOGIN).await;
    rig.fixture.store.pin_routes_fenced(PRIMARY).await;
}

/// A daemon that died between the reservation commit and the fence: the member is owned and
/// journaled but its direct route is still installed.
pub(super) async fn restart_without_fence(rig: &Rig) {
    rig.fixture.store.withdraw_proxy_route(LOGIN).await;
}

/// An attachment that reached `step` (and whose effects the database already shows).
pub(super) async fn staged_attach(
    rig: &Rig,
    step: &str,
    database_ahead: bool,
) -> anyhow::Result<String> {
    rig.instance(PRIMARY).await?;
    rig.create_proxy().await;
    let metadata = rig
        .fixture
        .state
        .instances
        .get(PRIMARY)
        .await
        .expect("instance");
    let op_id = "aaaaaaaa-0000-4000-8000-000000000001".to_string();
    let plan = Plan::new(LOGIN, PRIMARY).to_json();
    let replicas = &rig.fixture.state.replicas;
    replicas
        .reserve_primary(&PrimaryReservation {
            operation: NewOperation {
                op_id: &op_id,
                proxy_id: PROXY,
                instance_id: Some(PRIMARY),
                kind: OpKind::AttachPrimary,
                actor: "panel",
                plan_json: &plan,
                pending_secret: None,
                expect: Expect {
                    epoch: 1,
                    primary: None,
                },
            },
            original_json: &original_json(&metadata.created_at),
            cluster_json: &cluster().to_json(),
            expected_updated_at: &metadata.updated_at,
        })
        .await?;
    let steps = ["identity_verified", "role_installed", "login_verified"];
    for name in steps {
        if step == "reserved" {
            break;
        }
        let engine_json =
            (name == "role_installed").then(|| super::operations::engine_record(24_576));
        let op = operation(rig, &op_id).await?;
        replicas
            .advance_operation(&op, name, engine_json.as_deref())
            .await?;
        if name == step {
            break;
        }
    }
    let installed = matches!(step, "role_installed" | "login_verified");
    if installed || database_ahead {
        rig.engine.set_login(Login::Managed(PASSWORD.to_string()));
    }
    restart_without_fence(rig).await;
    Ok(op_id)
}

pub(super) async fn assert_attached(rig: &Rig, op_id: &str) -> anyhow::Result<()> {
    let op = operation(rig, op_id).await?;
    assert_eq!(
        (op.step.as_str(), format!("{:?}", op.outcome).as_str()),
        ("published", "Done")
    );
    let member = rig
        .fixture
        .state
        .replicas
        .member(PRIMARY)
        .await?
        .expect("member");
    assert_eq!(
        (member.role, member.state),
        (MemberRole::Primary, MemberState::Ready)
    );
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(_)
    ));
    assert!(!rig.direct_resolves().await);
    assert_eq!(rig.engine.login(), Login::Managed(PASSWORD.to_string()));
    assert!(rig.open_operation().await?.is_none());
    Ok(())
}

#[tokio::test]
async fn an_attach_interrupted_at_any_step_resumes_to_a_served_primary() -> anyhow::Result<()> {
    for step in [
        "reserved",
        "identity_verified",
        "role_installed",
        "login_verified",
    ] {
        for database_ahead in [false, true] {
            let rig = rig().await?;
            let op_id = staged_attach(&rig, step, database_ahead).await?;
            // Before recovery the proxy is closed and the direct route is still installed:
            // recovery itself must fence it before doing anything else.
            assert!(matches!(
                rig.proxy_resolution().await,
                ProxyResolution::Closed
            ));
            assert!(rig.direct_resolves().await);
            let summary = recover_groups(&rig.fixture.state).await;
            assert_eq!(summary.resumed, 1, "{step} ahead={database_ahead}");
            assert_attached(&rig, &op_id).await?;
            // Recovery is repeatable: a second pass changes nothing.
            let again = recover_groups(&rig.fixture.state).await;
            assert_eq!((again.resumed, again.failed), (0, 0));
            assert_attached(&rig, &op_id).await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn an_attach_that_cannot_finish_at_boot_is_rolled_back_cleanly() -> anyhow::Result<()> {
    let rig = rig().await?;
    let op_id = staged_attach(&rig, "role_installed", false).await?;
    rig.engine.fail("probe_login", false);
    let summary = recover_groups(&rig.fixture.state).await;
    assert_eq!(summary.blocked, 1);
    let op = operation(&rig, &op_id).await?;
    assert_eq!(format!("{:?}", op.outcome), "RolledBack");
    assert_eq!(
        rig.engine.login(),
        Login::Missing,
        "the login the attach created is gone"
    );
    assert!(rig.fixture.state.replicas.member(PRIMARY).await?.is_none());
    assert!(
        rig.fixture
            .state
            .replicas
            .ownership()
            .owner_of(PRIMARY)?
            .is_none()
    );
    assert!(
        rig.direct_resolves().await,
        "the member is standalone again"
    );
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    let events = rig.events().await?;
    assert_eq!(
        events.last().map(String::as_str),
        Some("attach_primary_rolled_back")
    );
    Ok(())
}

#[tokio::test]
async fn an_attach_whose_database_is_down_stays_blocked_and_fenced_until_it_can_finish()
-> anyhow::Result<()> {
    let rig = rig().await?;
    let op_id = staged_attach(&rig, "identity_verified", false).await?;
    rig.engine.set_running(false);
    rig.engine.fail("start", false);
    let summary = recover_groups(&rig.fixture.state).await;
    assert_eq!((summary.resumed, summary.blocked), (0, 1));
    let op = operation(&rig, &op_id).await?;
    assert_eq!(format!("{:?}", op.outcome), "Blocked");
    assert!(!rig.direct_resolves().await, "still fenced");
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    let member = rig
        .fixture
        .state
        .replicas
        .member(PRIMARY)
        .await?
        .expect("member");
    assert_eq!(member.state, MemberState::Failed);
    assert!(member.message.is_some());

    // The panel's identical request resumes it once the database is back.
    // The member's container is started and reconciled again.
    rig.engine.set_running(true);
    rig.instance(PRIMARY).await?;
    let (status, body) = rig.attach(PRIMARY).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    assert_attached(&rig, &op_id).await?;
    Ok(())
}

#[tokio::test]
async fn nothing_recovers_while_the_feature_is_off() -> anyhow::Result<()> {
    let rig = rig().await?;
    let op_id = staged_attach(&rig, "role_installed", false).await?;
    // A node with the feature off keeps the journal and every fence.
    let config = super::tests::config(false);
    let disabled = crate::subsystems::test_support::state_with_engine(
        config.clone(),
        std::path::PathBuf::from("config.yml"),
        crate::auth::api_token::ApiToken::from_config(&config),
        rig.fixture.store.clone(),
        rig.fixture.state.manager.clone(),
        rig.fixture.pool.clone(),
        Some(rig.engine.handle()),
    );
    let summary = recover_groups(&disabled).await;
    assert_eq!(summary, super::boot::GroupRecovery::default());
    assert_eq!(
        format!("{:?}", operation(&rig, &op_id).await?.outcome),
        "Running"
    );
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    Ok(())
}

pub(super) async fn staged_detach(
    rig: &Rig,
    kind: OpKind,
    step: &str,
    login_gone: bool,
) -> anyhow::Result<String> {
    rig.attached().await?;
    let op_id = "bbbbbbbb-0000-4000-8000-000000000002".to_string();
    let plan = Plan::new(LOGIN, PRIMARY).to_json();
    let replicas = &rig.fixture.state.replicas;
    replicas
        .begin_operation(&NewOperation {
            op_id: &op_id,
            proxy_id: PROXY,
            instance_id: Some(PRIMARY),
            kind,
            actor: "panel",
            plan_json: &plan,
            pending_secret: None,
            expect: Expect {
                epoch: 1,
                primary: Some(PRIMARY),
            },
        })
        .await?;
    for name in ["sessions_drained", "login_removed", "credentials_verified"] {
        if step == "reserved" {
            break;
        }
        let op = operation(rig, &op_id).await?;
        replicas.advance_operation(&op, name, None).await?;
        if name == step {
            break;
        }
    }
    if login_gone || matches!(step, "login_removed" | "credentials_verified") {
        rig.engine.set_login(Login::Missing);
    }
    restart(rig).await;
    Ok(op_id)
}

#[tokio::test]
async fn a_detach_interrupted_at_any_step_finishes_to_a_standalone_member() -> anyhow::Result<()> {
    for step in [
        "reserved",
        "sessions_drained",
        "login_removed",
        "credentials_verified",
    ] {
        for login_gone in [false, true] {
            let rig = rig().await?;
            let op_id = staged_detach(&rig, OpKind::Detach, step, login_gone).await?;
            let summary = recover_groups(&rig.fixture.state).await;
            assert_eq!(summary.resumed, 1, "{step} gone={login_gone}");
            let op = operation(&rig, &op_id).await?;
            assert_eq!(
                (op.step.as_str(), format!("{:?}", op.outcome).as_str()),
                ("handed_off", "Done"),
                "{step}"
            );
            assert_eq!(rig.engine.login(), Login::Missing);
            assert!(rig.fixture.state.replicas.member(PRIMARY).await?.is_none());
            assert!(rig.direct_resolves().await);
            assert!(matches!(
                rig.proxy_resolution().await,
                ProxyResolution::Closed
            ));
            assert!(rig.fixture.state.replicas.proxy(PROXY).await?.is_some());
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_delete_interrupted_at_any_step_finishes_to_a_removed_proxy() -> anyhow::Result<()> {
    for step in [
        "reserved",
        "sessions_drained",
        "login_removed",
        "credentials_verified",
    ] {
        let rig = rig().await?;
        let op_id = staged_detach(&rig, OpKind::Delete, step, false).await?;
        let summary = recover_groups(&rig.fixture.state).await;
        assert_eq!(summary.resumed, 1, "{step}");
        assert_eq!(
            format!("{:?}", operation(&rig, &op_id).await?.outcome),
            "Done"
        );
        assert!(
            rig.fixture.state.replicas.proxy(PROXY).await?.is_none(),
            "{step}"
        );
        assert!(
            rig.fixture
                .state
                .replicas
                .ownership()
                .login_owner(LOGIN)?
                .is_none()
        );
        assert!(rig.direct_resolves().await);
        assert_eq!(rig.engine.login(), Login::Missing);
    }
    Ok(())
}

pub(super) async fn staged_rotation(
    rig: &Rig,
    step: &str,
    database: &str,
) -> anyhow::Result<String> {
    rig.attached().await?;
    let op_id = "cccccccc-0000-4000-8000-000000000003".to_string();
    let plan = Plan::new(LOGIN, PRIMARY).to_json();
    let replicas = &rig.fixture.state.replicas;
    replicas
        .begin_operation(&NewOperation {
            op_id: &op_id,
            proxy_id: PROXY,
            instance_id: Some(PRIMARY),
            kind: OpKind::Rotate,
            actor: "panel",
            plan_json: &plan,
            pending_secret: Some(NEW_PASSWORD),
            expect: Expect {
                epoch: 1,
                primary: Some(PRIMARY),
            },
        })
        .await?;
    for name in ["fenced", "password_applied", "password_verified"] {
        if step == "reserved" {
            break;
        }
        let op = operation(rig, &op_id).await?;
        replicas.advance_operation(&op, name, None).await?;
        if name == step {
            break;
        }
    }
    rig.engine.set_login(Login::Managed(database.to_string()));
    restart(rig).await;
    Ok(op_id)
}

#[tokio::test]
async fn a_rotation_interrupted_at_any_step_commits_the_new_password() -> anyhow::Result<()> {
    for (step, database) in [
        ("reserved", PASSWORD),
        // The password changed on the database but the journal does not say so yet.
        ("reserved", NEW_PASSWORD),
        ("fenced", PASSWORD),
        ("fenced", NEW_PASSWORD),
        ("password_applied", NEW_PASSWORD),
        ("password_verified", NEW_PASSWORD),
    ] {
        let rig = rig().await?;
        let op_id = staged_rotation(&rig, step, database).await?;
        assert!(matches!(
            rig.proxy_resolution().await,
            ProxyResolution::Closed
        ));
        let summary = recover_groups(&rig.fixture.state).await;
        assert_eq!(summary.resumed, 1, "{step}/{database}");
        assert_eq!(
            format!("{:?}", operation(&rig, &op_id).await?.outcome),
            "Done"
        );
        let replicas = &rig.fixture.state.replicas;
        assert!(replicas.proxy_password_matches(PROXY, NEW_PASSWORD).await?);
        assert!(!replicas.proxy_password_matches(PROXY, PASSWORD).await?);
        assert_eq!(replicas.proxy(PROXY).await?.expect("proxy").epoch, 2);
        assert_eq!(rig.engine.login(), Login::Managed(NEW_PASSWORD.to_string()));
        assert!(matches!(
            rig.proxy_resolution().await,
            ProxyResolution::Found(_)
        ));
        // The pending ciphertext is erased with the operation.
        assert!(
            replicas
                .pending_secret(&operation(&rig, &op_id).await?)
                .await?
                .is_none()
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_http_rotation_closes_sessions_applies_verifies_and_reopens() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    let sessions = rig.fixture.state.gateway_supervisor.tenant_sessions();
    let session = sessions.open(PRIMARY);
    let watcher = tokio::spawn(async move {
        std::future::poll_fn(|context| {
            if session.poll_cancelled(context) {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        })
        .await;
    });
    let (status, body) = rig
        .fixture
        .call(
            Method::PATCH,
            &format!("/api/proxies/{PROXY}/password"),
            Some(json!({"password": NEW_PASSWORD})),
        )
        .await;
    assert_eq!((status, body), (axum::http::StatusCode::OK, json!({})));
    watcher.await?;
    assert_eq!(sessions.active(PRIMARY), 0, "open sessions were closed");
    let replicas = &rig.fixture.state.replicas;
    assert!(replicas.proxy_password_matches(PROXY, NEW_PASSWORD).await?);
    assert_eq!(replicas.proxy(PROXY).await?.expect("proxy").epoch, 2);
    // Old password dead, new password works on the database.
    assert_eq!(rig.engine.login(), Login::Managed(NEW_PASSWORD.to_string()));
    let proxy = replicas.proxy(PROXY).await?.expect("proxy");
    let route = rig
        .fixture
        .store
        .proxy_route(LOGIN)
        .await
        .expect("route reopened");
    assert_eq!(route.epoch, proxy.epoch);
    let events = rig.events().await?;
    assert!(events.ends_with(&["rotate_started".to_string(), "rotate_done".to_string()]));

    // Repeating the same rotation verifies and answers without rotating again.
    let sets = rig.engine.calls("set_password");
    let (status, _) = rig
        .fixture
        .call(
            Method::PATCH,
            &format!("/api/proxies/{PROXY}/password"),
            Some(json!({"password": NEW_PASSWORD})),
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(rig.engine.calls("set_password"), sets);
    Ok(())
}

#[tokio::test]
async fn a_blocked_rotation_keeps_the_route_closed_and_joins_an_identical_retry()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    rig.engine.fail("set_password", false);
    let uri = format!("/api/proxies/{PROXY}/password");
    let (status, _) = rig
        .fixture
        .call(Method::PATCH, &uri, Some(json!({"password": NEW_PASSWORD})))
        .await;
    assert_eq!(status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    // The old password stays authoritative until the new one is verified.
    assert!(
        rig.fixture
            .state
            .replicas
            .proxy_password_matches(PROXY, PASSWORD)
            .await?
    );
    // A different password cannot start another rotation over it.
    let (status, body) = rig
        .fixture
        .call(
            Method::PATCH,
            &uri,
            Some(json!({"password": "yet another proxy password"})),
        )
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (
            axum::http::StatusCode::CONFLICT,
            Some("operation_in_progress")
        )
    );
    // The identical request resumes it.
    let (status, _) = rig
        .fixture
        .call(Method::PATCH, &uri, Some(json!({"password": NEW_PASSWORD})))
        .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(_)
    ));
    Ok(())
}

#[tokio::test]
async fn a_member_is_never_published_when_its_generation_or_state_changed() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    // The runtime was replaced: the route that was verified for the old one closes.
    let mut replaced = member_metadata(PRIMARY);
    replaced.created_at = "2026-02-02T00:00:00Z".to_string();
    rig.fixture.store.upsert(replaced).await;
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));

    // And one that stops closes the route and cannot be republished until it runs again.
    let rig = self::rig().await?;
    rig.attached().await?;
    let mut stopped = member_metadata(PRIMARY);
    stopped.status = crate::server::metadata::InstanceStatus::Stopped;
    rig.fixture.store.upsert(stopped).await;
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    let proxy = rig
        .fixture
        .state
        .replicas
        .proxy(PROXY)
        .await?
        .expect("proxy");
    assert!(
        routes::publish(&rig.fixture.state, &proxy, PRIMARY)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn a_blocked_attach_is_given_up_by_removing_the_member_or_deleting_the_proxy()
-> anyhow::Result<()> {
    for delete_proxy in [false, true] {
        let rig = rig().await?;
        let op_id = staged_attach(&rig, "role_installed", false).await?;
        rig.engine.set_running(false);
        rig.engine.fail("start", false);
        recover_groups(&rig.fixture.state).await;
        assert_eq!(
            format!("{:?}", operation(&rig, &op_id).await?.outcome),
            "Blocked"
        );
        // Retrying cannot help while the database is gone; the operator may give up instead.
        rig.engine.set_running(true);
        rig.instance(PRIMARY).await?;
        let (method, uri) = if delete_proxy {
            (Method::DELETE, format!("/api/proxies/{PROXY}?confirm=true"))
        } else {
            (
                Method::DELETE,
                super::tests::member_path(&format!("/{PRIMARY}")),
            )
        };
        let (status, body) = rig.fixture.call(method, &uri, None).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert_eq!(
            format!("{:?}", operation(&rig, &op_id).await?.outcome),
            "RolledBack"
        );
        assert_eq!(rig.engine.login(), Login::Missing);
        assert!(rig.fixture.state.replicas.member(PRIMARY).await?.is_none());
        assert!(
            rig.fixture
                .state
                .replicas
                .ownership()
                .owner_of(PRIMARY)?
                .is_none()
        );
        assert!(rig.direct_resolves().await);
        assert_eq!(
            rig.fixture.state.replicas.proxy(PROXY).await?.is_none(),
            delete_proxy
        );
    }
    Ok(())
}
