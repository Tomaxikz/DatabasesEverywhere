//! The released-but-unconfirmed handoff (claims, evidence, what may be withheld), credential
//! equivalence, a restored managed role, mismatched-id requests and publication failures after a
//! durable `Ready`.

use std::sync::Arc;

use axum::http::{Method, StatusCode};
use serde_json::json;

use super::{
    boot::recover_groups,
    crash_tests::{NEW_PASSWORD, operation, staged_detach},
    fake_engine::{Login, cluster},
    fencing_tests::{request, until},
    lifecycle_tests::{Rig, member_metadata, rig},
    operations::Plan,
    tests::{LOGIN, PASSWORD, PRIMARY, PROXY, REPLICA, SERVER, assert_refused, member_path},
};
use crate::{
    databases::protocol::Protocol,
    server::{
        metadata::{DesiredInstanceState, InstanceMetadata, InstanceStatus},
        proxy_routes::ProxyResolution,
    },
    storage::repositories::{Expect, MemberState, NewOperation, OpKind},
};

const OTHER_PROXY: &str = "7a2e5c1b-1b2c-4d3e-8f4a-5b6c7d8e9f03";
const OTHER_LOGIN: &str = "px_fedcba9876543210fedc";

/// A detach that released its member and then lost its daemon before the handoff.
async fn released_detach(rig: &Rig) -> anyhow::Result<String> {
    let op_id = staged_detach(rig, OpKind::Detach, "credentials_verified", true).await?;
    let op = operation(rig, &op_id).await?;
    rig.fixture.state.replicas.release_member(&op, None).await?;
    Ok(op_id)
}

async fn claim_is_open(rig: &Rig) -> anyhow::Result<bool> {
    Ok(rig
        .fixture
        .state
        .replicas
        .handoff_claim(PRIMARY)
        .await?
        .is_some())
}

async fn detach_member(rig: &Rig, id: &str) -> (StatusCode, serde_json::Value) {
    rig.fixture
        .call(Method::DELETE, &member_path(&format!("/{id}")), None)
        .await
}

#[tokio::test]
async fn a_second_proxy_cannot_enroll_a_released_instance_until_its_handoff_is_confirmed()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    let replicas = &rig.fixture.state.replicas;
    // The first handoff cannot be confirmed yet.
    replicas
        .ownership()
        .mark_uncertain(&[PRIMARY.to_string()], &[]);
    let (status, _) = detach_member(&rig, PRIMARY).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    replicas.reload().await?;
    assert!(claim_is_open(&rig).await?, "the claim is durable");
    assert_eq!(
        replicas.ownership().claim_of(PRIMARY),
        Some(PROXY.to_string()),
        "and survives a reload of the index"
    );
    // Another proxy of the same server exists and wants the instance.
    let (status, body) = rig
        .fixture
        .call(
            Method::POST,
            "/api/proxies",
            Some(json!({
                "proxy_id": OTHER_PROXY, "server_id": SERVER, "protocol": "postgres",
                "username": OTHER_LOGIN, "password": PASSWORD,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let enroll = rig
        .fixture
        .call(
            Method::POST,
            &format!("/api/proxies/{OTHER_PROXY}/members"),
            Some(json!({"instance_id": PRIMARY, "role": "primary", "wipe": false})),
        )
        .await;
    assert_refused(enroll, StatusCode::CONFLICT, "handoff_pending");
    assert!(replicas.members(OTHER_PROXY).await?.is_empty());
    // The storage transaction refuses it too, whatever a handler decided.
    assert!(
        replicas
            .reserve_primary(&crate::storage::repositories::PrimaryReservation {
                operation: NewOperation {
                    op_id: "dddddddd-0000-4000-8000-000000000004",
                    proxy_id: OTHER_PROXY,
                    instance_id: Some(PRIMARY),
                    kind: OpKind::AttachPrimary,
                    actor: "panel",
                    plan_json: &Plan::new(OTHER_LOGIN, PRIMARY).to_json(),
                    pending_secret: None,
                    expect: Expect {
                        epoch: 1,
                        primary: None,
                    },
                },
                original_json: "{}",
                cluster_json: &cluster().to_json(),
                expected_updated_at: "x",
            })
            .await
            .is_err()
    );
    // Ordinary lifecycle operations on it are refused as well.
    assert!(
        super::guards::member_refusal(&rig.fixture.state, PRIMARY, "powering it off")?.is_some()
    );
    // Once the first operation retires its claim, the instance is free.
    let (status, body) = detach_member(&rig, PRIMARY).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!claim_is_open(&rig).await?);
    let enroll = rig
        .fixture
        .call(
            Method::POST,
            &format!("/api/proxies/{OTHER_PROXY}/members"),
            Some(json!({"instance_id": PRIMARY, "role": "primary", "wipe": false})),
        )
        .await;
    assert_eq!(enroll.0, StatusCode::OK, "{:?}", enroll.1);
    Ok(())
}

#[tokio::test]
async fn only_affirmative_evidence_withholds_and_every_other_state_stays_pending()
-> anyhow::Result<()> {
    type Change = fn(&mut InstanceMetadata);
    let unclear: [(&str, Change); 8] = [
        ("failed", |m| m.status = InstanceStatus::Failed),
        ("quarantined", |m| m.status = InstanceStatus::Quarantined),
        ("booting", |m| m.status = InstanceStatus::Booting),
        ("deleting", |m| m.status = InstanceStatus::Deleting),
        ("creating", |m| m.status = InstanceStatus::Creating),
        ("stopped, desired running", |m| {
            m.status = InstanceStatus::Stopped;
        }),
        ("stopping", |m| {
            m.desired_state = DesiredInstanceState::Stopped
        }),
        ("another engine", |m| m.protocol = Protocol::Redis),
    ];
    for (name, change) in unclear {
        let rig = rig().await?;
        released_detach(&rig).await?;
        let mut metadata = member_metadata(PRIMARY);
        change(&mut metadata);
        rig.fixture.store.upsert(metadata).await;
        let result = detach_member(&rig, PRIMARY).await;
        assert_refused(
            result,
            StatusCode::SERVICE_UNAVAILABLE,
            "standalone_route_pending",
        );
        assert!(claim_is_open(&rig).await?, "{name}: the claim stays");
        assert!(rig.open_operation().await?.is_some(), "{name}");
        assert!(!rig.direct_resolves().await, "{name}: the fence stays");
        // Healthy again: the same request completes the handoff.
        rig.fixture.store.upsert(member_metadata(PRIMARY)).await;
        let (status, body) = detach_member(&rig, PRIMARY).await;
        assert_eq!(status, StatusCode::OK, "{name}: {body}");
        assert!(!claim_is_open(&rig).await?, "{name}");
        assert!(rig.direct_resolves().await, "{name}");
    }
    // A missing record is pending too: nothing proves it was deleted.
    let rig = rig().await?;
    released_detach(&rig).await?;
    rig.fixture.store.remove(PRIMARY).await;
    let result = detach_member(&rig, PRIMARY).await;
    assert_refused(
        result,
        StatusCode::SERVICE_UNAVAILABLE,
        "standalone_route_pending",
    );
    assert!(claim_is_open(&rig).await?);
    assert!(rig.open_operation().await?.is_some());

    // The two affirmative cases complete without publishing, and say which.
    for (reason, change) in [
        (
            "standalone_withheld_instance_stopped",
            (|m: &mut InstanceMetadata| {
                m.status = InstanceStatus::Stopped;
                m.desired_state = DesiredInstanceState::Stopped;
            }) as Change,
        ),
        (
            "standalone_withheld_disk_limit_blocked",
            (|m: &mut InstanceMetadata| m.disk_limit_blocked = true) as Change,
        ),
    ] {
        let rig = self::rig().await?;
        released_detach(&rig).await?;
        let mut metadata = member_metadata(PRIMARY);
        change(&mut metadata);
        rig.fixture.store.upsert(metadata).await;
        let (status, body) = detach_member(&rig, PRIMARY).await;
        assert_eq!(status, StatusCode::OK, "{reason}: {body}");
        assert!(!claim_is_open(&rig).await?);
        assert!(!rig.direct_resolves().await);
        let events = rig.fixture.state.replicas.audit_events(PROXY).await?;
        assert!(
            events
                .iter()
                .any(|event| event.1.as_deref() == Some(reason)),
            "{reason}: {events:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_crash_after_release_is_followed_by_credential_drift_or_a_replaced_runtime()
-> anyhow::Result<()> {
    // The original credential drifted: it is restored and verified before the route opens.
    let rig = rig().await?;
    let op_id = released_detach(&rig).await?;
    rig.engine.0.lock().original_ok = false;
    let summary = recover_groups(&rig.fixture.state).await;
    assert_eq!(summary.resumed, 1);
    assert!(rig.engine.0.lock().original_ok);
    assert_eq!(
        format!("{:?}", operation(&rig, &op_id).await?.outcome),
        "Done"
    );
    assert!(rig.direct_resolves().await);

    // Drift that cannot be repaired: success is never claimed and nothing is published.
    let rig = self::rig().await?;
    let op_id = released_detach(&rig).await?;
    {
        let mut engine = rig.engine.0.lock();
        engine.original_ok = false;
        engine.restore_works = false;
    }
    recover_groups(&rig.fixture.state).await;
    assert!(!rig.direct_resolves().await);
    assert!(claim_is_open(&rig).await?);
    assert_ne!(
        format!("{:?}", operation(&rig, &op_id).await?.outcome),
        "Done"
    );
    let (status, _) = detach_member(&rig, PRIMARY).await;
    assert_ne!(status, StatusCode::OK);

    // The runtime was replaced by another cluster under the same id.
    let rig = self::rig().await?;
    let op_id = released_detach(&rig).await?;
    let mut replaced = cluster();
    replaced.system_identifier = "7599999999999999999".to_string();
    rig.engine.0.lock().inspect = Ok(replaced);
    recover_groups(&rig.fixture.state).await;
    assert!(!rig.direct_resolves().await);
    assert!(claim_is_open(&rig).await?);
    assert_ne!(
        format!("{:?}", operation(&rig, &op_id).await?.outcome),
        "Done"
    );
    // The true cluster again: the same recovery finishes it.
    rig.engine.0.lock().inspect = Ok(cluster());
    recover_groups(&rig.fixture.state).await;
    assert!(rig.direct_resolves().await);
    assert!(!claim_is_open(&rig).await?);

    // A new runtime generation of the instance: the claim is not about it; it stays blocked.
    let rig = self::rig().await?;
    released_detach(&rig).await?;
    let mut replaced = member_metadata(PRIMARY);
    replaced.created_at = "2027-02-02T00:00:00Z".to_string();
    rig.fixture.store.upsert(replaced).await;
    recover_groups(&rig.fixture.state).await;
    assert!(claim_is_open(&rig).await?);
    assert!(!rig.direct_resolves().await);
    Ok(())
}

#[tokio::test]
async fn an_old_handoff_never_clears_a_fence_that_a_newer_group_set() -> anyhow::Result<()> {
    let rig = rig().await?;
    released_detach(&rig).await?;
    // A group owns the instance again (as a newer enrollment would), without the claim retired.
    rig.fixture
        .state
        .replicas
        .ownership()
        .insert_member(PRIMARY, OTHER_PROXY);
    recover_groups(&rig.fixture.state).await;
    assert!(claim_is_open(&rig).await?);
    assert!(
        rig.fixture.store.routes_fenced(PRIMARY).await,
        "the old handoff did not lift the newer fence"
    );
    Ok(())
}

#[tokio::test]
async fn rotating_to_the_same_scram_password_spelled_differently_is_an_idempotent_success()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    let equivalent = PASSWORD.replacen(' ', "\u{a0}", 1);
    assert_ne!(equivalent, PASSWORD);
    let epoch = rig
        .fixture
        .state
        .replicas
        .proxy(PROXY)
        .await?
        .expect("proxy")
        .epoch;
    let (status, body) = rig
        .fixture
        .call(
            Method::PATCH,
            &format!("/api/proxies/{PROXY}/password"),
            Some(json!({"password": equivalent})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Nothing was fenced, written or reserved.
    assert!(rig.open_operation().await?.is_none());
    assert_eq!(rig.engine.calls("set_password"), 0);
    assert_eq!(
        rig.fixture
            .state
            .replicas
            .proxy(PROXY)
            .await?
            .expect("proxy")
            .epoch,
        epoch
    );
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(_)
    ));

    // A rotation already blocked on such a pair (journaled before this check existed) is
    // finished by either spelling.
    let rig = self::rig().await?;
    rig.attached().await?;
    let replicas = &rig.fixture.state.replicas;
    let op = replicas
        .begin_operation(&NewOperation {
            op_id: "cccccccc-0000-4000-8000-000000000003",
            proxy_id: PROXY,
            instance_id: Some(PRIMARY),
            kind: OpKind::Rotate,
            actor: "panel",
            plan_json: &Plan::new(LOGIN, PRIMARY).to_json(),
            pending_secret: Some(&equivalent),
            expect: Expect {
                epoch: 1,
                primary: Some(PRIMARY),
            },
        })
        .await?;
    let seq = replicas.advance_operation(&op, "fenced", None).await?;
    let mut op = operation(&rig, &op.op_id).await?;
    assert_eq!(op.seq, seq);
    let seq = replicas
        .advance_operation(&op, "password_applied", None)
        .await?;
    op.seq = seq;
    replicas
        .block_operation(&op, "old password still valid")
        .await?;
    rig.fixture.store.withdraw_proxy_route(LOGIN).await;
    rig.engine.set_login(Login::Managed(equivalent.clone()));
    // The panel retries with the other spelling of the same password.
    let (status, body) = rig
        .fixture
        .call(
            Method::PATCH,
            &format!("/api/proxies/{PROXY}/password"),
            Some(json!({"password": PASSWORD})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(rig.open_operation().await?.is_none());
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(_)
    ));
    // A genuinely different password is still a different operation.
    let (status, _) = rig
        .fixture
        .call(
            Method::PATCH,
            &format!("/api/proxies/{PROXY}/password"),
            Some(json!({"password": NEW_PASSWORD})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rig.engine.login(), Login::Managed(NEW_PASSWORD.to_string()));
    Ok(())
}

#[tokio::test]
async fn a_resumed_rotation_rechecks_that_the_old_password_is_rejected() -> anyhow::Result<()> {
    let rig = rig().await?;
    let op_id = super::crash_tests::staged_rotation(&rig, "password_verified", PASSWORD).await?;
    // The journal says the old password was proven dead, but the database accepts it: the
    // staged login holds the OLD password only, so applying the new one again is what repairs it.
    let before = rig.engine.calls("set_password");
    let summary = recover_groups(&rig.fixture.state).await;
    assert_eq!(summary.resumed, 1);
    assert!(rig.engine.calls("set_password") > before);
    assert_eq!(rig.engine.login(), Login::Managed(NEW_PASSWORD.to_string()));
    assert_eq!(
        format!("{:?}", operation(&rig, &op_id).await?.outcome),
        "Done"
    );
    Ok(())
}

#[tokio::test]
async fn a_restored_managed_role_at_credentials_verified_is_removed_again_by_its_oid()
-> anyhow::Result<()> {
    for kind in [OpKind::Detach, OpKind::Delete] {
        let rig = rig().await?;
        let op_id = staged_detach(&rig, kind, "credentials_verified", true).await?;
        // A same-identity restore brought back the old tenant password AND the proxy role.
        rig.engine.set_login(Login::Managed(PASSWORD.to_string()));
        rig.engine.0.lock().original_ok = false;
        let summary = recover_groups(&rig.fixture.state).await;
        assert_eq!(summary.resumed, 1, "{kind:?}");
        assert_eq!(rig.engine.login(), Login::Missing, "{kind:?}");
        assert!(rig.engine.0.lock().original_ok);
        assert_eq!(
            format!("{:?}", operation(&rig, &op_id).await?.outcome),
            "Done"
        );
        assert!(rig.direct_resolves().await);
    }
    // A role with another identity under the same name is refused, not removed.
    let rig = rig().await?;
    let op_id = staged_detach(&rig, OpKind::Detach, "credentials_verified", true).await?;
    rig.engine.set_login(Login::Managed(PASSWORD.to_string()));
    rig.engine.0.lock().role_oid = 1;
    recover_groups(&rig.fixture.state).await;
    assert_ne!(
        format!("{:?}", operation(&rig, &op_id).await?.outcome),
        "Done"
    );
    assert_eq!(rig.engine.login(), Login::Managed(PASSWORD.to_string()));
    assert!(rig.fixture.state.replicas.member(PRIMARY).await?.is_some());
    Ok(())
}

#[tokio::test]
async fn a_member_delete_for_another_instance_never_acknowledges_a_pending_handoff()
-> anyhow::Result<()> {
    let rig = rig().await?;
    released_detach(&rig).await?;
    // The request names an instance that is not a member of this proxy.
    super::fencing_tests::second_cluster(&rig).await?;
    let (status, body) = detach_member(&rig, REPLICA).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the answer is about the instance named: {body}"
    );
    // The pending handoff was finished as a side effect, but under its own instance.
    assert!(!claim_is_open(&rig).await?);
    // And a repeat for the instance that was released is the exact match: "already removed".
    let (status, _) = detach_member(&rig, PRIMARY).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn an_attachment_or_rotation_whose_route_cannot_open_does_not_stay_ready()
-> anyhow::Result<()> {
    // Attach: after the last engine check and the durable commit, the instance stops being
    // eligible, so the route cannot open.
    let rig = Arc::new(rig().await?);
    rig.instance(PRIMARY).await?;
    rig.create_proxy().await;
    let probes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    {
        let store = rig.fixture.store.clone();
        let probes = Arc::clone(&probes);
        rig.engine.0.lock().on_call = Some(Arc::new(move |called| {
            // login_verified probe, then the one right before publication.
            if called == "probe_login"
                && probes.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1
            {
                let mut stopped = member_metadata(PRIMARY);
                stopped.status = InstanceStatus::Stopped;
                futures::executor::block_on(store.upsert(stopped));
            }
        }));
    }
    let (status, _) = rig.attach(PRIMARY).await;
    assert_ne!(status, StatusCode::OK);
    let member = rig
        .fixture
        .state
        .replicas
        .member(PRIMARY)
        .await?
        .expect("member");
    assert_eq!(
        member.state,
        MemberState::Failed,
        "no durable Ready for a primary nobody can reach"
    );
    assert!(member.message.is_some());
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    assert!(
        rig.open_operation().await?.is_none(),
        "the attachment itself committed"
    );

    // Rotation: the same, after the commit of the new password.
    let rig = Arc::new(self::rig().await?);
    rig.attached().await?;
    let probes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    {
        let store = rig.fixture.store.clone();
        let probes = Arc::clone(&probes);
        rig.engine.0.lock().on_call = Some(Arc::new(move |called| {
            // new-password probe, old-password probe, then the one right before the commit.
            if called == "probe_login"
                && probes.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 2
            {
                let mut stopped = member_metadata(PRIMARY);
                stopped.status = InstanceStatus::Stopped;
                futures::executor::block_on(store.upsert(stopped));
            }
        }));
    }
    let (status, _) = request(&rig, "rotate").await;
    assert_ne!(status, StatusCode::OK);
    let member = rig
        .fixture
        .state
        .replicas
        .member(PRIMARY)
        .await?
        .expect("member");
    assert_eq!(member.state, MemberState::Failed);
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    // A later verified event reopens it and records Ready again.
    rig.fixture.store.upsert(member_metadata(PRIMARY)).await;
    crate::daemon::reconcile_container_state(&rig.fixture.state, PRIMARY, None).await?;
    assert!(
        until(|| async { matches!(rig.proxy_resolution().await, ProxyResolution::Found(_)) }).await
    );
    Ok(())
}
