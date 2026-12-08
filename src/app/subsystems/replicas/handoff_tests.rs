//! The standalone handoff: a release is never reported finished until the member's own route
//! is confirmed serving, or deliberately withheld, and a lost request cannot strand it.

use axum::http::{Method, StatusCode};

use super::{
    boot::recover_groups,
    crash_tests::{operation, staged_attach, staged_detach},
    fencing_tests::request,
    lifecycle_tests::{member_metadata, rig},
    tests::{LOGIN, PRIMARY, PROXY, assert_refused, member_path},
};
use crate::storage::repositories::{OpKind, PENDING_HANDOFF_STEP};

#[tokio::test]
async fn a_detach_whose_own_route_does_not_open_stays_open_and_a_retry_finishes_it()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    let replicas = &rig.fixture.state.replicas;
    // The ownership index cannot be trusted right now, so the member's own route cannot open.
    replicas
        .ownership()
        .mark_uncertain(&[PRIMARY.to_string()], &[]);
    let uri = member_path(&format!("/{PRIMARY}"));
    let pending = rig.fixture.call(Method::DELETE, &uri, None).await;
    assert_refused(
        pending,
        StatusCode::SERVICE_UNAVAILABLE,
        "standalone_route_pending",
    );
    // Released durably (the member is out of the group) but not finished.
    assert!(replicas.members(PROXY).await?.is_empty());
    let (kind, step) = rig
        .open_operation()
        .await?
        .expect("the operation stays open");
    assert_eq!(
        (kind, step.as_str()),
        (OpKind::Detach, PENDING_HANDOFF_STEP)
    );
    assert!(!rig.direct_resolves().await);

    // The retry is not answered "no such member": it finishes the handoff.
    replicas.reload().await?;
    let (status, body) = rig.fixture.call(Method::DELETE, &uri, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(rig.direct_resolves().await);
    assert!(rig.open_operation().await?.is_none());
    let (status, _) = rig.fixture.call(Method::DELETE, &uri, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let events = replicas.audit_events(PROXY).await?;
    assert!(events.iter().any(
        |event| event.0 == "detach_done" && event.1.as_deref() == Some("standalone_published")
    ));
    Ok(())
}

#[tokio::test]
async fn a_proxy_delete_keeps_the_proxy_until_the_handoff_is_confirmed() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    let replicas = &rig.fixture.state.replicas;
    replicas
        .ownership()
        .mark_uncertain(&[PRIMARY.to_string()], &[]);
    let pending = request(&rig, "delete").await;
    assert_refused(
        pending,
        StatusCode::SERVICE_UNAVAILABLE,
        "standalone_route_pending",
    );
    assert!(
        replicas.proxy(PROXY).await?.is_some(),
        "a retry must still find the proxy it is finishing"
    );
    assert!(replicas.members(PROXY).await?.is_empty());
    replicas.reload().await?;
    assert!(replicas.ownership().login_owner(LOGIN)?.is_some());
    let (status, body) = request(&rig, "delete").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(replicas.proxy(PROXY).await?.is_none());
    assert!(replicas.ownership().login_owner(LOGIN)?.is_none());
    assert!(rig.direct_resolves().await);
    let (status, _) = request(&rig, "delete").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn an_instance_blocked_by_its_disk_limit_completes_the_handoff_without_publishing()
-> anyhow::Result<()> {
    let rig = rig().await?;
    let op_id = staged_detach(&rig, OpKind::Detach, "credentials_verified", true).await?;
    let op = operation(&rig, &op_id).await?;
    rig.fixture.state.replicas.release_member(&op, None).await?;
    let mut blocked = member_metadata(PRIMARY);
    blocked.disk_limit_blocked = true;
    rig.fixture.state.manager.upsert(blocked).await?;
    let (status, body) = request(&rig, "detach").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Finished, and it says so: nothing was published because nothing should serve.
    assert!(rig.open_operation().await?.is_none());
    assert!(!rig.direct_resolves().await);
    let events = rig.fixture.state.replicas.audit_events(PROXY).await?;
    assert!(
        events.iter().any(|event| event.0 == "detach_done"
            && event.1.as_deref() == Some("standalone_withheld_disk_limit_blocked")),
        "{events:?}"
    );
    // Its own recovery publishes it once the limit clears.
    rig.fixture
        .state
        .manager
        .upsert(member_metadata(PRIMARY))
        .await?;
    assert!(rig.direct_resolves().await);
    Ok(())
}

#[tokio::test]
async fn boot_finishes_a_released_operation_whose_handoff_never_completed() -> anyhow::Result<()> {
    for kind in [OpKind::Detach, OpKind::Delete] {
        let rig = rig().await?;
        let op_id = staged_detach(&rig, kind, "credentials_verified", true).await?;
        // The daemon died after the release committed and before the route was handed back.
        let op = operation(&rig, &op_id).await?;
        rig.fixture.state.replicas.release_member(&op, None).await?;
        assert!(!rig.direct_resolves().await);
        let summary = recover_groups(&rig.fixture.state).await;
        assert_eq!(summary.resumed, 1, "{kind:?}");
        assert_eq!(
            format!("{:?}", operation(&rig, &op_id).await?.outcome),
            "Done"
        );
        assert!(rig.direct_resolves().await, "{kind:?}");
        let proxy = rig.fixture.state.replicas.proxy(PROXY).await?;
        assert_eq!(proxy.is_none(), kind == OpKind::Delete, "{kind:?}");
    }

    // A rollback that released and was interrupted is finished the same way.
    let rig = rig().await?;
    let op_id = staged_attach(&rig, "reserved", false).await?;
    let op = operation(&rig, &op_id).await?;
    rig.fixture
        .state
        .replicas
        .release_member(&op, Some("aborted"))
        .await?;
    let summary = recover_groups(&rig.fixture.state).await;
    assert_eq!(summary.resumed, 1);
    assert_eq!(
        format!("{:?}", operation(&rig, &op_id).await?.outcome),
        "RolledBack"
    );
    assert!(rig.direct_resolves().await);
    Ok(())
}
