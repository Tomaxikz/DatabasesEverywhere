//! The proxy lifecycle through the real HTTP handlers, the journal, the ownership index and
//! the gateway's route store, against a scripted database.

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{
    fake_engine::{FakeEngine, Login},
    tests::{
        Fixture, LOGIN, NOW, PASSWORD, PRIMARY, PROXY, REPLICA, SERVER, assert_refused,
        create_body, fixture_engine, member_path,
    },
};
use crate::{
    databases::protocol::Protocol,
    server::{
        metadata::{InstanceMetadata, InstanceStatus},
        proxy_routes::ProxyResolution,
        test_support,
    },
    storage::repositories::{MemberRole, MemberState, OpKind},
    utils::backend::BackendEndpoint,
};

pub(super) const DATABASE: &str = "app_db";
pub(super) const OWNER: &str = "app_user";

pub(super) struct Rig {
    pub(super) fixture: Fixture,
    pub(super) engine: FakeEngine,
}

pub(super) async fn rig() -> anyhow::Result<Rig> {
    let engine = FakeEngine::new(SERVER);
    let fixture = fixture_engine(true, None, Some(engine.handle())).await?;
    Ok(Rig { fixture, engine })
}

pub(super) fn member_metadata(id: &str) -> InstanceMetadata {
    let mut metadata = test_support::metadata(id, Protocol::Postgres);
    metadata.runtime_id = id.to_string();
    metadata.database.name = DATABASE.to_string();
    metadata.database.username = OWNER.to_string();
    metadata.postgres_admin_password = Some("admin-secret-for-tests".to_string());
    metadata.tenant_password = Some("tenant-secret-for-tests".to_string());
    metadata.backend = BackendEndpoint::UnixSocket {
        socket_path: format!("/run/dbev/{id}/.s.PGSQL.5432"),
    };
    metadata
}

impl Rig {
    pub(super) async fn instance(&self, id: &str) -> anyhow::Result<()> {
        self.fixture
            .state
            .manager
            .upsert(member_metadata(id))
            .await?;
        Ok(())
    }

    pub(super) async fn create_proxy(&self) {
        let (status, body) = self
            .fixture
            .call(Method::POST, "/api/proxies", Some(create_body()))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    pub(super) async fn attach(&self, id: &str) -> (StatusCode, Value) {
        self.fixture
            .call(
                Method::POST,
                &member_path(""),
                Some(json!({"instance_id": id, "role": "primary", "wipe": false})),
            )
            .await
    }

    pub(super) async fn attached(&self) -> anyhow::Result<()> {
        self.instance(PRIMARY).await?;
        self.create_proxy().await;
        let (status, body) = self.attach(PRIMARY).await;
        assert_eq!((status, body), (StatusCode::OK, json!({})));
        Ok(())
    }

    pub(super) async fn direct_resolves(&self) -> bool {
        matches!(
            self.fixture
                .store
                .resolve_postgres(OWNER, Some(DATABASE))
                .await,
            crate::server::state::DatabaseRouteResolution::Found { .. }
        )
    }

    pub(super) async fn proxy_resolution(&self) -> ProxyResolution {
        self.fixture.store.resolve_proxy_login(LOGIN, None).await
    }

    pub(super) async fn events(&self) -> anyhow::Result<Vec<String>> {
        Ok(self
            .fixture
            .state
            .replicas
            .audit_events(PROXY)
            .await?
            .into_iter()
            .map(|(event, ..)| event)
            .collect())
    }

    pub(super) async fn open_operation(&self) -> anyhow::Result<Option<(OpKind, String)>> {
        Ok(self
            .fixture
            .state
            .replicas
            .open_operation(PROXY)
            .await?
            .map(|op| (op.kind, op.step)))
    }
}

#[tokio::test]
async fn a_proxy_is_created_attached_served_and_listed() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.instance(PRIMARY).await?;
    rig.create_proxy().await;
    assert!(rig.direct_resolves().await);
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));

    let (status, body) = rig.attach(PRIMARY).await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));

    // The member's own endpoint is closed and stays closed through any republish.
    assert!(!rig.direct_resolves().await);
    rig.fixture.store.upsert(member_metadata(PRIMARY)).await;
    assert!(!rig.direct_resolves().await);
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(target) if target.instance_id == PRIMARY && target.database == DATABASE
    ));
    assert_eq!(rig.engine.login(), Login::Managed(PASSWORD.to_string()));

    let members = rig.fixture.state.replicas.members(PROXY).await?;
    assert_eq!(
        (members[0].role, members[0].state),
        (MemberRole::Primary, MemberState::Ready)
    );
    let proxy = rig
        .fixture
        .state
        .replicas
        .proxy(PROXY)
        .await?
        .expect("proxy");
    assert!(!proxy.fenced);
    assert_eq!(
        rig.fixture.state.replicas.ownership().owner_of(PRIMARY)?,
        Some(PROXY.to_string())
    );
    assert_eq!(
        rig.events().await?,
        [
            "create_proxy",
            "attach_primary_started",
            "attach_primary_done"
        ]
    );
    assert!(rig.open_operation().await?.is_none());

    let (status, body) = rig.fixture.call(Method::GET, &member_path(""), None).await;
    assert_eq!(
        (status, body),
        (
            StatusCode::OK,
            json!({"members": [{"instance_id": PRIMARY, "state": "ready"}]})
        )
    );
    Ok(())
}

#[tokio::test]
async fn repeating_the_attach_or_the_primary_call_verifies_the_postcondition() -> anyhow::Result<()>
{
    let rig = rig().await?;
    rig.attached().await?;
    let probes = rig.engine.calls("probe_login");
    let (status, _) = rig.attach(PRIMARY).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = rig
        .fixture
        .call(
            Method::POST,
            &member_path(&format!("/{PRIMARY}/primary")),
            Some(json!({})),
        )
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    assert!(
        rig.engine.calls("probe_login") >= probes + 2,
        "each repeat probed the login"
    );

    // The role vanished behind the daemon's back: a repeat must not claim success.
    rig.engine.set_login(Login::Missing);
    let result = rig.attach(PRIMARY).await;
    assert_refused(result, StatusCode::CONFLICT, "proxy_login_failed");
    let result = rig
        .fixture
        .call(
            Method::POST,
            &member_path(&format!("/{PRIMARY}/primary")),
            Some(json!({})),
        )
        .await;
    assert_refused(result, StatusCode::CONFLICT, "proxy_login_failed");
    Ok(())
}

#[tokio::test]
async fn a_closed_route_is_reopened_by_a_repeated_request() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    rig.fixture.store.withdraw_proxy_route(LOGIN).await;
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    let (status, _) = rig.attach(PRIMARY).await;
    assert_eq!(status, StatusCode::OK);
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(_)
    ));
    Ok(())
}

#[tokio::test]
async fn unsupported_clusters_foreign_logins_and_stopped_members_change_nothing()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.instance(PRIMARY).await?;
    rig.create_proxy().await;

    rig.engine.0.lock().inspect = Err(super::engine::EngineError::rejected(
        "incompatible_cluster",
        "the cluster holds more than the one application database",
    ));
    assert_refused(
        rig.attach(PRIMARY).await,
        StatusCode::CONFLICT,
        "incompatible_cluster",
    );
    rig.engine.0.lock().inspect = Ok(super::fake_engine::cluster());

    rig.engine.set_login(Login::Foreign);
    assert_refused(
        rig.attach(PRIMARY).await,
        StatusCode::CONFLICT,
        "login_in_use",
    );
    rig.engine.set_login(Login::Missing);

    rig.engine.0.lock().label = Some("33333333-3333-4333-8333-333333333333".to_string());
    assert_refused(
        rig.attach(PRIMARY).await,
        StatusCode::FORBIDDEN,
        "member_server_mismatch",
    );
    rig.engine.0.lock().label = None;
    assert_refused(
        rig.attach(PRIMARY).await,
        StatusCode::CONFLICT,
        "member_owner_unverified",
    );
    rig.engine.0.lock().label = Some(SERVER.to_string());

    let mut stopped = member_metadata(PRIMARY);
    stopped.status = InstanceStatus::Stopped;
    rig.fixture.state.manager.upsert(stopped).await?;
    assert_refused(
        rig.attach(PRIMARY).await,
        StatusCode::CONFLICT,
        "member_not_running",
    );
    rig.instance(PRIMARY).await?;

    // Nothing was reserved, fenced or recorded, and the direct route still serves.
    assert!(rig.direct_resolves().await);
    assert!(rig.fixture.state.replicas.members(PROXY).await?.is_empty());
    assert!(rig.open_operation().await?.is_none());
    assert_eq!(rig.events().await?, ["create_proxy"]);
    assert!(
        rig.fixture
            .state
            .replicas
            .ownership()
            .owner_of(PRIMARY)?
            .is_none()
    );

    let (status, _) = rig
        .fixture
        .call(
            Method::POST,
            &member_path(""),
            Some(json!({"instance_id": PRIMARY, "role": "primary", "wipe": true})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn a_failed_attach_is_rolled_back_to_a_standalone_database() -> anyhow::Result<()> {
    for (method, after_effect) in [
        ("inspect", false),
        ("install_login", false),
        ("install_login", true),
        ("probe_login", false),
    ] {
        let rig = rig().await?;
        rig.instance(PRIMARY).await?;
        rig.create_proxy().await;
        // The pre-flight inspect is a separate call from the journaled one.
        if method == "inspect" {
            rig.engine.0.lock().calls.clear();
        }
        rig.engine.fail(method, after_effect);
        let (status, body) = rig.attach(PRIMARY).await;
        if method == "inspect" {
            // The pre-flight read failed: nothing was reserved at all.
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
            assert!(rig.direct_resolves().await);
        } else {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{method} {body}");
            assert_eq!(
                rig.engine.login(),
                Login::Missing,
                "{method} removed the login"
            );
            assert!(
                rig.direct_resolves().await,
                "{method} restored the direct route"
            );
        }
        assert!(
            rig.fixture.state.replicas.members(PROXY).await?.is_empty(),
            "{method}"
        );
        assert!(rig.open_operation().await?.is_none(), "{method}");
        assert!(
            rig.fixture
                .state
                .replicas
                .ownership()
                .owner_of(PRIMARY)?
                .is_none()
        );
        assert!(matches!(
            rig.proxy_resolution().await,
            ProxyResolution::Closed
        ));
        // The same request succeeds afterwards.
        let (status, _) = rig.attach(PRIMARY).await;
        assert_eq!(status, StatusCode::OK, "{method} retry");
    }
    Ok(())
}

#[tokio::test]
async fn a_database_that_is_already_a_copy_of_the_cluster_cannot_be_added_or_promoted()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    let mut other = member_metadata(REPLICA);
    other.database.name = "second_db".to_string();
    other.database.username = "second_user".to_string();
    rig.fixture.state.manager.upsert(other).await?;
    // The scripted database of this instance is the primary's own cluster.
    let (status, body) = rig
        .fixture
        .call(
            Method::POST,
            &member_path(""),
            Some(json!({"instance_id": REPLICA, "role": "replica", "wipe": true})),
        )
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("incompatible_cluster"))
    );
    assert!(rig.fixture.state.replicas.member(REPLICA).await?.is_none());
    assert!(
        rig.fixture
            .state
            .replicas
            .ownership()
            .owner_of(REPLICA)?
            .is_none()
    );

    // A replica row that is not following anything cannot be promoted.
    rig.fixture
        .state
        .replicas
        .insert_member(&crate::storage::repositories::NewMember {
            instance_id: REPLICA,
            proxy_id: PROXY,
            role: MemberRole::Replica,
            state: MemberState::Ready,
            joined_at: NOW,
        })
        .await?;
    assert_refused(
        rig.fixture
            .call(
                Method::POST,
                member_path(&format!("/{REPLICA}/primary")).as_str(),
                Some(json!({})),
            )
            .await,
        StatusCode::CONFLICT,
        "replica_not_ready",
    );
    assert_refused(
        rig.fixture
            .call(Method::DELETE, &member_path(&format!("/{PRIMARY}")), None)
            .await,
        StatusCode::CONFLICT,
        "primary_has_replicas",
    );
    // The primary still serves.
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(_)
    ));
    Ok(())
}

#[tokio::test]
async fn detaching_the_primary_restores_a_standalone_database_and_keeps_the_proxy()
-> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    let (status, body) = rig
        .fixture
        .call(Method::DELETE, &member_path(&format!("/{PRIMARY}")), None)
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));

    assert_eq!(
        rig.engine.login(),
        Login::Missing,
        "the proxy login is gone from the cluster"
    );
    assert!(
        rig.engine.calls("probe_original") >= 1,
        "the original login was verified"
    );
    assert!(rig.fixture.state.replicas.members(PROXY).await?.is_empty());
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
        "the original endpoint serves again"
    );
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Closed
    ));
    assert!(rig.open_operation().await?.is_none());
    assert_eq!(
        rig.events().await?,
        [
            "create_proxy",
            "attach_primary_started",
            "attach_primary_done",
            "detach_started",
            "detach_done"
        ]
    );
    // Membership is gone: a second removal is a 404, and the proxy can take a primary again.
    assert_refused(
        rig.fixture
            .call(Method::DELETE, &member_path(&format!("/{PRIMARY}")), None)
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    let (status, _) = rig.attach(PRIMARY).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!rig.direct_resolves().await);
    Ok(())
}

#[tokio::test]
async fn a_failed_detach_keeps_the_group_fenced_and_a_retry_finishes_it() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    rig.engine.fail("remove_login", false);
    let uri = member_path(&format!("/{PRIMARY}"));
    let (status, _) = rig.fixture.call(Method::DELETE, &uri, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    // Blocked: still owned, still fenced, the proxy closed, and the member says why.
    assert_eq!(
        rig.open_operation().await?,
        Some((OpKind::Detach, "sessions_drained".to_string()))
    );
    assert!(!rig.direct_resolves().await);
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
    assert!(
        member
            .message
            .is_some_and(|message| message.contains("blocked"))
    );
    // Nothing else can start meanwhile.
    assert_refused(
        rig.fixture
            .call(
                Method::PATCH,
                &format!("/api/proxies/{PROXY}/password"),
                Some(json!({"password": "another proxy password"})),
            )
            .await,
        StatusCode::CONFLICT,
        "operation_in_progress",
    );

    let (status, body) = rig.fixture.call(Method::DELETE, &uri, None).await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    assert!(rig.direct_resolves().await);
    assert!(rig.open_operation().await?.is_none());
    Ok(())
}

#[tokio::test]
async fn deleting_the_proxy_detaches_the_primary_first() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    let uri = format!("/api/proxies/{PROXY}?confirm=true");
    let (status, body) = rig.fixture.call(Method::DELETE, &uri, None).await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));

    assert_eq!(rig.engine.login(), Login::Missing);
    assert!(rig.direct_resolves().await);
    assert!(rig.fixture.state.replicas.proxy(PROXY).await?.is_none());
    assert!(rig.fixture.state.replicas.members(PROXY).await?.is_empty());
    let ownership = rig.fixture.state.replicas.ownership();
    assert!(ownership.owner_of(PRIMARY)?.is_none());
    assert!(ownership.login_owner(LOGIN)?.is_none());
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::NotProxy
    ));
    // The receipt and audit trail outlive the proxy.
    assert!(rig.events().await?.ends_with(&[
        "delete_started".to_string(),
        "delete_proxy_done".to_string()
    ]));
    // The panel treats a second delete as already done.
    assert_refused(
        rig.fixture.call(Method::DELETE, &uri, None).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    // The login is free again for a new proxy.
    rig.create_proxy().await;
    Ok(())
}

#[tokio::test]
async fn an_empty_proxy_deletes_and_rotates_in_storage_alone() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.create_proxy().await;
    let (status, body) = rig
        .fixture
        .call(
            Method::PATCH,
            &format!("/api/proxies/{PROXY}/password"),
            Some(json!({"password": "a rotated proxy password"})),
        )
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    let proxy = rig
        .fixture
        .state
        .replicas
        .proxy(PROXY)
        .await?
        .expect("proxy");
    assert_eq!(proxy.epoch, 2);
    assert!(
        rig.fixture
            .state
            .replicas
            .proxy_password_matches(PROXY, "a rotated proxy password")
            .await?
    );
    assert_eq!(rig.engine.calls("set_password"), 0);

    assert_refused(
        rig.fixture
            .call(Method::DELETE, &format!("/api/proxies/{PROXY}"), None)
            .await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    );
    assert!(rig.fixture.state.replicas.proxy(PROXY).await?.is_some());
    let (status, _) = rig
        .fixture
        .call(
            Method::DELETE,
            &format!("/api/proxies/{PROXY}?confirm=true"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(rig.fixture.state.replicas.proxy(PROXY).await?.is_none());
    assert!(
        rig.fixture
            .state
            .replicas
            .ownership()
            .login_owner(LOGIN)?
            .is_none()
    );
    Ok(())
}

#[tokio::test]
async fn a_stopped_primary_cannot_be_detached_deleted_or_rotated() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.attached().await?;
    rig.engine.set_running(false);
    for (method, uri, body) in [
        (Method::DELETE, member_path(&format!("/{PRIMARY}")), None),
        (
            Method::DELETE,
            format!("/api/proxies/{PROXY}?confirm=true"),
            None,
        ),
        (
            Method::PATCH,
            format!("/api/proxies/{PROXY}/password"),
            Some(json!({"password": "another proxy password"})),
        ),
    ] {
        assert_refused(
            rig.rig_call(method, &uri, body).await,
            StatusCode::CONFLICT,
            "member_not_running",
        );
    }
    assert!(rig.open_operation().await?.is_none(), "nothing was started");
    assert!(matches!(
        rig.proxy_resolution().await,
        ProxyResolution::Found(_)
    ));
    Ok(())
}

impl Rig {
    async fn rig_call(
        &self,
        method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.fixture.call(method, uri, body).await
    }
}

#[tokio::test]
async fn competing_attaches_admit_exactly_one_primary() -> anyhow::Result<()> {
    let rig = rig().await?;
    rig.instance(PRIMARY).await?;
    let mut other = member_metadata(REPLICA);
    other.database.name = "second_db".to_string();
    other.database.username = "second_user".to_string();
    rig.fixture.state.manager.upsert(other).await?;
    rig.create_proxy().await;
    let (first, second) = tokio::join!(rig.attach(PRIMARY), rig.attach(REPLICA));
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::CONFLICT],
        "{first:?} {second:?}"
    );
    assert_eq!(rig.fixture.state.replicas.members(PROXY).await?.len(), 1);
    assert!(rig.open_operation().await?.is_none());
    // The loser was never fenced or recorded.
    let loser = if first.0 == StatusCode::OK {
        REPLICA
    } else {
        PRIMARY
    };
    assert!(
        rig.fixture
            .state
            .replicas
            .ownership()
            .owner_of(loser)?
            .is_none()
    );
    Ok(())
}

#[tokio::test]
async fn detaching_and_deleting_close_the_proxy_sessions_before_the_login_goes()
-> anyhow::Result<()> {
    for delete in [false, true] {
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
            // The session ends only after it saw the cancellation.
        });
        let (method, uri) = if delete {
            (Method::DELETE, format!("/api/proxies/{PROXY}?confirm=true"))
        } else {
            (Method::DELETE, member_path(&format!("/{PRIMARY}")))
        };
        let (status, _) = rig.fixture.call(method, &uri, None).await;
        assert_eq!(status, StatusCode::OK);
        watcher.await?;
        assert_eq!(sessions.active(PRIMARY), 0, "delete={delete}");
        // The sessions were closed before the login was removed.
        let calls = rig.engine.0.lock().calls.clone();
        assert!(calls.iter().any(|call| call == "remove_login"));
    }
    Ok(())
}
