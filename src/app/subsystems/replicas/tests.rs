use axum::{
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tower::ServiceExt;

use super::*;
use crate::{
    auth::api_token::ApiToken,
    config::{Config, ReplicasConfig},
    databases::protocol::Protocol,
    routes::http::router::build_router,
    server::{
        manager::InstanceManager, placement::DeploymentMode, state::InstanceStore, test_support,
    },
    storage::{
        repositories::{InstanceRepository, MemberRole, MemberState, NewMember, NewProxy},
        sqlite,
        test_support::seed_dedicated_instance,
    },
    subsystems::test_support as state_support,
};

pub(crate) const SERVER: &str = "0b5c7f1e-3d0a-4e0a-8b8d-5d1d2b9a0c02";
pub(crate) const PROXY: &str = "6f1d4b0a-6a49-4c3e-9d7e-0a1f6a0b1c01";
pub(crate) const LOGIN: &str = "px_0123456789abcdef0123";
pub(crate) const PASSWORD: &str = "a long enough proxy password";
pub(crate) const PRIMARY: &str = "11111111-1111-4111-8111-111111111111";
pub(crate) const REPLICA: &str = "22222222-2222-4222-8222-222222222222";
pub(crate) const NOW: &str = "2026-11-27T12:00:00Z";

pub(crate) struct Fixture {
    pub(crate) state: crate::routes::http::router::AppState,
    pub(crate) pool: SqlitePool,
    pub(crate) store: InstanceStore,
    pub(crate) _dir: tempfile::TempDir,
}

pub(crate) fn config(enabled: bool) -> Config {
    Config {
        remote: "https://panel.example.com".to_string(),
        token_id: "panel".to_string(),
        token: "secret".to_string(),
        jwt_signing_key: "test-jwt-signing-key-at-least-32-bytes".to_string(),
        replicas: ReplicasConfig {
            enabled,
            public_host: "db.example.com".to_string(),
            public_port: None,
        },
        ..Config::default()
    }
}

pub(crate) async fn fixture_with(
    enabled: bool,
    api_token: Option<ApiToken>,
) -> anyhow::Result<Fixture> {
    fixture_engine(enabled, api_token, None).await
}

pub(crate) async fn fixture_engine(
    enabled: bool,
    api_token: Option<ApiToken>,
    engine: Option<engine::EngineHandle>,
) -> anyhow::Result<Fixture> {
    let dir = tempfile::tempdir()?;
    let mut config = config(enabled);
    config.paths.volumes = dir.path().join("volumes").display().to_string();
    config.paths.backups = dir.path().join("backups").display().to_string();
    build_fixture(
        dir,
        config,
        api_token,
        engine,
        InstanceStore::default(),
        crate::runtime::docker::DockerRuntime::offline_for_tests(&Default::default(), false),
    )
    .await
}

pub(crate) async fn build_fixture(
    dir: tempfile::TempDir,
    config: Config,
    api_token: Option<ApiToken>,
    engine: Option<engine::EngineHandle>,
    store: InstanceStore,
    docker: crate::runtime::docker::DockerRuntime,
) -> anyhow::Result<Fixture> {
    let pool = sqlite::connect(dir.path()).await?;
    let manager = InstanceManager::new(store.clone(), InstanceRepository::new(pool.clone()));
    let api_token = api_token.unwrap_or_else(|| ApiToken::from_config(&config));
    let state = state_support::state_with_runtime(
        config,
        dir.path().join("config.yml"),
        api_token,
        store.clone(),
        manager,
        pool.clone(),
        (docker, engine),
    );
    Ok(Fixture {
        state,
        pool,
        store,
        _dir: dir,
    })
}

pub(crate) async fn fixture(enabled: bool) -> anyhow::Result<Fixture> {
    fixture_with(enabled, None).await
}

impl Fixture {
    pub(crate) async fn call(
        &self,
        method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.call_as(method, uri, body, Some("secret")).await
    }

    pub(crate) async fn call_as(
        &self,
        method: Method,
        uri: &str,
        body: Option<Value>,
        token: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, "panel.example.com");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = match body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .expect("request should build");
        let response = build_router(self.state.clone())
            .oneshot(request)
            .await
            .expect("router should answer");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("body should read");
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    pub(crate) async fn instance(&self, id: &str, protocol: Protocol, mode: DeploymentMode) {
        seed_dedicated_instance(&self.pool, id, NOW).await;
        let mut metadata = test_support::metadata(id, protocol);
        metadata.deployment_mode = mode;
        metadata.database.username = format!("user_{id}");
        self.store.upsert(metadata).await;
    }

    pub(crate) async fn proxy(&self) -> anyhow::Result<()> {
        self.state
            .replicas
            .insert_proxy(&NewProxy {
                proxy_id: PROXY,
                server_id: SERVER,
                protocol: "postgres",
                username: LOGIN,
                password: PASSWORD,
                public_host: "db.example.com",
                public_port: 5432,
                created_at: NOW,
            })
            .await?;
        Ok(())
    }

    pub(crate) async fn member(
        &self,
        id: &str,
        role: MemberRole,
        state: MemberState,
    ) -> anyhow::Result<()> {
        self.instance(id, Protocol::Postgres, DeploymentMode::Dedicated)
            .await;
        self.state
            .replicas
            .insert_member(&NewMember {
                instance_id: id,
                proxy_id: PROXY,
                role,
                state,
                joined_at: NOW,
            })
            .await?;
        Ok(())
    }
}

pub(crate) fn create_body() -> Value {
    json!({
        "proxy_id": PROXY,
        "server_id": SERVER,
        "protocol": "postgres",
        "username": LOGIN,
        "password": PASSWORD,
    })
}

pub(crate) fn member_path(suffix: &str) -> String {
    format!("/api/proxies/{PROXY}/members{suffix}")
}

#[track_caller]
pub(crate) fn assert_refused(result: (StatusCode, Value), status: StatusCode, code: &str) {
    assert_eq!(result.0, status, "{:?}", result.1);
    assert_eq!(result.1["code"], code, "{:?}", result.1);
}

#[tokio::test]
pub(crate) async fn every_route_answers_replicas_disabled_while_the_feature_is_off()
-> anyhow::Result<()> {
    let fixture = fixture(false).await?;
    let member = member_path(&format!("/{PRIMARY}"));
    let routes = [
        (
            Method::POST,
            "/api/proxies".to_string(),
            Some(create_body()),
        ),
        // Malformed bodies and missing confirmation must not be reported before the gate.
        (
            Method::POST,
            "/api/proxies".to_string(),
            Some(json!({"bogus": 1})),
        ),
        (Method::DELETE, format!("/api/proxies/{PROXY}"), None),
        (
            Method::DELETE,
            format!("/api/proxies/{PROXY}?confirm=true"),
            None,
        ),
        (
            Method::DELETE,
            "/api/proxies/not-a-uuid?confirm=true".to_string(),
            None,
        ),
        (
            Method::PATCH,
            format!("/api/proxies/{PROXY}/password"),
            Some(json!({"password": "short"})),
        ),
        (Method::GET, member_path(""), None),
        (
            Method::POST,
            member_path(""),
            Some(json!({"instance_id": PRIMARY, "role": "primary", "wipe": false})),
        ),
        (Method::DELETE, member.clone(), None),
        (Method::POST, format!("{member}/primary"), Some(json!({}))),
    ];
    for (method, uri, body) in routes {
        let result = fixture.call(method.clone(), &uri, body).await;
        assert_refused(result, StatusCode::FORBIDDEN, "replicas_disabled");
    }
    Ok(())
}

#[tokio::test]
pub(crate) async fn authentication_and_scope_come_before_the_feature_gate() -> anyhow::Result<()> {
    let fixture = fixture(false).await?;
    let (status, _) = fixture
        .call_as(Method::GET, &member_path(""), None, None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = fixture
        .call_as(Method::GET, &member_path(""), None, Some("wrong"))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let read_only = ApiToken::with_scopes("reader", "reader-token", &[scopes::INSTANCES_READ]);
    let fixture = self::fixture_with(true, Some(read_only)).await?;
    let result = fixture
        .call_as(Method::GET, &member_path(""), None, Some("reader-token"))
        .await;
    // Allowed to read, then the proxy does not exist.
    assert_refused(result, StatusCode::NOT_FOUND, "not_found");
    let result = fixture
        .call_as(
            Method::DELETE,
            &format!("/api/proxies/{PROXY}?confirm=true"),
            None,
            Some("reader-token"),
        )
        .await;
    assert_refused(result, StatusCode::FORBIDDEN, "forbidden");

    let write_only = ApiToken::with_scopes("writer", "writer-token", &[scopes::INSTANCES_WRITE]);
    let fixture = self::fixture_with(true, Some(write_only)).await?;
    let result = fixture
        .call_as(Method::GET, &member_path(""), None, Some("writer-token"))
        .await;
    assert_refused(result, StatusCode::FORBIDDEN, "forbidden");
    Ok(())
}

#[tokio::test]
pub(crate) async fn system_reports_proxies_when_enabled_and_the_tether_state() -> anyhow::Result<()>
{
    for enabled in [false, true] {
        let fixture = fixture(enabled).await?;
        let (status, body) = fixture.call(Method::GET, "/api/system", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["replica_proxies"], enabled, "enabled={enabled}");
        assert_eq!(body["tether"], json!({"enabled": false}));
    }
    let mut tethered = config(true);
    tethered.tether.enabled = true;
    tethered.tether.node = "node-a".to_string();
    assert_eq!(
        serde_json::to_value(crate::subsystems::system::TetherReport::from_config(
            &tethered
        ))?,
        json!({"enabled": true, "node": "node-a"})
    );
    Ok(())
}

#[tokio::test]
pub(crate) async fn create_validates_then_persists_and_reserves_the_login() -> anyhow::Result<()> {
    let fixture = fixture(true).await?;
    let (status, body) = fixture
        .call(Method::POST, "/api/proxies", Some(create_body()))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        body,
        json!({"proxy_id": PROXY, "public_host": "db.example.com", "public_port": 5433})
    );
    let stored = fixture.state.replicas.proxy(PROXY).await?.expect("proxy");
    assert_eq!((stored.username.as_str(), stored.fenced), (LOGIN, true));
    assert_eq!(
        fixture.state.replicas.ownership().login_owner(LOGIN)?,
        Some(PROXY.to_string())
    );
    let events = fixture.state.replicas.audit_events(PROXY).await?;
    assert_eq!(events.len(), 1);
    assert_eq!(
        (events[0].0.as_str(), events[0].2.as_str()),
        ("create_proxy", "panel")
    );

    let mut redis = create_body();
    redis["protocol"] = json!("redis");
    assert_refused(
        fixture
            .call(Method::POST, "/api/proxies", Some(redis))
            .await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "unsupported_replica_engine",
    );
    for (field, value) in [
        ("proxy_id", json!("nope")),
        ("server_id", json!("nope")),
        ("username", json!("px_UPPERCASE0123456789")),
        ("username", json!("px_0123")),
        ("username", json!("app_user")),
        ("password", json!("short")),
        ("password", json!("has a\nline break in it")),
    ] {
        let mut body = create_body();
        body[field] = value.clone();
        assert_refused(
            fixture.call(Method::POST, "/api/proxies", Some(body)).await,
            StatusCode::BAD_REQUEST,
            "bad_request",
        );
    }
    let mut unknown = create_body();
    unknown["extra"] = json!(true);
    let (status, _) = fixture
        .call(Method::POST, "/api/proxies", Some(unknown))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    Ok(())
}

#[tokio::test]
pub(crate) async fn create_refuses_a_login_that_an_ordinary_instance_already_uses()
-> anyhow::Result<()> {
    let fixture = fixture(true).await?;
    fixture
        .instance(PRIMARY, Protocol::Postgres, DeploymentMode::Dedicated)
        .await;
    let mut taken = test_support::metadata(PRIMARY, Protocol::Postgres);
    taken.database.username = LOGIN.to_string();
    fixture.store.upsert(taken).await;
    assert_refused(
        fixture
            .call(Method::POST, "/api/proxies", Some(create_body()))
            .await,
        StatusCode::CONFLICT,
        "login_in_use",
    );
    Ok(())
}

#[tokio::test]
pub(crate) async fn create_replays_an_identical_proxy_and_conflicts_on_a_different_one()
-> anyhow::Result<()> {
    let fixture = fixture(true).await?;
    fixture.proxy().await?;
    let (status, body) = fixture
        .call(Method::POST, "/api/proxies", Some(create_body()))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"proxy_id": PROXY, "public_host": "db.example.com", "public_port": 5432})
    );

    let mut other_password = create_body();
    other_password["password"] = json!("a different proxy password");
    let mut other_server = create_body();
    other_server["server_id"] = json!("33333333-3333-4333-8333-333333333333");
    let mut other_proxy = create_body();
    other_proxy["proxy_id"] = json!("44444444-4444-4444-8444-444444444444");
    for body in [other_password, other_server, other_proxy] {
        assert_refused(
            fixture.call(Method::POST, "/api/proxies", Some(body)).await,
            StatusCode::CONFLICT,
            "proxy_conflict",
        );
    }
    Ok(())
}

#[tokio::test]
pub(crate) async fn an_absent_proxy_is_404_and_a_disabled_node_never_is() -> anyhow::Result<()> {
    let enabled = fixture(true).await?;
    for (method, uri, body) in [
        (
            Method::DELETE,
            format!("/api/proxies/{PROXY}?confirm=true"),
            None,
        ),
        (
            Method::PATCH,
            format!("/api/proxies/{PROXY}/password"),
            Some(json!({"password": PASSWORD})),
        ),
        (Method::GET, member_path(""), None),
        (Method::DELETE, member_path(&format!("/{PRIMARY}")), None),
        (
            Method::POST,
            member_path(&format!("/{PRIMARY}/primary")),
            Some(json!({})),
        ),
    ] {
        assert_refused(
            enabled.call(method, &uri, body).await,
            StatusCode::NOT_FOUND,
            "not_found",
        );
    }
    assert_refused(
        enabled
            .call(Method::DELETE, &format!("/api/proxies/{PROXY}"), None)
            .await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    );
    assert_refused(
        enabled
            .call(Method::GET, "/api/proxies/not-a-uuid/members", None)
            .await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    );
    Ok(())
}

#[tokio::test]
pub(crate) async fn existing_proxies_are_listed_with_their_replicas_live_state()
-> anyhow::Result<()> {
    let fixture = fixture(true).await?;
    fixture.proxy().await?;
    let (status, body) = fixture.call(Method::GET, &member_path(""), None).await;
    assert_eq!((status, body), (StatusCode::OK, json!({"members": []})));

    fixture
        .member(PRIMARY, MemberRole::Primary, MemberState::Ready)
        .await?;
    fixture
        .member(REPLICA, MemberRole::Replica, MemberState::NotRunning)
        .await?;
    let (status, body) = fixture.call(Method::GET, &member_path(""), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"members": [
            {"instance_id": PRIMARY, "state": "ready"},
            {"instance_id": REPLICA, "state": "not_running"},
        ]})
    );

    // A roster entry alone cannot authorize recovery of a missing container.
    assert_refused(
        fixture
            .call(
                Method::POST,
                &member_path(&format!("/{PRIMARY}/primary")),
                Some(json!({})),
            )
            .await,
        StatusCode::CONFLICT,
        "identity_mismatch",
    );
    // A primary with followers cannot be removed.
    assert_refused(
        fixture
            .call(Method::DELETE, &member_path(&format!("/{PRIMARY}")), None)
            .await,
        StatusCode::CONFLICT,
        "primary_has_replicas",
    );
    // Membership of another proxy's database is not membership here.
    assert_refused(
        fixture
            .call(
                Method::DELETE,
                &member_path("/55555555-5555-4555-8555-555555555555"),
                None,
            )
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    // The proxy and members are untouched.
    assert_eq!(fixture.state.replicas.members(PROXY).await?.len(), 2);
    Ok(())
}

#[tokio::test]
pub(crate) async fn adding_a_member_refuses_unsupported_instances_with_distinct_errors()
-> anyhow::Result<()> {
    let fixture = fixture(true).await?;
    let add = |id: &str, role: &str, wipe: bool| {
        (
            Method::POST,
            member_path(""),
            Some(json!({"instance_id": id, "role": role, "wipe": wipe})),
        )
    };
    let mysql = "66666666-6666-4666-8666-666666666666";
    let shared = "77777777-7777-4777-8777-777777777777";
    fixture
        .instance(mysql, Protocol::Mysql, DeploymentMode::Dedicated)
        .await;
    fixture
        .instance(shared, Protocol::Postgres, DeploymentMode::Shared)
        .await;
    for (id, status, code) in [
        (
            mysql,
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_replica_engine",
        ),
        (
            shared,
            StatusCode::UNPROCESSABLE_ENTITY,
            "shared_member_unsupported",
        ),
        (
            PRIMARY,
            StatusCode::UNPROCESSABLE_ENTITY,
            "instance_not_local",
        ),
    ] {
        let (method, uri, body) = add(id, "primary", false);
        // These hold for any proxy, so they are reported even before the proxy exists.
        assert_refused(fixture.call(method, &uri, body).await, status, code);
    }

    let (method, uri, body) = add(PRIMARY, "primary", true);
    assert_refused(
        fixture.call(method, &uri, body).await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    );
    let (method, uri, body) = add("nope", "primary", false);
    assert_refused(
        fixture.call(method, &uri, body).await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    );
    let (status, _) = fixture
        .call(
            Method::POST,
            &member_path(""),
            Some(json!({"instance_id": PRIMARY, "role": "leader"})),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // A local dedicated PostgreSQL instance passes the instance checks and then needs a proxy.
    fixture
        .instance(PRIMARY, Protocol::Postgres, DeploymentMode::Dedicated)
        .await;
    let (method, uri, body) = add(PRIMARY, "primary", false);
    assert_refused(
        fixture.call(method, &uri, body).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    // With a proxy, the container's owning server cannot be read on an offline engine.
    fixture.proxy().await?;
    let (method, uri, body) = add(PRIMARY, "primary", false);
    assert_refused(
        fixture.call(method, &uri, body).await,
        StatusCode::CONFLICT,
        "member_owner_unverified",
    );
    Ok(())
}

#[tokio::test]
pub(crate) async fn owner_verification_distinguishes_missing_from_foreign() {
    assert!(admission::verify_owner(Some(SERVER), SERVER).is_ok());
    assert!(admission::verify_owner(Some(&SERVER.to_uppercase()), SERVER).is_ok());
    let missing = admission::verify_owner(None, SERVER).expect_err("no label");
    assert_eq!(missing.status(), StatusCode::CONFLICT);
    for label in ["33333333-3333-4333-8333-333333333333", "not a uuid"] {
        let foreign = admission::verify_owner(Some(label), SERVER).expect_err("other server");
        assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
pub(crate) async fn group_rules_cover_primary_first_one_primary_and_one_group() -> anyhow::Result<()>
{
    let fixture = fixture(true).await?;
    fixture.proxy().await?;
    let proxy = fixture.state.replicas.proxy(PROXY).await?.expect("proxy");
    let check = |id: &'static str, role| {
        let state = fixture.state.clone();
        let proxy = proxy.clone();
        async move { admission::check_membership(&state, &proxy, id, role).await }
    };
    let code = |result: Result<(), crate::routes::http::response::ApiError>| {
        result.expect_err("should refuse").to_string()
    };

    assert!(check(PRIMARY, MemberRole::Primary).await.is_ok());
    assert!(code(check(REPLICA, MemberRole::Replica).await).contains("primary before"));

    fixture
        .member(PRIMARY, MemberRole::Primary, MemberState::Ready)
        .await?;
    assert!(check(REPLICA, MemberRole::Replica).await.is_ok());
    assert!(code(check(REPLICA, MemberRole::Primary).await).contains("already has a primary"));
    assert!(code(check(PRIMARY, MemberRole::Replica).await).contains("already belongs"));
    Ok(())
}
