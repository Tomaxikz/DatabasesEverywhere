//! How the gateway resolves replica-proxy logins, and that every other login resolves
//! exactly as it did before proxies existed.

use crate::{
    databases::protocol::Protocol,
    gateway::{
        protocols::qdrant::QdrantRouteKey, resolver::RouteResolver, sessions::TenantSessions,
    },
    server::{
        metadata::{InstanceMetadata, InstanceStatus},
        proxy_routes::{ProxyResolution, ProxyRouteSpec},
        state::{DatabaseRouteResolution, InstanceStore},
        test_support,
    },
    subsystems::monitoring::resources::ResourceCache,
    utils::backend::BackendEndpoint,
};

const PROXY: &str = "6f1d4b0a-6a49-4c3e-9d7e-0a1f6a0b1c01";
const LOGIN: &str = "px_0123456789abcdef0123";
const PRIMARY: &str = "11111111-1111-4111-8111-111111111111";

fn primary_metadata() -> InstanceMetadata {
    let mut metadata = test_support::metadata(PRIMARY, Protocol::Postgres);
    metadata.runtime_id = PRIMARY.to_string();
    metadata.database.name = "app_db".to_string();
    metadata.database.username = "app_user".to_string();
    metadata.backend = BackendEndpoint::UnixSocket {
        socket_path: "/run/dbev/primary/.s.PGSQL.5432".to_string(),
    };
    metadata
}

fn spec(metadata: &InstanceMetadata) -> ProxyRouteSpec {
    ProxyRouteSpec {
        proxy_id: PROXY.to_string(),
        epoch: 1,
        login: LOGIN.to_string(),
        database: "app_db".to_string(),
        primary_id: PRIMARY.to_string(),
        generation: metadata.created_at.clone(),
        endpoint: metadata.backend.clone(),
    }
}

fn resolver(store: &InstanceStore) -> (RouteResolver, TenantSessions) {
    let sessions = TenantSessions::default();
    let resolver = RouteResolver::new(
        store.clone(),
        ResourceCache::default(),
        QdrantRouteKey::new(b"proxy-test"),
        sessions.clone(),
    );
    (resolver, sessions)
}

/// A proxy with its primary enrolled and its route open.
async fn open_proxy() -> (InstanceStore, RouteResolver, TenantSessions) {
    let store = InstanceStore::default();
    let ownership = store.ownership();
    ownership.insert_member(PRIMARY, PROXY);
    ownership.insert_login(LOGIN, PROXY);
    let metadata = primary_metadata();
    store.upsert(metadata.clone()).await;
    assert!(store.publish_proxy_route(spec(&metadata)).await);
    let (resolver, sessions) = resolver(&store);
    (store, resolver, sessions)
}

fn startup_packet(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut bytes = vec![0, 0, 0, 0];
    bytes.extend_from_slice(&196_608_i32.to_be_bytes());
    for (key, value) in fields {
        bytes.extend_from_slice(key.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
    }
    bytes.push(0);
    let len = u32::try_from(bytes.len()).expect("small packet");
    bytes[..4].copy_from_slice(&len.to_be_bytes());
    bytes
}

async fn resolve(
    resolver: &RouteResolver,
    database: Option<&str>,
    packet: &[u8],
) -> DatabaseRouteResolution<crate::gateway::resolver::PendingPostgresRoute> {
    resolver
        .resolve_proxy_postgres(LOGIN, database, packet)
        .await
}

#[tokio::test]
async fn a_proxy_login_resolves_to_its_primary_with_the_physical_database() {
    let (_store, resolver, sessions) = open_proxy().await;
    assert!(resolver.is_proxy_login(LOGIN));
    for database in [None, Some(""), Some(LOGIN), Some("app_db")] {
        let packet = startup_packet(&[("user", LOGIN)]);
        let DatabaseRouteResolution::Found {
            database: routed,
            target,
        } = resolve(&resolver, database, &packet).await
        else {
            panic!("{database:?} should route");
        };
        assert_eq!(routed, "app_db");
        // Accounting is the primary's logical instance, pending until authenticated.
        assert_eq!(target.target.instance_id, PRIMARY);
        assert_eq!(target.proxy_login.as_deref(), Some(LOGIN));
        assert_eq!(sessions.active(PRIMARY), 1);
        assert_eq!(
            target.connection_limit, None,
            "a dedicated primary has no gateway quota"
        );
        assert!(resolver.check_is_current(&target.check()).await);
        drop(target);
        assert_eq!(
            sessions.active(PRIMARY),
            0,
            "a rejected handshake keeps nothing"
        );
    }
}

#[tokio::test]
async fn other_databases_duplicate_identity_keys_and_replication_do_not_route() {
    let (_store, resolver, sessions) = open_proxy().await;
    let plain = startup_packet(&[("user", LOGIN)]);
    for database in [Some("postgres"), Some("other_tenant"), Some("template1")] {
        assert!(matches!(
            resolve(&resolver, database, &plain).await,
            DatabaseRouteResolution::NotFound
        ));
    }
    for packet in [
        startup_packet(&[("user", LOGIN), ("user", "app_user")]),
        startup_packet(&[("user", LOGIN), ("database", "a"), ("database", "app_db")]),
        startup_packet(&[("user", LOGIN), ("replication", "database")]),
        startup_packet(&[("user", LOGIN), ("replication", "true")]),
        b"\0\0\0\x08\0\x03\0\0".to_vec(),
    ] {
        assert!(matches!(
            resolve(&resolver, None, &packet).await,
            DatabaseRouteResolution::NotFound
        ));
    }
    assert_eq!(sessions.active(PRIMARY), 0, "no refusal opened a session");
}

#[tokio::test]
async fn a_reserved_login_without_an_open_route_ends_resolution() {
    let store = InstanceStore::default();
    store.ownership().insert_login(LOGIN, PROXY);
    let (resolver, _sessions) = resolver(&store);
    assert!(resolver.is_proxy_login(LOGIN));
    assert!(matches!(
        resolve(&resolver, None, &startup_packet(&[("user", LOGIN)])).await,
        DatabaseRouteResolution::NotFound
    ));
    assert!(matches!(
        store.resolve_proxy_login(LOGIN, None).await,
        ProxyResolution::Closed
    ));
}

#[tokio::test]
async fn ordinary_logins_resolve_exactly_as_without_proxies() {
    let store = InstanceStore::default();
    let mut ordinary = test_support::metadata("ordinary", Protocol::Postgres);
    ordinary.database.name = "other_db".to_string();
    ordinary.database.username = "other_user".to_string();
    store.upsert(ordinary).await;
    let before = |store: &InstanceStore| {
        let store = store.clone();
        async move {
            matches!(
                store.resolve_postgres("other_user", Some("other_db")).await,
                DatabaseRouteResolution::Found { .. }
            )
        }
    };
    assert!(before(&store).await);
    assert!(!store.is_proxy_login("other_user"));
    assert!(matches!(
        store
            .resolve_proxy_login("other_user", Some("other_db"))
            .await,
        ProxyResolution::NotProxy
    ));

    // With a proxy present, the ordinary login still resolves identically.
    let ownership = store.ownership();
    ownership.insert_member(PRIMARY, PROXY);
    ownership.insert_login(LOGIN, PROXY);
    let metadata = primary_metadata();
    store.upsert(metadata.clone()).await;
    assert!(store.publish_proxy_route(spec(&metadata)).await);
    assert!(before(&store).await);
    let (resolver, _) = resolver(&store);
    assert!(!resolver.is_proxy_login("other_user"));
    assert!(matches!(
        resolver
            .resolve_postgres("other_user", Some("other_db"))
            .await,
        DatabaseRouteResolution::Found { .. }
    ));
}

#[tokio::test]
async fn an_ordinary_instance_cannot_be_published_under_a_reserved_proxy_login() {
    let store = InstanceStore::default();
    store.ownership().insert_login(LOGIN, PROXY);
    let mut squatter = test_support::metadata("squatter", Protocol::Postgres);
    squatter.database.name = "squat_db".to_string();
    squatter.database.username = LOGIN.to_string();
    // An import or recovery path republishes it; the reserved namespace keeps it closed.
    store.upsert(squatter.clone()).await;
    assert!(store.routes_fenced("squatter").await);
    assert!(matches!(
        store.resolve_postgres(LOGIN, Some("squat_db")).await,
        DatabaseRouteResolution::NotFound
    ));
    store.open_routes(squatter).await;
    assert!(matches!(
        store.resolve_postgres(LOGIN, Some("squat_db")).await,
        DatabaseRouteResolution::NotFound
    ));
}

#[tokio::test]
async fn a_route_check_fails_after_withdrawal_republish_fence_stop_or_removal() {
    for action in [
        "withdraw",
        "republish_new_generation",
        "fence",
        "stop",
        "remove",
    ] {
        let (store, resolver, _sessions) = open_proxy().await;
        let packet = startup_packet(&[("user", LOGIN)]);
        let DatabaseRouteResolution::Found { target, .. } = resolve(&resolver, None, &packet).await
        else {
            panic!("should route");
        };
        let check = target.check();
        assert!(resolver.check_is_current(&check).await);
        match action {
            "withdraw" => {
                store.withdraw_proxy_route(LOGIN).await;
            }
            "republish_new_generation" => {
                let mut replaced = primary_metadata();
                replaced.created_at = "2026-03-03T00:00:00Z".to_string();
                store.upsert(replaced).await;
            }
            "fence" => {
                store.fence_routes(PRIMARY).await;
            }
            "stop" => {
                let mut stopped = primary_metadata();
                stopped.status = InstanceStatus::Stopped;
                store.upsert(stopped).await;
            }
            _ => {
                store.remove(PRIMARY).await;
            }
        }
        assert!(!resolver.check_is_current(&check).await, "{action}");
        assert!(
            matches!(
                store.resolve_proxy_login(LOGIN, None).await,
                ProxyResolution::Closed
            ),
            "{action}"
        );
    }
}

#[tokio::test]
async fn republishing_an_unchanged_primary_keeps_the_route_and_its_revision() {
    let (store, resolver, _sessions) = open_proxy().await;
    let packet = startup_packet(&[("user", LOGIN)]);
    let DatabaseRouteResolution::Found { target, .. } = resolve(&resolver, None, &packet).await
    else {
        panic!("should route");
    };
    let check = target.check();
    let mut touched = primary_metadata();
    touched.updated_at = "2026-04-04T00:00:00Z".to_string();
    store.upsert(touched).await;
    assert!(resolver.check_is_current(&check).await);
    // A route is only ever opened for an owned primary at its verified generation.
    let metadata = primary_metadata();
    store.ownership().remove_member(PRIMARY);
    assert!(!store.publish_proxy_route(spec(&metadata)).await);
}

#[tokio::test]
async fn a_taken_route_comes_back_with_its_own_revision_only_while_everything_still_holds() {
    let (store, _resolver, _sessions) = open_proxy().await;
    let revision = |store: &InstanceStore| {
        let store = store.clone();
        async move {
            match store.resolve_proxy_login(LOGIN, None).await {
                ProxyResolution::Found(target) => Some(target.proxy_revision),
                _ => None,
            }
        }
    };
    let before = revision(&store).await.expect("open");
    let taken = store.take_proxy_route(LOGIN).await.expect("a route");
    assert_eq!(revision(&store).await, None);
    assert!(store.restore_proxy_route(taken.clone()).await);
    assert_eq!(revision(&store).await, Some(before), "exactly as it was");
    // Not while another route already serves the login, nor after the primary changed.
    assert!(!store.restore_proxy_route(taken.clone()).await);
    store.take_proxy_route(LOGIN).await;
    let mut replaced = primary_metadata();
    replaced.created_at = "2026-03-03T00:00:00Z".to_string();
    store.upsert(replaced).await;
    assert!(!store.restore_proxy_route(taken.clone()).await);
    // Nor once the group no longer owns the primary.
    store.upsert(primary_metadata()).await;
    store.ownership().remove_member(PRIMARY);
    assert!(!store.restore_proxy_route(taken).await);
}

#[tokio::test]
async fn a_refused_enrollment_gives_the_direct_route_back_as_it_was() {
    let store = InstanceStore::default();
    let metadata = primary_metadata();
    store.upsert(metadata.clone()).await;
    let direct = |store: &InstanceStore| {
        let store = store.clone();
        async move {
            matches!(
                store.resolve_postgres("app_user", Some("app_db")).await,
                DatabaseRouteResolution::Found { .. }
            )
        }
    };
    assert!(direct(&store).await);
    let prior = store
        .fence_for_enrollment(PRIMARY)
        .await
        .expect("a loaded instance");
    assert!(!direct(&store).await);
    store.restore_after_refused_enrollment(PRIMARY, prior).await;
    assert!(direct(&store).await);

    // A route that was already fenced stays fenced, and an earlier pin stays pinned.
    store.fence_routes(PRIMARY).await;
    let prior = store.fence_for_enrollment(PRIMARY).await.expect("loaded");
    assert!(prior.was_fenced && !prior.was_pinned);
    store.restore_after_refused_enrollment(PRIMARY, prior).await;
    assert!(!direct(&store).await);
    assert!(store.fence_for_enrollment("absent").await.is_none());
}

#[tokio::test]
async fn handing_a_member_back_lifts_only_its_own_fence_and_reports_what_serves() {
    use crate::server::proxy_routes::StandaloneRoute;
    let store = InstanceStore::default();
    let generation = primary_metadata().created_at;
    // Not loaded: nothing is decided.
    assert!(matches!(
        store.hand_back_routes(PRIMARY, &generation).await,
        StandaloneRoute::Pending(_)
    ));
    store.upsert(primary_metadata()).await;
    store.pin_routes_fenced(PRIMARY).await;
    // Another runtime generation: the claim is not about this instance; the fence stays.
    assert!(matches!(
        store
            .hand_back_routes(PRIMARY, "2020-01-01T00:00:00Z")
            .await,
        StandaloneRoute::Pending(_)
    ));
    assert!(store.routes_fenced(PRIMARY).await);
    // A group that owns the instance again keeps its fence: an old handoff cannot clear it.
    store.ownership().insert_member(PRIMARY, PROXY);
    assert!(matches!(
        store.hand_back_routes(PRIMARY, &generation).await,
        StandaloneRoute::Pending(_)
    ));
    assert!(store.routes_fenced(PRIMARY).await);
    store.ownership().remove_member(PRIMARY);
    assert_eq!(
        store.hand_back_routes(PRIMARY, &generation).await,
        StandaloneRoute::Published
    );
    // An instance that is not meant to serve gets its fence lifted but publishes nothing.
    let mut stopped = primary_metadata();
    stopped.status = InstanceStatus::Stopped;
    store.upsert(stopped).await;
    store.pin_routes_fenced(PRIMARY).await;
    assert!(matches!(
        store.hand_back_routes(PRIMARY, &generation).await,
        StandaloneRoute::Pending(_)
    ));
    store.upsert(primary_metadata()).await;
    assert!(matches!(
        store.resolve_postgres("app_user", Some("app_db")).await,
        DatabaseRouteResolution::Found { .. }
    ));
}
