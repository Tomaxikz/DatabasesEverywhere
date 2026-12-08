//! The gateway's view of replica proxies: one in-memory entry per open proxy login, kept in
//! the same store (and under the same lock) as the instance routes so that fencing,
//! republishing and removing an instance withdraw its proxy entry atomically.

use crate::utils::backend::BackendEndpoint;

/// Everything the gateway needs to send a proxy login to its primary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProxyRouteSpec {
    pub(crate) proxy_id: String,
    pub(crate) epoch: i64,
    pub(crate) login: String,
    /// The physical application database every proxy connection is rewritten to.
    pub(crate) database: String,
    pub(crate) primary_id: String,
    /// The primary's `created_at`, which identifies the runtime generation it was verified in.
    pub(crate) generation: String,
    pub(crate) endpoint: BackendEndpoint,
}

#[derive(Debug, Clone)]
pub(crate) struct ProxyRoute {
    pub(crate) spec: ProxyRouteSpec,
    pub(crate) revision: u64,
}

/// A proxy login resolved to its primary. Accounting stays on the primary's instance id.
#[derive(Debug, Clone)]
pub(crate) struct ProxyTarget {
    pub(crate) login: String,
    pub(crate) proxy_revision: u64,
    pub(crate) database: String,
    pub(crate) instance_id: String,
    pub(crate) instance_generation: String,
    pub(crate) endpoint: BackendEndpoint,
    pub(crate) connection_limit: Option<usize>,
}

#[derive(Debug, Clone)]
pub(crate) enum ProxyResolution {
    /// Not a reserved proxy login: the ordinary routes decide.
    NotProxy,
    /// A reserved login with no open route, or a database the proxy does not serve.
    /// Resolution ends here and fails closed.
    Closed,
    Found(ProxyTarget),
}

/// What a member's own direct route was before enrollment fenced it, so a reservation that
/// definitely failed can put it back exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DirectFence {
    pub(crate) was_fenced: bool,
    pub(crate) was_pinned: bool,
}

/// What a released member's own route is after its fence was lifted. `Withheld` is decided by
/// the handoff from affirmative evidence (a deliberate stop, a disk block), never inferred from
/// a route that merely is not there; `Pending` is anything else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StandaloneRoute {
    Published,
    Withheld(&'static str),
    Pending(&'static str),
}

/// A client may leave the database out, name the proxy login (libpq's default), or name
/// the physical application database. Anything else is another tenant's name.
pub(crate) fn serves_database(route: &ProxyRouteSpec, requested: Option<&str>) -> bool {
    match requested.filter(|name| !name.is_empty()) {
        None => true,
        Some(name) => name == route.login || name == route.database,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> ProxyRouteSpec {
        ProxyRouteSpec {
            proxy_id: "proxy".into(),
            epoch: 1,
            login: "px_0123456789abcdef0123".into(),
            database: "app_db".into(),
            primary_id: "primary".into(),
            generation: "2026-01-01T00:00:00Z".into(),
            endpoint: BackendEndpoint::UnixSocket {
                socket_path: "/run/x".into(),
            },
        }
    }

    #[test]
    fn only_the_login_the_physical_database_or_nothing_is_served() {
        let spec = spec();
        assert!(serves_database(&spec, None));
        assert!(serves_database(&spec, Some("")));
        assert!(serves_database(&spec, Some("px_0123456789abcdef0123")));
        assert!(serves_database(&spec, Some("app_db")));
        assert!(!serves_database(&spec, Some("postgres")));
        assert!(!serves_database(&spec, Some("other_tenant")));
    }
}
