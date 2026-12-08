use serde::{Deserialize, Serialize};

/// Replica proxies: one client login in front of a primary and its physical standbys.
/// Off unless `enabled`; nothing else here is read while it is off.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReplicasConfig {
    pub enabled: bool,
    /// Host clients use to reach this node's PostgreSQL gateway. It is handed out as the
    /// proxy endpoint, so it must be reachable by clients, never a wildcard bind address.
    pub public_host: String,
    /// Port clients connect to when it differs from the PostgreSQL listener's own port
    /// (NAT, port mapping).
    pub public_port: Option<u16>,
}
