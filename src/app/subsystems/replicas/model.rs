use serde::{Deserialize, Serialize};

pub(crate) use crate::storage::repositories::{MemberRole, MemberState};

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateProxyRequest {
    #[schema(format = Uuid)]
    pub(crate) proxy_id: String,
    #[schema(format = Uuid)]
    pub(crate) server_id: String,
    /// Only `postgres` can run behind a proxy.
    pub(crate) protocol: crate::databases::protocol::Protocol,
    /// The login clients use: `px_` followed by 20 lowercase hex characters.
    #[schema(pattern = r"^px_[0-9a-f]{20}$")]
    pub(crate) username: String,
    #[schema(format = Password, write_only, min_length = 12, max_length = 4096, pattern = r"^[^\u0000\r\n]+$")]
    pub(crate) password: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct ProxyEndpointResponse {
    #[schema(format = Uuid)]
    pub(crate) proxy_id: String,
    pub(crate) public_host: String,
    #[schema(minimum = 1, maximum = 65535)]
    pub(crate) public_port: u16,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct SetProxyPasswordRequest {
    #[schema(format = Password, write_only, min_length = 12, max_length = 4096, pattern = r"^[^\u0000\r\n]+$")]
    pub(crate) password: String,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct AddMemberRequest {
    #[schema(format = Uuid)]
    pub(crate) instance_id: String,
    pub(crate) role: MemberRole,
    /// Allows replacing the contents of a replica's database. Never valid for a primary.
    #[serde(default)]
    pub(crate) wipe: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeleteProxyQuery {
    pub(crate) confirm: Option<bool>,
}

/// The body of a POST that carries no data.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmptyRequest {}

/// The empty top-level object every successful mutation returns.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct EmptyResponse {}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct MemberStatusResponse {
    #[schema(format = Uuid)]
    pub(crate) instance_id: String,
    pub(crate) state: MemberState,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub(crate) message: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct MembersResponse {
    pub(crate) members: Vec<MemberStatusResponse>,
}
