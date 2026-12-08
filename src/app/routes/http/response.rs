use axum::{
    Json,
    extract::{FromRequest, FromRequestParts, Path, Query, Request},
    http::{HeaderValue, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;

use crate::{databases::engine::TransferError, server::placement::PlacementRepositoryError};

const ERROR_ID_HEADER: &str = "x-error-id";

/// The single JSON success response used by the HTTP API.
///
/// Keeping status and header construction here prevents individual handlers from
/// inventing subtly different asynchronous-operation contracts.
#[derive(Debug)]
pub struct ApiResponse<T> {
    status: StatusCode,
    location: Option<String>,
    body: T,
}

impl<T> ApiResponse<T> {
    pub fn ok(body: T) -> Self {
        Self::with_status(StatusCode::OK, body)
    }

    pub fn accepted_at(body: T, location: impl Into<String>) -> Self {
        Self {
            status: StatusCode::ACCEPTED,
            location: Some(location.into()),
            body,
        }
    }

    pub fn with_status(status: StatusCode, body: T) -> Self {
        Self {
            status,
            location: None,
            body,
        }
    }

    pub fn into_body(self) -> T {
        self.body
    }
}

impl<T: Serialize> IntoResponse for ApiResponse<T> {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(self.body)).into_response();
        // Management responses can carry bearer tokens and signed download URLs.
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
        if let Some(location) = self.location {
            let value = HeaderValue::from_str(&location)
                .expect("API-generated Location must be a valid header value");
            response.headers_mut().insert(header::LOCATION, value);
        }
        response
    }
}

pub type ApiResult<T> = Result<ApiResponse<T>, ApiError>;

/// Public API errors retain actionable client messages while internal causes are
/// logged under an opaque error ID and never returned over the network.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("{0}")]
    BadRequest(String),
    #[error("unauthorized")]
    Unauthorized,
    #[error("forbidden: missing required scope {0}")]
    Forbidden(String),
    #[error("request origin is not allowed")]
    BrowserOriginNotAllowed,
    #[error("token in query string is not accepted")]
    QueryTokenRejected,
    #[error("websocket jwt is invalid: {0}")]
    InvalidWebSocketJwt(String),
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("rate limit exceeded")]
    RateLimited,
    #[error("service unavailable: {0}")]
    ServiceUnavailable(String),
    #[error("not implemented: {0}")]
    NotImplemented(String),
    #[error("runtime error: {0}")]
    Runtime(String),
    #[error("{message}")]
    RequestRejected { status: StatusCode, message: String },
    /// A refusal with its own stable wire code, for clients that branch on the reason.
    /// The message is written for clients; never put internal detail in it.
    #[error("{message}")]
    Coded {
        status: StatusCode,
        code: &'static str,
        message: String,
    },
}

/// Runs blocking work off the async runtime. A join failure and a work
/// failure are both reported as `context: <error>`.
pub(crate) async fn run_blocking<T, E>(
    context: &str,
    work: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> Result<T, ApiError>
where
    T: Send + 'static,
    E: std::fmt::Display + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(ApiError::runtime_context(context))?
        .map_err(ApiError::runtime_context(context))
}

pub(crate) fn placement_error(error: PlacementRepositoryError) -> ApiError {
    match error {
        PlacementRepositoryError::CapacityUnavailable(_) => ApiError::Conflict("shared_pool_full: the server pool has reached its disk or database-count limit; resize it explicitly".into()),
        PlacementRepositoryError::DatabaseInUse { .. }
        | PlacementRepositoryError::UsernameInUse { .. }
        | PlacementRepositoryError::AlreadyReserved(_) => ApiError::Conflict(error.to_string()),
        _ => ApiError::Runtime(format!("shared runtime storage failed: {error}")),
    }
}

impl From<TransferError> for ApiError {
    fn from(error: TransferError) -> Self {
        match error {
            TransferError::BadRequest(message) => Self::BadRequest(message),
            TransferError::Conflict(message) => Self::Conflict(message),
            TransferError::NotImplemented(message) => Self::NotImplemented(message),
            TransferError::Runtime(message) => Self::Runtime(message),
        }
    }
}

impl ApiError {
    /// `map_err(ApiError::runtime)` for any displayable failure.
    pub(crate) fn runtime(error: impl std::fmt::Display) -> Self {
        Self::Runtime(error.to_string())
    }

    /// `map_err(ApiError::runtime_context("context"))` reports
    /// `context: <error>` as a runtime failure.
    pub(crate) fn runtime_context<E: std::fmt::Display>(
        context: &str,
    ) -> impl FnOnce(E) -> Self + '_ {
        move |error| Self::Runtime(format!("{context}: {error}"))
    }

    pub(crate) fn coded(
        status: StatusCode,
        code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self::Coded {
            status,
            code,
            message: message.into(),
        }
    }

    pub(crate) fn bad_request(error: impl std::fmt::Display) -> Self {
        Self::BadRequest(error.to_string())
    }

    pub(crate) fn conflict(error: impl std::fmt::Display) -> Self {
        Self::Conflict(error.to_string())
    }

    pub fn status(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized
            | Self::BrowserOriginNotAllowed
            | Self::QueryTokenRejected
            | Self::InvalidWebSocketJwt(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::ServiceUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::NotImplemented(_) => StatusCode::NOT_IMPLEMENTED,
            Self::Runtime(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::RequestRejected { status, .. } | Self::Coded { status, .. } => *status,
        }
    }

    fn code(&self) -> &'static str {
        match self {
            Self::BadRequest(_) => "bad_request",
            Self::Unauthorized | Self::InvalidWebSocketJwt(_) => "unauthorized",
            Self::Forbidden(_) => "forbidden",
            // Preserve the established wire code while older panels migrate
            // from daemon Host validation to browser Origin validation.
            Self::BrowserOriginNotAllowed => "host_not_allowed",
            Self::QueryTokenRejected => "query_token_rejected",
            Self::NotFound => "not_found",
            Self::Conflict(_) => "conflict",
            Self::RateLimited => "rate_limited",
            Self::ServiceUnavailable(_) => "service_unavailable",
            Self::NotImplemented(_) => "not_implemented",
            Self::Runtime(_) => "internal_error",
            Self::Coded { code, .. } => code,
            Self::RequestRejected { status, .. } => match *status {
                status if status.is_server_error() => "internal_error",
                StatusCode::METHOD_NOT_ALLOWED => "method_not_allowed",
                StatusCode::PAYLOAD_TOO_LARGE => "payload_too_large",
                StatusCode::UNSUPPORTED_MEDIA_TYPE => "unsupported_media_type",
                _ => "bad_request",
            },
        }
    }

    fn public_message(&self) -> String {
        match self {
            Self::Runtime(_) => "internal server error".to_string(),
            Self::RequestRejected { status, .. } if status.is_server_error() => {
                "internal server error".to_string()
            }
            Self::InvalidWebSocketJwt(_) => "unauthorized".to_string(),
            _ => self.to_string(),
        }
    }

    fn from_rejection(status: StatusCode, message: String) -> Self {
        Self::RequestRejected { status, message }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status();
        let error_id = status.is_server_error().then(|| Uuid::new_v4().to_string());
        if let Some(error_id) = error_id.as_deref() {
            tracing::error!(error_id, error = %self, "API request failed internally");
        }
        let error_id_header = error_id.as_deref().map(|error_id| {
            HeaderValue::from_str(error_id).expect("a UUID must be a valid HTTP header value")
        });
        let mut response = (
            status,
            Json(ErrorBody {
                error: self.public_message(),
                code: self.code(),
                error_id,
            }),
        )
            .into_response();
        if let Some(value) = error_id_header {
            response.headers_mut().insert(ERROR_ID_HEADER, value);
        }
        response
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = Error)]
pub(crate) struct ErrorBody {
    error: String,
    code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(format = Uuid)]
    error_id: Option<String>,
}

pub async fn route_not_found() -> ApiError {
    ApiError::NotFound
}

pub async fn method_not_allowed() -> ApiError {
    ApiError::from_rejection(
        StatusCode::METHOD_NOT_ALLOWED,
        "method not allowed".to_string(),
    )
}

#[derive(Debug)]
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        Json::<T>::from_request(request, state)
            .await
            .map(|Json(value)| Self(value))
            .map_err(|error| ApiError::from_rejection(error.status(), error.body_text()))
    }
}

/// Optional JSON is absent only when the request has no Content-Type header.
/// Once a client claims to send JSON, malformed/empty JSON is rejected normally.
#[derive(Debug)]
pub struct ApiOptionalJson<T>(pub Option<T>);

impl<S, T> FromRequest<S> for ApiOptionalJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        if request.headers().contains_key(header::CONTENT_TYPE) {
            return ApiJson::<T>::from_request(request, state)
                .await
                .map(|ApiJson(value)| Self(Some(value)));
        }
        if declares_body(request.headers()) {
            return Err(ApiError::from_rejection(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "expected Content-Type: application/json".to_string(),
            ));
        }
        Ok(Self(None))
    }
}

fn declares_body(headers: &axum::http::HeaderMap) -> bool {
    let has_nonzero_content_length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .is_some_and(|length| length > 0);
    has_nonzero_content_length || headers.contains_key(header::TRANSFER_ENCODING)
}

#[derive(Debug)]
pub struct ApiPath<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiPath<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Path::<T>::from_request_parts(parts, state)
            .await
            .map(|Path(value)| Self(value))
            .map_err(|error| ApiError::from_rejection(error.status(), error.body_text()))
    }
}

#[derive(Debug)]
pub struct ApiQuery<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(value)| Self(value))
            .map_err(|error| ApiError::from_rejection(error.status(), error.body_text()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};

    #[test]
    fn accepted_at_uses_the_shared_async_contract() {
        let response = ApiResponse::accepted_at(serde_json::json!({"queued": true}), "/jobs/1")
            .into_response();

        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(response.headers()[header::LOCATION], "/jobs/1");
    }

    #[tokio::test]
    async fn server_error_responses_contain_only_an_opaque_error_id() -> anyhow::Result<()> {
        for error in [
            ApiError::Runtime(
                "docker failed; recent logs: password=hunter2 /var/lib/private".to_string(),
            ),
            ApiError::RequestRejected {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: "extractor leaked password=hunter2 /var/lib/private".to_string(),
            },
        ] {
            let response = error.into_response();
            let error_id = response.headers()[ERROR_ID_HEADER].to_str()?.to_string();
            let body = to_bytes(response.into_body(), 16 * 1024).await?;
            let body: serde_json::Value = serde_json::from_slice(&body)?;

            assert_eq!(body["error"], "internal server error");
            assert_eq!(body["code"], "internal_error");
            assert_eq!(body["error_id"], error_id);
            assert!(!body.to_string().contains("hunter2"));
            assert!(!body.to_string().contains("/var/lib/private"));
        }

        Ok(())
    }

    #[tokio::test]
    async fn coded_errors_keep_their_status_code_and_message() -> anyhow::Result<()> {
        let response = ApiError::coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "replica_not_ready",
            "not available yet",
        )
        .into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), 16 * 1024).await?;
        let body: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(body["code"], "replica_not_ready");
        assert_eq!(body["error"], "not available yet");

        let response =
            ApiError::coded(StatusCode::FORBIDDEN, "replicas_disabled", "off").into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response.headers().get(ERROR_ID_HEADER).is_none());

        Ok(())
    }

    #[tokio::test]
    async fn optional_json_rejects_a_declared_body_without_content_type() -> anyhow::Result<()> {
        let request = Request::builder()
            .header(header::CONTENT_LENGTH, "2")
            .body(Body::from("{}"))?;

        let error = ApiOptionalJson::<serde_json::Value>::from_request(request, &())
            .await
            .expect_err("from request should return an error");

        assert_eq!(error.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        Ok(())
    }

    #[tokio::test]
    async fn json_shape_errors_use_the_documented_422_status() -> anyhow::Result<()> {
        #[derive(Debug, serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RequestBody {
            #[serde(rename = "target_mode")]
            _target_mode: String,
        }

        let request = Request::builder()
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"unknown":"shared"}"#))?;
        let error = ApiJson::<RequestBody>::from_request(request, &())
            .await
            .expect_err("from request should return an error");

        assert_eq!(error.status(), StatusCode::UNPROCESSABLE_ENTITY);

        Ok(())
    }

    #[test]
    fn placement_errors_preserve_shared_pool_conflicts_and_runtime_failures() {
        let capacity = placement_error(PlacementRepositoryError::CapacityUnavailable(
            "pool-1".to_string(),
        ));
        assert_eq!(capacity.status(), StatusCode::CONFLICT);
        assert_eq!(
            capacity.to_string(),
            "conflict: shared_pool_full: the server pool has reached its disk or database-count limit; resize it explicitly"
        );

        let database = PlacementRepositoryError::DatabaseInUse {
            runtime_id: "pool-1".to_string(),
            database: "tenant_db".to_string(),
        };
        let database_error = placement_error(database);
        assert_eq!(database_error.status(), StatusCode::CONFLICT);
        assert_eq!(
            database_error.to_string(),
            "conflict: database \"tenant_db\" already exists in shared runtime pool-1"
        );

        let username = PlacementRepositoryError::UsernameInUse {
            runtime_id: "pool-1".to_string(),
            username: "tenant_user".to_string(),
        };
        let username_error = placement_error(username);
        assert_eq!(username_error.status(), StatusCode::CONFLICT);
        assert_eq!(
            username_error.to_string(),
            "conflict: username \"tenant_user\" already exists in shared runtime pool-1"
        );

        let already_reserved = placement_error(PlacementRepositoryError::AlreadyReserved(
            "instance-1".to_string(),
        ));
        assert_eq!(already_reserved.status(), StatusCode::CONFLICT);
        assert_eq!(
            already_reserved.to_string(),
            "conflict: instance instance-1 already has a runtime reservation"
        );

        let runtime_not_found = placement_error(PlacementRepositoryError::RuntimeNotFound(
            "pool-1".to_string(),
        ));
        assert_eq!(
            runtime_not_found.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            runtime_not_found.to_string(),
            "runtime error: shared runtime storage failed: engine runtime pool-1 does not exist"
        );
    }
}
