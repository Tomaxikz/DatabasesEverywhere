use axum::{
    Router,
    routing::{delete, patch, post},
};

use crate::state::AppState;

mod members;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/proxies",
            post(crate::subsystems::replicas::create_proxy),
        )
        .route(
            "/api/proxies/{proxy_id}",
            delete(crate::subsystems::replicas::delete_proxy),
        )
        .route(
            "/api/proxies/{proxy_id}/password",
            patch(crate::subsystems::replicas::set_proxy_password),
        )
        .merge(members::router())
}
