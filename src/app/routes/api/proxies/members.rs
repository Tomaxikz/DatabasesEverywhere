use axum::{
    Router,
    routing::{delete, get, post},
};

use crate::state::AppState;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/proxies/{proxy_id}/members",
            get(crate::subsystems::replicas::list_members)
                .post(crate::subsystems::replicas::add_member),
        )
        .route(
            "/api/proxies/{proxy_id}/members/{instance_id}",
            delete(crate::subsystems::replicas::delete_member),
        )
        .route(
            "/api/proxies/{proxy_id}/members/{instance_id}/primary",
            post(crate::subsystems::replicas::set_primary),
        )
}
