use super::deployment;
use super::docker_error;
use super::major_upgrade::run_upgrade_supervisor;
use super::normal_image_update::run_image_update;
use super::runtime_info::{
    UpdateInstanceImageRequest, UpdateInstanceImageResponse, fail_image_update_api,
};
use crate::auth::scopes;
use crate::routes::http::policy::ApiRequestContext;
use crate::routes::http::response::{ApiError, ApiJson, ApiPath, ApiResponse, ApiResult};
use crate::routes::http::router::AppState;
use crate::server::metadata::{DesiredInstanceState, InstanceMetadata, InstanceStatus};
use crate::subsystems::instances::images::{check_image_allowed, validate_image};
use axum::extract::State;

#[utoipa::path(
    patch,
    path = "/api/instances/{instance_id}/image",
    tag = "instances",
    summary = "Pull and switch an instance to a new database image.",
    description = "Dedicated instances only. Same-major updates recreate the owned runtime on its existing volume. Major version changes require major_upgrade=true and run the safer export/import migration workflow where supported. Shared tenants return 409 because pool images are selected through placement and deployment migration.",
    extensions(("x-required-scope" = json!(scopes::INSTANCES_WRITE))),
    params(("instance_id" = String, Path)),
    request_body = UpdateInstanceImageRequest,
    responses((status = 200, description = "Image update result.", body = UpdateInstanceImageResponse))
)]
pub async fn update_instance_image(
    State(state): State<AppState>,
    auth: ApiRequestContext,
    ApiPath(instance_id): ApiPath<String>,
    ApiJson(request): ApiJson<UpdateInstanceImageRequest>,
) -> ApiResult<UpdateInstanceImageResponse> {
    auth.require_scope(scopes::INSTANCES_WRITE)?;
    let image = validate_image(&request.image)?.to_string();
    let operation = state.instance_locks.lock(&instance_id).await;
    let metadata = state
        .instances
        .get(&instance_id)
        .await
        .ok_or(ApiError::NotFound)?;
    deployment::ensure_no_active_migration(&state, &instance_id).await?;
    crate::subsystems::replicas::guards::ensure_not_member(
        &state,
        &instance_id,
        auth.token_name(),
        "changing its image",
    )
    .await?;
    if metadata.deployment_mode == crate::server::placement::DeploymentMode::Shared {
        return Err(ApiError::Conflict(
            "shared tenant images are managed by pool placement; migrate the tenant to a compatible pool instead of recreating its runtime"
                .to_string(),
        ));
    }
    if metadata.status == InstanceStatus::Quarantined {
        return Err(ApiError::Conflict(
            "quarantined instances cannot be updated or migrated; inspect the quarantine cause and repair or recover the instance offline"
                .to_string(),
        ));
    }
    if metadata.desired_state == DesiredInstanceState::Stopped {
        return Err(ApiError::Conflict(
            "stopped instances cannot be updated in place; start the instance before updating its image"
                .to_string(),
        ));
    }
    let current_image = state
        .docker
        .container_image(metadata.protocol, &metadata.instance_id)
        .await
        .map_err(docker_error)
        .map_err(|error| fail_image_update_api(&state, &metadata.instance_id, error))?
        .ok_or_else(|| {
            fail_image_update_api(
                &state,
                &metadata.instance_id,
                ApiError::BadRequest(
                    "current container image could not be inspected; reconcile the instance before updating the image".to_string(),
                ),
            )
        })?;
    update_instance_image_locked(
        state,
        operation,
        metadata,
        current_image,
        image,
        request.major_upgrade,
        request.password,
    )
    .await
    .map(ApiResponse::ok)
}

pub(crate) async fn update_instance_image_locked(
    state: AppState,
    operation: tokio::sync::OwnedMutexGuard<()>,
    metadata: InstanceMetadata,
    current_image: String,
    image: String,
    major_upgrade: bool,
    password: Option<String>,
) -> Result<UpdateInstanceImageResponse, ApiError> {
    check_image_allowed(&state, metadata.protocol, &image)?;
    if major_upgrade {
        return run_upgrade_supervisor(
            state.clone(),
            operation,
            metadata,
            current_image,
            image,
            password,
        )
        .await;
    }
    run_image_update(state, operation, metadata, current_image, image, password).await
}
