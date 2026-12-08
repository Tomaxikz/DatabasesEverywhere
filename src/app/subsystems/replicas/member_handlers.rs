use std::sync::Arc;

type Locks = (
    tokio::sync::OwnedMutexGuard<()>,
    tokio::sync::OwnedMutexGuard<()>,
);

use axum::extract::State;

use super::{
    ReplicaAccess, admission, detach,
    engine::MemberTarget,
    exec, guards,
    handlers::{
        finish_released, group_of, in_progress, new_op_id, require_proxy, require_running,
        reserve_removal, run_attach, storage,
    },
    model::{
        AddMemberRequest, EmptyRequest, EmptyResponse, MemberRole, MemberStatusResponse,
        MembersResponse,
    },
    operations::{Plan, lock_proxy},
    serving,
};
use crate::{
    auth::scopes,
    routes::http::{
        response::{ApiError, ApiJson, ApiPath, ApiResponse, ApiResult},
        router::AppState,
    },
    server::metadata::{InstanceMetadata, InstanceStatus},
    storage::repositories::{
        Expect, MemberRecord, NewOperation, OpKind, PrimaryReservation, ProxyRecord,
        RepositoryError,
    },
};

#[utoipa::path(
    post,
    path = "/api/proxies/{proxy_id}/members",
    tag = "replicas",
    summary = "Add a database to a replica proxy.",
    description = "Enrolls a dedicated PostgreSQL instance on this node as the proxy's primary or as a replica. Refuses other engines (unsupported_replica_engine), shared-pool databases (shared_member_unsupported) and instances absent from this node (instance_not_local) with 422. Attaching the primary fences the database's own endpoint, creates a restricted proxy login on its cluster, verifies a login through it and only then opens the proxy: it answers 200 once routable, 409 incompatible_cluster for a cluster that is not a stock single-database cluster (or whose maintenance database is not superuser-owned), unsupported_postgres_version below PostgreSQL 17, original_credentials_invalid when the stored tenant credential does not log in, proxy_login_privileges when an adopted proxy role cannot be brought to the restricted identity, member_not_running for a stopped database. The cluster identity observed at admission is recorded with the reservation and re-verified, with the live login, immediately before the route opens. Repeating an attach that finished verifies it still holds; repeating one that was interrupted resumes it. Adding a replica (role replica) checks the target at that moment: the same image as the primary, enough disk, a primary that is serving and an empty target (a fresh dedicated cluster's contents); a target that holds data is refused with 409 wipe_required unless wipe is true, one whose contents cannot be inspected with 409 contents_unverified, 507 replica_capacity_insufficient, 409 image_mismatch or unlogged_data_unsupported. It answers 202 once the member is reserved and fenced; the base backup runs in the background and progress, then lag, is reported by the members listing (syncing, then ready). Further additions wait in a durable queue. After a soft disk stop, free space and repeat the enrollment request for the same role. The daemon measures current usage before restarting the member. Repeating the request resumes a blocked one. A role or slot of the replica's replication name that the daemon cannot show it created is refused with 409 link_role_foreign or slot_in_use and left in place; a primary that keeps unlimited WAL for slots that are not the daemon's is refused with 409 wal_retention_unsafe rather than given a limit (a limit its owner set is never changed; one the daemon sets is recorded and restored after the last replica leaves). Repeating the request for a replica that is already a member reads its live condition, the same as the members listing: only a recovering follower of the cluster whose slot lost its WAL is rebuilt (202); a writable copy or another cluster that is still recorded as a member is refused with 409 repair_not_eligible and left as it is, and it is replaced only by removing it and adding it again with wipe.",
    extensions(("x-required-scope" = json!(scopes::INSTANCES_WRITE))),
    params(("proxy_id" = String, Path)),
    request_body = AddMemberRequest,
    responses(
        (status = 200, description = "Primary attached and routable.", body = EmptyResponse),
        (status = 202, description = "Replica accepted; progress is reported by the members listing.", body = EmptyResponse),
        (status = 400, description = "Invalid input, or wipe requested for a primary."),
        (status = 403, description = "replicas_disabled, missing scope, or member_server_mismatch."),
        (status = 404, response = crate::routes::openapi::NotFound),
        (status = 409, description = "already_member, handoff_pending, primary_exists, primary_required, member_owner_unverified, member_not_running, incompatible_cluster, login_in_use, operation_in_progress or detach_required."),
        (status = 422, description = "unsupported_replica_engine, shared_member_unsupported or instance_not_local."),
        (status = 503, description = "The database is unavailable; an interrupted attach resumes on retry."),
        (status = 507, description = "replica_capacity_insufficient."),
    )
)]
pub(crate) async fn add_member(
    State(state): State<AppState>,
    access: ReplicaAccess<true>,
    ApiPath(proxy_id): ApiPath<String>,
    ApiJson(request): ApiJson<AddMemberRequest>,
) -> ApiResult<EmptyResponse> {
    let instance_id = admission::parse_uuid("instance_id", &request.instance_id)?;
    if request.role == MemberRole::Primary && request.wipe {
        return Err(ApiError::BadRequest(
            "a primary's contents are never wiped; wipe is only valid for a replica".to_string(),
        ));
    }
    // Everything below is decided under the instance lock, from one snapshot, so the
    // eligibility it establishes cannot change before the reservation is made.
    let proxy_id = admission::parse_uuid("proxy_id", &proxy_id)?;
    // Topology lock first, then the instance's: nothing else about this proxy changes
    // while the request is decided and carried out.
    let topology = lock_proxy(&state, &proxy_id).await;
    // A released member whose handoff was never confirmed is finished first.
    finish_released(&state, &proxy_id).await?;
    if request.role == MemberRole::Replica {
        let instance = admission::require_local_dedicated_postgres(&state, &instance_id).await?;
        let proxy = require_proxy(&state, &proxy_id).await?;
        return super::replica_add::add_replica(
            &state,
            &access,
            &proxy,
            &instance,
            request.wipe,
            topology,
        )
        .await;
    }
    let operation = (topology, state.instance_locks.lock(&instance_id).await);
    let instance = admission::require_local_dedicated_postgres(&state, &instance_id).await?;
    let proxy = require_proxy(&state, &proxy_id).await?;
    if let Some(existing) = state.replicas.member(&instance_id).await.map_err(storage)? {
        return replay_add(&state, &proxy, existing, request.role, operation).await;
    }
    let identity = admission::enrollment_identity(&state, &instance_id, &proxy.server_id).await?;
    admission::check_membership(&state, &proxy, &instance_id, request.role).await?;
    attach_primary(&state, &access, &proxy, &instance, identity, operation).await?;
    Ok(ApiResponse::ok(EmptyResponse {}))
}

/// A member that already exists answers an identical request from its durable state.
async fn replay_add(
    state: &AppState,
    proxy: &ProxyRecord,
    existing: MemberRecord,
    role: MemberRole,
    operation: Locks,
) -> ApiResult<EmptyResponse> {
    if existing.proxy_id != proxy.proxy_id || existing.role != role || role != MemberRole::Primary {
        return Err(admission::conflict(
            "already_member",
            "This database already belongs to a replica proxy.",
        ));
    }
    let open = state
        .replicas
        .open_operation(&proxy.proxy_id)
        .await
        .map_err(storage)?;
    match open {
        Some(op)
            if op.kind == OpKind::AttachPrimary
                && op.instance_id.as_deref() == Some(&existing.instance_id) =>
        {
            run_attach(state, operation, op).await?;
            return Ok(ApiResponse::ok(EmptyResponse {}));
        }
        Some(_) => return Err(in_progress()),
        None => {}
    }
    ensure_primary_serving(state, proxy, &existing.instance_id, operation).await?;
    Ok(ApiResponse::ok(EmptyResponse {}))
}

/// Answers "this member is the primary" only once that is verified. A primary whose route
/// is closed (it was stopped, or the daemon restarted) is brought back first.
async fn ensure_primary_serving(
    state: &AppState,
    proxy: &ProxyRecord,
    instance_id: &str,
    operation: Locks,
) -> Result<(), ApiError> {
    let task_state = state.clone();
    let (proxy_id, id) = (proxy.proxy_id.clone(), instance_id.to_string());
    exec::owned(state, operation, async move {
        let recovered = super::member_start::recover_disk_stop(&task_state, &id)
            .await
            .map_err(|error| error.api)?;
        if !recovered
            && serving::verify_primary(&task_state, &proxy_id, &id)
                .await
                .is_ok()
        {
            return Ok(());
        }
        serving::activate_primary(&task_state, &proxy_id, &id, None)
            .await
            .map_err(|error| error.api)?;
        serving::verify_primary(&task_state, &proxy_id, &id).await
    })
    .await
}

async fn attach_primary(
    state: &AppState,
    access: &ReplicaAccess<true>,
    proxy: &ProxyRecord,
    instance: &Arc<InstanceMetadata>,
    identity: super::engine::ContainerIdentity,
    operation: Locks,
) -> Result<(), ApiError> {
    let instance_id = &instance.instance_id;
    let admission_permit = guards::ensure_enrollable(state, instance_id, instance.status).await?;
    if instance.status != InstanceStatus::Running {
        return Err(admission::conflict(
            "member_not_running",
            "The database is stopped; start it before making it a proxy's primary.",
        ));
    }
    require_running(state, instance_id).await?;
    let target = MemberTarget::from_metadata(instance)
        .map_err(|error| ApiError::Conflict(error.to_string()))?;
    let marker = crate::databases::postgres::replicas::sql::ownership_marker(&proxy.proxy_id);
    // Read-only checks first: an unsupported cluster, or a tenant credential that does not
    // log in, is refused before anything is fenced or changed. The identity observed here is
    // what the reservation records.
    let cluster = state
        .replica_engine
        .inspect(&target)
        .await
        .map_err(|error| step_refusal(error.into()))?;
    if !state
        .replica_engine
        .probe_original(&target)
        .await
        .map_err(|error| step_refusal(error.into()))?
    {
        return Err(admission::conflict(
            "original_credentials_invalid",
            "The database's stored tenant credential does not authenticate, so it could not be handed back when the proxy lets go; reset the database's password first.",
        ));
    }
    if state
        .replica_engine
        .login_state(&target, &proxy.username, &marker)
        .await
        .map_err(|error| step_refusal(error.into()))?
        == super::engine::LoginState::Foreign
    {
        return Err(admission::conflict(
            "login_in_use",
            "A role with the proxy's login already exists in the database.",
        ));
    }

    let op_id = new_op_id();
    let plan = Plan::new(&proxy.username, instance_id).to_json();
    let original = serde_json::json!({
        "v": 1,
        "database": instance.database.name,
        "username": instance.database.username,
        "generation": instance.created_at,
        "identity": identity,
    })
    .to_string();
    let cluster_json = cluster.to_json();
    let guards_held = (operation, admission_permit);
    let task_state = state.clone();
    let (proxy_id, actor) = (proxy.proxy_id.clone(), access.token_name().to_string());
    let (id, updated_at, epoch) = (
        instance_id.clone(),
        instance.updated_at.clone(),
        proxy.epoch,
    );
    // The task is admitted before the first durable write, so an abandoned request can
    // neither leave a reservation nobody drives nor a half-fenced member. The member's own
    // route is fenced inside it before the reservation can become visible, the reservation
    // hands back the journal entry, and the steps run on the same task. A reservation that
    // definitely failed puts the route back as it was; a resumed attach repeats the fences.
    exec::owned(state, guards_held, async move {
        let Some(prior) = task_state.instances.fence_for_enrollment(&id).await else {
            return Err(admission::conflict(
                "member_unavailable",
                "The database is not loaded on this node.",
            ));
        };
        let reservation = task_state
            .replicas
            .reserve_primary(&PrimaryReservation {
                operation: NewOperation {
                    op_id: &op_id,
                    proxy_id: &proxy_id,
                    instance_id: Some(&id),
                    kind: OpKind::AttachPrimary,
                    actor: &actor,
                    plan_json: &plan,
                    pending_secret: None,
                    expect: Expect {
                        epoch,
                        primary: None,
                    },
                },
                original_json: &original,
                cluster_json: &cluster_json,
                expected_updated_at: &updated_at,
            })
            .await;
        let mut op = match reservation {
            Ok(op) => op,
            Err(error) => {
                if error.is_definite() {
                    task_state
                        .instances
                        .restore_after_refused_enrollment(&id, prior)
                        .await;
                } else {
                    super::reconcile::schedule_ambiguous(
                        &task_state,
                        crate::server::ownership::AmbiguousCommit {
                            op_id: op_id.to_string(),
                            proxy_id: proxy_id.clone(),
                            instance_id: Some(id.clone()),
                            taken_route: None,
                            direct: Some(prior),
                        },
                    );
                }
                return Err(match error {
                    RepositoryError::ReplicaInstanceChanged { .. } => in_progress(),
                    error => storage(error),
                });
            }
        };
        super::attach::run(&task_state, &mut op).await
    })
    .await
}

fn step_refusal(error: super::operations::StepError) -> ApiError {
    error.api
}

#[utoipa::path(
    delete,
    path = "/api/proxies/{proxy_id}/members/{instance_id}",
    tag = "replicas",
    summary = "Remove a database from a replica proxy.",
    description = "Detaches the primary: its proxy sessions are closed, the proxy login is removed from the database, the cluster identity and the original login are verified and the database becomes an ordinary standalone instance again with its own endpoint. The request answers 200 once that endpoint is confirmed serving, or deliberately withheld on affirmative evidence only: the instance's disk limit has blocked it, or it is stopped and its desired state is stopped (it is then published when the instance starts). For an instance that should serve, completion needs the recorded cluster and runtime generation to be current, the original credential to log in, and the route to be published. Any other state (record missing, failed, quarantined, booting, an unrequested stop, another engine, a replaced runtime) answers 503 standalone_route_pending and keeps a durable handoff claim, so the request is repeated; while it is open no other proxy can enroll the instance (409 handoff_pending). A request naming another instance is never answered as success. 409 local_cleanup_unavailable when the full cleanup, tried in a rolled-back dry run, cannot run from the maintenance login, before the proxy login is closed; 409 execution_unsettled when a privileged execution ended ambiguously and could not yet be confirmed gone. 404 when the proxy or its membership is absent. A primary that still has replicas is refused with 409 primary_has_replicas. Removing a replica ends its enrollment: an unfinished initial copy returns to its original data. An enrolled replica finishes its accepted repair or rebuild before detaching. If that cannot finish safely, 409 rebuild_pending keeps the member enrolled. A following replica catches up while the proxy briefly closes to writers. Existing sessions are drained. Prepared transactions, unlogged tables, or a retained database that cannot be checked block detachment before the replication link is closed. After the replica replays the barrier, the proxy resumes serving and the detached copy is promoted and converted back to its own database name, login, tenant and maintenance passwords (409 replica_not_caught_up if it cannot catch up, nothing changed); then the standalone handoff applies; 409 member_not_running when the primary's database is stopped (a primary's login can only be removed from a live database); a replica stopped by an operator can be started for removal. A durable disk block or failed disk enforcement prevents that start. An interrupted removal resumes on retry. Removing a member whose attachment is blocked gives that attachment up: its login is removed and the database returns to standalone use.",
    extensions(("x-required-scope" = json!(scopes::INSTANCES_WRITE))),
    params(("proxy_id" = String, Path), ("instance_id" = String, Path)),
    responses(
        (status = 200, description = "Member removed.", body = EmptyResponse),
        (status = 403, description = "replicas_disabled, or missing scope."),
        (status = 404, response = crate::routes::openapi::NotFound),
        (status = 409, description = "primary_has_replicas, operation_in_progress, rebuild_pending, replica_not_caught_up, or member_not_running (a stopped primary only)."),
        (status = 503, description = "standalone_route_pending, or the database is unavailable."),
    )
)]
pub(crate) async fn delete_member(
    State(state): State<AppState>,
    access: ReplicaAccess<true>,
    ApiPath((proxy_id, instance_id)): ApiPath<(String, String)>,
) -> ApiResult<EmptyResponse> {
    let proxy_id = admission::parse_uuid("proxy_id", &proxy_id)?;
    let instance_id = admission::parse_uuid("instance_id", &instance_id)?;
    let topology = super::worker::lock_for_removal(&state, &proxy_id, Some(&instance_id)).await?;
    // A detach that released the member but never confirmed its own route is finished
    // before the empty group is consulted: "no such member" would otherwise be its answer.
    if finish_released(&state, &proxy_id)
        .await?
        .is_some_and(|(kind, instance)| kind == OpKind::Detach && instance == instance_id)
    {
        return Ok(ApiResponse::ok(EmptyResponse {}));
    }
    let proxy = require_proxy(&state, &proxy_id).await?;
    let member = member_of(&state, &proxy, &instance_id).await?;
    if member.role == MemberRole::Replica {
        return super::replica_remove::remove_replica(&state, &access, &proxy, &member, topology)
            .await;
    }
    let (_, has_replicas) = group_of(&state, &proxy.proxy_id).await?;
    if has_replicas {
        return Err(admission::conflict(
            "primary_has_replicas",
            "Remove the replicas, or promote one, before removing the primary.",
        ));
    }
    let lock = (topology, state.instance_locks.lock(&instance_id).await);
    let existing = state
        .replicas
        .open_operation(&proxy.proxy_id)
        .await
        .map_err(storage)?;
    let task_state = state.clone();
    match existing {
        // An attachment that cannot finish is given up by removing the member.
        Some(mut op)
            if op.kind == OpKind::AttachPrimary
                && op.instance_id.as_deref() == Some(&instance_id) =>
        {
            exec::owned(&state, lock, async move {
                super::attach::abort(&task_state, &mut op).await
            })
            .await?;
        }
        Some(mut op)
            if op.kind == OpKind::Detach && op.instance_id.as_deref() == Some(&instance_id) =>
        {
            exec::owned(&state, lock, async move {
                detach::run(&task_state, &mut op).await
            })
            .await?;
        }
        Some(_) => return Err(in_progress()),
        None => {
            // Admitted before the first durable write: the reservation and the whole
            // detach run on a task the request cannot cancel.
            let actor = access.token_name().to_string();
            exec::owned(&state, lock, async move {
                let mut op =
                    reserve_removal(&task_state, &proxy, &instance_id, OpKind::Detach, &actor)
                        .await?;
                detach::run(&task_state, &mut op).await
            })
            .await?;
        }
    }
    Ok(ApiResponse::ok(EmptyResponse {}))
}

#[utoipa::path(
    post,
    path = "/api/proxies/{proxy_id}/members/{instance_id}/primary",
    tag = "replicas",
    summary = "Make a member the proxy's primary.",
    description = "Planned switchover. Repeating it for the current primary answers 200 only after verifying that the primary is ready, its route is open and the proxy login authenticates on it; a primary whose route was closed is brought back first (503 primary_not_serving if that fails). Promoting a replica is a planned switchover: the replica must be ready and following; writers are drained, a barrier is written, the replica must replay it, the old primary is stopped and parked, the replica is promoted and the proxy follows it (sessions are closed; clients reconnect to the same endpoint). 409 replica_not_ready, prepared_transactions_present or unlogged_data_unsupported leave the old primary serving. The old primary and every other member are then rebuilt from the new primary in the background.",
    extensions(("x-required-scope" = json!(scopes::INSTANCES_WRITE))),
    params(("proxy_id" = String, Path), ("instance_id" = String, Path)),
    request_body = EmptyRequest,
    responses(
        (status = 200, description = "The member is the primary and serving.", body = EmptyResponse),
        (status = 403, description = "replicas_disabled, or missing scope."),
        (status = 404, response = crate::routes::openapi::NotFound),
        (status = 409, description = "operation_in_progress."),
        (status = 503, description = "primary_not_serving."),
    )
)]
pub(crate) async fn set_primary(
    State(state): State<AppState>,
    access: ReplicaAccess<true>,
    ApiPath((proxy_id, instance_id)): ApiPath<(String, String)>,
    ApiJson(_body): ApiJson<EmptyRequest>,
) -> ApiResult<EmptyResponse> {
    let proxy_id = admission::parse_uuid("proxy_id", &proxy_id)?;
    let instance_id = admission::parse_uuid("instance_id", &instance_id)?;
    let topology = lock_proxy(&state, &proxy_id).await;
    let proxy = require_proxy(&state, &proxy_id).await?;
    let member = member_of(&state, &proxy, &instance_id).await?;
    let open = state
        .replicas
        .open_operation(&proxy.proxy_id)
        .await
        .map_err(storage)?;
    if member.role != MemberRole::Primary
        || open.as_ref().is_some_and(|op| {
            op.kind == OpKind::Promote && op.instance_id.as_deref() == Some(&instance_id)
        })
    {
        super::promote::request(&state, &access, &proxy, &member, topology).await?;
        return Ok(ApiResponse::ok(EmptyResponse {}));
    }
    let lock = (topology, state.instance_locks.lock(&instance_id).await);
    if open.is_some() {
        return Err(in_progress());
    }
    ensure_primary_serving(&state, &proxy, &instance_id, lock).await?;
    Ok(ApiResponse::ok(EmptyResponse {}))
}

#[utoipa::path(
    get,
    path = "/api/proxies/{proxy_id}/members",
    tag = "replicas",
    summary = "List a replica proxy's members and their live state.",
    extensions(("x-required-scope" = json!(scopes::INSTANCES_READ))),
    params(("proxy_id" = String, Path)),
    responses(
        (status = 200, description = "Members; empty for a proxy without any.", body = MembersResponse),
        (status = 403, description = "replicas_disabled, or missing scope."),
        (status = 404, response = crate::routes::openapi::NotFound),
    )
)]
pub(crate) async fn list_members(
    State(state): State<AppState>,
    _access: ReplicaAccess<false>,
    ApiPath(proxy_id): ApiPath<String>,
) -> ApiResult<MembersResponse> {
    let proxy = require_proxy(&state, &proxy_id).await?;
    let stored = state
        .replicas
        .members(&proxy.proxy_id)
        .await
        .map_err(storage)?;
    // Replicas are read live and concurrently; a primary reports what the journal says.
    let live = futures::future::join_all(
        stored
            .iter()
            .map(|member| super::status::live_state(&state, &proxy, member)),
    )
    .await;
    let members = stored
        .into_iter()
        .zip(live)
        .map(|(member, (state, message))| MemberStatusResponse {
            instance_id: member.instance_id,
            state,
            message,
        })
        .collect();
    Ok(ApiResponse::ok(MembersResponse { members }))
}

async fn member_of(
    state: &AppState,
    proxy: &ProxyRecord,
    instance_id: &str,
) -> Result<MemberRecord, ApiError> {
    state
        .replicas
        .member(instance_id)
        .await
        .map_err(storage)?
        .filter(|member| member.proxy_id == proxy.proxy_id)
        .ok_or(ApiError::NotFound)
}
