use axum::{extract::State, http::StatusCode};
use secrecy::ExposeSecret;

use super::{
    ReplicaAccess, admission, attach, detach, exec, guards,
    model::{
        CreateProxyRequest, DeleteProxyQuery, EmptyResponse, MemberRole, ProxyEndpointResponse,
        SetProxyPasswordRequest,
    },
    operations::{Plan, instance_of, lock_proxy, withdraw_first},
    public_endpoint, rotate, serving,
};
use crate::{
    auth::scopes,
    databases::protocol::Protocol,
    routes::http::{
        response::{ApiError, ApiJson, ApiPath, ApiQuery, ApiResponse, ApiResult},
        router::AppState,
    },
    server::proxy_routes::ProxyRoute,
    storage::repositories::{
        Expect, MemberRecord, NewOperation, NewProxy, OpKind, OperationRecord,
        PENDING_HANDOFF_STEP, ProxyRecord, RepositoryError,
    },
};

pub(super) fn storage(error: RepositoryError) -> ApiError {
    match error {
        RepositoryError::ReplicaSecretUnreadable { .. } => ApiError::coded(
            StatusCode::CONFLICT,
            "proxy_secret_unrecoverable",
            "The stored proxy password cannot be read; the proxy's password needs recovery.",
        ),
        RepositoryError::ReplicaOperationInProgress { .. }
        | RepositoryError::ReplicaTopologyChanged { .. } => in_progress(),
        error => ApiError::runtime_context("replica storage failed")(error),
    }
}

pub(super) fn in_progress() -> ApiError {
    admission::conflict(
        "operation_in_progress",
        "Another operation is already changing this proxy.",
    )
}

pub(super) async fn require_proxy(
    state: &AppState,
    proxy_id: &str,
) -> Result<ProxyRecord, ApiError> {
    let proxy_id = admission::parse_uuid("proxy_id", proxy_id)?;
    state
        .replicas
        .proxy(&proxy_id)
        .await
        .map_err(storage)?
        .ok_or(ApiError::NotFound)
}

pub(super) fn new_op_id() -> String {
    uuid::Uuid::new_v4().hyphenated().to_string()
}

/// The primary of a proxy, if it has one, and whether it has any other member.
pub(super) async fn group_of(
    state: &AppState,
    proxy_id: &str,
) -> Result<(Option<MemberRecord>, bool), ApiError> {
    let members = state.replicas.members(proxy_id).await.map_err(storage)?;
    let has_replicas = members
        .iter()
        .any(|member| member.role == MemberRole::Replica);
    let primary = members
        .into_iter()
        .find(|member| member.role == MemberRole::Primary);
    Ok((primary, has_replicas))
}

enum Admitted {
    Existing(ProxyEndpointResponse),
    Created(ProxyEndpointResponse),
}

#[utoipa::path(
    post,
    path = "/api/proxies",
    tag = "replicas",
    summary = "Create a replica proxy.",
    description = "Reserves a client login on this node's PostgreSQL gateway for a server's replica group and returns the advertised endpoint (replicas.public_host and the gateway's port). The login routes nowhere until a primary is attached, and authentication through it fails closed. An identical repeat of an earlier create returns 200 with the same endpoint after verifying that the reservation is intact. 403 replicas_disabled when replicas.enabled is false. /api/system reports replica_proxies=false until the whole feature is available.",
    extensions(("x-required-scope" = json!(scopes::INSTANCES_WRITE))),
    request_body = CreateProxyRequest,
    responses(
        (status = 200, description = "Identical repeat of an existing proxy.", body = ProxyEndpointResponse),
        (status = 201, description = "Proxy created.", body = ProxyEndpointResponse),
        (status = 403, description = "replicas_disabled, or missing scope."),
        (status = 409, description = "proxy_conflict: the id or login is already used by a different proxy; login_in_use: an ordinary PostgreSQL instance uses the login; operation_in_progress: the proxy is being deleted."),
        (status = 422, description = "unsupported_replica_engine."),
    )
)]
pub(crate) async fn create_proxy(
    State(state): State<AppState>,
    access: ReplicaAccess<true>,
    ApiJson(request): ApiJson<CreateProxyRequest>,
) -> ApiResult<ProxyEndpointResponse> {
    admission::require_postgres(request.protocol)?;
    let proxy_id = admission::parse_uuid("proxy_id", &request.proxy_id)?;
    let server_id = admission::parse_uuid("server_id", &request.server_id)?;
    admission::validate_login(&request.username)?;
    admission::validate_password(&request.password)?;

    // The same lock instance creation holds while it checks logins, so a proxy login and
    // an ordinary instance login cannot be admitted side by side. The login reaches the
    // ownership index before it is released. Lock order everywhere: creation, then the
    // proxy's topology lock, then instance locks (see `InstanceLocks`).
    let creation = state.instance_locks.lock_creation().await;
    let outcome = admit_proxy(&state, &access, &request, &proxy_id, &server_id).await;
    drop(creation);
    match outcome? {
        Admitted::Existing(endpoint) => Ok(ApiResponse::ok(endpoint)),
        Admitted::Created(endpoint) => Ok(ApiResponse::with_status(StatusCode::CREATED, endpoint)),
    }
}

async fn admit_proxy(
    state: &AppState,
    access: &ReplicaAccess<true>,
    request: &CreateProxyRequest,
    proxy_id: &str,
    server_id: &str,
) -> Result<Admitted, ApiError> {
    // An existing proxy is answered from one consistent snapshot, under its topology lock,
    // so a concurrent delete or rotation cannot change it between the reads below.
    let topology = if state
        .replicas
        .proxy(proxy_id)
        .await
        .map_err(storage)?
        .is_some()
    {
        Some(lock_proxy(state, proxy_id).await)
    } else {
        None
    };
    if let Some(existing) = state.replicas.proxy(proxy_id).await.map_err(storage)? {
        let _topology = topology;
        let same = existing.server_id == server_id
            && existing.protocol == Protocol::Postgres.as_str()
            && existing.username == request.username
            && state
                .replicas
                .proxy_password_matches(proxy_id, &request.password)
                .await
                .map_err(storage)?;
        if !same {
            return Err(admission::conflict(
                "proxy_conflict",
                "A proxy with this id already exists with different settings.",
            ));
        }
        // "Already created" is only true while the reservation is intact.
        let reserved = state
            .replicas
            .ownership()
            .login_owner(&existing.username)
            .map_err(guards::unavailable)?;
        if reserved.as_deref() != Some(proxy_id) {
            return Err(ApiError::Runtime(
                "replica login reservation is missing for an existing proxy".to_string(),
            ));
        }
        if let Some(op) = state
            .replicas
            .open_operation(proxy_id)
            .await
            .map_err(storage)?
            && op.kind == OpKind::Delete
        {
            return Err(in_progress());
        }
        return Ok(Admitted::Existing(ProxyEndpointResponse {
            proxy_id: proxy_id.to_string(),
            public_host: existing.public_host,
            public_port: existing.public_port,
        }));
    }
    if state
        .replicas
        .proxy_by_login(Protocol::Postgres.as_str(), &request.username)
        .await
        .map_err(storage)?
        .is_some()
    {
        return Err(admission::conflict(
            "proxy_conflict",
            "Another proxy already uses this login.",
        ));
    }
    if admission::login_in_use(state, &request.username).await {
        return Err(admission::conflict(
            "login_in_use",
            "An ordinary PostgreSQL instance on this node already uses this login.",
        ));
    }
    let (public_host, public_port) = public_endpoint(&state.config)?;
    state
        .replicas
        .create_proxy(
            &NewProxy {
                proxy_id,
                server_id,
                protocol: Protocol::Postgres.as_str(),
                username: &request.username,
                password: &request.password,
                public_host: &public_host,
                public_port,
                created_at: &crate::utils::time::now_rfc3339(),
            },
            access.token_name(),
        )
        .await
        .map_err(storage)?;
    Ok(Admitted::Created(ProxyEndpointResponse {
        proxy_id: proxy_id.to_string(),
        public_host,
        public_port,
    }))
}

#[utoipa::path(
    delete,
    path = "/api/proxies/{proxy_id}",
    tag = "replicas",
    summary = "Delete a replica proxy.",
    description = "Removes the proxy login from the primary, verifies that the member's original login works, releases the member as an ordinary standalone database and deletes the proxy; requires confirm=true. Open proxy sessions are closed before the login is removed. 404 for an unknown proxy, which the panel treats as already deleted, so a node with replicas disabled answers 403 replicas_disabled instead and never looks like success. A proxy with replicas first aborts or detaches every replica (each becomes a standalone database with its own credentials), the primary last; 409 member_not_running when the primary's database is stopped. A proxy whose primary attachment is blocked has that attachment given up first. The member is released durably only after the cluster identity and the original login have been re-verified; the proxy is removed once the member's own endpoint is confirmed serving again, or deliberately withheld on affirmative evidence only (its disk limit has blocked it, or it is stopped with a stopped desired state; it is then published when it starts). Any other state answers 503 standalone_route_pending and keeps the proxy and a durable handoff claim: repeat the request.",
    extensions(("x-required-scope" = json!(scopes::INSTANCES_WRITE))),
    params(("proxy_id" = String, Path), ("confirm" = bool, Query, description = "Must be true.")),
    responses(
        (status = 200, description = "Proxy deleted.", body = EmptyResponse),
        (status = 403, description = "replicas_disabled, or missing scope."),
        (status = 404, response = crate::routes::openapi::NotFound),
        (status = 409, description = "operation_in_progress or member_not_running."),
        (status = 503, description = "standalone_route_pending, or the primary's database is unavailable."),
    )
)]
pub(crate) async fn delete_proxy(
    State(state): State<AppState>,
    access: ReplicaAccess<true>,
    ApiPath(proxy_id): ApiPath<String>,
    ApiQuery(query): ApiQuery<DeleteProxyQuery>,
) -> ApiResult<EmptyResponse> {
    if query.confirm != Some(true) {
        return Err(ApiError::BadRequest(
            "deleting a proxy requires confirm=true".to_string(),
        ));
    }
    let proxy_id = admission::parse_uuid("proxy_id", &proxy_id)?;
    let mut topology = super::worker::lock_for_removal(&state, &proxy_id, None).await?;
    if finish_released(&state, &proxy_id)
        .await?
        .is_some_and(|(kind, _)| kind == OpKind::Delete)
    {
        return Ok(ApiResponse::ok(EmptyResponse {}));
    }
    let proxy = require_proxy(&state, &proxy_id).await?;
    let (mut primary, mut has_replicas) = group_of(&state, &proxy.proxy_id).await?;
    if has_replicas {
        // Every replica becomes a standalone database first, the primary last.
        topology =
            super::replica_remove::remove_all_replicas(&state, &access, &proxy, topology).await?;
        (primary, has_replicas) = group_of(&state, &proxy.proxy_id).await?;
        if has_replicas {
            return Err(in_progress());
        }
    }
    let Some(primary) = primary else {
        if state
            .replicas
            .open_operation(&proxy.proxy_id)
            .await
            .map_err(storage)?
            .is_some()
        {
            return Err(in_progress());
        }
        state
            .replicas
            .delete_empty_proxy(&proxy.proxy_id, access.token_name())
            .await
            .map_err(storage)?;
        return Ok(ApiResponse::ok(EmptyResponse {}));
    };
    let lock = state.instance_locks.lock(&primary.instance_id).await;
    let guards = (topology, lock);
    let existing = state
        .replicas
        .open_operation(&proxy.proxy_id)
        .await
        .map_err(storage)?;
    let task_state = state.clone();
    let actor = access.token_name().to_string();
    match existing {
        // An attachment that cannot finish is given up, then the empty proxy is deleted.
        Some(mut op) if op.kind == OpKind::AttachPrimary => {
            let proxy_id = proxy.proxy_id.clone();
            exec::owned(&state, guards, async move {
                attach::abort(&task_state, &mut op).await?;
                task_state
                    .replicas
                    .delete_empty_proxy(&proxy_id, &actor)
                    .await
                    .map_err(storage)
            })
            .await?;
        }
        Some(mut op) if op.kind == OpKind::Delete => {
            exec::owned(&state, guards, async move {
                detach::run(&task_state, &mut op).await
            })
            .await?;
        }
        Some(_) => return Err(in_progress()),
        None => {
            // Admitted before the first durable write: the reservation and the whole
            // operation run on a task the request cannot cancel.
            let (proxy, instance_id) = (proxy.clone(), primary.instance_id.clone());
            exec::owned(&state, guards, async move {
                let mut op =
                    reserve_removal(&task_state, &proxy, &instance_id, OpKind::Delete, &actor)
                        .await?;
                detach::run(&task_state, &mut op).await
            })
            .await?;
        }
    }
    Ok(ApiResponse::ok(EmptyResponse {}))
}

/// Settles a reservation: a failure that is known not to have happened puts the proxy route
/// back exactly as it was serving; one whose outcome is unknown leaves it closed, and the next
/// request for the proxy (which resumes or repeats it) or boot decides.
pub(super) async fn settle_reservation<T>(
    state: &AppState,
    op_id: &str,
    proxy_id: &str,
    instance_id: &str,
    taken: Option<ProxyRoute>,
    reservation: Result<T, RepositoryError>,
) -> Result<T, ApiError> {
    match reservation {
        Ok(value) => Ok(value),
        Err(error) => {
            if error.is_definite() {
                if let Some(route) = taken
                    && !state.instances.restore_proxy_route(route).await
                {
                    tracing::warn!(
                        "a proxy route could not be restored after a refused reservation"
                    );
                }
            } else {
                // Unknown outcome: service stays closed, and the background worker decides from
                // storage (resuming the operation if it landed, restoring the route if not).
                super::reconcile::schedule_ambiguous(
                    state,
                    crate::server::ownership::AmbiguousCommit {
                        op_id: op_id.to_string(),
                        proxy_id: proxy_id.to_string(),
                        instance_id: Some(instance_id.to_string()),
                        taken_route: taken,
                        direct: None,
                    },
                );
            }
            Err(storage(error))
        }
    }
}

/// Starts a detach or delete of the primary: it must be running, because its proxy login
/// can only be removed from a live database. The proxy's live route is closed first, still
/// under the topology and instance locks and before the durable fence exists, and the
/// journal entry comes back from the reservation itself.
pub(super) async fn reserve_removal(
    state: &AppState,
    proxy: &ProxyRecord,
    instance_id: &str,
    kind: OpKind,
    actor: &str,
) -> Result<OperationRecord, ApiError> {
    require_running(state, instance_id).await?;
    let taken = state.instances.take_proxy_route(&proxy.username).await;
    let op_id = new_op_id();
    let plan = Plan::new(&proxy.username, instance_id).to_json();
    let reservation = state
        .replicas
        .begin_operation(&NewOperation {
            op_id: &op_id,
            proxy_id: &proxy.proxy_id,
            instance_id: Some(instance_id),
            kind,
            actor,
            plan_json: &plan,
            pending_secret: None,
            expect: Expect {
                epoch: proxy.epoch,
                primary: Some(instance_id),
            },
        })
        .await;
    settle_reservation(
        state,
        &op_id,
        &proxy.proxy_id,
        instance_id,
        taken,
        reservation,
    )
    .await
}

/// Finishes an operation that released its member but never confirmed the standalone
/// handoff, before anything else is decided for the proxy: the member is no longer in the
/// group, so the group alone would answer "already removed" for something not yet confirmed.
/// The caller holds the topology lock and no instance lock. Returns the kind that finished and
/// the instance it was about, so a caller answers success only for an exact match.
pub(super) async fn finish_released(
    state: &AppState,
    proxy_id: &str,
) -> Result<Option<(OpKind, String)>, ApiError> {
    let Some(open) = state
        .replicas
        .open_operation(proxy_id)
        .await
        .map_err(storage)?
    else {
        return Ok(None);
    };
    if open.step != PENDING_HANDOFF_STEP {
        return Ok(None);
    }
    let _lock = state.instance_locks.lock(instance_of(&open)).await;
    let Some(mut op) = state
        .replicas
        .operation(&open.op_id)
        .await
        .map_err(storage)?
        .filter(|op| op.step == PENDING_HANDOFF_STEP)
    else {
        return Ok(None);
    };
    super::handoff::finish(state, &mut op)
        .await
        .map_err(|error| error.api)?;
    Ok(Some((op.kind, instance_of(&op).to_string())))
}

pub(super) async fn require_running(state: &AppState, instance_id: &str) -> Result<(), ApiError> {
    match state.replica_engine.is_running(instance_id).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(admission::conflict(
            "member_not_running",
            "The primary's database is stopped; its proxy login can only be removed while it runs.",
        )),
        Err(error) => Err(ApiError::coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "member_unavailable",
            error.to_string(),
        )),
    }
}

#[utoipa::path(
    patch,
    path = "/api/proxies/{proxy_id}/password",
    tag = "replicas",
    summary = "Rotate a replica proxy's password.",
    description = "Makes the new password authoritative on the proxy login before answering: open sessions are closed, the password is applied on the primary, the new one is verified and the old one proven dead, then the route reopens. A proxy without a primary rotates in storage alone. A password that is the same SCRAM password as the current one in another spelling (for example a non-breaking space for a space) is an idempotent success once the live login is verified, with nothing fenced. An identical retry resumes an unfinished rotation; repeating a completed one verifies it still holds. 409 member_not_running when the primary's database is stopped.",
    extensions(("x-required-scope" = json!(scopes::INSTANCES_WRITE))),
    params(("proxy_id" = String, Path)),
    request_body = SetProxyPasswordRequest,
    responses(
        (status = 200, description = "Password rotated.", body = EmptyResponse),
        (status = 403, description = "replicas_disabled, or missing scope."),
        (status = 404, response = crate::routes::openapi::NotFound),
        (status = 409, description = "operation_in_progress or member_not_running."),
        (status = 503, description = "The primary's database is unavailable; the rotation resumes on retry."),
    )
)]
pub(crate) async fn set_proxy_password(
    State(state): State<AppState>,
    access: ReplicaAccess<true>,
    ApiPath(proxy_id): ApiPath<String>,
    ApiJson(request): ApiJson<SetProxyPasswordRequest>,
) -> ApiResult<EmptyResponse> {
    admission::validate_password(&request.password)?;
    let proxy_id = admission::parse_uuid("proxy_id", &proxy_id)?;
    let topology = lock_proxy(&state, &proxy_id).await;
    finish_released(&state, &proxy_id).await?;
    let proxy = require_proxy(&state, &proxy_id).await?;
    let (primary, _) = group_of(&state, &proxy.proxy_id).await?;
    let Some(primary) = primary else {
        // Valid only for the topology just read: no member and this epoch, checked again
        // inside the transaction.
        state
            .replicas
            .rotate_empty(
                &proxy.proxy_id,
                &request.password,
                access.token_name(),
                proxy.epoch,
            )
            .await
            .map_err(storage)?;
        return Ok(ApiResponse::ok(EmptyResponse {}));
    };
    let lock = state.instance_locks.lock(&primary.instance_id).await;
    let open = state
        .replicas
        .open_operation(&proxy.proxy_id)
        .await
        .map_err(storage)?;
    let resumed = match open {
        Some(op) if op.kind == OpKind::Rotate => Some(op),
        Some(_) => return Err(in_progress()),
        None => {
            // A repeat of a rotation that already holds is answered only after the live
            // postcondition is verified; if it does not hold, it is applied again.
            // The same SCRAM password in another spelling is the same credential: an
            // idempotent success after the live postcondition is verified, never a rotation
            // that fences the route only to find the old password still valid.
            if state
                .replicas
                .proxy_password_equivalent(&proxy.proxy_id, &request.password)
                .await
                .map_err(storage)?
                && serving::verify_primary(&state, &proxy.proxy_id, &primary.instance_id)
                    .await
                    .is_ok()
            {
                return Ok(ApiResponse::ok(EmptyResponse {}));
            }
            require_running(&state, &primary.instance_id).await?;
            None
        }
    };
    let task_state = state.clone();
    let (proxy, instance_id, actor) = (
        proxy.clone(),
        primary.instance_id.clone(),
        access.token_name().to_string(),
    );
    let password = request.password;
    // Admitted before the first durable write; the reservation and the rotation run on a
    // task the request cannot cancel.
    exec::owned(&state, (topology, lock), async move {
        let mut op = match resumed {
            Some(op) => {
                // The route is closed before the stored secret is even read.
                withdraw_first(&task_state, &op).await;
                let pending = task_state
                    .replicas
                    .pending_secret(&op)
                    .await
                    .map_err(storage)?;
                if !pending.is_some_and(|pending| {
                    crate::databases::postgres::replicas::credential_equivalent(
                        pending.expose_secret(),
                        &password,
                    )
                }) {
                    return Err(in_progress());
                }
                op
            }
            None => reserve_rotation(&task_state, &proxy, &instance_id, &password, &actor).await?,
        };
        rotate::run(&task_state, &mut op).await
    })
    .await?;
    Ok(ApiResponse::ok(EmptyResponse {}))
}

/// Reserves a rotation: the live route closes first, and the journal entry comes back from the
/// reservation, as for a removal.
async fn reserve_rotation(
    state: &AppState,
    proxy: &ProxyRecord,
    instance_id: &str,
    password: &str,
    actor: &str,
) -> Result<OperationRecord, ApiError> {
    let taken = state.instances.take_proxy_route(&proxy.username).await;
    let op_id = new_op_id();
    let plan = Plan::new(&proxy.username, instance_id).to_json();
    let reservation = state
        .replicas
        .begin_operation(&NewOperation {
            op_id: &op_id,
            proxy_id: &proxy.proxy_id,
            instance_id: Some(instance_id),
            kind: OpKind::Rotate,
            actor,
            plan_json: &plan,
            pending_secret: Some(password),
            expect: Expect {
                epoch: proxy.epoch,
                primary: Some(instance_id),
            },
        })
        .await;
    settle_reservation(
        state,
        &op_id,
        &proxy.proxy_id,
        instance_id,
        taken,
        reservation,
    )
    .await
}

pub(super) async fn run_attach(
    state: &AppState,
    guards_held: impl Send + 'static,
    mut op: OperationRecord,
) -> Result<(), ApiError> {
    let task_state = state.clone();
    exec::owned(state, guards_held, async move {
        attach::run(&task_state, &mut op).await
    })
    .await
}
