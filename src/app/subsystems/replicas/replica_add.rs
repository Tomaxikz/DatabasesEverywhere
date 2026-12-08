//! `POST /api/proxies/{id}/members` with role `replica`: everything that is decided before
//! the answer, and the durable reservation. The seed itself (a base backup that can take
//! hours) runs on the proxy's worker; the request answers 202 once the member is reserved,
//! its contents are approved and the target is fenced (stopped, when its turn has come).

use super::{
    ReplicaAccess, admission,
    engine::MemberTarget,
    exec, guards,
    handlers::{in_progress, new_op_id, storage},
    model::EmptyResponse,
    operations::StepError,
    physical::Emptiness,
    routes, seed,
    seed::{OriginalRecord, SeedKind, SeedPlan},
    serving,
    topology::{self, MemberEngine, Phase, lock_members},
    worker,
};
use crate::{
    routes::http::{
        response::{ApiError, ApiResponse, ApiResult},
        router::AppState,
    },
    server::metadata::{InstanceMetadata, InstanceStatus},
    storage::repositories::{
        GroupOperation, MemberDetail, MemberRole, MemberState, OpKind, OpOutcome, ProxyRecord,
        ReplicaReservation, RepositoryError,
    },
};
use axum::http::StatusCode;

/// Bytes kept free beyond the copy itself: write-ahead log during the copy, the standby's own
/// growth while it catches up.
const SAFETY_MARGIN: u64 = 512 << 20;

fn refusal(error: StepError) -> ApiError {
    error.api
}

/// The member of a proxy named `instance_id`, from the stored group.
fn member_in(members: &[MemberDetail], instance_id: &str) -> Option<usize> {
    members
        .iter()
        .position(|member| member.instance_id == instance_id)
}

/// Adds `instance` as a replica of `proxy`. The caller holds the proxy's topology lock only;
/// the instance locks are taken here, in order, together with the primary's.
pub(super) async fn add_replica(
    state: &AppState,
    access: &ReplicaAccess<true>,
    proxy: &ProxyRecord,
    instance: &InstanceMetadata,
    wipe: bool,
    topology_guard: tokio::sync::OwnedMutexGuard<()>,
) -> ApiResult<EmptyResponse> {
    let instance_id = instance.instance_id.clone();
    let members = state
        .replicas
        .member_details(&proxy.proxy_id)
        .await
        .map_err(storage)?;
    let serving_id = members
        .iter()
        .find(|member| member.primary)
        .map(|member| member.instance_id.clone());
    let mut lock_ids = vec![instance_id.as_str()];
    lock_ids.extend(serving_id.as_deref());
    let instance_guards = lock_members(state, &lock_ids).await;
    // Everything is decided again under the locks, from storage.
    let members = state
        .replicas
        .member_details(&proxy.proxy_id)
        .await
        .map_err(storage)?;
    if let Some(index) = member_in(&members, &instance_id) {
        // The same owned pattern as a fresh admission: the reservation and its dispatch run on a
        // task the request cannot cancel, with the group's locks held until they are done.
        let (task_state, proxy, existing, actor) = (
            state.clone(),
            proxy.clone(),
            members[index].clone(),
            access.token_name().to_string(),
        );
        return exec::owned(state, (topology_guard, instance_guards), async move {
            replay(&task_state, &proxy, &existing, &actor).await
        })
        .await;
    }
    let identity = admission::enrollment_identity(state, &instance_id, &proxy.server_id).await?;
    admission::check_membership(state, proxy, &instance_id, MemberRole::Replica).await?;
    let permit = guards::ensure_enrollable(state, &instance_id, instance.status).await?;
    if instance.status != InstanceStatus::Running {
        return Err(admission::conflict(
            "member_not_running",
            "The database is stopped; start it before adding it as a replica.",
        ));
    }
    let Some(serving_id) = serving_id else {
        return Err(admission::conflict(
            "primary_required",
            "Add the primary before any replica.",
        ));
    };
    super::handlers::require_running(state, &instance_id).await?;
    let engine = &state.replica_engine;
    // The primary has to be serving: a copy of a primary that is not is a copy of nothing the
    // proxy stands behind.
    serving::verify_primary_with(state, &proxy.proxy_id, &serving_id, true).await?;
    let (_, serving_member) = seed::serving_of(state, &proxy.proxy_id)
        .await
        .map_err(refusal)?;
    let cluster = topology::cluster_of(state, &proxy.proxy_id)
        .await
        .map_err(refusal)?;
    let target = MemberTarget::from_metadata(instance)
        .map_err(|error| ApiError::Conflict(error.to_string()))?;
    let own = engine
        .inspect(&target)
        .await
        .map_err(|error| refusal(error.into()))?;
    if own.system_identifier == cluster.system_identifier {
        return Err(admission::conflict(
            "incompatible_cluster",
            "The database is already a copy of the proxy's cluster.",
        ));
    }
    if !engine
        .probe_original(&target)
        .await
        .map_err(|error| refusal(error.into()))?
    {
        return Err(admission::conflict(
            "original_credentials_invalid",
            "The database's stored tenant credential does not authenticate, so it could not be handed back when it leaves the proxy; reset the database's password first.",
        ));
    }
    let serving_image = engine
        .image_id(&serving_id)
        .await
        .map_err(|error| refusal(error.into()))?;
    if identity.image_id != serving_image {
        return Err(admission::conflict(
            "image_mismatch",
            "The replica and the primary run different images; a physical copy needs the same one.",
        ));
    }
    let capacity = engine
        .capacity(&serving_member.target, &cluster)
        .await
        .map_err(|e| refusal(e.into()))?;
    if !capacity.wal_level_ok {
        return Err(admission::conflict(
            "incompatible_cluster",
            "The primary's wal_level does not allow replication.",
        ));
    }
    if capacity.unlogged_relations > 0 {
        return Err(admission::conflict(
            "unlogged_data_unsupported",
            "The primary holds unlogged tables, whose contents a standby cannot have.",
        ));
    }
    // A role or slot of this member's name that the daemon did not create is refused up front.
    let marker = super::physical::link_marker(&proxy.proxy_id, &instance_id);
    let existing = engine
        .link_state(
            &serving_member.target,
            &cluster,
            &seed::link_of(&instance_id),
            &marker,
        )
        .await
        .map_err(|e| refusal(e.into()))?;
    if let Some((code, message)) = seed::link_refusal(&existing) {
        return Err(admission::conflict(code, message));
    }
    if let Some((_, message)) = seed::link_capacity_refusal(&capacity, &existing) {
        return Err(insufficient(message));
    }
    let serving_headroom = engine
        .headroom(&serving_id)
        .await
        .map_err(|e| refusal(e.into()))?;
    if let Err((code, message)) = seed::wal_keep_for(&capacity, &existing, serving_headroom) {
        return Err(if code == "wal_retention_unsafe" {
            admission::conflict(code, message)
        } else {
            insufficient(message)
        });
    }
    let headroom = engine
        .headroom(&instance_id)
        .await
        .map_err(|e| refusal(e.into()))?;
    if headroom < capacity.database_bytes.saturating_add(SAFETY_MARGIN) {
        return Err(insufficient(
            "The replica's disk limit or free space cannot hold a copy of the primary beside its own data.",
        ));
    }

    let op_id = new_op_id();
    let plan = SeedPlan::new(SeedKind::Add, &proxy.username, &instance_id).to_json();
    let original = serde_json::to_string(&OriginalRecord {
        v: 1,
        database: instance.database.name.clone(),
        username: instance.database.username.clone(),
        generation: instance.created_at.clone(),
        cluster: Some(own),
        image: None,
        identity: Some(identity),
    })
    .map_err(|error| ApiError::Runtime(error.to_string()))?;
    let engine_json = MemberEngine {
        v: 1,
        role_oid: None,
        phase: Phase::Original,
    }
    .to_json();
    let roster = topology::roster(&members);
    let secret = seed::random_secret();
    let task_state = state.clone();
    let (proxy_id, actor) = (proxy.proxy_id.clone(), access.token_name().to_string());
    let (epoch, updated_at, id) = (
        proxy.epoch,
        instance.updated_at.clone(),
        instance_id.clone(),
    );
    let guards_held = (topology_guard, instance_guards, permit);
    // Admitted before the first durable write; the reservation and the first step run on a task
    // the request cannot cancel.
    exec::owned(state, guards_held, async move {
        use secrecy::ExposeSecret;
        // From here the target is touched, so it all happens on this task: a request that is
        // dropped cannot leave its route fenced with no member and no journal to explain it.
        // The direct route is fenced first, its sessions are ended, and only then is its content
        // looked at; every refusal before the reservation puts the route back.
        let Some(prior) = task_state.instances.fence_for_enrollment(&id).await else {
            return Err(admission::conflict(
                "member_unavailable",
                "The database is not loaded on this node.",
            ));
        };
        let refused = |error: ApiError| {
            let state = task_state.clone();
            let id = id.clone();
            async move {
                state.instances.restore_after_refused_enrollment(&id, prior).await;
                error
            }
        };
        if let Err(error) = routes::fence_direct(&task_state, &id).await {
            return Err(refused(error.api).await);
        }
        match task_state.replica_engine.emptiness(&target).await {
            Ok(Emptiness::Empty) => {}
            Ok(Emptiness::Holds(_)) if wipe => {}
            Ok(Emptiness::Holds(what)) => {
                tracing::info!(instance_id = %id, categories = %what.join(","), "a replica target holds data and wipe was not requested");
                return Err(refused(admission::conflict(
                    "wipe_required",
                    "The database already holds data; repeat the request with wipe to replace it.",
                ))
                .await);
            }
            Err(error) => {
                tracing::warn!(instance_id = %id, %error, "a replica target's contents could not be inspected");
                return Err(refused(admission::conflict(
                    "contents_unverified",
                    "The database's contents could not be inspected, so it is not replaced.",
                ))
                .await);
            }
        }
        let reservation = task_state
            .replicas
            .reserve_replica(&ReplicaReservation {
                operation: GroupOperation {
                    op_id: &op_id,
                    proxy_id: &proxy_id,
                    instance_id: &id,
                    kind: OpKind::Seed,
                    actor: &actor,
                    plan_json: &plan,
                    wipe,
                    expected_epoch: epoch,
                    expected_members: &roster,
                    fence_proxy: false,
                    queueable: true,
                },
                original_json: &original,
                engine_json: &engine_json,
                link_secret: secret.expose_secret(),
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
                    RepositoryError::ReplicaInstanceChanged { .. }
                    | RepositoryError::ReplicaTopologyChanged { .. }
                    | RepositoryError::ReplicaOperationInProgress { .. } => in_progress(),
                    error => storage(error),
                });
            }
        };
        let started = if op.outcome == OpOutcome::Running {
            seed::begin(&task_state, &mut op).await
        } else {
            Ok(())
        };
        // The rest of the seed, and every queued one behind it, continues on the worker.
        worker::ensure(&task_state, &proxy_id, false);
        started.map_err(|error| error.api)?;
        Ok(())
    })
    .await?;
    Ok(ApiResponse::with_status(
        StatusCode::ACCEPTED,
        EmptyResponse {},
    ))
}

fn insufficient(message: &str) -> ApiError {
    ApiError::coded(
        StatusCode::INSUFFICIENT_STORAGE,
        "replica_capacity_insufficient",
        message,
    )
}

/// A member that already exists answers an identical request: 202 while it is being built
/// (and the build is resumed if nothing is driving it), 200 once it is ready.
async fn replay(
    state: &AppState,
    proxy: &ProxyRecord,
    existing: &MemberDetail,
    access_actor: &str,
) -> ApiResult<EmptyResponse> {
    if existing.primary {
        return Err(admission::conflict(
            "already_member",
            "This database already belongs to a replica proxy.",
        ));
    }
    let stored = state
        .replicas
        .member(&existing.instance_id)
        .await
        .map_err(storage)?
        .ok_or(ApiError::NotFound)?;
    // A retry of a follower nothing is driving reads the follower's live condition, the same
    // reading the listing reports. Only a recovering follower of this cluster whose slot was
    // lost is rebuilt; a replaced or writable copy is never replaced without `wipe`.
    let open = state
        .replicas
        .open_operation(&proxy.proxy_id)
        .await
        .map_err(storage)?;
    let queued = state
        .replicas
        .queued_operations(&proxy.proxy_id)
        .await
        .map_err(storage)?;
    let driven = open
        .iter()
        .chain(queued.iter())
        .any(|op| op.instance_id.as_deref() == Some(existing.instance_id.as_str()));
    let mut started = false;
    let recovered = super::member_start::recover_disk_stop(state, &existing.instance_id)
        .await
        .map_err(refusal)?;
    if !driven {
        if recovered {
            super::replica_activate::activate_replica(
                state,
                &proxy.proxy_id,
                &existing.instance_id,
            )
            .await
            .map_err(refusal)?;
        }
        match super::repair::eligibility(state, &proxy.proxy_id, &existing.instance_id)
            .await
            .map_err(refusal)?
        {
            super::repair::Eligibility::LostSlot => {
                let members = state
                    .replicas
                    .member_details(&proxy.proxy_id)
                    .await
                    .map_err(storage)?;
                let plan = SeedPlan::new(SeedKind::Repair, &proxy.username, &existing.instance_id)
                    .to_json();
                let op_id = new_op_id();
                let begun = state
                    .replicas
                    .begin_group_operation(&GroupOperation {
                        op_id: &op_id,
                        proxy_id: &proxy.proxy_id,
                        instance_id: &existing.instance_id,
                        kind: OpKind::Seed,
                        actor: access_actor,
                        plan_json: &plan,
                        wipe: false,
                        expected_epoch: proxy.epoch,
                        expected_members: &topology::roster(&members),
                        fence_proxy: false,
                        queueable: true,
                    })
                    .await;
                if let Err(error) = begun {
                    // A commit whose outcome is not known may have landed: it is resolved from
                    // storage in the background, and a landed repair is dispatched from there.
                    if !error.is_definite() {
                        super::reconcile::schedule_ambiguous(
                            state,
                            crate::server::ownership::AmbiguousCommit {
                                op_id: op_id.to_string(),
                                proxy_id: proxy.proxy_id.clone(),
                                instance_id: Some(existing.instance_id.clone()),
                                taken_route: None,
                                direct: None,
                            },
                        );
                    }
                    return Err(storage(error));
                }
                started = true;
            }
            super::repair::Eligibility::Healthy | super::repair::Eligibility::NotRunning => {}
            found @ super::repair::Eligibility::Ineligible(_) => {
                if let Some((code, message)) = super::repair::refusal(found) {
                    return Err(admission::conflict(code, message));
                }
            }
        }
    }
    worker::ensure(state, &proxy.proxy_id, true);
    let busy = driven || started;
    let live = super::status::live_state(state, proxy, &stored).await;
    if !busy && live.0 == MemberState::Ready {
        Ok(ApiResponse::ok(EmptyResponse {}))
    } else {
        Ok(ApiResponse::with_status(
            StatusCode::ACCEPTED,
            EmptyResponse {},
        ))
    }
}
