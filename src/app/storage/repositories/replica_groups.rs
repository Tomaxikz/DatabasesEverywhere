//! Durable writers for groups with more than one member: reserving a replica, the queue of
//! accepted additions, role changes, the credentials only a physical group has, and the
//! release of a replica. Like every other writer here each is one SQLite transaction that
//! compares against the operation's `seq`, writes its audit row with the change and updates
//! the ownership index before the writer lock is released.

use std::collections::BTreeSet;

use secrecy::{ExposeSecret, SecretString};
use sqlx::{Row, Sqlite, Transaction};

use super::{
    RepositoryError,
    replica_operations::{
        Accepted, OpKind, OpOutcome, OperationRecord, PENDING_HANDOFF_STEP, audit_in,
        move_operation, move_operation_from,
    },
    replicas::{ReplicaRepository, Touched},
};

const LINK_FIELD: &str = "replica_link_secret";
const CLUSTER_ADMIN_FIELD: &str = "replica_cluster_admin";

/// The members a caller admitted an operation against, as `(instance_id, role)`.
pub(crate) type Roster = Vec<(String, String)>;

/// A new operation on a group with replicas. Unlike the single-primary operations it names
/// the whole membership it was decided against.
pub(crate) struct GroupOperation<'a> {
    pub(crate) op_id: &'a str,
    pub(crate) proxy_id: &'a str,
    /// The member the operation is about.
    pub(crate) instance_id: &'a str,
    pub(crate) kind: OpKind,
    pub(crate) actor: &'a str,
    pub(crate) plan_json: &'a str,
    pub(crate) wipe: bool,
    pub(crate) expected_epoch: i64,
    pub(crate) expected_members: &'a Roster,
    /// Closes the proxy's route durably in the same transaction (promote, delete). A replica
    /// operation leaves the primary serving.
    pub(crate) fence_proxy: bool,
    /// May wait behind the running operation (accepted replica additions); every other kind
    /// is refused while anything is running, blocked or queued.
    pub(crate) queueable: bool,
}

/// A replica enrolled together with its operation: both exist or neither does.
pub(crate) struct ReplicaReservation<'a> {
    pub(crate) operation: GroupOperation<'a>,
    pub(crate) original_json: &'a str,
    pub(crate) engine_json: &'a str,
    pub(crate) link_secret: &'a str,
    pub(crate) expected_updated_at: &'a str,
}

/// What one step records besides the step itself, in the same transaction.
#[derive(Default)]
pub(crate) struct StepWrite<'a> {
    pub(crate) plan_json: Option<&'a str>,
    pub(crate) engine_json: Option<&'a str>,
    /// What the panel shows next to the member while the step runs.
    pub(crate) message: Option<&'a str>,
}

/// A rebuild of a follower from the new primary, queued by the promotion that made it one.
pub(crate) struct QueuedRebuild {
    pub(crate) instance_id: String,
    pub(crate) op_id: String,
    pub(crate) plan_json: String,
}

/// The roles a promotion swaps and the followers it queues for rebuilding.
pub(crate) struct Switchover<'a> {
    pub(crate) new_primary: &'a str,
    pub(crate) old_primary: &'a str,
    /// Every member that must be rebuilt from the new primary, the old primary included.
    pub(crate) rebuilds: &'a [QueuedRebuild],
    /// The replication secret of the old primary, which had none as a primary.
    pub(crate) old_primary_secret: &'a str,
}

fn busy_error(proxy_id: &str) -> RepositoryError {
    RepositoryError::ReplicaOperationInProgress {
        proxy_id: proxy_id.to_string(),
    }
}

fn changed(proxy_id: &str) -> RepositoryError {
    RepositoryError::ReplicaTopologyChanged {
        proxy_id: proxy_id.to_string(),
    }
}

async fn check_roster(
    transaction: &mut Transaction<'_, Sqlite>,
    proxy_id: &str,
    epoch: i64,
    expected: &Roster,
) -> Result<(), RepositoryError> {
    let current: Option<i64> =
        sqlx::query_scalar("SELECT epoch FROM replica_proxies WHERE proxy_id = ?1")
            .bind(proxy_id)
            .fetch_optional(&mut **transaction)
            .await?;
    if current != Some(epoch) {
        return Err(changed(proxy_id));
    }
    let members: Vec<(String, String)> =
        sqlx::query_as("SELECT instance_id, role FROM replica_members WHERE proxy_id = ?1")
            .bind(proxy_id)
            .fetch_all(&mut **transaction)
            .await?;
    let have: BTreeSet<_> = members.into_iter().collect();
    let want: BTreeSet<_> = expected.iter().cloned().collect();
    if have == want {
        Ok(())
    } else {
        Err(changed(proxy_id))
    }
}

/// Inserts the journal entry. Returns it as stored, `queued` when it has to wait.
async fn insert_group_operation(
    transaction: &mut Transaction<'_, Sqlite>,
    op: &GroupOperation<'_>,
) -> Result<OperationRecord, RepositoryError> {
    check_roster(
        transaction,
        op.proxy_id,
        op.expected_epoch,
        op.expected_members,
    )
    .await?;
    let executing: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM replica_operations WHERE proxy_id = ?1 AND outcome IN ('running', 'blocked')",
    )
    .bind(op.proxy_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let waiting: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM replica_operations WHERE proxy_id = ?1 AND outcome = 'queued'",
    )
    .bind(op.proxy_id)
    .fetch_optional(&mut **transaction)
    .await?;
    if !op.queueable && (executing.is_some() || waiting.is_some()) {
        return Err(busy_error(op.proxy_id));
    }
    let outcome = if executing.is_some() || waiting.is_some() {
        OpOutcome::Queued
    } else {
        OpOutcome::Running
    };
    let now = crate::utils::time::now_rfc3339();
    sqlx::query(
        "INSERT INTO replica_operations \
         (op_id, proxy_id, instance_id, kind, step, wipe, actor, plan_json, outcome, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, 'reserved', ?5, ?6, ?7, ?8, ?9, ?9)",
    )
    .bind(op.op_id)
    .bind(op.proxy_id)
    .bind(op.instance_id)
    .bind(op.kind.as_str())
    .bind(i64::from(op.wipe))
    .bind(op.actor)
    .bind(op.plan_json)
    .bind(if outcome == OpOutcome::Queued { "queued" } else { "running" })
    .bind(now)
    .execute(&mut **transaction)
    .await?;
    if op.fence_proxy {
        sqlx::query("UPDATE replica_proxies SET fenced = 1 WHERE proxy_id = ?1")
            .bind(op.proxy_id)
            .execute(&mut **transaction)
            .await?;
    }
    audit_in(
        transaction,
        &Accepted {
            op_id: Some(op.op_id),
            proxy_id: op.proxy_id,
            instance_id: Some(op.instance_id),
            actor: op.actor,
            event: &format!("{}_started", op.kind.as_str()),
            detail_code: if op.wipe { Some("wipe") } else { None },
        },
    )
    .await?;
    Ok(OperationRecord {
        op_id: op.op_id.to_string(),
        proxy_id: op.proxy_id.to_string(),
        instance_id: Some(op.instance_id.to_string()),
        kind: op.kind,
        step: "reserved".to_string(),
        seq: 0,
        actor: op.actor.to_string(),
        outcome,
    })
}

impl ReplicaRepository {
    /// Starts a replica operation (detach of a replica, promotion) without a new member.
    pub(crate) async fn begin_group_operation(
        &self,
        op: &GroupOperation<'_>,
    ) -> Result<OperationRecord, RepositoryError> {
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let record = insert_group_operation(&mut transaction, op).await?;
        self.commit_apply(writer, transaction, Touched::default(), |_| {})
            .await?;
        Ok(record)
    }

    /// Enrolls the instance as a replica: member row (syncing), journal entry, the link secret
    /// and the audit row together, and only if the instance is still what the caller validated
    /// and the group is still what it was decided against.
    pub(crate) async fn reserve_replica(
        &self,
        reservation: &ReplicaReservation<'_>,
    ) -> Result<OperationRecord, RepositoryError> {
        let op = &reservation.operation;
        let secret = self.secrets.encrypt(
            LINK_FIELD,
            &link_aad(op.proxy_id, op.instance_id),
            reservation.link_secret,
        )?;
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let current: Option<(String, String)> = sqlx::query_as(
            "SELECT updated_at, status FROM instance_metadata WHERE instance_id = ?1",
        )
        .bind(op.instance_id)
        .fetch_optional(&mut *transaction)
        .await?;
        match current {
            Some((updated_at, status))
                if updated_at == reservation.expected_updated_at && status == "running" => {}
            _ => {
                return Err(RepositoryError::ReplicaInstanceChanged {
                    instance_id: op.instance_id.to_string(),
                });
            }
        }
        let claimed: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM replica_handoffs WHERE instance_id = ?1")
                .bind(op.instance_id)
                .fetch_optional(&mut *transaction)
                .await?;
        if claimed.is_some() {
            return Err(RepositoryError::ReplicaInstanceChanged {
                instance_id: op.instance_id.to_string(),
            });
        }
        let record = insert_group_operation(&mut transaction, op).await?;
        let now = crate::utils::time::now_rfc3339();
        sqlx::query(
            "INSERT INTO replica_members \
             (instance_id, proxy_id, role, state, message, original_json, engine_json, \
              replication_secret_enc, joined_at) \
             VALUES (?1, ?2, 'replica', 'syncing', 'Queued', ?3, ?4, ?5, ?6)",
        )
        .bind(op.instance_id)
        .bind(op.proxy_id)
        .bind(reservation.original_json)
        .bind(reservation.engine_json)
        .bind(secret)
        .bind(now)
        .execute(&mut *transaction)
        .await?;
        let member = op.instance_id.to_string();
        let proxy = op.proxy_id.to_string();
        self.commit_apply(
            writer,
            transaction,
            Touched::member(&member),
            move |ownership| ownership.insert_member(&member, &proxy),
        )
        .await?;
        Ok(record)
    }

    /// The oldest accepted addition, started once nothing else is executing. Returns what it
    /// started.
    pub(crate) async fn start_queued(
        &self,
        proxy_id: &str,
    ) -> Result<Option<OperationRecord>, RepositoryError> {
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let executing: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM replica_operations WHERE proxy_id = ?1 AND outcome IN ('running', 'blocked')",
        )
        .bind(proxy_id)
        .fetch_optional(&mut *transaction)
        .await?;
        if executing.is_some() {
            return Ok(None);
        }
        let row = sqlx::query(
            "SELECT op_id, instance_id, kind, step, seq, actor FROM replica_operations \
             WHERE proxy_id = ?1 AND outcome = 'queued' ORDER BY created_at, op_id LIMIT 1",
        )
        .bind(proxy_id)
        .fetch_optional(&mut *transaction)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let op_id: String = row.try_get("op_id")?;
        let kind: String = row.try_get("kind")?;
        let updated = sqlx::query(
            "UPDATE replica_operations SET outcome = 'running', seq = seq + 1, updated_at = ?2 \
             WHERE op_id = ?1 AND outcome = 'queued'",
        )
        .bind(&op_id)
        .bind(crate::utils::time::now_rfc3339())
        .execute(&mut *transaction)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(RepositoryError::ReplicaOperationStale { op_id });
        }
        let seq: i64 = row.try_get("seq")?;
        let record = OperationRecord {
            op_id,
            proxy_id: proxy_id.to_string(),
            instance_id: row.try_get("instance_id")?,
            kind: OpKind::parse(&kind)?,
            step: row.try_get("step")?,
            seq: seq + 1,
            actor: row.try_get("actor")?,
            outcome: OpOutcome::Running,
        };
        self.commit_apply(writer, transaction, Touched::default(), |_| {})
            .await?;
        Ok(Some(record))
    }

    /// Proxies that have accepted additions waiting.
    pub(crate) async fn proxies_with_queue(&self) -> Result<Vec<String>, RepositoryError> {
        Ok(sqlx::query_scalar(
            "SELECT DISTINCT proxy_id FROM replica_operations WHERE outcome = 'queued' ORDER BY proxy_id",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// Operations waiting for the running one, oldest first.
    pub(crate) async fn queued_operations(
        &self,
        proxy_id: &str,
    ) -> Result<Vec<OperationRecord>, RepositoryError> {
        let rows = sqlx::query(
            "SELECT op_id, proxy_id, instance_id, kind, step, seq, actor, outcome \
             FROM replica_operations WHERE proxy_id = ?1 AND outcome = 'queued' ORDER BY created_at, op_id",
        )
        .bind(proxy_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let kind: String = row.try_get("kind")?;
                Ok(OperationRecord {
                    op_id: row.try_get("op_id")?,
                    proxy_id: row.try_get("proxy_id")?,
                    instance_id: row.try_get("instance_id")?,
                    kind: OpKind::parse(&kind)?,
                    step: row.try_get("step")?,
                    seq: row.try_get("seq")?,
                    actor: row.try_get("actor")?,
                    outcome: OpOutcome::Queued,
                })
            })
            .collect()
    }

    /// Records `step` with what it learned, keeping the operation running.
    pub(crate) async fn advance_with(
        &self,
        op: &OperationRecord,
        step: &str,
        write: &StepWrite<'_>,
    ) -> Result<i64, RepositoryError> {
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin().await?;
        move_operation(&mut transaction, op, step, "running").await?;
        if let Some(plan) = write.plan_json {
            sqlx::query("UPDATE replica_operations SET plan_json = ?2 WHERE op_id = ?1")
                .bind(&op.op_id)
                .bind(plan)
                .execute(&mut *transaction)
                .await?;
        }
        if let Some(instance_id) = &op.instance_id {
            if let Some(engine) = write.engine_json {
                sqlx::query(
                    "UPDATE replica_members SET engine_json = ?3 WHERE instance_id = ?1 AND proxy_id = ?2",
                )
                .bind(instance_id)
                .bind(&op.proxy_id)
                .bind(engine)
                .execute(&mut *transaction)
                .await?;
            }
            if let Some(message) = write.message {
                sqlx::query(
                    "UPDATE replica_members SET message = ?3 WHERE instance_id = ?1 AND proxy_id = ?2",
                )
                .bind(instance_id)
                .bind(&op.proxy_id)
                .bind(message)
                .execute(&mut *transaction)
                .await?;
            }
        }
        self.commit_apply(writer, transaction, Touched::default(), |_| {})
            .await?;
        Ok(op.seq + 1)
    }

    /// The operation's plan.
    pub(crate) async fn plan(&self, op_id: &str) -> Result<Option<String>, RepositoryError> {
        #[cfg(test)]
        if self
            .plan_read_faults
            .try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |left| left.checked_sub(1),
            )
            .is_ok()
        {
            return Err(RepositoryError::Sqlx(sqlx::Error::PoolTimedOut));
        }
        Ok(
            sqlx::query_scalar("SELECT plan_json FROM replica_operations WHERE op_id = ?1")
                .bind(op_id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Whether the operation was started with `wipe`.
    pub(crate) async fn operation_wipe(&self, op_id: &str) -> Result<bool, RepositoryError> {
        let wipe: Option<i64> =
            sqlx::query_scalar("SELECT wipe FROM replica_operations WHERE op_id = ?1")
                .bind(op_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(wipe == Some(1))
    }

    /// The member's replication secret. Unreadable ciphertext is an error, never empty.
    pub(crate) async fn replication_secret(
        &self,
        proxy_id: &str,
        instance_id: &str,
    ) -> Result<SecretString, RepositoryError> {
        let unreadable = || RepositoryError::ReplicaSecretUnreadable {
            proxy_id: proxy_id.to_string(),
        };
        let stored: Option<Option<String>> = sqlx::query_scalar(
            "SELECT replication_secret_enc FROM replica_members WHERE instance_id = ?1 AND proxy_id = ?2",
        )
        .bind(instance_id)
        .bind(proxy_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(Some(stored)) = stored else {
            return Err(unreadable());
        };
        if !crate::storage::secrets::is_encrypted(&stored) {
            return Err(unreadable());
        }
        self.secrets
            .decrypt(LINK_FIELD, &link_aad(proxy_id, instance_id), &stored)
            .map(SecretString::from)
            .map_err(|_| unreadable())
    }

    /// The cluster's maintenance credential, if one is recorded.
    pub(crate) async fn cluster_admin(
        &self,
        proxy_id: &str,
    ) -> Result<Option<SecretString>, RepositoryError> {
        let unreadable = || RepositoryError::ReplicaSecretUnreadable {
            proxy_id: proxy_id.to_string(),
        };
        let stored: Option<Option<String>> =
            sqlx::query_scalar("SELECT cluster_admin_enc FROM replica_proxies WHERE proxy_id = ?1")
                .bind(proxy_id)
                .fetch_optional(&self.pool)
                .await?;
        let Some(Some(stored)) = stored else {
            return Ok(None);
        };
        if !crate::storage::secrets::is_encrypted(&stored) {
            return Err(unreadable());
        }
        self.secrets
            .decrypt(CLUSTER_ADMIN_FIELD, proxy_id, &stored)
            .map(|value| Some(SecretString::from(value)))
            .map_err(|_| unreadable())
    }

    /// Records the cluster's maintenance credential once; a different value is refused.
    pub(crate) async fn set_cluster_admin(
        &self,
        proxy_id: &str,
        admin: &SecretString,
    ) -> Result<(), RepositoryError> {
        if let Some(existing) = self.cluster_admin(proxy_id).await? {
            return if existing.expose_secret() == admin.expose_secret() {
                Ok(())
            } else {
                Err(changed(proxy_id))
            };
        }
        let encrypted =
            self.secrets
                .encrypt(CLUSTER_ADMIN_FIELD, proxy_id, admin.expose_secret())?;
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin().await?;
        let updated = sqlx::query(
            "UPDATE replica_proxies SET cluster_admin_enc = ?2 WHERE proxy_id = ?1 AND cluster_admin_enc IS NULL",
        )
        .bind(proxy_id)
        .bind(encrypted)
        .execute(&mut *transaction)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(changed(proxy_id));
        }
        self.commit_apply(writer, transaction, Touched::default(), |_| {})
            .await
    }

    /// Everything stored about the members of a proxy that a driver needs.
    pub(crate) async fn member_details(
        &self,
        proxy_id: &str,
    ) -> Result<Vec<MemberDetail>, RepositoryError> {
        let rows = sqlx::query(
            "SELECT instance_id, role FROM replica_members \
             WHERE proxy_id = ?1 ORDER BY joined_at, instance_id",
        )
        .bind(proxy_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(MemberDetail {
                    instance_id: row.try_get("instance_id")?,
                    primary: row.try_get::<String, _>("role")? == "primary",
                })
            })
            .collect()
    }

    /// The topology of a promotion in one transaction: the target becomes primary, the old
    /// primary and every follower are queued for rebuilding, the proxy's epoch moves, and the
    /// operation reaches `topology_committed`. Nothing else changes roles.
    pub(crate) async fn commit_switchover(
        &self,
        op: &OperationRecord,
        switchover: &Switchover<'_>,
    ) -> Result<i64, RepositoryError> {
        let old_secret = self.secrets.encrypt(
            LINK_FIELD,
            &link_aad(&op.proxy_id, switchover.old_primary),
            switchover.old_primary_secret,
        )?;
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin().await?;
        move_operation_from(
            &mut transaction,
            op,
            Some("target_writable"),
            "topology_committed",
            "running",
        )
        .await?;
        let roles: Vec<(String, String)> =
            sqlx::query_as("SELECT instance_id, role FROM replica_members WHERE proxy_id = ?1")
                .bind(&op.proxy_id)
                .fetch_all(&mut *transaction)
                .await?;
        let role_of = |id: &str| {
            roles
                .iter()
                .find(|(member, _)| member == id)
                .map(|(_, r)| r.as_str())
        };
        if role_of(switchover.old_primary) != Some("primary")
            || role_of(switchover.new_primary) != Some("replica")
        {
            return Err(changed(&op.proxy_id));
        }
        // The partial unique index allows one primary: the old one steps down first.
        for (id, role, state, message) in [
            (
                switchover.old_primary,
                "replica",
                "syncing",
                "Stopped for the switchover; rebuilding from the new primary.",
            ),
            (
                switchover.new_primary,
                "primary",
                "syncing",
                "Promoted; opening the proxy.",
            ),
        ] {
            let updated = sqlx::query(
                "UPDATE replica_members SET role = ?3, state = ?4, message = ?5 \
                 WHERE instance_id = ?1 AND proxy_id = ?2",
            )
            .bind(id)
            .bind(&op.proxy_id)
            .bind(role)
            .bind(state)
            .bind(message)
            .execute(&mut *transaction)
            .await?;
            if updated.rows_affected() != 1 {
                return Err(changed(&op.proxy_id));
            }
        }
        sqlx::query("UPDATE replica_proxies SET epoch = epoch + 1, fenced = 1 WHERE proxy_id = ?1")
            .bind(&op.proxy_id)
            .execute(&mut *transaction)
            .await?;
        sqlx::query(
            "UPDATE replica_members SET replication_secret_enc = ?3 WHERE instance_id = ?1 AND proxy_id = ?2",
        )
        .bind(switchover.old_primary)
        .bind(&op.proxy_id)
        .bind(old_secret)
        .execute(&mut *transaction)
        .await?;
        let now = crate::utils::time::now_rfc3339();
        for (index, rebuild) in switchover.rebuilds.iter().enumerate() {
            sqlx::query(
                "INSERT INTO replica_operations \
                 (op_id, proxy_id, instance_id, kind, step, wipe, actor, plan_json, outcome, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, 'seed', 'reserved', 0, ?4, ?5, 'queued', ?6, ?6)",
            )
            .bind(&rebuild.op_id)
            .bind(&op.proxy_id)
            .bind(&rebuild.instance_id)
            .bind(&op.actor)
            .bind(&rebuild.plan_json)
            // The queue runs in creation order; the index keeps rebuilds queued together in
            // the order they were listed.
            .bind(format!("{now}#{index:04}"))
            .execute(&mut *transaction)
            .await?;
            sqlx::query(
                "UPDATE replica_members SET state = 'syncing', message = 'Waiting to be rebuilt from the new primary.' \
                 WHERE instance_id = ?1 AND proxy_id = ?2",
            )
            .bind(&rebuild.instance_id)
            .bind(&op.proxy_id)
            .execute(&mut *transaction)
            .await?;
        }
        audit_in(
            &mut transaction,
            &Accepted {
                op_id: Some(&op.op_id),
                proxy_id: &op.proxy_id,
                instance_id: Some(switchover.new_primary),
                actor: &op.actor,
                event: "promote_topology_committed",
                detail_code: None,
            },
        )
        .await?;
        let epoch: i64 =
            sqlx::query_scalar("SELECT epoch FROM replica_proxies WHERE proxy_id = ?1")
                .bind(&op.proxy_id)
                .fetch_one(&mut *transaction)
                .await?;
        self.commit_apply(writer, transaction, Touched::default(), |_| {})
            .await?;
        Ok(epoch)
    }

    /// Final step of a promotion: the new primary is ready and the proxy may open.
    pub(crate) async fn complete_promotion(
        &self,
        op: &OperationRecord,
    ) -> Result<(), RepositoryError> {
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin().await?;
        move_operation(&mut transaction, op, "complete", "done").await?;
        let target = op.instance_id.as_deref().unwrap_or_default();
        sqlx::query(
            "UPDATE replica_members SET state = 'ready', message = NULL WHERE instance_id = ?1 AND proxy_id = ?2",
        )
        .bind(target)
        .bind(&op.proxy_id)
        .execute(&mut *transaction)
        .await?;
        sqlx::query("UPDATE replica_proxies SET fenced = 0 WHERE proxy_id = ?1")
            .bind(&op.proxy_id)
            .execute(&mut *transaction)
            .await?;
        audit_in(
            &mut transaction,
            &Accepted {
                op_id: Some(&op.op_id),
                proxy_id: &op.proxy_id,
                instance_id: Some(target),
                actor: &op.actor,
                event: "promote_done",
                detail_code: None,
            },
        )
        .await?;
        let member = target.to_string();
        self.commit_apply(writer, transaction, Touched::default(), move |ownership| {
            ownership.clear_state(&member)
        })
        .await
    }

    /// A replica has caught up: `ready`, and the operation moves to its cleanup. The old data
    /// directory may be deleted only from here on.
    pub(crate) async fn commit_replica(&self, op: &OperationRecord) -> Result<(), RepositoryError> {
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin().await?;
        move_operation(&mut transaction, op, "committed", "running").await?;
        sqlx::query(
            "UPDATE replica_members SET state = 'ready', message = NULL WHERE instance_id = ?1 AND proxy_id = ?2",
        )
        .bind(op.instance_id.as_deref())
        .bind(&op.proxy_id)
        .execute(&mut *transaction)
        .await?;
        audit_in(
            &mut transaction,
            &Accepted {
                op_id: Some(&op.op_id),
                proxy_id: &op.proxy_id,
                instance_id: op.instance_id.as_deref(),
                actor: &op.actor,
                event: "seed_committed",
                detail_code: None,
            },
        )
        .await?;
        let member = op.instance_id.clone();
        self.commit_apply(writer, transaction, Touched::default(), move |ownership| {
            if let Some(member) = &member {
                ownership.clear_state(member);
            }
        })
        .await
    }

    /// Opens a proxy that is fenced although nothing is going on for it: a group with a
    /// primary, no running, blocked or queued operation. Anything else is left as it is.
    pub(crate) async fn unfence_idle(&self, proxy_id: &str) -> Result<bool, RepositoryError> {
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin().await?;
        let updated = sqlx::query(
            "UPDATE replica_proxies SET fenced = 0 WHERE proxy_id = ?1 AND fenced = 1 \
             AND EXISTS (SELECT 1 FROM replica_members WHERE proxy_id = ?1 AND role = 'primary') \
             AND NOT EXISTS (SELECT 1 FROM replica_operations WHERE proxy_id = ?1 \
                             AND outcome IN ('running', 'blocked', 'queued'))",
        )
        .bind(proxy_id)
        .execute(&mut *transaction)
        .await?;
        let changed = updated.rows_affected() == 1;
        self.commit_apply(writer, transaction, Touched::default(), |_| {})
            .await?;
        Ok(changed)
    }

    /// Ends a promotion that was rolled back before it changed anything: the proxy serves its
    /// old primary again.
    pub(crate) async fn rollback_promotion(
        &self,
        op: &OperationRecord,
        reason: &str,
    ) -> Result<(), RepositoryError> {
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin().await?;
        move_operation(&mut transaction, op, "rolled_back", "rolled_back").await?;
        sqlx::query("UPDATE replica_proxies SET fenced = 0 WHERE proxy_id = ?1")
            .bind(&op.proxy_id)
            .execute(&mut *transaction)
            .await?;
        audit_in(
            &mut transaction,
            &Accepted {
                op_id: Some(&op.op_id),
                proxy_id: &op.proxy_id,
                instance_id: op.instance_id.as_deref(),
                actor: &op.actor,
                event: "promote_rolled_back",
                detail_code: Some(reason),
            },
        )
        .await?;
        self.commit_apply(writer, transaction, Touched::default(), |_| {})
            .await
    }

    /// Ends an operation at `step` with `outcome` (`done`).
    pub(crate) async fn finish_operation(
        &self,
        op: &OperationRecord,
        step: &str,
        event: &str,
    ) -> Result<(), RepositoryError> {
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin().await?;
        move_operation(&mut transaction, op, step, "done").await?;
        audit_in(
            &mut transaction,
            &Accepted {
                op_id: Some(&op.op_id),
                proxy_id: &op.proxy_id,
                instance_id: op.instance_id.as_deref(),
                actor: &op.actor,
                event,
                detail_code: None,
            },
        )
        .await?;
        self.commit_apply(writer, transaction, Touched::default(), |_| {})
            .await
    }

    /// Cancels a queued operation. An addition that never started releases its member in the
    /// same transaction (`true`: the target was never touched, so no handoff is needed and the
    /// caller returns its direct route); a rebuild only ends, and its member stays in the group
    /// (`false`). Which one it is comes from the persisted plan, read inside the transaction.
    pub(crate) async fn cancel_queued(
        &self,
        op: &OperationRecord,
    ) -> Result<bool, RepositoryError> {
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let kind: Option<String> = sqlx::query_scalar(
            "SELECT json_extract(plan_json, '$.kind') FROM replica_operations \
             WHERE op_id = ?1 AND outcome = 'queued'",
        )
        .bind(&op.op_id)
        .fetch_optional(&mut *transaction)
        .await?
        .flatten();
        let release = kind.as_deref() == Some("add");
        let updated = sqlx::query(
            "UPDATE replica_operations SET outcome = 'rolled_back', step = 'cancelled', \
             seq = seq + 1, updated_at = ?3 WHERE op_id = ?1 AND seq = ?2 AND outcome = 'queued'",
        )
        .bind(&op.op_id)
        .bind(op.seq)
        .bind(crate::utils::time::now_rfc3339())
        .execute(&mut *transaction)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(RepositoryError::ReplicaOperationStale {
                op_id: op.op_id.clone(),
            });
        }
        let mut released = None;
        if release {
            let deleted: Vec<String> = sqlx::query_scalar(
                "DELETE FROM replica_members WHERE proxy_id = ?1 AND instance_id = ?2 AND role = 'replica' \
                 RETURNING instance_id",
            )
            .bind(&op.proxy_id)
            .bind(op.instance_id.as_deref())
            .fetch_all(&mut *transaction)
            .await?;
            let [instance_id] =
                <[String; 1]>::try_from(deleted).map_err(|_| changed(&op.proxy_id))?;
            released = Some(instance_id);
        }
        audit_in(
            &mut transaction,
            &Accepted {
                op_id: Some(&op.op_id),
                proxy_id: &op.proxy_id,
                instance_id: op.instance_id.as_deref(),
                actor: &op.actor,
                event: "seed_cancelled",
                detail_code: kind.as_deref(),
            },
        )
        .await?;
        let touched = released.as_deref().map(Touched::member).unwrap_or_default();
        self.commit_apply(writer, transaction, touched, move |ownership| {
            if let Some(instance_id) = &released {
                ownership.remove_member(instance_id);
            }
        })
        .await?;
        Ok(release)
    }

    /// Releases a replica: the row goes, the instance is no longer owned and a handoff claim
    /// holds the evidence the release rests on until its own route is confirmed. The proxy and
    /// its primary are untouched.
    pub(crate) async fn release_replica(
        &self,
        op: &OperationRecord,
        claim_cluster: &str,
        detail_code: Option<&str>,
    ) -> Result<(), RepositoryError> {
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin().await?;
        move_operation(&mut transaction, op, PENDING_HANDOFF_STEP, "running").await?;
        let now = crate::utils::time::now_rfc3339();
        sqlx::query(
            "INSERT INTO replica_handoffs \
             (instance_id, op_id, proxy_id, generation, cluster_json, original_json, engine_json, created_at) \
             SELECT m.instance_id, ?3, m.proxy_id, json_extract(m.original_json, '$.generation'), \
                    ?5, m.original_json, m.engine_json, ?4 \
             FROM replica_members m WHERE m.proxy_id = ?1 AND m.instance_id = ?2 AND m.role = 'replica'",
        )
        .bind(&op.proxy_id)
        .bind(op.instance_id.as_deref())
        .bind(&op.op_id)
        .bind(&now)
        .bind(claim_cluster)
        .execute(&mut *transaction)
        .await?;
        let deleted: Vec<String> = sqlx::query_scalar(
            "DELETE FROM replica_members WHERE proxy_id = ?1 AND instance_id = ?2 AND role = 'replica' \
             RETURNING instance_id",
        )
        .bind(&op.proxy_id)
        .bind(op.instance_id.as_deref())
        .fetch_all(&mut *transaction)
        .await?;
        let [instance_id] = <[String; 1]>::try_from(deleted).map_err(|_| changed(&op.proxy_id))?;
        if op.kind == OpKind::Seed {
            audit_in(
                &mut transaction,
                &Accepted {
                    op_id: Some(&op.op_id),
                    proxy_id: &op.proxy_id,
                    instance_id: Some(&instance_id),
                    actor: &op.actor,
                    event: "seed_rolled_back",
                    detail_code,
                },
            )
            .await?;
        }
        let proxy = op.proxy_id.clone();
        self.commit_apply(
            writer,
            transaction,
            Touched::member(&instance_id),
            move |ownership| {
                ownership.remove_member(&instance_id);
                ownership.insert_claim(&instance_id, &proxy);
            },
        )
        .await
    }
}

/// A member's stored records.
#[derive(Debug, Clone)]
pub(crate) struct MemberDetail {
    pub(crate) instance_id: String,
    pub(crate) primary: bool,
}

fn link_aad(proxy_id: &str, instance_id: &str) -> String {
    format!("{proxy_id}:{instance_id}")
}
