//! The durable journal of replica operations and the transactional writers that move a
//! group between states. Every writer is one SQLite transaction, compares against the
//! operation's `seq`, writes its audit row in the same transaction and updates the ownership
//! index before releasing the writer lock.

use serde::Serialize;
use sqlx::{Row, Sqlite, Transaction, sqlite::SqliteRow};

use super::{
    RepositoryError,
    replicas::{PASSWORD_FIELD, ReplicaRepository, Touched, corrupt},
};

pub(super) const ROTATION_FIELD: &str = "replica_rotation_password";

/// The journal step of an operation that has released its member (the instance is no longer
/// owned) but has not yet confirmed that the standalone route is served again. The operation
/// stays open at this step, resumable by retry or boot, until `complete_handoff`.
pub(crate) const PENDING_HANDOFF_STEP: &str = "released";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OpKind {
    AttachPrimary,
    Seed,
    Promote,
    Detach,
    Delete,
    Rotate,
}

impl OpKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::AttachPrimary => "attach_primary",
            Self::Seed => "seed",
            Self::Promote => "promote",
            Self::Detach => "detach",
            Self::Delete => "delete",
            Self::Rotate => "rotate",
        }
    }

    pub(super) fn parse(value: &str) -> Result<Self, RepositoryError> {
        Ok(match value {
            "attach_primary" => Self::AttachPrimary,
            "seed" => Self::Seed,
            "promote" => Self::Promote,
            "detach" => Self::Detach,
            "delete" => Self::Delete,
            "rotate" => Self::Rotate,
            other => return Err(corrupt("operation kind", other)),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpOutcome {
    Queued,
    Running,
    Blocked,
    Done,
    RolledBack,
}

impl OpOutcome {
    fn parse(value: &str) -> Result<Self, RepositoryError> {
        Ok(match value {
            "queued" => Self::Queued,
            "running" => Self::Running,
            "blocked" => Self::Blocked,
            "done" => Self::Done,
            "rolled_back" => Self::RolledBack,
            other => return Err(corrupt("operation outcome", other)),
        })
    }
}

/// What a released member's handoff is bound to until it completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HandoffClaim {
    pub(crate) op_id: String,
    pub(crate) proxy_id: String,
    /// The runtime generation the member was enrolled in.
    pub(crate) generation: String,
    /// The cluster identity recorded at admission.
    pub(crate) cluster_json: String,
    /// The original-credential record (database, login, generation) the release verified against.
    pub(crate) original_json: String,
    pub(crate) engine_json: String,
}

#[derive(Debug, Clone)]
pub(crate) struct OperationRecord {
    pub(crate) op_id: String,
    pub(crate) proxy_id: String,
    pub(crate) instance_id: Option<String>,
    pub(crate) kind: OpKind,
    pub(crate) step: String,
    pub(crate) seq: i64,
    pub(crate) actor: String,
    pub(crate) outcome: OpOutcome,
}

fn operation_from_row(row: &SqliteRow) -> Result<OperationRecord, RepositoryError> {
    let kind: String = row.try_get("kind")?;
    let outcome: String = row.try_get("outcome")?;
    Ok(OperationRecord {
        op_id: row.try_get("op_id")?,
        proxy_id: row.try_get("proxy_id")?,
        instance_id: row.try_get("instance_id")?,
        kind: OpKind::parse(&kind)?,
        step: row.try_get("step")?,
        seq: row.try_get("seq")?,
        actor: row.try_get("actor")?,
        outcome: OpOutcome::parse(&outcome)?,
    })
}

macro_rules! select_operation {
    ($tail:literal) => {
        concat!(
            "SELECT op_id, proxy_id, instance_id, kind, step, seq, actor, outcome \
             FROM replica_operations ",
            $tail
        )
    };
}

/// An accepted step of an operation, kept for operators. Codes and identifiers only.
pub(crate) struct Accepted<'a> {
    pub(crate) op_id: Option<&'a str>,
    pub(crate) proxy_id: &'a str,
    pub(crate) instance_id: Option<&'a str>,
    pub(crate) actor: &'a str,
    pub(crate) event: &'a str,
    pub(crate) detail_code: Option<&'a str>,
}

pub(super) async fn audit_in(
    transaction: &mut Transaction<'_, Sqlite>,
    event: &Accepted<'_>,
) -> Result<(), sqlx::Error> {
    let now = crate::utils::time::now_rfc3339();
    sqlx::query(
        "INSERT INTO replica_audit \
         (op_id, proxy_id, instance_id, actor, event, detail_code, created_at, last_seen_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
    )
    .bind(event.op_id)
    .bind(event.proxy_id)
    .bind(event.instance_id)
    .bind(event.actor)
    .bind(event.event)
    .bind(event.detail_code)
    .bind(now)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

pub(crate) struct NewOperation<'a> {
    pub(crate) op_id: &'a str,
    pub(crate) proxy_id: &'a str,
    pub(crate) instance_id: Option<&'a str>,
    pub(crate) kind: OpKind,
    pub(crate) actor: &'a str,
    pub(crate) plan_json: &'a str,
    /// The new proxy password of a rotation, stored encrypted until it commits.
    pub(crate) pending_secret: Option<&'a str>,
    /// The topology the caller admitted this against; checked inside the transaction, and
    /// the only source of the journal's target instance.
    pub(crate) expect: Expect<'a>,
}

/// The proxy state an operation was admitted against.
#[derive(Clone, Copy)]
pub(crate) struct Expect<'a> {
    pub(crate) epoch: i64,
    /// The proxy's primary, or none.
    pub(crate) primary: Option<&'a str>,
}

pub(super) async fn check_expected(
    transaction: &mut Transaction<'_, Sqlite>,
    proxy_id: &str,
    expect: &Expect<'_>,
) -> Result<(), RepositoryError> {
    let changed = || RepositoryError::ReplicaTopologyChanged {
        proxy_id: proxy_id.to_string(),
    };
    let epoch: Option<i64> =
        sqlx::query_scalar("SELECT epoch FROM replica_proxies WHERE proxy_id = ?1")
            .bind(proxy_id)
            .fetch_optional(&mut **transaction)
            .await?;
    if epoch != Some(expect.epoch) {
        return Err(changed());
    }
    let members: Vec<(String, String)> =
        sqlx::query_as("SELECT instance_id, role FROM replica_members WHERE proxy_id = ?1")
            .bind(proxy_id)
            .fetch_all(&mut **transaction)
            .await?;
    let matches = match expect.primary {
        None => members.is_empty(),
        Some(primary) => members.len() == 1 && members[0].0 == primary && members[0].1 == "primary",
    };
    if matches { Ok(()) } else { Err(changed()) }
}

/// Reserves the first primary of a proxy for an interrupted-safe attachment.
pub(crate) struct PrimaryReservation<'a> {
    pub(crate) operation: NewOperation<'a>,
    pub(crate) original_json: &'a str,
    /// The cluster identity observed at admission. It is stored with the reservation, in
    /// the same transaction, so no later step has to learn it.
    pub(crate) cluster_json: &'a str,
    /// The instance's `updated_at` the caller validated; the reservation commits only if
    /// storage still holds exactly that and the instance is running.
    pub(crate) expected_updated_at: &'a str,
}

/// Inserts the journal entry and returns it as stored, so no caller has to read it back.
/// The target instance comes from the validated topology: a detach, delete or rotation acts
/// on the proxy's sole primary, an attachment on the instance being reserved, and a caller's
/// instance that disagrees is refused.
pub(super) async fn insert_operation(
    repository: &ReplicaRepository,
    transaction: &mut Transaction<'_, Sqlite>,
    op: &NewOperation<'_>,
) -> Result<OperationRecord, RepositoryError> {
    let busy: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM replica_operations WHERE proxy_id = ?1 AND outcome IN ('running', 'blocked')",
    )
    .bind(op.proxy_id)
    .fetch_optional(&mut **transaction)
    .await?;
    if busy.is_some() {
        return Err(RepositoryError::ReplicaOperationInProgress {
            proxy_id: op.proxy_id.to_string(),
        });
    }
    check_expected(transaction, op.proxy_id, &op.expect).await?;
    let changed = || RepositoryError::ReplicaTopologyChanged {
        proxy_id: op.proxy_id.to_string(),
    };
    let target: String = match (op.kind, op.expect.primary, op.instance_id) {
        (OpKind::AttachPrimary, None, Some(instance)) => instance.to_string(),
        (OpKind::Detach | OpKind::Delete | OpKind::Rotate, Some(primary), claimed)
            if claimed.is_none_or(|claimed| claimed == primary) =>
        {
            primary.to_string()
        }
        _ => return Err(changed()),
    };
    let pending = op
        .pending_secret
        .map(|secret| repository.secrets.encrypt(ROTATION_FIELD, op.op_id, secret))
        .transpose()?;
    let now = crate::utils::time::now_rfc3339();
    sqlx::query(
        "INSERT INTO replica_operations \
         (op_id, proxy_id, instance_id, kind, step, actor, plan_json, pending_secret_enc, \
          outcome, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, 'reserved', ?5, ?6, ?7, 'running', ?8, ?8)",
    )
    .bind(op.op_id)
    .bind(op.proxy_id)
    .bind(&target)
    .bind(op.kind.as_str())
    .bind(op.actor)
    .bind(op.plan_json)
    .bind(pending)
    .bind(now)
    .execute(&mut **transaction)
    .await?;
    sqlx::query("UPDATE replica_proxies SET fenced = 1 WHERE proxy_id = ?1")
        .bind(op.proxy_id)
        .execute(&mut **transaction)
        .await?;
    audit_in(
        transaction,
        &Accepted {
            op_id: Some(op.op_id),
            proxy_id: op.proxy_id,
            instance_id: Some(&target),
            actor: op.actor,
            event: &format!("{}_started", op.kind.as_str()),
            detail_code: None,
        },
    )
    .await?;
    Ok(OperationRecord {
        op_id: op.op_id.to_string(),
        proxy_id: op.proxy_id.to_string(),
        instance_id: Some(target),
        kind: op.kind,
        step: "reserved".to_string(),
        seq: 0,
        actor: op.actor.to_string(),
        outcome: OpOutcome::Running,
    })
}

pub(super) async fn move_operation(
    transaction: &mut Transaction<'_, Sqlite>,
    op: &OperationRecord,
    step: &str,
    outcome: &str,
) -> Result<(), RepositoryError> {
    move_operation_from(transaction, op, None, step, outcome).await
}

/// The generic compare-and-swap, optionally also requiring the persisted step to be
/// `from`, for transitions that are only valid from one.
pub(super) async fn move_operation_from(
    transaction: &mut Transaction<'_, Sqlite>,
    op: &OperationRecord,
    from: Option<&str>,
    step: &str,
    outcome: &str,
) -> Result<(), RepositoryError> {
    let now = crate::utils::time::now_rfc3339();
    let result = sqlx::query(
        "UPDATE replica_operations SET step = ?3, outcome = ?4, seq = seq + 1, updated_at = ?5, \
         pending_secret_enc = CASE WHEN ?4 IN ('done', 'rolled_back') THEN NULL ELSE pending_secret_enc END \
         WHERE op_id = ?1 AND seq = ?2 AND outcome IN ('running', 'blocked') \
         AND (?6 IS NULL OR step = ?6)",
    )
    .bind(&op.op_id)
    .bind(op.seq)
    .bind(step)
    .bind(outcome)
    .bind(now)
    .bind(from)
    .execute(&mut **transaction)
    .await?;
    if result.rows_affected() == 1 {
        Ok(())
    } else {
        Err(RepositoryError::ReplicaOperationStale {
            op_id: op.op_id.clone(),
        })
    }
}

impl ReplicaRepository {
    pub(crate) async fn operation(
        &self,
        op_id: &str,
    ) -> Result<Option<OperationRecord>, RepositoryError> {
        #[cfg(test)]
        if self
            .operation_read_faults
            .try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |left| left.checked_sub(1),
            )
            .is_ok()
        {
            return Err(RepositoryError::Sqlx(sqlx::Error::PoolTimedOut));
        }
        sqlx::query(select_operation!("WHERE op_id = ?1"))
            .bind(op_id)
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(operation_from_row)
            .transpose()
    }

    /// The operation of this proxy that has not finished, if any: at most one can exist.
    pub(crate) async fn open_operation(
        &self,
        proxy_id: &str,
    ) -> Result<Option<OperationRecord>, RepositoryError> {
        #[cfg(test)]
        if self
            .queue_read_faults
            .try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |left| left.checked_sub(1),
            )
            .is_ok()
        {
            return Err(RepositoryError::Sqlx(sqlx::Error::PoolTimedOut));
        }
        sqlx::query(select_operation!(
            "WHERE proxy_id = ?1 AND outcome IN ('running', 'blocked')"
        ))
        .bind(proxy_id)
        .fetch_optional(&self.pool)
        .await?
        .as_ref()
        .map(operation_from_row)
        .transpose()
    }

    pub(crate) async fn open_operations(&self) -> Result<Vec<OperationRecord>, RepositoryError> {
        sqlx::query(select_operation!(
            "WHERE outcome IN ('running', 'blocked') ORDER BY created_at, op_id"
        ))
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(operation_from_row)
        .collect()
    }

    /// The new password a running rotation will make authoritative.
    pub(crate) async fn pending_secret(
        &self,
        op: &OperationRecord,
    ) -> Result<Option<secrecy::SecretString>, RepositoryError> {
        let stored: Option<Option<String>> = sqlx::query_scalar(
            "SELECT pending_secret_enc FROM replica_operations WHERE op_id = ?1",
        )
        .bind(&op.op_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(Some(stored)) = stored else {
            return Ok(None);
        };
        // No legacy plaintext format exists for this column: an unprefixed value would be
        // returned as the password by the general decryptor.
        if !crate::storage::secrets::is_encrypted(&stored) {
            return Err(RepositoryError::ReplicaSecretUnreadable {
                proxy_id: op.proxy_id.clone(),
            });
        }
        let plain = self
            .secrets
            .decrypt(ROTATION_FIELD, &op.op_id, &stored)
            .map_err(|_| RepositoryError::ReplicaSecretUnreadable {
                proxy_id: op.proxy_id.clone(),
            })?;
        Ok(Some(secrecy::SecretString::from(plain)))
    }

    /// The stored proxy password. An unreadable ciphertext is an error, never an empty value.
    pub(crate) async fn proxy_password(
        &self,
        proxy_id: &str,
    ) -> Result<secrecy::SecretString, RepositoryError> {
        let unreadable = || RepositoryError::ReplicaSecretUnreadable {
            proxy_id: proxy_id.to_string(),
        };
        let stored: Option<String> =
            sqlx::query_scalar("SELECT password_enc FROM replica_proxies WHERE proxy_id = ?1")
                .bind(proxy_id)
                .fetch_optional(&self.pool)
                .await?;
        let stored = stored.ok_or_else(unreadable)?;
        if !crate::storage::secrets::is_encrypted(&stored) {
            return Err(unreadable());
        }
        self.secrets
            .decrypt(PASSWORD_FIELD, proxy_id, &stored)
            .map(secrecy::SecretString::from)
            .map_err(|_| unreadable())
    }

    pub(crate) async fn proxy_cluster(
        &self,
        proxy_id: &str,
    ) -> Result<Option<String>, RepositoryError> {
        let cluster: Option<Option<String>> =
            sqlx::query_scalar("SELECT cluster_json FROM replica_proxies WHERE proxy_id = ?1")
                .bind(proxy_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(cluster.flatten())
    }

    pub(crate) async fn member_original(
        &self,
        instance_id: &str,
    ) -> Result<Option<String>, RepositoryError> {
        Ok(
            sqlx::query_scalar("SELECT original_json FROM replica_members WHERE instance_id = ?1")
                .bind(instance_id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub(crate) async fn record_legacy_container_identity(
        &self,
        instance_id: &str,
        proxy_id: &str,
        generation: &str,
        image_id: &str,
        project_id: Option<&str>,
    ) -> Result<(), RepositoryError> {
        let updated = sqlx::query(
            "UPDATE replica_members SET original_json = json_set(original_json, '$.identity', \
                json_object('image_id', ?4, 'project_id', ?5)) \
             WHERE instance_id = ?1 AND proxy_id = ?2 AND json_extract(original_json, '$.generation') = ?3 \
               AND json_extract(original_json, '$.identity') IS NULL",
        )
        .bind(instance_id)
        .bind(proxy_id)
        .bind(generation)
        .bind(image_id)
        .bind(project_id)
        .execute(&self.pool)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(RepositoryError::ReplicaInstanceChanged {
                instance_id: instance_id.to_owned(),
            });
        }
        Ok(())
    }

    /// The member's engine record: the identity of the managed role the daemon installed.
    pub(crate) async fn member_engine(
        &self,
        instance_id: &str,
    ) -> Result<Option<String>, RepositoryError> {
        Ok(
            sqlx::query_scalar("SELECT engine_json FROM replica_members WHERE instance_id = ?1")
                .bind(instance_id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Starts an operation that changes no membership (detach, delete, rotate). It closes
    /// the proxy's route durably in the same transaction and returns the journal entry it
    /// wrote, so the caller never has to read it back.
    pub(crate) async fn begin_operation(
        &self,
        op: &NewOperation<'_>,
    ) -> Result<OperationRecord, RepositoryError> {
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let record = insert_operation(self, &mut transaction, op).await?;
        self.commit_apply(writer, transaction, Touched::default(), |_| {})
            .await?;
        Ok(record)
    }

    /// Reserves the instance as the proxy's primary: the member row, the journal entry, the
    /// recorded admission identity, the audit row and the ownership index change together,
    /// and only if the instance is still exactly what the caller validated.
    pub(crate) async fn reserve_primary(
        &self,
        reservation: &PrimaryReservation<'_>,
    ) -> Result<OperationRecord, RepositoryError> {
        let op = &reservation.operation;
        let instance_id = op.instance_id.unwrap_or_default();
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let current: Option<(String, String)> = sqlx::query_as(
            "SELECT updated_at, status FROM instance_metadata WHERE instance_id = ?1",
        )
        .bind(instance_id)
        .fetch_optional(&mut *transaction)
        .await?;
        match current {
            Some((updated_at, status))
                if updated_at == reservation.expected_updated_at && status == "running" => {}
            _ => {
                return Err(RepositoryError::ReplicaInstanceChanged {
                    instance_id: instance_id.to_string(),
                });
            }
        }
        let claimed: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM replica_handoffs WHERE instance_id = ?1")
                .bind(instance_id)
                .fetch_optional(&mut *transaction)
                .await?;
        if claimed.is_some() {
            return Err(RepositoryError::ReplicaInstanceChanged {
                instance_id: instance_id.to_string(),
            });
        }
        let record = insert_operation(self, &mut transaction, op).await?;
        sqlx::query("UPDATE replica_proxies SET cluster_json = ?2 WHERE proxy_id = ?1")
            .bind(op.proxy_id)
            .bind(reservation.cluster_json)
            .execute(&mut *transaction)
            .await?;
        let now = crate::utils::time::now_rfc3339();
        sqlx::query(
            "INSERT INTO replica_members \
             (instance_id, proxy_id, role, state, original_json, engine_json, joined_at) \
             VALUES (?1, ?2, 'primary', 'syncing', ?3, '{\"v\":1}', ?4)",
        )
        .bind(instance_id)
        .bind(op.proxy_id)
        .bind(reservation.original_json)
        .bind(now)
        .execute(&mut *transaction)
        .await?;
        self.commit_apply(writer, transaction, Touched::member(instance_id), {
            let (member, proxy) = (instance_id.to_string(), op.proxy_id.to_string());
            move |ownership| ownership.insert_member(&member, &proxy)
        })
        .await?;
        Ok(record)
    }

    /// Records that `step` is done. `engine_json` replaces the member's engine record (the
    /// managed role's identity) in the same transaction as the step that learned it.
    pub(crate) async fn advance_operation(
        &self,
        op: &OperationRecord,
        step: &str,
        engine_json: Option<&str>,
    ) -> Result<i64, RepositoryError> {
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin().await?;
        move_operation(&mut transaction, op, step, "running").await?;
        if let (Some(engine), Some(instance_id)) = (engine_json, &op.instance_id) {
            sqlx::query(
                "UPDATE replica_members SET engine_json = ?3 WHERE instance_id = ?1 AND proxy_id = ?2",
            )
            .bind(instance_id)
            .bind(&op.proxy_id)
            .bind(engine)
            .execute(&mut *transaction)
            .await?;
        }
        self.commit_apply(writer, transaction, Touched::default(), |_| {})
            .await?;
        Ok(op.seq + 1)
    }

    /// Keeps the fences and tells the panel why through the member's message.
    pub(crate) async fn block_operation(
        &self,
        op: &OperationRecord,
        message: &str,
    ) -> Result<i64, RepositoryError> {
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin().await?;
        move_operation(&mut transaction, op, &op.step, "blocked").await?;
        // A replica that has committed is ready and following; only its cleanup is stuck.
        if let Some(instance_id) = op.instance_id.as_ref().filter(|_| op.step != "committed") {
            sqlx::query(
                "UPDATE replica_members SET state = 'failed', message = ?2 WHERE instance_id = ?1",
            )
            .bind(instance_id)
            .bind(message)
            .execute(&mut *transaction)
            .await?;
        }
        let member = op.instance_id.clone();
        self.commit_apply(writer, transaction, Touched::default(), move |ownership| {
            if let Some(member) = &member {
                ownership.clear_state(member);
            }
        })
        .await?;
        Ok(op.seq + 1)
    }

    /// Final step of an attachment: the member is ready and the proxy's route may open.
    pub(crate) async fn publish_primary(
        &self,
        op: &OperationRecord,
    ) -> Result<(), RepositoryError> {
        let instance_id = op.instance_id.as_deref().unwrap_or_default();
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin().await?;
        move_operation(&mut transaction, op, "published", "done").await?;
        sqlx::query(
            "UPDATE replica_members SET state = 'ready', message = NULL WHERE instance_id = ?1",
        )
        .bind(instance_id)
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
                instance_id: Some(instance_id),
                actor: &op.actor,
                event: "attach_primary_done",
                detail_code: None,
            },
        )
        .await?;
        let member = instance_id.to_string();
        self.commit_apply(writer, transaction, Touched::default(), move |ownership| {
            ownership.clear_state(&member)
        })
        .await
    }

    /// Releases the operation's member: the row goes, the instance is no longer owned and the
    /// proxy has no primary. The operation stays open at `PENDING_HANDOFF_STEP` until the
    /// caller has confirmed the standalone route (`complete_handoff`), so a retry or boot
    /// can still finish it. `detail_code` is the reason of an attachment's rollback.
    /// Exactly one member row must go; any other count rolls the release back, and the index
    /// change is derived from the row that was deleted.
    pub(crate) async fn release_member(
        &self,
        op: &OperationRecord,
        detail_code: Option<&str>,
    ) -> Result<(), RepositoryError> {
        self.release_member_as(op, detail_code, None).await
    }

    /// `claim_cluster` is the identity the released database is expected to have afterwards,
    /// when that is not the proxy's recorded one (a member whose data was cloned from the
    /// group and converted back to its own names).
    pub(crate) async fn release_member_as(
        &self,
        op: &OperationRecord,
        detail_code: Option<&str>,
        claim_cluster: Option<&str>,
    ) -> Result<(), RepositoryError> {
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin().await?;
        move_operation(&mut transaction, op, PENDING_HANDOFF_STEP, "running").await?;
        // The evidence the release rests on moves into the claim, in this same transaction.
        // A member or proxy without it (or without a generation) cannot be released.
        let now = crate::utils::time::now_rfc3339();
        sqlx::query(
            "INSERT INTO replica_handoffs \
             (instance_id, op_id, proxy_id, generation, cluster_json, original_json, engine_json, created_at) \
             SELECT m.instance_id, ?3, m.proxy_id, json_extract(m.original_json, '$.generation'), \
                    COALESCE(?5, p.cluster_json), m.original_json, m.engine_json, ?4 \
             FROM replica_members m JOIN replica_proxies p ON p.proxy_id = m.proxy_id \
             WHERE m.proxy_id = ?1 AND m.instance_id = ?2",
        )
        .bind(&op.proxy_id)
        .bind(op.instance_id.as_deref())
        .bind(&op.op_id)
        .bind(&now)
        .bind(claim_cluster)
        .execute(&mut *transaction)
        .await?;
        let deleted: Vec<String> = sqlx::query_scalar(
            "DELETE FROM replica_members WHERE proxy_id = ?1 AND instance_id = ?2 \
             RETURNING instance_id",
        )
        .bind(&op.proxy_id)
        .bind(op.instance_id.as_deref())
        .fetch_all(&mut *transaction)
        .await?;
        let [instance_id] = <[String; 1]>::try_from(deleted).map_err(|_| {
            RepositoryError::ReplicaTopologyChanged {
                proxy_id: op.proxy_id.clone(),
            }
        })?;
        sqlx::query(
            "UPDATE replica_proxies SET cluster_json = NULL, fenced = 1 WHERE proxy_id = ?1",
        )
        .bind(&op.proxy_id)
        .execute(&mut *transaction)
        .await?;
        if op.kind == OpKind::AttachPrimary {
            audit_in(
                &mut transaction,
                &Accepted {
                    op_id: Some(&op.op_id),
                    proxy_id: &op.proxy_id,
                    instance_id: Some(&instance_id),
                    actor: &op.actor,
                    event: "attach_primary_rolled_back",
                    detail_code,
                },
            )
            .await?;
        }
        let proxy = op.proxy_id.clone();
        self.commit_apply(writer, transaction, Touched::member(&instance_id), {
            move |ownership| {
                ownership.remove_member(&instance_id);
                ownership.insert_claim(&instance_id, &proxy);
            }
        })
        .await
    }

    /// The open handoff claim of `instance_id`, if any.
    pub(crate) async fn handoff_claim(
        &self,
        instance_id: &str,
    ) -> Result<Option<HandoffClaim>, RepositoryError> {
        let row = sqlx::query(
            "SELECT op_id, proxy_id, generation, cluster_json, original_json, engine_json \
             FROM replica_handoffs WHERE instance_id = ?1",
        )
        .bind(instance_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            Ok(HandoffClaim {
                op_id: row.try_get("op_id")?,
                proxy_id: row.try_get("proxy_id")?,
                generation: row.try_get("generation")?,
                cluster_json: row.try_get("cluster_json")?,
                original_json: row.try_get("original_json")?,
                engine_json: row.try_get("engine_json")?,
            })
        })
        .transpose()
    }

    /// Ends a released operation once the standalone route is confirmed or deliberately
    /// withheld (`detail_code` says which). A proxy delete removes the proxy and its login
    /// here, and only here, so a retry of the delete still finds the proxy until then.
    pub(crate) async fn complete_handoff(
        &self,
        op: &OperationRecord,
        detail_code: &str,
    ) -> Result<(), RepositoryError> {
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin().await?;
        let (step, outcome, event) = match op.kind {
            OpKind::AttachPrimary => ("rolled_back", "rolled_back", None),
            OpKind::Detach => ("handed_off", "done", Some("detach_done")),
            OpKind::Seed => ("rolled_back", "rolled_back", Some("seed_rolled_back")),
            OpKind::Delete => ("deleted", "done", Some("delete_proxy_done")),
            _ => return Err(corrupt("operation kind", op.kind.as_str())),
        };
        move_operation_from(
            &mut transaction,
            op,
            Some(PENDING_HANDOFF_STEP),
            step,
            outcome,
        )
        .await?;
        let claimed: Vec<String> = sqlx::query_scalar(
            "DELETE FROM replica_handoffs WHERE instance_id = ?1 AND op_id = ?2 AND proxy_id = ?3 \
             RETURNING instance_id",
        )
        .bind(op.instance_id.as_deref())
        .bind(&op.op_id)
        .bind(&op.proxy_id)
        .fetch_all(&mut *transaction)
        .await?;
        let [claimed_instance] = <[String; 1]>::try_from(claimed).map_err(|_| {
            RepositoryError::ReplicaTopologyChanged {
                proxy_id: op.proxy_id.clone(),
            }
        })?;
        let mut released_login = None;
        if op.kind == OpKind::Delete {
            let deleted: Vec<String> = sqlx::query_scalar(
                "DELETE FROM replica_proxies WHERE proxy_id = ?1 RETURNING username",
            )
            .bind(&op.proxy_id)
            .fetch_all(&mut *transaction)
            .await?;
            let [login] = <[String; 1]>::try_from(deleted).map_err(|_| {
                RepositoryError::ReplicaTopologyChanged {
                    proxy_id: op.proxy_id.clone(),
                }
            })?;
            released_login = Some(login);
        }
        if let Some(event) = event {
            audit_in(
                &mut transaction,
                &Accepted {
                    op_id: Some(&op.op_id),
                    proxy_id: &op.proxy_id,
                    instance_id: op.instance_id.as_deref(),
                    actor: &op.actor,
                    event,
                    detail_code: Some(detail_code),
                },
            )
            .await?;
        }
        let touched = Touched {
            instances: vec![claimed_instance.clone()],
            logins: released_login.iter().cloned().collect(),
        };
        self.commit_apply(writer, transaction, touched, move |ownership| {
            ownership.remove_claim(&claimed_instance);
            if let Some(login) = &released_login {
                ownership.remove_login(login);
            }
        })
        .await
    }

    /// Deletes a proxy that has no members and no operation, with its audit row.
    pub(crate) async fn delete_empty_proxy(
        &self,
        proxy_id: &str,
        actor: &str,
    ) -> Result<(), RepositoryError> {
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let busy: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM replica_operations WHERE proxy_id = ?1 AND outcome IN ('running', 'blocked')",
        )
        .bind(proxy_id)
        .fetch_optional(&mut *transaction)
        .await?;
        if busy.is_some() {
            return Err(RepositoryError::ReplicaOperationInProgress {
                proxy_id: proxy_id.to_string(),
            });
        }
        // The login removed from the index is the one of the row deleted here.
        let login: Option<String> =
            sqlx::query_scalar("SELECT username FROM replica_proxies WHERE proxy_id = ?1")
                .bind(proxy_id)
                .fetch_optional(&mut *transaction)
                .await?;
        let login = login.ok_or_else(|| RepositoryError::ReplicaTopologyChanged {
            proxy_id: proxy_id.to_string(),
        })?;
        // The foreign key refuses this while any member remains.
        sqlx::query("DELETE FROM replica_proxies WHERE proxy_id = ?1")
            .bind(proxy_id)
            .execute(&mut *transaction)
            .await?;
        audit_in(
            &mut transaction,
            &Accepted {
                op_id: None,
                proxy_id,
                instance_id: None,
                actor,
                event: "delete_proxy_done",
                detail_code: None,
            },
        )
        .await?;
        let touched = Touched {
            instances: Vec::new(),
            logins: vec![login.clone()],
        };
        self.commit_apply(writer, transaction, touched, move |ownership| {
            ownership.remove_login(&login)
        })
        .await
    }

    /// A rotation on a proxy with no database behind it touches only storage.
    pub(crate) async fn rotate_empty(
        &self,
        proxy_id: &str,
        password: &str,
        actor: &str,
        expected_epoch: i64,
    ) -> Result<i64, RepositoryError> {
        let password_enc = self.secrets.encrypt(PASSWORD_FIELD, proxy_id, password)?;
        #[cfg(test)]
        {
            let paused = self.rotate_gate.lock().take();
            if let Some(gate) = paused {
                gate.reached.notify_one();
                gate.release.notified().await;
            }
        }
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let busy: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM replica_operations WHERE proxy_id = ?1 AND outcome IN ('running', 'blocked')",
        )
        .bind(proxy_id)
        .fetch_optional(&mut *transaction)
        .await?;
        if busy.is_some() {
            return Err(RepositoryError::ReplicaOperationInProgress {
                proxy_id: proxy_id.to_string(),
            });
        }
        // Valid only for the topology the caller saw: no member, the same epoch.
        check_expected(
            &mut transaction,
            proxy_id,
            &Expect {
                epoch: expected_epoch,
                primary: None,
            },
        )
        .await?;
        sqlx::query(
            "UPDATE replica_proxies SET password_enc = ?2, epoch = epoch + 1 WHERE proxy_id = ?1",
        )
        .bind(proxy_id)
        .bind(password_enc)
        .execute(&mut *transaction)
        .await?;
        audit_in(
            &mut transaction,
            &Accepted {
                op_id: None,
                proxy_id,
                instance_id: None,
                actor,
                event: "rotate_done",
                detail_code: Some("no_primary"),
            },
        )
        .await?;
        let epoch: i64 =
            sqlx::query_scalar("SELECT epoch FROM replica_proxies WHERE proxy_id = ?1")
                .bind(proxy_id)
                .fetch_one(&mut *transaction)
                .await?;
        self.commit_apply(writer, transaction, Touched::default(), |_| {})
            .await?;
        Ok(epoch)
    }

    /// Makes the pending password authoritative and opens the proxy's epoch anew.
    pub(crate) async fn commit_rotation(
        &self,
        op: &OperationRecord,
    ) -> Result<i64, RepositoryError> {
        let pending = self.pending_secret(op).await?.ok_or_else(|| {
            RepositoryError::ReplicaSecretUnreadable {
                proxy_id: op.proxy_id.clone(),
            }
        })?;
        let password_enc = {
            use secrecy::ExposeSecret;
            self.secrets
                .encrypt(PASSWORD_FIELD, &op.proxy_id, pending.expose_secret())?
        };
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin().await?;
        move_operation(&mut transaction, op, "committed", "done").await?;
        sqlx::query("UPDATE replica_proxies SET password_enc = ?2, epoch = epoch + 1, fenced = 0 WHERE proxy_id = ?1")
            .bind(&op.proxy_id)
            .bind(password_enc)
            .execute(&mut *transaction)
            .await?;
        // A rotation that was blocked left the member reported as failed.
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
                event: "rotate_done",
                detail_code: None,
            },
        )
        .await?;
        let epoch: i64 =
            sqlx::query_scalar("SELECT epoch FROM replica_proxies WHERE proxy_id = ?1")
                .bind(&op.proxy_id)
                .fetch_one(&mut *transaction)
                .await?;
        let member = op.instance_id.clone();
        self.commit_apply(writer, transaction, Touched::default(), move |ownership| {
            if let Some(member) = &member {
                ownership.clear_state(member);
            }
        })
        .await?;
        Ok(epoch)
    }
}
