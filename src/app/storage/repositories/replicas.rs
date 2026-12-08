use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool, sqlite::SqliteRow};
use subtle::ConstantTimeEq;

use std::{collections::HashMap, sync::Arc};

use super::RepositoryError;
use crate::{
    server::ownership::OwnershipIndex,
    storage::secrets::{SecretStore, is_encrypted},
};

/// Refusal audit rows kept before the oldest are pruned.
const MAX_REFUSAL_AUDIT_ROWS: i64 = 1_000;

pub(super) const PASSWORD_FIELD: &str = "replica_proxy_password";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MemberRole {
    Primary,
    Replica,
}

impl MemberRole {
    #[cfg(test)]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Replica => "replica",
        }
    }

    fn parse(value: &str) -> Result<Self, RepositoryError> {
        match value {
            "primary" => Ok(Self::Primary),
            "replica" => Ok(Self::Replica),
            other => Err(corrupt("role", other)),
        }
    }
}

/// The only member states the panel understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MemberState {
    Syncing,
    Ready,
    Failed,
    NotRunning,
}

impl MemberState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Syncing => "syncing",
            Self::Ready => "ready",
            Self::Failed => "failed",
            Self::NotRunning => "not_running",
        }
    }

    fn parse(value: &str) -> Result<Self, RepositoryError> {
        match value {
            "syncing" => Ok(Self::Syncing),
            "ready" => Ok(Self::Ready),
            "failed" => Ok(Self::Failed),
            "not_running" => Ok(Self::NotRunning),
            other => Err(corrupt("state", other)),
        }
    }
}

pub(super) fn corrupt(column: &str, value: &str) -> RepositoryError {
    RepositoryError::Sqlx(sqlx::Error::Decode(
        format!("replica row has invalid {column} {value:?}").into(),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProxyRecord {
    pub(crate) proxy_id: String,
    pub(crate) server_id: String,
    pub(crate) protocol: String,
    pub(crate) username: String,
    pub(crate) public_host: String,
    pub(crate) public_port: u16,
    pub(crate) epoch: i64,
    pub(crate) fenced: bool,
    pub(crate) created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MemberRecord {
    pub(crate) instance_id: String,
    pub(crate) proxy_id: String,
    pub(crate) role: MemberRole,
    pub(crate) state: MemberState,
    pub(crate) message: Option<String>,
    pub(crate) joined_at: String,
}

pub(crate) struct NewProxy<'a> {
    pub(crate) proxy_id: &'a str,
    pub(crate) server_id: &'a str,
    pub(crate) protocol: &'a str,
    pub(crate) username: &'a str,
    pub(crate) password: &'a str,
    pub(crate) public_host: &'a str,
    pub(crate) public_port: u16,
    pub(crate) created_at: &'a str,
}

#[cfg(test)]
pub(crate) struct NewMember<'a> {
    pub(crate) instance_id: &'a str,
    pub(crate) proxy_id: &'a str,
    pub(crate) role: MemberRole,
    pub(crate) state: MemberState,
    pub(crate) joined_at: &'a str,
}

/// One refusal or accepted step, recorded for operators. Carries codes and identifiers
/// only, never secrets or raw error text.
pub(crate) struct AuditEvent<'a> {
    pub(crate) op_id: Option<&'a str>,
    pub(crate) proxy_id: &'a str,
    pub(crate) instance_id: Option<&'a str>,
    pub(crate) actor: &'a str,
    pub(crate) event: &'a str,
    pub(crate) detail_code: Option<&'a str>,
    /// Refusals are coalesced per (event, proxy, instance, actor, code) and capped;
    /// accepted operations are always kept as their own rows.
    pub(crate) refusal: bool,
}

/// A proxy's registered worker. `wake` is a request made while it ran (carrying whether blocked
/// operations should be retried); the worker takes it only when it has read its queue, and
/// leaves only under the same lock, so a request is never lost to a worker that was exiting.
#[derive(Debug)]
pub(crate) struct WorkerSlot {
    pub(crate) id: u64,
    pub(crate) handle: tokio::task::JoinHandle<()>,
    pub(crate) wake: Option<bool>,
    /// Becomes true when the worker has ended; waiters watch it instead of taking the slot.
    pub(crate) done: tokio::sync::watch::Receiver<bool>,
}

/// Durable proxy, membership and operation state. Every writer is one transaction and
/// updates the in-memory ownership index before it returns, while holding `writer`, so the
/// index never lags the database for a caller that still holds admission.
#[derive(Debug, Clone)]
pub(crate) struct ReplicaRepository {
    pub(super) pool: SqlitePool,
    pub(super) secrets: SecretStore,
    pub(super) ownership: Arc<OwnershipIndex>,
    /// Serializes durable writers with their index update.
    pub(super) writer: Arc<tokio::sync::Mutex<()>>,
    /// Cancellation of the operations this process is driving, by operation id.
    pub(crate) controls:
        Arc<parking_lot::Mutex<HashMap<String, tokio_util::sync::CancellationToken>>>,
    /// The background task driving each proxy's accepted additions, by proxy id.
    pub(crate) workers: Arc<parking_lot::Mutex<HashMap<String, WorkerSlot>>>,
    #[cfg(test)]
    pub(crate) commit_gate: Arc<parking_lot::Mutex<Option<CommitGate>>>,
    /// Makes the next commit report an error after it has landed.
    #[cfg(test)]
    pub(crate) commit_fault: Arc<parking_lot::Mutex<Option<CommitFault>>>,
    /// Fails this many reads of a single journal row.
    #[cfg(test)]
    pub(crate) operation_read_faults: Arc<std::sync::atomic::AtomicUsize>,
    /// Fails this many reads of a proxy's open operation.
    #[cfg(test)]
    pub(crate) queue_read_faults: Arc<std::sync::atomic::AtomicUsize>,
    /// Fails this many reads of an operation's plan.
    #[cfg(test)]
    pub(crate) plan_read_faults: Arc<std::sync::atomic::AtomicUsize>,
    /// Pauses the next empty rotation after its caller observed the topology and before it writes.
    #[cfg(test)]
    pub(crate) rotate_gate: Arc<parking_lot::Mutex<Option<CommitGate>>>,
    /// While non-zero, every explicit `reload()` fails (and counts down).
    #[cfg(test)]
    pub(crate) reload_failures: Arc<std::sync::atomic::AtomicUsize>,
}

pub(super) fn proxy_from_row(row: &SqliteRow) -> Result<ProxyRecord, RepositoryError> {
    let port: i64 = row.try_get("public_port")?;
    Ok(ProxyRecord {
        proxy_id: row.try_get("proxy_id")?,
        server_id: row.try_get("server_id")?,
        protocol: row.try_get("protocol")?,
        username: row.try_get("username")?,
        public_host: row.try_get("public_host")?,
        public_port: u16::try_from(port).map_err(|_| corrupt("public_port", &port.to_string()))?,
        epoch: row.try_get("epoch")?,
        fenced: row.try_get::<i64, _>("fenced")? != 0,
        created_at: row.try_get("created_at")?,
    })
}

pub(super) fn member_from_row(row: &SqliteRow) -> Result<MemberRecord, RepositoryError> {
    let role: String = row.try_get("role")?;
    let state: String = row.try_get("state")?;
    Ok(MemberRecord {
        instance_id: row.try_get("instance_id")?,
        proxy_id: row.try_get("proxy_id")?,
        role: MemberRole::parse(&role)?,
        state: MemberState::parse(&state)?,
        message: row.try_get("message")?,
        joined_at: row.try_get("joined_at")?,
    })
}

impl ReplicaRepository {
    /// Reads the durable members and proxy logins into `ownership`. Startup must fail when
    /// this does: an index that is silently empty would leave members unprotected.
    pub(crate) async fn load(
        pool: SqlitePool,
        secrets: SecretStore,
        ownership: Arc<OwnershipIndex>,
    ) -> Result<Self, RepositoryError> {
        let repository = Self::unloaded(pool, secrets, ownership);
        repository.reload().await?;
        Ok(repository)
    }

    /// A repository whose index has not been filled from storage; only for tests that
    /// start from empty tables.
    pub(crate) fn unloaded(
        pool: SqlitePool,
        secrets: SecretStore,
        ownership: Arc<OwnershipIndex>,
    ) -> Self {
        Self {
            pool,
            secrets,
            ownership,
            writer: Arc::new(tokio::sync::Mutex::new(())),
            controls: Arc::default(),
            workers: Arc::default(),
            #[cfg(test)]
            commit_gate: Arc::default(),
            #[cfg(test)]
            commit_fault: Arc::default(),
            #[cfg(test)]
            operation_read_faults: Arc::default(),
            #[cfg(test)]
            queue_read_faults: Arc::default(),
            #[cfg(test)]
            plan_read_faults: Arc::default(),
            #[cfg(test)]
            reload_failures: Arc::default(),
            #[cfg(test)]
            rotate_gate: Arc::default(),
        }
    }

    pub(crate) fn ownership(&self) -> &Arc<OwnershipIndex> {
        &self.ownership
    }

    /// The cancellation of an operation this process drives, created on first use.
    pub(crate) fn control(&self, op_id: &str) -> tokio_util::sync::CancellationToken {
        self.controls
            .lock()
            .entry(op_id.to_string())
            .or_default()
            .clone()
    }

    pub(crate) fn forget_control(&self, op_id: &str) {
        self.controls.lock().remove(op_id);
    }

    pub(crate) async fn proxy(
        &self,
        proxy_id: &str,
    ) -> Result<Option<ProxyRecord>, RepositoryError> {
        let row = sqlx::query(
            "SELECT proxy_id, server_id, protocol, username, public_host, public_port, epoch, \
             fenced, created_at FROM replica_proxies WHERE proxy_id = ?1",
        )
        .bind(proxy_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(proxy_from_row).transpose()
    }

    pub(crate) async fn proxies(&self) -> Result<Vec<ProxyRecord>, RepositoryError> {
        sqlx::query(
            "SELECT proxy_id, server_id, protocol, username, public_host, public_port, epoch, \
             fenced, created_at FROM replica_proxies ORDER BY created_at, proxy_id",
        )
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(proxy_from_row)
        .collect()
    }

    pub(crate) async fn proxy_by_login(
        &self,
        protocol: &str,
        username: &str,
    ) -> Result<Option<ProxyRecord>, RepositoryError> {
        let row = sqlx::query(
            "SELECT proxy_id, server_id, protocol, username, public_host, public_port, epoch, \
             fenced, created_at FROM replica_proxies WHERE protocol = ?1 AND username = ?2",
        )
        .bind(protocol)
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(proxy_from_row).transpose()
    }

    /// Whether `password` is the stored proxy password. An unreadable ciphertext is an
    /// error, not a mismatch, so a damaged secret is never mistaken for a conflict.
    pub(crate) async fn proxy_password_matches(
        &self,
        proxy_id: &str,
        password: &str,
    ) -> Result<bool, RepositoryError> {
        let stored: Option<String> =
            sqlx::query_scalar("SELECT password_enc FROM replica_proxies WHERE proxy_id = ?1")
                .bind(proxy_id)
                .fetch_optional(&self.pool)
                .await?;
        let Some(stored) = stored else {
            return Ok(false);
        };
        // Replica secrets have no legacy plaintext format; the general decryptor would
        // hand back a value without the envelope as if it were the password.
        let unreadable = || RepositoryError::ReplicaSecretUnreadable {
            proxy_id: proxy_id.to_string(),
        };
        if !is_encrypted(&stored) {
            return Err(unreadable());
        }
        let plain = self
            .secrets
            .decrypt(PASSWORD_FIELD, proxy_id, &stored)
            .map_err(|_| unreadable())?;
        Ok(plain.as_bytes().ct_eq(password.as_bytes()).into())
    }

    /// Whether `password` is the stored proxy password or the same SCRAM password spelled
    /// differently (PostgreSQL derives the same keys from both).
    pub(crate) async fn proxy_password_equivalent(
        &self,
        proxy_id: &str,
        password: &str,
    ) -> Result<bool, RepositoryError> {
        use secrecy::ExposeSecret;
        let stored = self.proxy_password(proxy_id).await?;
        Ok(crate::databases::postgres::replicas::credential_equivalent(
            stored.expose_secret(),
            password,
        ))
    }

    pub(crate) async fn members(
        &self,
        proxy_id: &str,
    ) -> Result<Vec<MemberRecord>, RepositoryError> {
        sqlx::query(
            "SELECT instance_id, proxy_id, role, state, message, joined_at \
             FROM replica_members WHERE proxy_id = ?1 ORDER BY joined_at, instance_id",
        )
        .bind(proxy_id)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(member_from_row)
        .collect()
    }

    /// Reports a member's live state, only for the membership it was observed on: a write
    /// naming a proxy the instance no longer belongs to changes nothing and reports `false`.
    /// A successful write is a fresh observation and supersedes a retry still waiting for
    /// this member.
    pub(crate) async fn set_member_state(
        &self,
        instance_id: &str,
        proxy_id: &str,
        state: MemberState,
        message: Option<&str>,
    ) -> Result<bool, RepositoryError> {
        let written = self
            .write_member_state(instance_id, proxy_id, state, message)
            .await?;
        self.ownership.clear_state(instance_id);
        Ok(written)
    }

    /// The write itself, for the retry worker, which clears only the pending write it applied.
    pub(crate) async fn write_member_state(
        &self,
        instance_id: &str,
        proxy_id: &str,
        state: MemberState,
        message: Option<&str>,
    ) -> Result<bool, RepositoryError> {
        let result = sqlx::query(
            "UPDATE replica_members SET state = ?3, message = ?4 \
             WHERE instance_id = ?1 AND proxy_id = ?2",
        )
        .bind(instance_id)
        .bind(proxy_id)
        .bind(state.as_str())
        .bind(message)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    pub(crate) async fn record_audit(&self, event: &AuditEvent<'_>) -> Result<(), RepositoryError> {
        self.record_audit_capped(event, MAX_REFUSAL_AUDIT_ROWS)
            .await
    }

    async fn record_audit_capped(
        &self,
        event: &AuditEvent<'_>,
        cap: i64,
    ) -> Result<(), RepositoryError> {
        let now = crate::utils::time::now_rfc3339();
        if !event.refusal {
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
            .bind(&now)
            .execute(&self.pool)
            .await?;
            return Ok(());
        }
        let key = [
            event.event,
            event.proxy_id,
            event.instance_id.unwrap_or_default(),
            event.actor,
            event.detail_code.unwrap_or_default(),
        ]
        .join("\u{1f}");
        let mut transaction = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO replica_audit \
             (op_id, proxy_id, instance_id, actor, event, detail_code, created_at, last_seen_at, \
              kind, refusal_key) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 'refusal', ?8) \
             ON CONFLICT(refusal_key) WHERE refusal_key IS NOT NULL \
             DO UPDATE SET count = count + 1, last_seen_at = excluded.last_seen_at",
        )
        .bind(event.op_id)
        .bind(event.proxy_id)
        .bind(event.instance_id)
        .bind(event.actor)
        .bind(event.event)
        .bind(event.detail_code)
        .bind(&now)
        .bind(&key)
        .execute(&mut *transaction)
        .await?;
        sqlx::query(
            "DELETE FROM replica_audit WHERE kind = 'refusal' AND event_id IN \
             (SELECT event_id FROM replica_audit WHERE kind = 'refusal' \
              ORDER BY last_seen_at DESC, event_id DESC LIMIT -1 OFFSET ?1)",
        )
        .bind(cap)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) async fn record_audit_with_cap(
        &self,
        event: &AuditEvent<'_>,
        cap: i64,
    ) -> Result<(), RepositoryError> {
        self.record_audit_capped(event, cap).await
    }

    #[cfg(test)]
    pub(crate) async fn audit_events(
        &self,
        proxy_id: &str,
    ) -> Result<Vec<(String, Option<String>, String, i64)>, RepositoryError> {
        Ok(sqlx::query(
            "SELECT event, detail_code, actor, count FROM replica_audit WHERE proxy_id = ?1 ORDER BY event_id",
        )
        .bind(proxy_id)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|row| {
            (
                row.get("event"),
                row.get("detail_code"),
                row.get("actor"),
                row.get("count"),
            )
        })
        .collect())
    }

    pub(crate) async fn member(
        &self,
        instance_id: &str,
    ) -> Result<Option<MemberRecord>, RepositoryError> {
        let row = sqlx::query(
            "SELECT instance_id, proxy_id, role, state, message, joined_at \
             FROM replica_members WHERE instance_id = ?1",
        )
        .bind(instance_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(member_from_row).transpose()
    }

    /// Stores a proxy without an audit row; `create_proxy` is the audited writer.
    #[cfg(test)]
    pub(crate) async fn insert_proxy(&self, proxy: &NewProxy<'_>) -> Result<(), RepositoryError> {
        self.write_proxy(proxy, None).await
    }

    /// Creates the proxy and its audit row in one transaction and reserves its login in the
    /// ownership index before releasing the writer.
    pub(crate) async fn create_proxy(
        &self,
        proxy: &NewProxy<'_>,
        actor: &str,
    ) -> Result<(), RepositoryError> {
        self.write_proxy(proxy, Some(actor)).await
    }

    async fn write_proxy(
        &self,
        proxy: &NewProxy<'_>,
        actor: Option<&str>,
    ) -> Result<(), RepositoryError> {
        let password_enc = self
            .secrets
            .encrypt(PASSWORD_FIELD, proxy.proxy_id, proxy.password)?;
        let writer = self.writer.clone().lock_owned().await;
        let mut transaction = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO replica_proxies \
             (proxy_id, server_id, protocol, username, password_enc, public_host, public_port, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(proxy.proxy_id)
        .bind(proxy.server_id)
        .bind(proxy.protocol)
        .bind(proxy.username)
        .bind(password_enc)
        .bind(proxy.public_host)
        .bind(i64::from(proxy.public_port))
        .bind(proxy.created_at)
        .execute(&mut *transaction)
        .await?;
        if let Some(actor) = actor {
            super::replica_operations::audit_in(
                &mut transaction,
                &super::replica_operations::Accepted {
                    op_id: None,
                    proxy_id: proxy.proxy_id,
                    instance_id: None,
                    actor,
                    event: "create_proxy",
                    detail_code: None,
                },
            )
            .await?;
        }
        let (login, proxy_id) = (proxy.username.to_string(), proxy.proxy_id.to_string());
        let touched = Touched {
            instances: Vec::new(),
            logins: vec![login.clone()],
        };
        self.commit_apply(writer, transaction, touched, move |ownership| {
            ownership.insert_login(&login, &proxy_id)
        })
        .await
    }

    #[cfg(test)]
    pub(crate) async fn insert_member(
        &self,
        member: &NewMember<'_>,
    ) -> Result<(), RepositoryError> {
        let _writer = self.writer.clone().lock_owned().await;
        sqlx::query(
            "INSERT INTO replica_members \
             (instance_id, proxy_id, role, state, original_json, engine_json, joined_at) \
             VALUES (?1, ?2, ?3, ?4, '{}', '{}', ?5)",
        )
        .bind(member.instance_id)
        .bind(member.proxy_id)
        .bind(member.role.as_str())
        .bind(member.state.as_str())
        .bind(member.joined_at)
        .execute(&self.pool)
        .await?;
        self.ownership
            .insert_member(member.instance_id, member.proxy_id);
        Ok(())
    }

    /// Commits and then applies the ownership change, on a task the request cannot cancel:
    /// a client that gives up after SQLite has committed still gets the index updated, and
    /// the writer lock is held until it is. A statement that failed earlier rolled back and
    /// proves nothing was written. A failed commit leaves the outcome unknown: the touched
    /// identities then count as owned and reserved until the index has been reloaded from
    /// storage, so nothing can publish them on a stale map.
    pub(super) async fn commit_apply(
        &self,
        writer: tokio::sync::OwnedMutexGuard<()>,
        transaction: sqlx::Transaction<'static, sqlx::Sqlite>,
        touched: Touched,
        apply: impl FnOnce(&OwnershipIndex) + Send + 'static,
    ) -> Result<(), RepositoryError> {
        let ownership = Arc::clone(&self.ownership);
        let pool = self.pool.clone();
        #[cfg(test)]
        let gate = Arc::clone(&self.commit_gate);
        #[cfg(test)]
        let fault = Arc::clone(&self.commit_fault);
        tokio::spawn(async move {
            let _writer = writer;
            let committed = transaction.commit().await;
            #[cfg(test)]
            let mut reload_fails = false;
            #[cfg(test)]
            let committed = {
                if committed.is_ok() {
                    let paused = gate.lock().take();
                    if let Some(gate) = paused {
                        gate.reached.notify_one();
                        gate.release.notified().await;
                    }
                }
                let injected = if committed.is_ok() {
                    fault.lock().take()
                } else {
                    None
                };
                match injected {
                    Some(injected) => {
                        reload_fails = injected.reload_fails;
                        Err(sqlx::Error::PoolTimedOut)
                    }
                    None => committed,
                }
            };
            match committed {
                Ok(()) => {
                    apply(&ownership);
                    Ok(())
                }
                Err(error) => {
                    ownership.mark_uncertain(&touched.instances, &touched.logins);
                    #[cfg(test)]
                    let reloaded = if reload_fails {
                        Err(RepositoryError::Sqlx(sqlx::Error::PoolTimedOut))
                    } else {
                        reload_ownership(&pool, &ownership).await
                    };
                    #[cfg(not(test))]
                    let reloaded = reload_ownership(&pool, &ownership).await;
                    if let Err(reload) = reloaded {
                        tracing::error!(%reload, "replica ownership could not be reloaded after an uncertain commit");
                    }
                    Err(RepositoryError::ReplicaCommitUncertain(error.to_string()))
                }
            }
        })
        .await
        .map_err(|error| RepositoryError::ReplicaCommitUncertain(error.to_string()))?
    }

    /// Replaces the in-memory ownership with what storage holds.
    pub(crate) async fn reload(&self) -> Result<(), RepositoryError> {
        #[cfg(test)]
        if self
            .reload_failures
            .try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |left| left.checked_sub(1),
            )
            .is_ok()
        {
            return Err(RepositoryError::Sqlx(sqlx::Error::PoolTimedOut));
        }
        reload_ownership(&self.pool, &self.ownership).await
    }
}

/// Identities a write changes, for the case where its outcome is unknown.
#[derive(Default)]
pub(super) struct Touched {
    pub(super) instances: Vec<String>,
    pub(super) logins: Vec<String>,
}

impl Touched {
    pub(super) fn member(instance_id: &str) -> Self {
        Self {
            instances: vec![instance_id.to_string()],
            logins: Vec::new(),
        }
    }
}

/// One statement, so one snapshot: members and logins always come from the same instant.
async fn reload_ownership(
    pool: &SqlitePool,
    ownership: &OwnershipIndex,
) -> Result<(), RepositoryError> {
    let rows = sqlx::query(
        "SELECT 'member' AS kind, instance_id AS name, proxy_id FROM replica_members \
         UNION ALL SELECT 'login', username, proxy_id FROM replica_proxies \
         UNION ALL SELECT 'claim', instance_id, proxy_id FROM replica_handoffs",
    )
    .fetch_all(pool)
    .await?;
    let mut members = HashMap::new();
    let mut logins = HashMap::new();
    let mut claims = HashMap::new();
    for row in &rows {
        let kind: String = row.try_get("kind")?;
        let (name, proxy): (String, String) = (row.try_get("name")?, row.try_get("proxy_id")?);
        match kind.as_str() {
            "member" => members.insert(name, proxy),
            "claim" => claims.insert(name, proxy),
            _ => logins.insert(name, proxy),
        };
    }
    ownership.replace(members, logins, claims);
    Ok(())
}

#[cfg(test)]
impl CommitGate {
    pub(crate) fn new() -> Self {
        Self {
            reached: Arc::default(),
            release: Arc::default(),
        }
    }

    pub(crate) fn handles(&self) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        (Arc::clone(&self.reached), Arc::clone(&self.release))
    }
}

/// A commit that landed but reported an error, optionally with a reload that fails too.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CommitFault {
    pub(crate) reload_fails: bool,
}

/// Lets a test pause a commit after it succeeded and before the index is updated.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct CommitGate {
    pub(crate) reached: Arc<tokio::sync::Notify>,
    pub(crate) release: Arc<tokio::sync::Notify>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{sqlite, test_support::seed_dedicated_instance};

    const PROXY: &str = "6f1d4b0a-6a49-4c3e-9d7e-0a1f6a0b1c01";
    const SERVER: &str = "0b5c7f1e-3d0a-4e0a-8b8d-5d1d2b9a0c02";
    const NOW: &str = "2026-11-27T12:00:00Z";

    async fn repository() -> anyhow::Result<(ReplicaRepository, SqlitePool, tempfile::TempDir)> {
        let dir = tempfile::tempdir()?;
        let pool = sqlite::connect(dir.path()).await?;
        let repository =
            ReplicaRepository::unloaded(pool.clone(), SecretStore::ephemeral()?, Arc::default());
        Ok((repository, pool, dir))
    }

    fn proxy<'a>(proxy_id: &'a str, username: &'a str) -> NewProxy<'a> {
        NewProxy {
            proxy_id,
            server_id: SERVER,
            protocol: "postgres",
            username,
            password: "correct horse battery staple",
            public_host: "db.example.com",
            public_port: 5432,
            created_at: NOW,
        }
    }

    fn member<'a>(instance_id: &'a str, role: MemberRole) -> NewMember<'a> {
        NewMember {
            instance_id,
            proxy_id: PROXY,
            role,
            state: MemberState::Syncing,
            joined_at: NOW,
        }
    }

    #[tokio::test]
    async fn proxies_round_trip_and_keep_the_password_encrypted() -> anyhow::Result<()> {
        let (repository, pool, _dir) = repository().await?;
        assert!(repository.proxy(PROXY).await?.is_none());
        repository
            .insert_proxy(&proxy(PROXY, "px_aaaaaaaaaaaaaaaaaaaa"))
            .await?;

        let record = repository.proxy(PROXY).await?.expect("proxy should exist");
        assert_eq!(record.server_id, SERVER);
        assert_eq!(record.public_port, 5432);
        assert_eq!((record.epoch, record.fenced), (1, true));
        assert_eq!(
            repository
                .proxy_by_login("postgres", "px_aaaaaaaaaaaaaaaaaaaa")
                .await?,
            Some(record)
        );
        assert!(
            repository
                .proxy_by_login("redis", "px_aaaaaaaaaaaaaaaaaaaa")
                .await?
                .is_none()
        );

        let stored: String =
            sqlx::query_scalar("SELECT password_enc FROM replica_proxies WHERE proxy_id = ?1")
                .bind(PROXY)
                .fetch_one(&pool)
                .await?;
        assert!(crate::storage::secrets::is_encrypted(&stored));
        assert!(!stored.contains("battery"));
        assert!(
            repository
                .proxy_password_matches(PROXY, "correct horse battery staple")
                .await?
        );
        assert!(
            !repository
                .proxy_password_matches(PROXY, "another password!")
                .await?
        );
        assert!(!repository.proxy_password_matches("missing", "x").await?);
        Ok(())
    }

    #[tokio::test]
    async fn a_password_bound_to_another_proxy_or_key_is_an_error_not_a_mismatch()
    -> anyhow::Result<()> {
        let (repository, pool, _dir) = repository().await?;
        repository
            .insert_proxy(&proxy(PROXY, "px_aaaaaaaaaaaaaaaaaaaa"))
            .await?;
        let other = "7a2e5c1b-1b2c-4d3e-8f4a-5b6c7d8e9f03";
        repository
            .insert_proxy(&proxy(other, "px_bbbbbbbbbbbbbbbbbbbb"))
            .await?;
        // Swapping ciphertexts between proxies must fail authentication (wrong AAD).
        sqlx::query(
            "UPDATE replica_proxies SET password_enc = \
             (SELECT password_enc FROM replica_proxies WHERE proxy_id = ?1) WHERE proxy_id = ?2",
        )
        .bind(PROXY)
        .bind(other)
        .execute(&pool)
        .await?;
        assert!(repository.proxy_password_matches(other, "x").await.is_err());

        // A repository with a different key cannot read the first proxy's secret.
        let foreign = ReplicaRepository::unloaded(pool, SecretStore::ephemeral()?, Arc::default());
        assert!(foreign.proxy_password_matches(PROXY, "x").await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn logins_are_unique_per_protocol() -> anyhow::Result<()> {
        let (repository, _pool, _dir) = repository().await?;
        repository
            .insert_proxy(&proxy(PROXY, "px_aaaaaaaaaaaaaaaaaaaa"))
            .await?;
        let other = "7a2e5c1b-1b2c-4d3e-8f4a-5b6c7d8e9f03";
        assert!(
            repository
                .insert_proxy(&proxy(other, "px_aaaaaaaaaaaaaaaaaaaa"))
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn membership_enforces_one_primary_one_group_and_restricted_deletes() -> anyhow::Result<()>
    {
        let (repository, pool, _dir) = repository().await?;
        for id in ["inst_a", "inst_b", "inst_c"] {
            seed_dedicated_instance(&pool, id, NOW).await;
        }
        // A member needs a proxy and a real instance.
        assert!(
            repository
                .insert_member(&member("inst_a", MemberRole::Primary))
                .await
                .is_err()
        );
        repository
            .insert_proxy(&proxy(PROXY, "px_aaaaaaaaaaaaaaaaaaaa"))
            .await?;
        assert!(
            repository
                .insert_member(&member("missing", MemberRole::Primary))
                .await
                .is_err()
        );

        repository
            .insert_member(&member("inst_a", MemberRole::Primary))
            .await?;
        assert!(
            repository
                .insert_member(&member("inst_b", MemberRole::Primary))
                .await
                .is_err()
        );
        repository
            .insert_member(&member("inst_b", MemberRole::Replica))
            .await?;
        repository
            .insert_member(&member("inst_c", MemberRole::Replica))
            .await?;
        // One group per instance.
        let other = "7a2e5c1b-1b2c-4d3e-8f4a-5b6c7d8e9f03";
        repository
            .insert_proxy(&proxy(other, "px_bbbbbbbbbbbbbbbbbbbb"))
            .await?;
        let mut elsewhere = member("inst_b", MemberRole::Replica);
        elsewhere.proxy_id = other;
        assert!(repository.insert_member(&elsewhere).await.is_err());

        let members = repository.members(PROXY).await?;
        assert_eq!(members.len(), 3);
        assert_eq!(members[0].instance_id, "inst_a");
        assert_eq!(members[0].role, MemberRole::Primary);
        assert_eq!(members[1].state, MemberState::Syncing);
        assert!(repository.members(other).await?.is_empty());
        assert_eq!(
            repository
                .member("inst_c")
                .await?
                .map(|member| member.proxy_id),
            Some(PROXY.to_string())
        );
        assert!(repository.member("inst_z").await?.is_none());

        // Neither the proxy nor an enrolled instance can be deleted from under the group.
        assert!(
            sqlx::query("DELETE FROM replica_proxies WHERE proxy_id = ?1")
                .bind(PROXY)
                .execute(&pool)
                .await
                .is_err()
        );
        assert!(
            sqlx::query("DELETE FROM instance_metadata WHERE instance_id = 'inst_b'")
                .execute(&pool)
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn table_checks_reject_invalid_states_and_ports() -> anyhow::Result<()> {
        let (repository, pool, _dir) = repository().await?;
        seed_dedicated_instance(&pool, "inst_a", NOW).await;
        repository
            .insert_proxy(&proxy(PROXY, "px_aaaaaaaaaaaaaaaaaaaa"))
            .await?;
        for statement in [
            "UPDATE replica_proxies SET public_port = 0",
            "UPDATE replica_proxies SET epoch = 0",
            "UPDATE replica_proxies SET fenced = 2",
        ] {
            assert!(
                sqlx::query(statement).execute(&pool).await.is_err(),
                "{statement}"
            );
        }
        assert!(
            sqlx::query(
                "INSERT INTO replica_members VALUES ('inst_a', ?1, 'primary', 'busy', NULL, '{}', '{}', NULL, ?2)"
            )
            .bind(PROXY)
            .bind(NOW)
            .execute(&pool)
            .await
            .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn only_one_operation_per_proxy_may_execute() -> anyhow::Result<()> {
        let (_repository, pool, _dir) = repository().await?;
        let insert = |op: &str, outcome: &str| {
            sqlx::query(
                "INSERT INTO replica_operations \
                 (op_id, proxy_id, kind, step, actor, plan_json, outcome, created_at, updated_at) \
                 VALUES (?1, ?2, 'seed', 'reserved', 'token', '{}', ?3, ?4, ?4)",
            )
            .bind(op.to_string())
            .bind(PROXY)
            .bind(outcome.to_string())
            .bind(NOW)
            .execute(&pool)
        };
        insert("op1", "running").await?;
        insert("op2", "queued").await?;
        insert("op3", "queued").await?;
        assert!(insert("op4", "blocked").await.is_err());
        Ok(())
    }
}
