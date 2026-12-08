//! A scripted database for the replica service's tests: clusters with one proxy login each
//! (one default cluster, and more that a test adds to model separate physical clusters),
//! optional one-shot faults before or after an operation's effect, an async pause point and a
//! call log. A changing call is refused, as the real engine refuses it, when the expected
//! identity is not the cluster's.

use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use parking_lot::Mutex;
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::Notify;

use super::engine::{
    EngineError, EngineHandle, EngineResult, LoginState, MemberTarget, ReplicaEngine,
};
use crate::databases::postgres::replicas::identity::ClusterIdentity;

pub(crate) type CallHook = std::sync::Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Login {
    Missing,
    Managed(String),
    Foreign,
}

#[derive(Debug, Clone)]
pub(crate) struct Fault {
    pub(crate) method: &'static str,
    /// The effect happens, then the call fails: the caller learns nothing.
    pub(crate) after_effect: bool,
    pub(crate) error: EngineError,
}

/// A replication role on a cluster.
#[derive(Clone, Debug)]
pub(crate) struct LinkRole {
    pub(crate) secret: String,
    pub(crate) marker: String,
}

/// One physical cluster (what a data directory holds).
#[derive(Clone)]
pub(crate) struct Cluster {
    pub(crate) running: bool,
    pub(crate) label: Option<String>,
    pub(crate) inspect: Result<ClusterIdentity, EngineError>,
    pub(crate) login: Login,
    /// A grant on the proxy role that it must not hold; installation repairs it.
    pub(crate) extra_grant: bool,
    pub(crate) role_oid: u32,
    pub(crate) original_ok: bool,
    /// Whether restoring the original credential succeeds in making it work.
    pub(crate) restore_works: bool,
    /// Application data, one entry per committed row.
    pub(crate) rows: Vec<String>,
    /// The maintenance password that works on this cluster; `None` accepts any.
    pub(crate) admin: Option<String>,
    pub(crate) in_recovery: bool,
    pub(crate) timeline: u32,
    pub(crate) roles: BTreeMap<String, LinkRole>,
    pub(crate) slots: BTreeMap<String, bool>,
    pub(crate) hba: Vec<String>,
    /// The upstream a standby is configured with: link role and its secret.
    pub(crate) recovery: Option<(String, String)>,
    /// What the target's own database holds besides a fresh cluster's contents.
    pub(crate) holds: Vec<String>,
    /// The data directory exists (a rename-aside leaves a cluster without one).
    pub(crate) present: bool,
    pub(crate) live_marker: Option<String>,
    pub(crate) fingerprint: u64,
    pub(crate) prepared: u64,
    /// The relay of this member: the serving member and the link role it serves.
    pub(crate) relay: Option<(String, String)>,
    pub(crate) passfile: bool,
    pub(crate) verified: bool,
    /// While set the standby does not receive WAL (a lagging standby).
    pub(crate) hold_stream: bool,
    /// Slots whose WAL is gone: they report `lost` until recreated.
    pub(crate) lost_slots: std::collections::BTreeSet<String>,
    /// The effective `max_slot_wal_keep_size` in MB, -1 when unlimited.
    pub(crate) wal_keep_mb: i64,
    /// The limit the daemon replaced, recorded when it set one.
    pub(crate) wal_note: Option<i64>,
    /// What the daemon set the limit to when it recorded the note.
    pub(crate) wal_installed: i64,
    /// Slots on the cluster that are not the daemon's.
    pub(crate) foreign_slots: u64,
    /// Slots of the daemon's naming that are not physical, permanent slots.
    pub(crate) wrong_slots: std::collections::BTreeSet<String>,
    /// Unlogged relations in the application database.
    pub(crate) unlogged: u64,
    /// The container has its relay directory mounted.
    pub(crate) mounted: bool,
    /// The container exists (a recreation that stopped between its removal and its creation
    /// leaves none).
    pub(crate) container: bool,
    /// What the container was last created from.
    pub(crate) built_from: Option<super::engine::ContainerIdentity>,
    /// A standby that reports this timeline whatever it follows.
    pub(crate) pin_timeline: Option<u32>,
    /// Where a promoted cluster's timeline forked: the parent timeline and the position.
    pub(crate) fork: Option<(u32, u64)>,
    /// How many replication senders and slots the cluster has room for.
    pub(crate) max_links: (i64, i64),
    pub(crate) image: String,
    /// Bytes the data directory may still grow by.
    pub(crate) headroom: u64,
}

impl Cluster {
    pub(super) fn new(label: Option<String>, identity: ClusterIdentity) -> Self {
        Self {
            running: true,
            label,
            inspect: Ok(identity),
            login: Login::Missing,
            extra_grant: false,
            role_oid: 24_576,
            original_ok: true,
            restore_works: true,
            rows: Vec::new(),
            admin: None,
            in_recovery: false,
            timeline: 1,
            roles: BTreeMap::new(),
            slots: BTreeMap::new(),
            hba: Vec::new(),
            recovery: None,
            holds: Vec::new(),
            present: true,
            live_marker: None,
            fingerprint: 1,
            prepared: 0,
            relay: None,
            passfile: false,
            verified: false,
            hold_stream: false,
            lost_slots: std::collections::BTreeSet::new(),
            wal_keep_mb: -1,
            wal_note: None,
            wal_installed: 0,
            foreign_slots: 0,
            wrong_slots: std::collections::BTreeSet::new(),
            unlogged: 0,
            mounted: false,
            container: true,
            built_from: None,
            pin_timeline: None,
            fork: None,
            max_links: (10, 10),
            image: "sha256:image-one".to_string(),
            headroom: 1 << 40,
        }
    }
}

/// A pause at the named engine method: it reports that it was reached and waits to be
/// released, so a test can hold an operation at an exact point.
pub(crate) struct Pause {
    pub(crate) method: &'static str,
    pub(crate) reached: Arc<Notify>,
    pub(crate) release: Arc<Notify>,
}

pub(crate) struct FakeState {
    /// The cluster of every instance without one of its own. Its fields are reachable
    /// directly through the state, as the original single-cluster tests use them.
    pub(crate) default: Cluster,
    pub(crate) others: HashMap<String, Cluster>,
    /// The directories a seed leaves beside the live one, by instance.
    pub(crate) dirs: HashMap<String, super::fake_physical::Dirs>,
    /// Calls fail from this call number on, as if the daemon's runtime had died; effects of
    /// earlier calls stay.
    pub(crate) die_at: Option<usize>,
    /// The call at which `die_at` applies is counted from here.
    pub(crate) call_count: usize,
    /// When set the dying call's effect still happens, as for a lost answer.
    pub(crate) die_after_effect: bool,
    /// Called with each engine method's name, for ordering assertions.
    pub(crate) on_call: Option<CallHook>,
    pub(crate) fault: Option<Fault>,
    pub(crate) pause: Option<Pause>,
    pub(crate) calls: Vec<String>,
    /// Calls per instance, as `(instance_id, method)`.
    pub(crate) calls_by_instance: Vec<(String, String)>,
}

impl std::ops::Deref for FakeState {
    type Target = Cluster;

    fn deref(&self) -> &Cluster {
        &self.default
    }
}

impl std::ops::DerefMut for FakeState {
    fn deref_mut(&mut self) -> &mut Cluster {
        &mut self.default
    }
}

impl FakeState {
    pub(super) fn cluster(&mut self, instance_id: &str) -> &mut Cluster {
        if self.others.contains_key(instance_id) {
            self.others
                .entry(instance_id.to_string())
                .or_insert_with(|| Cluster::new(None, cluster()))
        } else {
            &mut self.default
        }
    }
}

#[derive(Clone)]
pub(crate) struct FakeEngine(pub(crate) Arc<Mutex<FakeState>>);

pub(crate) fn cluster() -> ClusterIdentity {
    ClusterIdentity {
        v: 1,
        system_identifier: "7500000000000000001".to_string(),
        database: "app_db".to_string(),
        database_oid: 16384,
        owner: "app_user".to_string(),
        owner_oid: 16385,
    }
}

impl FakeEngine {
    pub(crate) fn new(label: &str) -> Self {
        Self(Arc::new(Mutex::new(FakeState {
            default: Cluster::new(Some(label.to_string()), cluster()),
            others: HashMap::new(),
            dirs: HashMap::new(),
            die_at: None,
            call_count: 0,
            die_after_effect: false,
            on_call: None,
            fault: None,
            pause: None,
            calls: Vec::new(),
            calls_by_instance: Vec::new(),
        })))
    }

    pub(crate) fn handle(&self) -> EngineHandle {
        EngineHandle::new(self.clone())
    }

    /// A separate physical cluster for `instance_id`, with an identity of its own.
    pub(crate) fn add_cluster(&self, instance_id: &str, identity: ClusterIdentity) {
        let mut state = self.0.lock();
        let label = state.default.label.clone();
        state
            .others
            .insert(instance_id.to_string(), Cluster::new(label, identity));
    }

    pub(crate) fn fail(&self, method: &'static str, after_effect: bool) {
        self.0.lock().fault = Some(Fault {
            method,
            after_effect,
            error: EngineError::unavailable("scripted failure"),
        });
    }

    /// Holds the next call of `method`; returns what to await and what to notify.
    pub(crate) fn pause_at(&self, method: &'static str) -> (Arc<Notify>, Arc<Notify>) {
        let (reached, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        self.0.lock().pause = Some(Pause {
            method,
            reached: Arc::clone(&reached),
            release: Arc::clone(&release),
        });
        (reached, release)
    }

    pub(crate) fn login(&self) -> Login {
        self.0.lock().default.login.clone()
    }

    pub(crate) fn login_of(&self, instance_id: &str) -> Login {
        self.0.lock().cluster(instance_id).login.clone()
    }

    pub(crate) fn original_ok_of(&self, instance_id: &str) -> bool {
        self.0.lock().cluster(instance_id).original_ok
    }

    pub(crate) fn set_login(&self, login: Login) {
        self.0.lock().default.login = login;
    }

    pub(crate) fn set_running(&self, running: bool) {
        self.0.lock().default.running = running;
    }

    pub(crate) fn calls(&self, method: &str) -> usize {
        self.0
            .lock()
            .calls
            .iter()
            .filter(|call| *call == method)
            .count()
    }

    pub(crate) fn calls_on(&self, instance_id: &str, method: &str) -> usize {
        self.0
            .lock()
            .calls_by_instance
            .iter()
            .filter(|(id, call)| id == instance_id && call == method)
            .count()
    }

    /// Logs the call and applies a pending fault: a fault before the effect fails now, one
    /// after the effect is returned for the caller to raise once it has applied it.
    pub(super) fn enter(
        &self,
        method: &'static str,
        instance_id: &str,
    ) -> Result<Option<EngineError>, EngineError> {
        self.enter_with(method, instance_id, method != "is_running")
    }

    /// A call that only touches the host (directories, the container, the relay): it works
    /// while the database is stopped.
    pub(super) fn enter_host(
        &self,
        method: &'static str,
        instance_id: &str,
    ) -> Result<Option<EngineError>, EngineError> {
        self.enter_with(method, instance_id, false)
    }

    pub(super) fn enter_with(
        &self,
        method: &'static str,
        instance_id: &str,
        needs_running: bool,
    ) -> Result<Option<EngineError>, EngineError> {
        let hook = self.0.lock().on_call.clone();
        if let Some(hook) = hook {
            hook(method);
        }
        let mut state = self.0.lock();
        state.calls.push(method.to_string());
        state
            .calls_by_instance
            .push((instance_id.to_string(), method.to_string()));
        state.call_count += 1;
        let dying = match state.die_at {
            Some(at) if state.call_count > at => {
                return Err(EngineError::unavailable("the runtime is gone"));
            }
            Some(at) if state.call_count == at => Some(state.die_after_effect),
            _ => None,
        };
        if needs_running && !state.cluster(instance_id).running {
            return Err(EngineError::unavailable("the database is stopped"));
        }
        if needs_running && !state.cluster(instance_id).present {
            return Err(EngineError::unavailable(
                "the database has no data directory",
            ));
        }
        match dying {
            Some(false) => return Err(EngineError::unavailable("the runtime is gone")),
            Some(true) => return Ok(Some(EngineError::unavailable("the runtime is gone"))),
            None => {}
        }
        match state.fault.take() {
            Some(fault) if fault.method == method => {
                if fault.after_effect {
                    Ok(Some(fault.error))
                } else {
                    Err(fault.error)
                }
            }
            other => {
                state.fault = other;
                Ok(None)
            }
        }
    }

    /// The daemon's runtime dies at engine call number `at` (counted from now): that call and
    /// every later one fail, and `after_effect` says whether the first still takes effect.
    pub(crate) fn die_at(&self, at: usize, after_effect: bool) {
        let mut state = self.0.lock();
        state.call_count = 0;
        state.die_at = Some(at);
        state.die_after_effect = after_effect;
    }

    /// The runtime is back; effects stay as they were.
    pub(crate) fn revive(&self) {
        let mut state = self.0.lock();
        state.die_at = None;
    }

    /// How many engine calls have been made since the counter was last reset.
    pub(crate) fn call_count(&self) -> usize {
        self.0.lock().call_count
    }

    /// Waits at a scripted pause point for the method, if one is set.
    pub(super) async fn gate(&self, method: &'static str) {
        let held = {
            let mut state = self.0.lock();
            match state.pause.take() {
                Some(pause) if pause.method == method => Some(pause),
                other => {
                    state.pause = other;
                    None
                }
            }
        };
        if let Some(pause) = held {
            pause.reached.notify_one();
            pause.release.notified().await;
        }
    }

    /// The changing calls' identity guard: the database reached must be the expected one.
    fn guard(&self, instance_id: &str, expect: &ClusterIdentity) -> Result<(), EngineError> {
        match &self.0.lock().cluster(instance_id).inspect {
            Ok(live) if live.same_target(expect) => Ok(()),
            Ok(_) => Err(EngineError::mismatch()),
            Err(error) => Err(error.clone()),
        }
    }
}

fn finish(after: Option<EngineError>) -> Result<(), EngineError> {
    after.map_or(Ok(()), Err)
}

impl ReplicaEngine for FakeEngine {
    fn is_running<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, bool> {
        Box::pin(async move {
            self.enter("is_running", instance_id)?;
            self.gate("is_running").await;
            Ok(self.0.lock().cluster(instance_id).running)
        })
    }

    fn settle_orphans<'a>(&'a self, member: &'a MemberTarget) -> EngineResult<'a, ()> {
        Box::pin(async move { finish(self.enter("settle_orphans", &member.instance_id)?) })
    }

    fn inspect<'a>(&'a self, member: &'a MemberTarget) -> EngineResult<'a, ClusterIdentity> {
        Box::pin(async move {
            finish(self.enter("inspect", &member.instance_id)?)?;
            self.gate("inspect").await;
            self.0.lock().cluster(&member.instance_id).inspect.clone()
        })
    }

    fn login_state<'a>(
        &'a self,
        member: &'a MemberTarget,
        _login: &'a str,
        _marker: &'a str,
    ) -> EngineResult<'a, LoginState> {
        Box::pin(async move {
            finish(self.enter("login_state", &member.instance_id)?)?;
            Ok(match self.0.lock().cluster(&member.instance_id).login {
                Login::Missing => LoginState::Missing,
                Login::Managed(_) => LoginState::Managed,
                Login::Foreign => LoginState::Foreign,
            })
        })
    }

    fn install_login<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        _login: &'a str,
        _marker: &'a str,
        password: &'a SecretString,
    ) -> EngineResult<'a, u32> {
        Box::pin(async move {
            let after = self.enter("install_login", &member.instance_id)?;
            self.gate("install_login").await;
            self.guard(&member.instance_id, expect)?;
            let oid = {
                let mut state = self.0.lock();
                let cluster = state.cluster(&member.instance_id);
                if cluster.login == Login::Foreign {
                    return Err(EngineError::rejected("login_in_use", "foreign role"));
                }
                cluster.login = Login::Managed(password.expose_secret().to_string());
                cluster.extra_grant = false;
                cluster.role_oid
            };
            finish(after)?;
            Ok(oid)
        })
    }

    fn verify_login<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        _login: &'a str,
        _marker: &'a str,
        role_oid: u32,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            finish(self.enter("verify_login", &member.instance_id)?)?;
            self.guard(&member.instance_id, expect)?;
            let mut state = self.0.lock();
            let cluster = state.cluster(&member.instance_id);
            match &cluster.login {
                Login::Missing => Err(EngineError::rejected(
                    "proxy_login_failed",
                    "The proxy login does not exist in the database.",
                )),
                Login::Foreign => Err(EngineError::rejected(
                    "proxy_login_privileges",
                    "foreign role",
                )),
                Login::Managed(_) if cluster.extra_grant || cluster.role_oid != role_oid => {
                    Err(EngineError::rejected(
                        "proxy_login_privileges",
                        "The proxy login does not hold exactly the restricted identity.",
                    ))
                }
                Login::Managed(_) => Ok(()),
            }
        })
    }

    fn probe_login<'a>(
        &'a self,
        member: &'a MemberTarget,
        _login: &'a str,
        password: &'a SecretString,
    ) -> EngineResult<'a, bool> {
        Box::pin(async move {
            finish(self.enter("probe_login", &member.instance_id)?)?;
            // Like PostgreSQL, the same SCRAM password in another spelling authenticates.
            Ok(
                matches!(&self.0.lock().cluster(&member.instance_id).login, Login::Managed(stored) if crate::databases::postgres::replicas::credential_equivalent(stored, password.expose_secret())),
            )
        })
    }

    fn set_password<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        _login: &'a str,
        _marker: &'a str,
        role_oid: u32,
        password: &'a SecretString,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter("set_password", &member.instance_id)?;
            self.gate("set_password").await;
            self.guard(&member.instance_id, expect)?;
            {
                let mut state = self.0.lock();
                let cluster = state.cluster(&member.instance_id);
                if matches!(cluster.login, Login::Managed(_)) && cluster.role_oid != role_oid {
                    return Err(EngineError::mismatch());
                }
                match cluster.login {
                    Login::Managed(_) => {
                        cluster.login = Login::Managed(password.expose_secret().to_string());
                    }
                    Login::Missing => {
                        return Err(EngineError::rejected("proxy_login_missing", "missing"));
                    }
                    Login::Foreign => {
                        return Err(EngineError::rejected("login_in_use", "foreign role"));
                    }
                }
            }
            finish(after)
        })
    }

    fn remove_login<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        _login: &'a str,
        _marker: &'a str,
        role_oid: Option<u32>,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter("remove_login", &member.instance_id)?;
            self.gate("remove_login").await;
            self.guard(&member.instance_id, expect)?;
            {
                let mut state = self.0.lock();
                let cluster = state.cluster(&member.instance_id);
                if matches!(cluster.login, Login::Managed(_))
                    && role_oid.is_some_and(|oid| oid != cluster.role_oid)
                {
                    return Err(EngineError::mismatch());
                }
                if cluster.login == Login::Foreign {
                    return Err(EngineError::rejected("login_in_use", "foreign role"));
                }
                cluster.login = Login::Missing;
            }
            finish(after)
        })
    }

    fn restore_original<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let after = self.enter("restore_original", &member.instance_id)?;
            self.gate("restore_original").await;
            self.guard(&member.instance_id, expect)?;
            {
                let mut state = self.0.lock();
                let cluster = state.cluster(&member.instance_id);
                if cluster.restore_works {
                    cluster.original_ok = true;
                }
            }
            finish(after)
        })
    }

    fn probe_original<'a>(&'a self, member: &'a MemberTarget) -> EngineResult<'a, bool> {
        Box::pin(async move {
            finish(self.enter("probe_original", &member.instance_id)?)?;
            Ok(self.0.lock().cluster(&member.instance_id).original_ok)
        })
    }
}
