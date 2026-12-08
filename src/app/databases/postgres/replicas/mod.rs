//! PostgreSQL implementation of the replica engine: the proxy login lives on the primary
//! cluster as a restricted role marked with the proxy's id, and every operation is a psql
//! script run inside the member's own container with the credentials the daemon already
//! holds. Physical replication adds a replication role and slot per member on the serving
//! primary, a daemon-owned relay socket per member (the only way a standby reaches the
//! primary), and the host operations that build and swap data directories. Nothing here opens
//! a network path.

mod host;
mod host_fs;
pub(crate) mod identity;
mod link_sql;
mod physical;
pub(crate) mod relay;
mod scram;
mod scripts;
pub(crate) mod sql;
mod wal_sql;

#[cfg(test)]
mod integration_tests;

use secrecy::SecretString;

use crate::{
    databases::protocol::Protocol,
    runtime::docker::{DockerError, DockerRuntime},
    subsystems::replicas::engine::{
        EngineError, EngineResult, LoginState, MemberTarget, ReplicaEngine,
    },
};
use identity::{ClusterIdentity, IdentityError};
pub(crate) use scram::credential_equivalent;
pub(crate) use scripts::Deadlines;
use scripts::{
    MAINTENANCE_PREFIX, Session, admin_script, install_script, login_script, remove_script,
    settle_script,
};

pub(crate) struct DockerPrimaryEngine {
    docker: DockerRuntime,
    deadlines: Deadlines,
    /// Paths, data roots and relays; engines without them cannot touch data directories.
    host: Option<std::sync::Arc<host::HostContext>>,
}

pub(crate) use host::{DataRoot, DataRoots};

impl DockerPrimaryEngine {
    pub(crate) fn new(docker: DockerRuntime) -> Self {
        Self::with_deadlines(docker, Deadlines::default())
    }

    pub(crate) fn with_deadlines(docker: DockerRuntime, deadlines: Deadlines) -> Self {
        Self {
            docker,
            deadlines,
            host: None,
        }
    }

    /// The engine of a daemon: it can also build and swap data directories and run relays.
    pub(crate) fn with_host(
        docker: DockerRuntime,
        paths: crate::config::PathConfig,
        roots: std::sync::Arc<dyn DataRoots>,
    ) -> Self {
        Self {
            host: Some(std::sync::Arc::new(host::HostContext::new(paths, roots))),
            ..Self::new(docker)
        }
    }

    /// Runs one execution. If it ends ambiguously (the exec deadline, a lost output, a failed
    /// exec) the engine does not answer until a fresh session has found and ended any backend
    /// the execution left behind, and says so if it cannot: a late effect of an execution that
    /// was declared failed must never be able to land afterwards.
    async fn run(
        &self,
        member: &MemberTarget,
        build: impl FnOnce(&Session) -> String,
        environment: &[(&str, &SecretString)],
    ) -> Result<String, EngineError> {
        let session = Session::new(self.deadlines);
        let script = build(&session);
        let started = session.started;
        let outcome = self
            .docker
            .exec_tenant_shell(
                Protocol::Postgres,
                &member.instance_id,
                &script,
                environment,
                self.deadlines.exec,
            )
            .await;
        match outcome {
            Ok(output) => {
                check_session(&output.stdout)?;
                Ok(output.stdout)
            }
            Err(error) if error.is_not_found() => Err(unavailable(error)),
            Err(error) => {
                let failure = unavailable(error);
                sweep_after_ambiguity(started, late_window(&self.deadlines), || {
                    self.settle(member, &session.tag)
                })
                .await?;
                Err(failure)
            }
        }
    }

    /// Ends every backend whose `application_name` is `pattern` (or starts with it, when it ends
    /// in `%`) and confirms none remains.
    async fn settle(&self, member: &MemberTarget, pattern: &str) -> Result<(), EngineError> {
        let unsettled = |why: &str| {
            EngineError::Unsettled(format!(
                "a privileged execution may still be running in the database ({why}); the operation stays blocked until it has ended"
            ))
        };
        let output = self
            .docker
            .exec_tenant_shell(
                Protocol::Postgres,
                &member.instance_id,
                &settle_script(pattern),
                &[("DBE_POSTGRES_ADMIN_PASSWORD", &member.admin_password)],
                // The sweep itself may take a few seconds to see its targets gone.
                self.deadlines.exec.max(std::time::Duration::from_secs(15)),
            )
            .await
            .map_err(|_| unsettled("the check could not run"))?;
        if sql::verdict(&output.stdout, "settle") != Some("clear") {
            return Err(unsettled("a backend is still there"));
        }
        let tag_prefix = format!("# {}", pattern.trim_end_matches('%'));
        let wait_for_shell = async {
            while self
                .docker
                .has_tagged_shell(Protocol::Postgres, &member.instance_id, &tag_prefix)
                .await
                .map_err(|_| unsettled("the maintenance shell could not be inspected"))?
            {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Ok(())
        };
        tokio::time::timeout(self.deadlines.exec, wait_for_shell)
            .await
            .map_err(|_| unsettled("the maintenance shell has not exited"))?
    }
}

/// A shell that survived a lost channel may still start its next stage; the stage-start expiry
/// (an absolute time handed to the shell) stops that, and the last stage it could start ends
/// within the statement and transaction limits. So the execution is swept now, and again once
/// that window has passed: the second sweep proves nothing of it is left to land late.
async fn sweep_after_ambiguity<F, Fut>(
    started: tokio::time::Instant,
    window: std::time::Duration,
    mut sweep: F,
) -> Result<(), EngineError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), EngineError>>,
{
    sweep().await?;
    tokio::time::sleep_until(started + window).await;
    sweep().await
}

/// How long after an execution began nothing of it can still be running: no stage starts after
/// `stage_start`, and one that did ends within the transaction limit, plus a second for the
/// shell to notice.
pub(super) fn late_window(deadlines: &Deadlines) -> std::time::Duration {
    deadlines.stage_start
        + deadlines.transaction.max(deadlines.statement)
        + std::time::Duration::from_secs(1)
}

/// Verdicts every maintenance script can end with before doing its work: a server that cannot
/// take the startup settings (before PostgreSQL 17), a stage that was not started because its
/// deadline passed, or a database that is not the recorded one.
fn check_session(stdout: &str) -> Result<(), EngineError> {
    if sql::verdict(stdout, "session") == Some("unsupported_version") {
        return Err(EngineError::rejected(
            "unsupported_postgres_version",
            "This PostgreSQL version cannot join a proxy: replica proxies need PostgreSQL 17 or newer, which can disable event triggers when a maintenance session starts.",
        ));
    }
    if sql::verdict(stdout, "session") == Some("deadline") {
        return Err(EngineError::unavailable(
            "the maintenance script ran out of time before its next stage",
        ));
    }
    if sql::verdict(stdout, "target") == Some("mismatch") {
        return Err(EngineError::mismatch());
    }
    Ok(())
}

/// A runtime failure never carries database output into an API body or log line beyond
/// the error's own kind.
fn unavailable(error: DockerError) -> EngineError {
    if error.is_not_found() {
        EngineError::unavailable("the database's container is not available")
    } else {
        tracing::warn!(%error, "a replica proxy database command failed");
        EngineError::unavailable("the database could not be reached")
    }
}

fn read_login_verdict(stdout: &str) -> Result<bool, EngineError> {
    match sql::verdict(stdout, "login") {
        Some("auth_rejected") => return Ok(false),
        Some(_) => return Err(EngineError::unavailable("the login could not be tested")),
        None => {}
    }
    Ok(true)
}

/// Checks the verdict lines of a proxy-login probe: it must be the proxy session over the
/// tenant role, new objects must belong to the tenant role, and resetting the role must stay
/// on the tenant role without revealing any privilege beyond an ordinary login.
pub(super) fn check_probe(stdout: &str, login: &str, owner: &str) -> Result<(), EngineError> {
    let wrong = || {
        EngineError::rejected(
            "proxy_login_identity",
            "The proxy login does not have the expected restricted identity.",
        )
    };
    if sql::verdict(stdout, "identity") != Some(&format!("{login}:{owner}")) {
        return Err(wrong());
    }
    if sql::verdict(stdout, "owner") != Some(owner) {
        return Err(wrong());
    }
    // RESET ROLE returns to the session default, which is the tenant role, and nothing
    // about the session user carries a privilege beyond an ordinary login.
    if sql::verdict(stdout, "reset") != Some(&format!("{login}:{owner}:false")) {
        return Err(wrong());
    }
    Ok(())
}

impl ReplicaEngine for DockerPrimaryEngine {
    fn is_running<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, bool> {
        Box::pin(async move {
            use crate::runtime::docker::DockerContainerStatus;
            match self
                .docker
                .inspect_instance(Protocol::Postgres, instance_id)
                .await
            {
                Ok(inspection) => Ok(inspection.status == DockerContainerStatus::Running),
                Err(error) if error.is_not_found() => Ok(false),
                Err(error) => Err(unavailable(error)),
            }
        })
    }

    fn settle_orphans<'a>(&'a self, member: &'a MemberTarget) -> EngineResult<'a, ()> {
        Box::pin(async move { self.settle(member, &format!("{MAINTENANCE_PREFIX}%")).await })
    }

    fn inspect<'a>(&'a self, member: &'a MemberTarget) -> EngineResult<'a, ClusterIdentity> {
        Box::pin(async move {
            let stdout = self
                .run(
                    member,
                    |session| {
                        admin_script(
                            session,
                            &[("DBE_DATABASE", &member.database)],
                            &sql::inspect_input(),
                        )
                    },
                    &[("DBE_POSTGRES_ADMIN_PASSWORD", &member.admin_password)],
                )
                .await?;
            let json = sql::verdict(&stdout, "inspect")
                .ok_or_else(|| EngineError::unavailable("the cluster could not be inspected"))?;
            ClusterIdentity::from_inspection(json, &member.database, &member.owner).map_err(
                |error| match error {
                    IdentityError::Unreadable => {
                        EngineError::unavailable("the cluster could not be inspected")
                    }
                    other => EngineError::rejected("incompatible_cluster", other.to_string()),
                },
            )
        })
    }

    fn login_state<'a>(
        &'a self,
        member: &'a MemberTarget,
        login: &'a str,
        marker: &'a str,
    ) -> EngineResult<'a, LoginState> {
        Box::pin(async move {
            let stdout = self
                .run(
                    member,
                    |session| {
                        admin_script(
                            session,
                            &names(member, login, marker),
                            &sql::login_state_input(),
                        )
                    },
                    &[("DBE_POSTGRES_ADMIN_PASSWORD", &member.admin_password)],
                )
                .await?;
            match sql::verdict(&stdout, "state") {
                Some("missing") => Ok(LoginState::Missing),
                Some("managed") => Ok(LoginState::Managed),
                Some("foreign") => Ok(LoginState::Foreign),
                _ => Err(EngineError::unavailable("the login could not be inspected")),
            }
        })
    }

    fn install_login<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        login: &'a str,
        marker: &'a str,
        password: &'a SecretString,
    ) -> EngineResult<'a, u32> {
        Box::pin(async move {
            let stdout = self
                .run(
                    member,
                    |session| {
                        install_script(session, &guarded_names(member, expect, login, marker, ""))
                    },
                    &[
                        ("DBE_POSTGRES_ADMIN_PASSWORD", &member.admin_password),
                        ("DBE_PROXY_VERIFIER", &verifier_of(password)?),
                    ],
                )
                .await?;
            if sql::verdict(&stdout, "install") == Some("foreign") {
                return Err(EngineError::rejected(
                    "login_in_use",
                    "A role with the proxy's login already exists in the database.",
                ));
            }
            read_verification(&stdout)
        })
    }

    fn verify_login<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        login: &'a str,
        marker: &'a str,
        role_oid: u32,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let stdout = self
                .run(
                    member,
                    |session| {
                        admin_script(
                            session,
                            &guarded_names(member, expect, login, marker, &role_oid.to_string()),
                            &sql::verify_input(),
                        )
                    },
                    &[("DBE_POSTGRES_ADMIN_PASSWORD", &member.admin_password)],
                )
                .await?;
            read_verification(&stdout).map(|_| ())
        })
    }

    fn probe_login<'a>(
        &'a self,
        member: &'a MemberTarget,
        login: &'a str,
        password: &'a SecretString,
    ) -> EngineResult<'a, bool> {
        Box::pin(async move {
            let stdout = self
                .run(
                    member,
                    |session| {
                        login_script(
                            session,
                            &names(member, login, ""),
                            "DBE_LOGIN",
                            "DBE_PROXY_PASSWORD",
                            &sql::probe_login_input(),
                        )
                    },
                    &[("DBE_PROXY_PASSWORD", password)],
                )
                .await?;
            if !read_login_verdict(&stdout)? {
                return Ok(false);
            }
            check_probe(&stdout, login, &member.owner).map(|()| true)
        })
    }

    fn set_password<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        login: &'a str,
        marker: &'a str,
        role_oid: u32,
        password: &'a SecretString,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let stdout = self
                .run(
                    member,
                    |session| {
                        admin_script(
                            session,
                            &guarded_names(member, expect, login, marker, &role_oid.to_string()),
                            &sql::set_password_input(),
                        )
                    },
                    &[
                        ("DBE_POSTGRES_ADMIN_PASSWORD", &member.admin_password),
                        ("DBE_PROXY_VERIFIER", &verifier_of(password)?),
                    ],
                )
                .await?;
            match sql::verdict(&stdout, "rotate") {
                Some("ok") => Ok(()),
                Some("foreign") => Err(EngineError::rejected(
                    "login_in_use",
                    "The proxy's login is not a role the daemon created.",
                )),
                Some("missing") => Err(EngineError::rejected(
                    "proxy_login_missing",
                    "The proxy's login does not exist in the database.",
                )),
                _ => Err(EngineError::unavailable(
                    "the password could not be changed",
                )),
            }
        })
    }

    fn remove_login<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        login: &'a str,
        marker: &'a str,
        role_oid: Option<u32>,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let oid = role_oid.map(|oid| oid.to_string()).unwrap_or_default();
            let stdout = self
                .run(
                    member,
                    |session| {
                        remove_script(session, &guarded_names(member, expect, login, marker, &oid))
                    },
                    &[("DBE_POSTGRES_ADMIN_PASSWORD", &member.admin_password)],
                )
                .await?;
            match sql::verdict(&stdout, "remove") {
                Some("ok") => Ok(()),
                Some("foreign") => Err(EngineError::rejected(
                    "login_in_use",
                    "The proxy's login is not a role the daemon created; it was left in place.",
                )),
                Some("preflight") => Err(EngineError::rejected(
                    "local_cleanup_unavailable",
                    "The database cannot be cleaned up from the maintenance login (it may refuse connections or writes); the proxy login was left in place.",
                )),
                _ => Err(EngineError::unavailable(
                    "the proxy login could not be removed",
                )),
            }
        })
    }

    fn restore_original<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let stdout = self
                .run(
                    member,
                    |session| {
                        admin_script(
                            session,
                            &guarded_names(member, expect, "", "", ""),
                            &sql::restore_original_input(),
                        )
                    },
                    &[
                        ("DBE_POSTGRES_ADMIN_PASSWORD", &member.admin_password),
                        (
                            "DBE_TENANT_VERIFIER",
                            &verifier_of(&member.tenant_password)?,
                        ),
                    ],
                )
                .await?;
            match sql::verdict(&stdout, "restore") {
                Some("ok") => Ok(()),
                _ => Err(EngineError::unavailable(
                    "the original login could not be restored",
                )),
            }
        })
    }

    fn probe_original<'a>(&'a self, member: &'a MemberTarget) -> EngineResult<'a, bool> {
        Box::pin(async move {
            let stdout = self
                .run(
                    member,
                    |session| {
                        login_script(
                            session,
                            &names(member, "", ""),
                            "DBE_OWNER",
                            "DBE_TENANT_PASSWORD",
                            &sql::probe_original_input(),
                        )
                    },
                    &[("DBE_TENANT_PASSWORD", &member.tenant_password)],
                )
                .await?;
            if !read_login_verdict(&stdout)? {
                return Ok(false);
            }
            let expected = format!("{0}:{0}", member.owner);
            if sql::verdict(&stdout, "original") == Some(expected.as_str()) {
                Ok(true)
            } else {
                Err(EngineError::unavailable(
                    "the original login could not be tested",
                ))
            }
        })
    }
}

/// Reads the verdict of the role verification: the role's OID when it holds exactly what the
/// proxy needs, a rejection naming what differs when it does not.
fn read_verification(stdout: &str) -> Result<u32, EngineError> {
    match sql::verdict(stdout, "verify") {
        Some(verdict) => match verdict.split_once(':') {
            Some(("ok", oid)) => oid
                .parse()
                .map_err(|_| EngineError::unavailable("the proxy login could not be verified")),
            Some(("failed", "missing")) => Err(EngineError::rejected(
                "proxy_login_failed",
                "The proxy login does not exist in the database.",
            )),
            Some(("failed", problems)) => Err(EngineError::rejected(
                "proxy_login_privileges",
                format!(
                    "The proxy login does not hold exactly the restricted identity ({problems})."
                ),
            )),
            _ => Err(EngineError::unavailable(
                "the proxy login could not be verified",
            )),
        },
        None => Err(EngineError::unavailable(
            "the proxy login could not be verified",
        )),
    }
}

/// The SCRAM verifier sent to PostgreSQL in place of a cleartext password.
fn verifier_of(password: &SecretString) -> Result<SecretString, EngineError> {
    use secrecy::ExposeSecret;
    scram::verifier(password.expose_secret())
        .map(SecretString::from)
        .map_err(EngineError::unavailable)
}

/// The names every script exports, plus the identity a changing script holds the database to
/// and the role OID a verification expects (empty for any). None of them is secret.
fn guarded_names(
    member: &MemberTarget,
    expect: &ClusterIdentity,
    login: &str,
    marker: &str,
    role_oid: &str,
) -> Vec<(&'static str, String)> {
    let mut all: Vec<(&'static str, String)> = names(member, login, marker)
        .into_iter()
        .map(|(key, value)| (key, value.to_string()))
        .collect();
    all.push(("DBE_EXPECT_SYSID", expect.system_identifier.clone()));
    all.push(("DBE_EXPECT_DB_OID", expect.database_oid.to_string()));
    all.push(("DBE_EXPECT_OWNER_OID", expect.owner_oid.to_string()));
    all.push(("DBE_ROLE_OID", role_oid.to_string()));
    all
}

/// The names every script exports, none of them secret.
fn names<'a>(
    member: &'a MemberTarget,
    login: &'a str,
    marker: &'a str,
) -> [(&'static str, &'a str); 4] {
    [
        ("DBE_DATABASE", &member.database),
        ("DBE_OWNER", &member.owner),
        ("DBE_LOGIN", login),
        ("DBE_MARKER", marker),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOGIN: &str = "px_0123456789abcdef0123";

    #[tokio::test(start_paused = true)]
    async fn an_ambiguous_execution_is_swept_again_only_after_its_window_has_passed() {
        let deadlines = Deadlines::default();
        let window = late_window(&deadlines);
        let started = tokio::time::Instant::now();
        let sweeps = std::cell::RefCell::new(Vec::new());
        let result = sweep_after_ambiguity(started, window, || {
            sweeps.borrow_mut().push(tokio::time::Instant::now());
            async { Ok(()) }
        })
        .await;
        assert!(result.is_ok());
        let sweeps = sweeps.into_inner();
        assert_eq!(sweeps.len(), 2, "a second sweep must follow the first");
        assert_eq!(sweeps[0], started);
        assert!(sweeps[1] >= started + window);
        // A first sweep that cannot settle ends it at once: nothing is declared failed.
        let calls = std::cell::Cell::new(0);
        let failed = sweep_after_ambiguity(started, window, || {
            calls.set(calls.get() + 1);
            async { Err(EngineError::unavailable("still running")) }
        })
        .await;
        assert!(failed.is_err());
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn the_second_sweep_waits_past_the_last_moment_a_stage_could_start_and_finish() {
        let deadlines = Deadlines::default();
        let window = late_window(&deadlines);
        assert!(window > deadlines.stage_start + deadlines.statement);
        assert!(window > deadlines.stage_start + deadlines.transaction);
        // It still ends before the exec deadline plus the settle sweep would, so the wait is
        // bounded by what the execution itself was allowed.
        assert!(window <= deadlines.exec);
    }

    #[test]
    fn session_verdicts_name_an_old_server_and_a_replaced_database() {
        assert!(matches!(
            check_session("DBEV_RESULT:session:unsupported_version\n"),
            Err(EngineError::Rejected {
                code: "unsupported_postgres_version",
                ..
            })
        ));
        assert!(matches!(
            check_session("DBEV_RESULT:session:deadline\n"),
            Err(EngineError::Unavailable(_))
        ));
        assert!(matches!(
            check_session("DBEV_RESULT:target:mismatch\n"),
            Err(EngineError::Mismatch(_))
        ));
        assert!(check_session("DBEV_RESULT:state:managed\n").is_ok());
    }

    #[test]
    fn a_verification_verdict_is_an_oid_or_a_named_problem() {
        assert_eq!(
            read_verification("DBEV_RESULT:verify:ok:24576\n"),
            Ok(24_576)
        );
        assert!(matches!(
            read_verification("DBEV_RESULT:verify:failed:memberships,objects\n"),
            Err(EngineError::Rejected {
                code: "proxy_login_privileges",
                ..
            })
        ));
        assert!(matches!(
            read_verification("DBEV_RESULT:verify:failed:missing\n"),
            Err(EngineError::Rejected {
                code: "proxy_login_failed",
                ..
            })
        ));
        assert!(read_verification("").is_err());
        assert!(read_verification("DBEV_RESULT:verify:ok:not-a-number\n").is_err());
    }

    #[test]
    fn a_good_probe_is_the_proxy_session_over_the_tenant_role() {
        let good = format!(
            "DBEV_RESULT:identity:{LOGIN}:app_user\nDBEV_RESULT:owner:app_user\nDBEV_RESULT:reset:{LOGIN}:app_user:false\n"
        );
        assert!(check_probe(&good, LOGIN, "app_user").is_ok());
        for bad in [
            good.replace("identity:px", "identity:other_px"),
            good.replace(":owner:app_user", ":owner:dbe_admin"),
            good.replace(":false", ":true"),
            "DBEV_RESULT:identity:x\n".to_string(),
            String::new(),
        ] {
            assert!(
                matches!(
                    check_probe(&bad, LOGIN, "app_user"),
                    Err(EngineError::Rejected {
                        code: "proxy_login_identity",
                        ..
                    })
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn login_verdicts_separate_rejection_from_failure() {
        assert_eq!(
            read_login_verdict("DBEV_RESULT:login:auth_rejected\n"),
            Ok(false)
        );
        assert!(read_login_verdict("DBEV_RESULT:login:error\n").is_err());
        assert_eq!(read_login_verdict("DBEV_RESULT:identity:a:b\n"), Ok(true));
    }

    #[test]
    fn member_target_debug_never_prints_passwords() {
        let member = MemberTarget {
            instance_id: "i".into(),
            database: "d".into(),
            owner: "o".into(),
            admin_password: SecretString::from("hunter2-admin".to_string()),
            tenant_password: SecretString::from("hunter2-tenant".to_string()),
        };
        let printed = format!("{member:?}");
        assert!(!printed.contains("hunter2"));
    }
}
