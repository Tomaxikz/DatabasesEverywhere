//! The shell scripts the engine runs inside a member's container. Every execution carries a
//! unique `application_name` (so a backend it leaves behind can be found and ended) and server-side
//! deadlines shorter than the Docker exec deadline, and no stage is started once the script's
//! stage-start deadline has passed, so a script that outlives its supervisor cannot go on to
//! start new work.

use std::time::Duration;

use super::sql;
use crate::utils::shell::sh_quote;

/// The prefix of every maintenance execution's `application_name`. A sweep with this prefix finds
/// the backends of executions whose supervisor is gone (a daemon restart mid-exec).
pub(super) const MAINTENANCE_PREFIX: &str = "dbev-replica-maint:";
/// The settle sessions' own name; it never matches the maintenance prefix.
const SETTLE_NAME: &str = "dbev-replica-settle";

/// The time limits of one execution. The server-side limits and the stage-start deadline are
/// chosen so that the last stage a script may start ends before the exec deadline.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Deadlines {
    /// How long the Docker exec may run before the supervisor stops waiting.
    pub(crate) exec: Duration,
    /// No stage starts later than this after the script began.
    pub(crate) stage_start: Duration,
    pub(crate) statement: Duration,
    pub(crate) lock: Duration,
    pub(crate) transaction: Duration,
    pub(crate) idle_in_transaction: Duration,
}

impl Default for Deadlines {
    fn default() -> Self {
        Self {
            exec: Duration::from_secs(30),
            stage_start: Duration::from_secs(8),
            statement: Duration::from_secs(8),
            lock: Duration::from_secs(5),
            transaction: Duration::from_secs(10),
            idle_in_transaction: Duration::from_secs(5),
        }
    }
}

/// One execution: its identity and limits.
#[derive(Debug, Clone)]
pub(crate) struct Session {
    pub(crate) tag: String,
    pub(crate) deadlines: Deadlines,
    /// When the execution was prepared, on the host's monotonic clock.
    pub(crate) started: tokio::time::Instant,
    /// The wall-clock second after which no stage may start, fixed here, before the exec is
    /// even sent, and handed to the shell as an absolute time.
    pub(crate) expiry: u64,
}

impl Session {
    pub(crate) fn new(deadlines: Deadlines) -> Self {
        Self {
            tag: format!("{MAINTENANCE_PREFIX}{}", uuid::Uuid::new_v4().hyphenated()),
            deadlines,
            started: tokio::time::Instant::now(),
            expiry: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0)
                .saturating_add(deadlines.stage_start.as_secs()),
        }
    }

    /// Every privileged session starts with these settings, as startup options. A startup option
    /// outranks the database, role and role-in-database defaults a tenant can set, and it is
    /// applied before the login event, so: `search_path` resolves nothing a tenant created (every
    /// catalog reference is also schema-qualified); `event_triggers=off` stops any event trigger,
    /// login triggers included, from running tenant-influenced code as the maintenance login
    /// (PostgreSQL 17+, superuser-settable at connection start); a read-only default, an
    /// isolation or deferrable default, a preloaded library, or a message or string setting
    /// cannot change what a statement does or make cleanup fail; and every wait is bounded by a
    /// server-side deadline. `session_replication_role` stays at its default.
    pub(crate) fn pgoptions(&self) -> String {
        let d = &self.deadlines;
        let ms = |duration: Duration| format!("{}ms", duration.as_millis());
        format!(
            "-c search_path=pg_catalog -c event_triggers=off -c default_transaction_read_only=off \
             -c default_transaction_isolation=read\\ committed -c default_transaction_deferrable=off \
             -c local_preload_libraries= -c session_preload_libraries= -c row_security=on \
             -c client_min_messages=warning -c standard_conforming_strings=on \
             -c statement_timeout={} -c lock_timeout={} -c transaction_timeout={} \
             -c idle_in_transaction_session_timeout={}",
            ms(d.statement),
            ms(d.lock),
            ms(d.transaction),
            ms(d.idle_in_transaction)
        )
    }
}

/// Non-secret names are exported inside the script rather than passed as exec environment:
/// the runtime redacts every environment value from the output, and these names must come
/// back in the verdict lines. Only passwords travel as environment.
pub(super) fn exports<K: AsRef<str>, V: AsRef<str>>(names: &[(K, V)]) -> String {
    names
        .iter()
        .map(|(key, value)| format!("export {}={}\n", key.as_ref(), sh_quote(value.as_ref())))
        .collect()
}

/// Runs psql and recognises a server that does not know the startup settings (before PostgreSQL
/// 17 there is no `event_triggers` or `transaction_timeout`): that is reported as an unsupported
/// version, from the SERVER's own refusal, never from the client's version.
const PSQL_WRAPPER: &str = "dbev_psql() { err=$(mktemp); if \"$@\" 2>\"$err\"; then rm -f \"$err\"; else st=$?; if grep -q 'unrecognized configuration parameter' \"$err\"; then rm -f \"$err\"; printf 'DBEV_RESULT:session:unsupported_version\\n'; return 0; fi; cat \"$err\" >&2; rm -f \"$err\"; return $st; fi; }\n";

/// Runs a stage unless the stage-start deadline passed, prints its output, and stops the whole
/// script at once when the stage reports a different target or an unsupported server.
const CHECKED: &str = "dbev_guard() { if [ \"$(date +%s)\" -gt \"$dbev_expiry\" ]; then printf 'DBEV_RESULT:session:deadline\\n'; exit 0; fi; }\nchecked() { dbev_guard; out=$(\"$1\"); printf '%s\\n' \"$out\"; case \"$out\" in *DBEV_RESULT:target:mismatch*|*DBEV_RESULT:session:unsupported_version*) exit 0 ;; esac; }\nretry() { n=0; while [ \"$n\" -lt 6 ]; do dbev_guard; out=$(\"$1\"); case \"$out\" in *\"$2\"*) break ;; esac; n=$((n + 1)); sleep 1; done; }\nretry_while() { n=0; while [ \"$n\" -lt 6 ]; do dbev_guard; out=$(\"$1\"); case \"$out\" in *\"$2\"*) ;; *) break ;; esac; n=$((n + 1)); sleep 1; done; }\n";

/// Like `checked`, for the dry run: a stage that cannot even run (a database that refuses
/// connections, a statement that fails) is reported as `remove:preflight`, not as a crash.
const SOFT: &str = "soft() { dbev_guard; if out=$(\"$1\" 2>/dev/null); then printf '%s\\n' \"$out\"; case \"$out\" in *DBEV_RESULT:target:mismatch*|*DBEV_RESULT:session:unsupported_version*) exit 0 ;; esac; else printf 'DBEV_RESULT:remove:preflight\\n'; exit 0; fi; }\n";

/// A shell function that runs `input` as the maintenance login against a database.
pub(super) fn stage(name: &str, database_variable: &str, input: &str) -> String {
    format!(
        "{name}() {{ dbev_psql psql -X -At -q -h /var/run/postgresql -U dbe_admin -d \"${database_variable}\" -v ON_ERROR_STOP=1 <<'DBEV_SQL'\n{input}DBEV_SQL\n}}\n"
    )
}

/// The common start of a maintenance script: the exported names, the execution's identity and
/// trusted session settings, and the stage-start deadline.
pub(super) fn prelude<K: AsRef<str>, V: AsRef<str>>(session: &Session, names: &[(K, V)]) -> String {
    format!(
        "set -eu\n{}export DBE_MAINTENANCE_DATABASE=postgres\nexport PGPASSWORD=\"$DBE_POSTGRES_ADMIN_PASSWORD\"\nexport PGCONNECT_TIMEOUT=5\nexport PGAPPNAME={}\nexport PGOPTIONS={}\ndbev_expiry={}\n{PSQL_WRAPPER}{CHECKED}",
        exports(names),
        sh_quote(&session.tag),
        sh_quote(&session.pgoptions()),
        session.expiry
    )
}

/// A single stage run as the cluster's maintenance login in the daemon-controlled `postgres`
/// database. Cluster-wide work never connects to the tenant's database.
pub(super) fn admin_script<K: AsRef<str>, V: AsRef<str>>(
    session: &Session,
    names: &[(K, V)],
    input: &str,
) -> String {
    format!(
        "{}{}checked run\n",
        prelude(session, names),
        stage("run", "DBE_MAINTENANCE_DATABASE", input),
    )
}

/// Installation: the role is created or adopted and made exactly the restricted login in the
/// maintenance database; an adopted role's leftovers in the application database are cleaned
/// up, bound to the role's OID; then the result is verified in a separate session.
pub(super) fn install_script<K: AsRef<str>, V: AsRef<str>>(
    session: &Session,
    names: &[(K, V)],
) -> String {
    format!(
        "{}{}{}{}checked maintenance\ncase \"$out\" in *DBEV_RESULT:install:continue*) ;; *) exit 0 ;; esac\nexport DBE_ROLE_OID=$(printf '%s\\n' \"$out\" | sed -n 's/^DBEV_RESULT:role:\\(.*\\)$/\\1/p' | tail -1)\ncase \"$out\" in *DBEV_RESULT:mode:adopted*) checked application ;; esac\nchecked verify\n",
        prelude(session, names),
        stage(
            "maintenance",
            "DBE_MAINTENANCE_DATABASE",
            &sql::install_input()
        ),
        stage("application", "DBE_DATABASE", &sql::install_cleanup_input()),
        stage("verify", "DBE_MAINTENANCE_DATABASE", &sql::verify_input()),
    )
}

/// Removal. The role is found first (by its recorded OID when known) and every later stage is
/// bound to that OID, re-verifying the marker in its own serialized transaction; the full
/// tenant-local cleanup is proven possible with a rolled-back dry run; only then is the login
/// closed, its objects handed to the tenant role and the role dropped. Any stage that does not
/// say `remove:continue` ends the script with what it said.
pub(super) fn remove_script<K: AsRef<str>, V: AsRef<str>>(
    session: &Session,
    names: &[(K, V)],
) -> String {
    format!(
        "{}{}{}{}{}{}{SOFT}proceed() {{ case \"$out\" in *DBEV_RESULT:remove:continue*) ;; *) exit 0 ;; esac; }}\nchecked classify\nproceed\nexport DBE_ROLE_OID=$(printf '%s\\n' \"$out\" | sed -n 's/^DBEV_RESULT:role:\\(.*\\)$/\\1/p' | tail -1)\nsoft preflight\nproceed\nchecked prepare\nproceed\nchecked cleanup\nproceed\nchecked drop_role\n",
        prelude(session, names),
        stage(
            "classify",
            "DBE_MAINTENANCE_DATABASE",
            &sql::remove_classify_input()
        ),
        stage("preflight", "DBE_DATABASE", &sql::remove_preflight_input()),
        stage(
            "prepare",
            "DBE_MAINTENANCE_DATABASE",
            &sql::remove_prepare_input()
        ),
        stage("cleanup", "DBE_DATABASE", &sql::remove_reassign_input()),
        stage(
            "drop_role",
            "DBE_MAINTENANCE_DATABASE",
            &sql::remove_drop_input()
        ),
    )
}

/// The target's contents in each of its three databases.
pub(super) fn inspect_script<K: AsRef<str>, V: AsRef<str>>(
    session: &Session,
    names: &[(K, V)],
    input: &str,
) -> String {
    format!(
        "{}{}{}{}checked inspect_app\nchecked inspect_maintenance\nchecked inspect_template\n",
        prelude(session, names),
        stage("inspect_app", "DBE_DATABASE", input),
        stage("inspect_maintenance", "DBE_MAINTENANCE_DATABASE", input),
        stage("inspect_template", "DBE_TEMPLATE", input),
    )
}

/// The serving primary's capacity, then the unlogged relations of every database that takes
/// connections: the list is read first and each entry is looked at under the stage clock. The
/// number of databases listed and the number inspected are both reported, so a database that
/// could not be looked at is visible.
pub(super) fn capacity_script<K: AsRef<str>, V: AsRef<str>>(
    session: &Session,
    names: &[(K, V)],
    capacity: &str,
    databases: &str,
    unlogged: &str,
) -> String {
    format!(
        "{}{}{}{}checked capacity\nchecked databases\nlist=$(mktemp)\ntrap 'rm -f \"$list\"' EXIT HUP INT TERM\nprintf '%s\\n' \"$out\" | sed -n 's/^DBEV_RESULT:db://p' > \"$list\"\nchecked_databases=0\nwhile IFS= read -r DBE_UNLOGGED_DB; do\n  export DBE_UNLOGGED_DB\n  checked unlogged\n  checked_databases=$((checked_databases + 1))\ndone < \"$list\"\nprintf 'DBEV_RESULT:databases_inspected:%s\\n' \"$checked_databases\"\n",
        prelude(session, names),
        stage("capacity", "DBE_MAINTENANCE_DATABASE", capacity),
        stage("databases", "DBE_MAINTENANCE_DATABASE", databases),
        stage("unlogged", "DBE_UNLOGGED_DB", unlogged),
    )
}

/// Removal of a member's link: its slot is dropped (ownership read and the drop in one
/// session, retried while the walsender goes away) and then its role.
pub(super) fn remove_link_script<K: AsRef<str>, V: AsRef<str>>(
    session: &Session,
    names: &[(K, V)],
    drop_slot: &str,
    drop_role: &str,
    restore_cap: Option<&str>,
) -> String {
    let restore_stage = restore_cap.map_or_else(String::new, |input| {
        stage("restore_cap", "DBE_MAINTENANCE_DATABASE", input)
    });
    let restore_call = if restore_cap.is_some() {
        "checked restore_cap\n"
    } else {
        ""
    };
    format!(
        "{}{}{}{restore_stage}retry_while drop_slot DBEV_RESULT:slot:busy\nprintf '%s\\n' \"$out\"\ncase \"$out\" in *DBEV_RESULT:slot:gone*) ;; *DBEV_RESULT:slot:unowned*)\n{restore_call}exit 0 ;;\n*) exit 0 ;; esac\nchecked drop_role\ncase \"$out\" in *DBEV_RESULT:link_remove:ok*) ;; *) exit 0 ;; esac\n{restore_call}",
        prelude(session, names),
        stage("drop_slot", "DBE_MAINTENANCE_DATABASE", drop_slot),
        stage("drop_role", "DBE_MAINTENANCE_DATABASE", drop_role),
    )
}

/// Ends the group's sessions, repeatedly, until none is left.
pub(super) fn drain_script<K: AsRef<str>, V: AsRef<str>>(
    session: &Session,
    names: &[(K, V)],
    guard: &str,
    kill: &str,
) -> String {
    format!(
        "{}{}{}checked guard\nretry kill DBEV_RESULT:clients:0\nprintf '%s\\n' \"$out\"\n",
        prelude(session, names),
        stage("guard", "DBE_MAINTENANCE_DATABASE", guard),
        stage("kill", "DBE_MAINTENANCE_DATABASE", kill),
    )
}

/// The identity conversion: sessions are drained, then the rename, the cleanup and the
/// credential hand-back, each under the stage clock.
pub(super) fn convert_script<K: AsRef<str>, V: AsRef<str>>(
    session: &Session,
    names: &[(K, V)],
    [drain, rename, cleanup, finish]: [&str; 4],
) -> String {
    format!(
        "{}{}{}{}{}retry drain DBEV_RESULT:sessions:0\ncase \"$out\" in *DBEV_RESULT:sessions:0*) ;; *) printf 'DBEV_RESULT:convert:sessions\\n'; exit 0 ;; esac\nchecked rename\ncase \"$out\" in *DBEV_RESULT:convert:renamed*) ;; *) exit 0 ;; esac\nchecked cleanup\nchecked finish\n",
        prelude(session, names),
        stage("drain", "DBE_MAINTENANCE_DATABASE", drain),
        stage("rename", "DBE_MAINTENANCE_DATABASE", rename),
        stage("cleanup", "DBE_ORIG_DB", cleanup),
        stage("finish", "DBE_MAINTENANCE_DATABASE", finish),
    )
}

/// A psql run as `user_variable`'s login. Authentication failure is reported as a verdict
/// so it is told apart from a database that cannot be reached; no output other than the
/// verdict lines is ever echoed. Bounded by the same kind of server-side deadlines, and tagged.
pub(super) fn login_script<K: AsRef<str>, V: AsRef<str>>(
    session: &Session,
    names: &[(K, V)],
    user_variable: &str,
    password_variable: &str,
    input: &str,
) -> String {
    let d = &session.deadlines;
    let options = format!(
        "-c statement_timeout={}ms -c lock_timeout={}ms",
        d.statement.as_millis(),
        d.lock.as_millis()
    );
    format!(
        "set -eu\n{}export PGCONNECT_TIMEOUT=5\nexport PGAPPNAME={}\nexport PGOPTIONS={}\nrun() {{ PGPASSWORD=\"${password_variable}\" psql -X -At -q -h /var/run/postgresql -U \"${user_variable}\" -d \"$DBE_DATABASE\" -v ON_ERROR_STOP=1 <<'DBEV_SQL'\n{input}DBEV_SQL\n}}\nif out=$(run 2>&1); then printf '%s\\n' \"$out\" | grep '^DBEV_RESULT:' || true; else case \"$out\" in *'password authentication failed'*) printf 'DBEV_RESULT:login:auth_rejected\\n' ;; *) printf 'DBEV_RESULT:login:error\\n' ;; esac; fi\n",
        exports(names),
        sh_quote(&session.tag),
        sh_quote(&options),
    )
}

/// Ends every backend whose `application_name` matches (`exact` for one execution, a prefix for
/// a sweep of all maintenance executions) and waits until none is left, in a fresh session of its
/// own. Prints `settle:clear` once none remains and `settle:remaining` when some still do after
/// the wait.
pub(super) fn settle_script(pattern: &str) -> String {
    let options = "-c search_path=pg_catalog -c event_triggers=off -c statement_timeout=4000ms -c lock_timeout=2000ms";
    let query = "SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE application_name LIKE :'pattern' AND pid <> pg_catalog.pg_backend_pid();\nSELECT pg_catalog.count(*) FROM pg_catalog.pg_stat_activity WHERE application_name LIKE :'pattern' AND pid <> pg_catalog.pg_backend_pid();\n";
    format!(
        "set -eu\nexport PGPASSWORD=\"$DBE_POSTGRES_ADMIN_PASSWORD\"\nexport PGCONNECT_TIMEOUT=5\nexport PGAPPNAME={}\nexport PGOPTIONS={}\nn=0\nwhile [ \"$n\" -lt 8 ]; do\n  left=$(psql -X -At -q -h /var/run/postgresql -U dbe_admin -d postgres -v ON_ERROR_STOP=1 -v pattern={} <<'DBEV_SQL' | tail -1\n{query}DBEV_SQL\n)\n  if [ \"$left\" = 0 ]; then printf 'DBEV_RESULT:settle:clear\\n'; exit 0; fi\n  n=$((n + 1)); sleep 1\ndone\nprintf 'DBEV_RESULT:settle:remaining\\n'\n",
        sh_quote(SETTLE_NAME),
        sh_quote(options),
        sh_quote(pattern),
    )
}

#[cfg(test)]
mod tests {
    use std::{os::unix::fs::PermissionsExt, process::Command};

    use super::*;

    fn session() -> Session {
        Session::new(Deadlines::default())
    }

    /// Runs `script` with a stand-in `psql` that has the given body, returning stdout and the
    /// number of times psql was invoked.
    fn run_with_fake_psql(script: &str, body: &str, ready: Option<Duration>) -> (String, usize) {
        let dir = tempfile::tempdir().expect("tempdir");
        let counter = dir.path().join("calls");
        let psql = dir.path().join("psql");
        std::fs::write(
            &psql,
            format!(
                "#!/bin/sh\necho x >> '{}'\ncat >/dev/null\n{body}\n",
                counter.display()
            ),
        )
        .expect("write the stand-in");
        std::fs::set_permissions(&psql, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let _ = ready;
        let output = Command::new("sh")
            .arg("-c")
            .arg(script)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    dir.path().display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env("DBE_POSTGRES_ADMIN_PASSWORD", "x")
            .output()
            .expect("run the script");
        assert!(output.status.success(), "{:?}", output);
        let calls = std::fs::read_to_string(&counter)
            .map(|calls| calls.lines().count())
            .unwrap_or(0);
        (String::from_utf8_lossy(&output.stdout).to_string(), calls)
    }

    const NAMES: [(&str, &str); 1] = [("DBE_DATABASE", "app_db")];

    #[test]
    fn scripts_read_all_secrets_from_the_environment() {
        let admin = admin_script(&session(), &NAMES, "SELECT 1;\n");
        assert!(admin.contains("PGPASSWORD=\"$DBE_POSTGRES_ADMIN_PASSWORD\""));
        assert!(admin.contains("<<'DBEV_SQL'"));
        assert!(admin.contains("export DBE_DATABASE='app_db'\n"));
        let login = login_script::<&str, &str>(
            &session(),
            &[],
            "DBE_LOGIN",
            "DBE_PROXY_PASSWORD",
            "SELECT 1;\n",
        );
        assert!(login.contains("PGPASSWORD=\"$DBE_PROXY_PASSWORD\""));
        assert!(login.contains("-U \"$DBE_LOGIN\""));
        // Output other than verdict lines is never echoed back.
        assert!(login.contains("grep '^DBEV_RESULT:'"));
    }

    #[test]
    fn every_execution_has_its_own_identity_and_bounded_server_side_waits() {
        let first = session();
        let second = session();
        assert_ne!(first.tag, second.tag);
        assert!(first.tag.starts_with(MAINTENANCE_PREFIX));
        let d = first.deadlines;
        // The last stage a script may start must end before the exec deadline.
        assert!(d.stage_start + d.transaction + Duration::from_secs(5) < d.exec);
        assert!(d.statement < d.exec && d.lock < d.exec && d.idle_in_transaction < d.exec);
        let options = first.pgoptions();
        for setting in [
            "search_path=pg_catalog",
            "event_triggers=off",
            "default_transaction_read_only=off",
            "default_transaction_isolation=read\\ committed",
            "default_transaction_deferrable=off",
            "local_preload_libraries=",
            "session_preload_libraries=",
            "row_security=on",
            "client_min_messages=warning",
            "standard_conforming_strings=on",
            "statement_timeout=8000ms",
            "lock_timeout=5000ms",
            "transaction_timeout=10000ms",
            "idle_in_transaction_session_timeout=5000ms",
        ] {
            assert!(options.contains(setting), "{setting} in {options}");
        }
        assert!(!options.contains("statement_timeout=0"));
        for script in [
            admin_script(&first, &NAMES, "SELECT 1;\n"),
            install_script(&first, &NAMES),
            remove_script(&first, &NAMES),
        ] {
            let connection = script.find("dbev_psql psql -X").expect("a connection");
            let options_at = script.find("export PGOPTIONS=").expect("startup options");
            let name_at = script.find("export PGAPPNAME=").expect("an identity");
            assert!(options_at < connection && name_at < connection);
            assert!(script.contains(&first.tag));
            assert!(!script.contains("SET event_triggers"));
        }
    }

    #[test]
    fn a_server_that_does_not_know_the_startup_settings_is_reported_from_its_own_refusal() {
        // The client may be any version; only the server's refusal proves its version.
        let (out, calls) = run_with_fake_psql(
            &admin_script(&session(), &NAMES, "SELECT 1;\n"),
            "echo 'FATAL:  unrecognized configuration parameter \"event_triggers\"' >&2; exit 2",
            None,
        );
        assert_eq!(calls, 1);
        assert!(
            out.contains("DBEV_RESULT:session:unsupported_version"),
            "{out}"
        );
        // Any other failure is a failure, not a version.
        let dir = tempfile::tempdir().expect("tempdir");
        let psql = dir.path().join("psql");
        std::fs::write(
            &psql,
            "#!/bin/sh\ncat >/dev/null\necho 'FATAL:  boom' >&2\nexit 2\n",
        )
        .expect("write");
        std::fs::set_permissions(&psql, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let status = Command::new("sh")
            .arg("-c")
            .arg(admin_script(&session(), &NAMES, "SELECT 1;\n"))
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    dir.path().display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env("DBE_POSTGRES_ADMIN_PASSWORD", "x")
            .status()
            .expect("run");
        assert!(!status.success());
    }

    #[test]
    fn a_stage_that_finds_another_target_ends_the_whole_multi_stage_script() {
        for script in [
            install_script(&session(), &NAMES),
            remove_script(&session(), &NAMES),
        ] {
            let (out, calls) =
                run_with_fake_psql(&script, "echo DBEV_RESULT:target:mismatch", None);
            assert_eq!(calls, 1, "no later stage ran");
            assert!(out.contains("DBEV_RESULT:target:mismatch"));
        }
    }

    #[test]
    fn no_stage_starts_after_the_stage_start_deadline() {
        let session = Session::new(Deadlines {
            stage_start: Duration::from_secs(1),
            ..Deadlines::default()
        });
        // The first stage takes longer than the deadline allows; the next one never starts.
        let (out, calls) = run_with_fake_psql(
            &remove_script(&session, &NAMES),
            "sleep 3; echo DBEV_RESULT:remove:continue; echo DBEV_RESULT:role:5",
            None,
        );
        assert_eq!(calls, 1);
        assert!(out.contains("DBEV_RESULT:session:deadline"), "{out}");
    }

    fn expired() -> Session {
        Session::new(Deadlines {
            stage_start: Duration::from_secs(1),
            ..Deadlines::default()
        })
    }

    #[test]
    fn no_retry_or_later_mutating_stage_starts_once_the_absolute_expiry_has_passed() {
        let busy = "sleep 3; echo DBEV_RESULT:slot:busy; echo DBEV_RESULT:clients:3; echo DBEV_RESULT:sessions:3; echo DBEV_RESULT:convert:renamed";
        type Build = fn(&Session) -> String;
        let builders: [Build; 3] = [
            |session| {
                remove_link_script(
                    session,
                    &NAMES,
                    "SELECT 1;\n",
                    "SELECT 2;\n",
                    Some("SELECT 3;\n"),
                )
            },
            |session| drain_script(session, &NAMES, "SELECT 1;\n", "SELECT 2;\n"),
            |session| {
                convert_script(
                    session,
                    &NAMES,
                    ["SELECT 1;\n", "SELECT 2;\n", "SELECT 3;\n", "SELECT 4;\n"],
                )
            },
        ];
        for build in builders {
            // The session is made as the script runs, so its expiry is this second's.
            let script = build(&expired());
            let (out, calls) = run_with_fake_psql(&script, busy, None);
            assert_eq!(calls, 1, "a retry started after the expiry: {script}");
            assert!(out.contains("DBEV_RESULT:session:deadline"), "{out}");
        }
        // Every stage of the multi-database survey is under the same clock.
        let (out, calls) = run_with_fake_psql(
            &capacity_script(
                &expired(),
                &NAMES,
                "SELECT 1;\n",
                "SELECT 2;\n",
                "SELECT 3;\n",
            ),
            "sleep 3; echo DBEV_RESULT:capacity:1; echo \"DBEV_RESULT:db:dbname='a'\"",
            None,
        );
        assert_eq!(calls, 1);
        assert!(out.contains("DBEV_RESULT:session:deadline"), "{out}");
    }

    #[test]
    fn an_expiry_that_is_already_past_stops_a_script_before_its_first_stage() {
        let mut session = session();
        session.expiry = 1;
        for script in [
            remove_link_script(&session, &NAMES, "a\n", "b\n", None),
            drain_script(&session, &NAMES, "a\n", "b\n"),
            convert_script(&session, &NAMES, ["a\n", "b\n", "c\n", "d\n"]),
            capacity_script(&session, &NAMES, "a\n", "b\n", "c\n"),
            inspect_script(&session, &NAMES, "a\n"),
        ] {
            let (out, calls) = run_with_fake_psql(&script, "echo DBEV_RESULT:x:y", None);
            assert_eq!(calls, 0);
            assert!(out.contains("DBEV_RESULT:session:deadline"), "{out}");
        }
    }

    #[test]
    fn removal_binds_every_later_stage_to_the_oid_the_first_found() {
        let (out, calls) = run_with_fake_psql(
            &remove_script(&session(), &NAMES),
            "echo DBEV_RESULT:remove:continue; echo DBEV_RESULT:preflight:ok; echo DBEV_RESULT:role:77; if [ \"${DBE_ROLE_OID:-}\" != 77 ] && [ -n \"${DBE_ROLE_OID:-}\" ]; then echo DBEV_RESULT:bad:oid; fi",
            None,
        );
        assert_eq!(calls, 5, "classify, preflight, prepare, cleanup, drop");
        assert!(!out.contains("DBEV_RESULT:bad"), "{out}");
    }

    #[test]
    fn settling_names_a_pattern_and_never_matches_its_own_session() {
        let script = settle_script("dbev-replica-maint:%");
        assert!(script.contains("pg_backend_pid()"));
        assert!(script.contains(SETTLE_NAME));
        assert!(!SETTLE_NAME.starts_with(MAINTENANCE_PREFIX));
    }
}
