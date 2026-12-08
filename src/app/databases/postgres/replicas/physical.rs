//! The PostgreSQL implementation of physical replication: scripts run through the same trusted
//! maintenance sessions as the proxy login's (startup options, unique application name,
//! server-side deadlines, the serialized in-transaction target guard), and the host operations
//! of `host`.

use secrecy::SecretString;

use super::{
    DockerPrimaryEngine, guarded_names, link_sql,
    scripts::{self, Session, admin_script, login_script, prelude},
    sql, verifier_of,
};
use crate::{
    databases::postgres::replicas::identity::ClusterIdentity,
    databases::protocol::Protocol,
    runtime::docker::ExecRecovery,
    subsystems::replicas::{
        engine::{EngineError, EngineResult, MemberTarget, PhysicalEngine},
        physical::{
            Barrier, Capacity, ConversionPlan, CopyOutcome, CopyRequest, Emptiness, Layout,
            LinkInstall, LinkNames, LinkState, Lsn, RoleState, SenderStatus, SlotInfo, SlotState,
            StandbyStatus,
        },
    },
};

/// Every verdict of `kind`, in order.
fn verdicts<'a>(stdout: &'a str, kind: &str) -> Vec<&'a str> {
    let prefix = format!("{}{kind}:", sql::RESULT_PREFIX);
    stdout
        .lines()
        .filter_map(|line| line.trim().strip_prefix(prefix.as_str()))
        .collect()
}

fn names_with(
    member: &MemberTarget,
    expect: &ClusterIdentity,
    extra: &[(&'static str, String)],
) -> Vec<(&'static str, String)> {
    let mut all = guarded_names(member, expect, "", "", "");
    all.extend(extra.iter().cloned());
    all
}

fn link_names(
    member: &MemberTarget,
    expect: &ClusterIdentity,
    link: &LinkNames,
    marker: &str,
) -> Vec<(&'static str, String)> {
    names_with(
        member,
        expect,
        &[
            ("DBE_LINK_ROLE", link.role.clone()),
            ("DBE_LINK_SLOT", link.slot.clone()),
            ("DBE_LINK_MARKER", marker.to_string()),
        ],
    )
}

fn unreadable(what: &str) -> EngineError {
    EngineError::unavailable(format!("{what} could not be read"))
}

/// The shell of an HBA rewrite: the link roles first, each followed by a rule that rejects it
/// everywhere else, then the daemon's two standing rules.
const HBA_BODY: &str = "dbev_guard
case \"${PGDATA:-}\" in /var/lib/postgresql/*) ;; *) printf 'DBEV_RESULT:hba:unsafe\\n'; exit 0 ;; esac
hba=\"$PGDATA/pg_hba.conf\"
test -f \"$hba\" && test ! -L \"$hba\" || { printf 'DBEV_RESULT:hba:unsafe\\n'; exit 0; }
awk '/^[[:space:]]*(include|include_if_exists|include_dir)[[:space:]]/ { exit 1 }' \"$hba\" || { printf 'DBEV_RESULT:hba:include\\n'; exit 0; }
umask 077
tmp=$(mktemp \"${hba}.dbev.XXXXXX\")
trap 'rm -f \"$tmp\"' EXIT HUP INT TERM
awk '$1 == \"local\" { next } { print }' \"$hba\" > \"$tmp\"
for role in $DBE_LINK_ROLES; do
  printf 'local replication %s scram-sha-256\\nlocal all %s reject\\n' \"$role\" \"$role\" >> \"$tmp\"
done
printf 'local replication dbe_replication scram-sha-256\\nlocal all all scram-sha-256\\n' >> \"$tmp\"
chmod --reference=\"$hba\" \"$tmp\"
dbev_guard
mv -f \"$tmp\" \"$hba\"
trap - EXIT HUP INT TERM
dbev_guard
psql -X -At -q -h /var/run/postgresql -U dbe_admin -d postgres -v ON_ERROR_STOP=1 -c 'SELECT pg_catalog.pg_reload_conf()' >/dev/null
sleep 1
errors=$(psql -X -At -q -h /var/run/postgresql -U dbe_admin -d postgres -v ON_ERROR_STOP=1 -c 'SELECT pg_catalog.count(*) FROM pg_catalog.pg_hba_file_rules WHERE error IS NOT NULL')
if [ \"$errors\" = 0 ]; then printf 'DBEV_RESULT:hba:ok\\n'; else printf 'DBEV_RESULT:hba:invalid\\n'; fi
";

fn hba_script(session: &Session, member: &MemberTarget, roles: &[LinkNames]) -> String {
    let names = [
        ("DBE_DATABASE", member.database.clone()),
        (
            "DBE_LINK_ROLES",
            roles
                .iter()
                .map(|names| names.role.as_str())
                .collect::<Vec<_>>()
                .join(" "),
        ),
    ];
    // A surviving shell can still rename pg_hba.conf even when its SQL backend is gone.
    format!("# {}\n{}{HBA_BODY}", session.tag, prelude(session, &names))
}

impl DockerPrimaryEngine {
    async fn rewrite_hba(
        &self,
        member: &MemberTarget,
        roles: &[LinkNames],
    ) -> Result<(), EngineError> {
        let stdout = self
            .run(
                member,
                |session| hba_script(session, member, roles),
                &[("DBE_POSTGRES_ADMIN_PASSWORD", &member.admin_password)],
            )
            .await?;
        match sql::verdict(&stdout, "hba") {
            Some("ok") => Ok(()),
            Some("include") => Err(EngineError::rejected(
                "unsupported_postgres_hba_include",
                "The cluster's HBA file includes other files, which the daemon does not rewrite.",
            )),
            _ => Err(EngineError::unavailable(
                "the HBA rules could not be written",
            )),
        }
    }
}

impl PhysicalEngine for DockerPrimaryEngine {
    fn emptiness<'a>(&'a self, member: &'a MemberTarget) -> EngineResult<'a, Emptiness> {
        Box::pin(async move {
            let names = [
                ("DBE_DATABASE", member.database.clone()),
                ("DBE_OWNER", member.owner.clone()),
                ("DBE_TEMPLATE", "template1".to_string()),
            ];
            let input = link_sql::emptiness_input();
            let stdout = self
                .run(
                    member,
                    |session| scripts::inspect_script(session, &names, &input),
                    &[("DBE_POSTGRES_ADMIN_PASSWORD", &member.admin_password)],
                )
                .await?;
            // Three databases were looked at, or nothing is said about any of them.
            if verdicts(&stdout, "inspected").len() != 3 {
                return Err(unreadable("the database's contents"));
            }
            let mut holds: Vec<String> = verdicts(&stdout, "holds")
                .into_iter()
                .map(str::to_string)
                .collect();
            holds.sort();
            holds.dedup();
            Ok(if holds.is_empty() {
                Emptiness::Empty
            } else {
                Emptiness::Holds(holds)
            })
        })
    }

    fn capacity<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
    ) -> EngineResult<'a, Capacity> {
        Box::pin(async move {
            let names = names_with(serving, expect, &[]);
            let (capacity, databases, unlogged) = (
                link_sql::capacity_input(),
                link_sql::databases_input(),
                link_sql::unlogged_input(),
            );
            let stdout = self
                .run(
                    serving,
                    |session| {
                        scripts::capacity_script(session, &names, &capacity, &databases, &unlogged)
                    },
                    &[("DBE_POSTGRES_ADMIN_PASSWORD", &serving.admin_password)],
                )
                .await?;
            let line = sql::verdict(&stdout, "capacity")
                .ok_or_else(|| unreadable("the primary's capacity"))?;
            let parts: Vec<&str> = line.split(':').collect();
            let [
                bytes,
                wal,
                senders,
                slots,
                prepared,
                keep,
                managed,
                slot_count,
            ] = parts[..]
            else {
                return Err(unreadable("the primary's capacity"));
            };
            let number = |text: &str| {
                text.parse::<i64>()
                    .map_err(|_| unreadable("the primary's capacity"))
            };
            let count = |text: &str| {
                text.parse::<u64>()
                    .map_err(|_| unreadable("the primary's capacity"))
            };
            // Every database that takes connections was listed and every one was looked at,
            // or nothing is said about unlogged data.
            let listed = verdicts(&stdout, "db").len();
            let inspected = sql::verdict(&stdout, "databases_inspected")
                .and_then(|count| count.parse::<usize>().ok());
            if inspected != Some(listed)
                || listed == 0
                || sql::verdict(&stdout, "db_unlisted") != Some("0")
            {
                return Err(unreadable("the primary's databases"));
            }
            let counts = verdicts(&stdout, "unlogged");
            if counts.len() != listed {
                return Err(unreadable("the primary's unlogged relations"));
            }
            let mut unlogged = 0_u64;
            for count in counts {
                unlogged = unlogged.saturating_add(
                    count
                        .parse::<u64>()
                        .map_err(|_| unreadable("the primary's unlogged relations"))?,
                );
            }
            Ok(Capacity {
                database_bytes: count(bytes)?,
                wal_level_ok: wal == "true",
                free_senders: number(senders)?,
                free_slots: number(slots)?,
                prepared_transactions: count(prepared)?,
                unlogged_relations: unlogged,
                wal_keep_mb: number(keep)?,
                wal_cap_managed: managed == "true",
                slot_count: count(slot_count)?,
            })
        })
    }

    fn link_state<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        link: &'a LinkNames,
        marker: &'a str,
    ) -> EngineResult<'a, LinkState> {
        Box::pin(async move {
            let names = link_names(serving, expect, link, marker);
            let stdout = self
                .run(
                    serving,
                    |session| admin_script(session, &names, &link_sql::link_state_input()),
                    &[("DBE_POSTGRES_ADMIN_PASSWORD", &serving.admin_password)],
                )
                .await?;
            let role = match sql::verdict(&stdout, "link_role") {
                Some("missing") => RoleState::Missing,
                Some("managed") => RoleState::Managed,
                Some("foreign") => RoleState::Foreign,
                _ => return Err(unreadable("the replication role")),
            };
            let slot = match sql::verdict(&stdout, "link_slot") {
                Some("missing") => SlotState::Missing,
                Some("lost") => SlotState::Lost,
                Some("wrongtype") => SlotState::WrongType,
                Some("present:true") => SlotState::Present { active: true },
                Some("present:false") => SlotState::Present { active: false },
                _ => return Err(unreadable("the replication slot")),
            };
            Ok(LinkState {
                role,
                slot,
                hba_current: sql::verdict(&stdout, "link_hba") == Some("true")
                    || role == RoleState::Missing,
            })
        })
    }

    fn install_link<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        link: &'a LinkNames,
        marker: &'a str,
        install: LinkInstall<'a>,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let LinkInstall {
                secret,
                active,
                wal_keep_bytes,
            } = install;
            let mut names = link_names(serving, expect, link, marker);
            names.push((
                "DBE_LINK_KEEP_MB",
                (wal_keep_bytes >> 20).max(1).to_string(),
            ));
            let verifier = verifier_of(secret)?;
            let stdout = self
                .run(
                    serving,
                    |session| admin_script(session, &names, &link_sql::install_link_input()),
                    &[
                        ("DBE_POSTGRES_ADMIN_PASSWORD", &serving.admin_password),
                        ("DBE_LINK_VERIFIER", &verifier),
                    ],
                )
                .await?;
            match sql::verdict(&stdout, "link") {
                Some("ok") => {}
                Some("foreign") => {
                    return Err(EngineError::rejected(
                        "link_role_foreign",
                        "A role with the replica's replication name exists and is not the daemon's.",
                    ));
                }
                Some("slot_foreign") => {
                    return Err(EngineError::rejected(
                        "slot_in_use",
                        "A replication slot with the replica's name exists and the daemon cannot show it owns it; it was left in place.",
                    ));
                }
                Some("walcap_slots") => {
                    return Err(EngineError::rejected(
                        "wal_retention_unsafe",
                        "The primary has an existing WAL retention policy or another slot. Set a finite max_slot_wal_keep_size before adding this link.",
                    ));
                }
                Some("standby") => {
                    return Err(EngineError::rejected(
                        "not_primary",
                        "The server is a standby; replication links are made on the primary.",
                    ));
                }
                _ => return Err(unreadable("the replication link")),
            }
            if !matches!(sql::verdict(&stdout, "walcap"), Some("applied" | "kept")) {
                return Err(EngineError::unavailable(
                    "the WAL retention limit has not taken effect yet",
                ));
            }
            self.rewrite_hba(serving, active).await
        })
    }

    fn remove_link<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        link: &'a LinkNames,
        marker: &'a str,
        remaining: &'a [LinkNames],
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let names = link_names(serving, expect, link, marker);
            let (drop_slot, drop_role) = (
                link_sql::drop_slot_input(),
                link_sql::drop_link_role_input(),
            );
            let restore = remaining.is_empty().then(link_sql::restore_cap_input);
            let stdout = self
                .run(
                    serving,
                    |session| {
                        scripts::remove_link_script(
                            session,
                            &names,
                            &drop_slot,
                            &drop_role,
                            restore.as_deref(),
                        )
                    },
                    &[("DBE_POSTGRES_ADMIN_PASSWORD", &serving.admin_password)],
                )
                .await?;
            let slot = sql::verdict(&stdout, "slot");
            let role = sql::verdict(&stdout, "link_remove");
            if restore.is_some()
                && (slot == Some("unowned") || role == Some("ok"))
                && !matches!(sql::verdict(&stdout, "walcap"), Some("restored" | "none"))
            {
                return Err(EngineError::unavailable(
                    "the WAL retention limit has not been restored yet",
                ));
            }
            match (slot, role) {
                (Some("unowned"), _) => {
                    return Err(EngineError::rejected(
                        "link_slot_unowned",
                        "A replication slot with the replica's name exists without the daemon's role; it was left in place.",
                    ));
                }
                (_, Some("foreign")) => {
                    return Err(EngineError::rejected(
                        "link_role_foreign",
                        "The replication role is not the daemon's; it was left in place.",
                    ));
                }
                (_, Some("standby")) => {
                    return Err(EngineError::rejected(
                        "not_primary",
                        "The server is a standby; replication links are removed on the primary.",
                    ));
                }
                (Some("gone"), Some("ok")) => {}
                (Some("gone"), _) => return Err(unreadable("the replication role's removal")),
                _ => {
                    return Err(EngineError::unavailable(
                        "the replication slot is still in use; it is dropped on the next attempt",
                    ));
                }
            }
            self.rewrite_hba(serving, remaining).await
        })
    }

    fn slots<'a>(&'a self, serving: &'a MemberTarget) -> EngineResult<'a, Vec<SlotInfo>> {
        Box::pin(async move {
            let stdout = self
                .run(
                    serving,
                    |session| {
                        admin_script(
                            session,
                            &[("DBE_DATABASE", serving.database.as_str())],
                            &link_sql::slots_input(),
                        )
                    },
                    &[("DBE_POSTGRES_ADMIN_PASSWORD", &serving.admin_password)],
                )
                .await?;
            verdicts(&stdout, "slot_row")
                .into_iter()
                .map(|row| {
                    let parts: Vec<&str> = row.split(':').collect();
                    let [name, active, lost, retained] = parts[..] else {
                        return Err(unreadable("a replication slot"));
                    };
                    Ok(SlotInfo {
                        name: name.to_string(),
                        active: active == "true",
                        lost: lost == "true",
                        retained_bytes: retained.parse().unwrap_or(0),
                    })
                })
                .collect()
        })
    }

    fn sender_status<'a>(
        &'a self,
        serving: &'a MemberTarget,
        link: &'a LinkNames,
    ) -> EngineResult<'a, SenderStatus> {
        Box::pin(async move {
            let names = [
                ("DBE_DATABASE", serving.database.clone()),
                ("DBE_LINK_ROLE", link.role.clone()),
            ];
            let stdout = self
                .run(
                    serving,
                    |session| admin_script(session, &names, &link_sql::sender_input()),
                    &[("DBE_POSTGRES_ADMIN_PASSWORD", &serving.admin_password)],
                )
                .await?;
            let line = sql::verdict(&stdout, "sender").ok_or_else(|| unreadable("the stream"))?;
            let (flush, rest) = line
                .split_once(':')
                .ok_or_else(|| unreadable("the stream"))?;
            let (state, replay) = rest
                .split_once('/')
                .ok_or_else(|| unreadable("the stream"))?;
            Ok(SenderStatus {
                streaming: state == "streaming",
                flush: Lsn::parse(flush),
                replay: Lsn::parse(replay),
            })
        })
    }

    fn barrier<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
    ) -> EngineResult<'a, Barrier> {
        Box::pin(async move {
            let names = names_with(serving, expect, &[]);
            let stdout = self
                .run(
                    serving,
                    |session| admin_script(session, &names, &link_sql::barrier_input()),
                    &[("DBE_POSTGRES_ADMIN_PASSWORD", &serving.admin_password)],
                )
                .await?;
            let line = sql::verdict(&stdout, "barrier").ok_or_else(|| unreadable("the barrier"))?;
            if line == "standby" {
                return Err(EngineError::rejected(
                    "not_primary",
                    "The server is a standby; barriers are written on the primary.",
                ));
            }
            let parts: Vec<&str> = line.split(':').collect();
            let [system_identifier, timeline, lsn] = parts[..] else {
                return Err(unreadable("the barrier"));
            };
            Ok(Barrier {
                system_identifier: system_identifier.to_string(),
                timeline: timeline.parse().map_err(|_| unreadable("the barrier"))?,
                lsn: Lsn::parse(lsn).ok_or_else(|| unreadable("the barrier"))?,
            })
        })
    }

    fn drain_clients<'a>(
        &'a self,
        serving: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        roles: &'a [String],
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let json = serde_json::to_string(roles).unwrap_or_default();
            let names = names_with(serving, expect, &[("DBE_DRAIN_ROLES", json)]);
            let guard = format!(
                "{}BEGIN READ ONLY;\n{}COMMIT;\n",
                sql::STAGE_VARIABLES,
                sql::TARGET_GUARD
            );
            let kill = "\\getenv roles DBE_DRAIN_ROLES\nSELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE usename IN (SELECT pg_catalog.json_array_elements_text(:'roles'::pg_catalog.json)) AND backend_type = 'client backend' AND pid <> pg_catalog.pg_backend_pid();\nSELECT 'DBEV_RESULT:clients:' || pg_catalog.count(*) FROM pg_catalog.pg_stat_activity WHERE usename IN (SELECT pg_catalog.json_array_elements_text(:'roles'::pg_catalog.json)) AND backend_type = 'client backend' AND pid <> pg_catalog.pg_backend_pid();\nSELECT 'DBEV_RESULT:prepared:' || pg_catalog.count(*) FROM pg_catalog.pg_prepared_xacts;\n";
            let stdout = self
                .run(
                    serving,
                    |session| scripts::drain_script(session, &names, &guard, kill),
                    &[("DBE_POSTGRES_ADMIN_PASSWORD", &serving.admin_password)],
                )
                .await?;
            if sql::verdict(&stdout, "prepared").is_some_and(|count| count != "0") {
                return Err(EngineError::rejected(
                    "prepared_transactions_present",
                    "Prepared transactions are open on the primary; resolve them first.",
                ));
            }
            if sql::verdict(&stdout, "clients") == Some("0") {
                Ok(())
            } else {
                Err(EngineError::unavailable(
                    "client sessions are still open on the primary",
                ))
            }
        })
    }

    fn standby_status<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        link: &'a LinkNames,
    ) -> EngineResult<'a, StandbyStatus> {
        Box::pin(async move {
            let names = names_with(member, expect, &[("DBE_LINK_SLOT", link.slot.clone())]);
            let stdout = self
                .run(
                    member,
                    |session| admin_script(session, &names, &link_sql::standby_status_input()),
                    &[("DBE_POSTGRES_ADMIN_PASSWORD", &member.admin_password)],
                )
                .await?;
            let line = sql::verdict(&stdout, "standby")
                .ok_or_else(|| unreadable("the standby's status"))?;
            let parts: Vec<&str> = line.split(':').collect();
            let [
                in_recovery,
                system_identifier,
                timeline,
                replay,
                receive,
                streaming,
                parent,
                switch,
            ] = parts[..]
            else {
                return Err(unreadable("the standby's status"));
            };
            Ok(StandbyStatus {
                in_recovery: in_recovery == "true",
                system_identifier: system_identifier.to_string(),
                timeline: timeline
                    .parse()
                    .map_err(|_| unreadable("the standby's timeline"))?,
                replay: Lsn::parse(replay).ok_or_else(|| unreadable("the standby's position"))?,
                receive: Lsn::parse(receive),
                streaming: streaming == "true",
                fork: parent.parse().ok().zip(Lsn::parse(switch)),
            })
        })
    }

    fn promote<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let names = names_with(member, expect, &[]);
            let stdout = self
                .run(
                    member,
                    |session| admin_script(session, &names, &link_sql::promote_input()),
                    &[("DBE_POSTGRES_ADMIN_PASSWORD", &member.admin_password)],
                )
                .await?;
            // `pg_promote` answers false when the promotion has not finished in its short wait:
            // the caller looks before it decides anything.
            match sql::verdict(&stdout, "promote") {
                Some("true" | "already" | "false") => Ok(()),
                _ => Err(unreadable("the promotion")),
            }
        })
    }

    fn clear_recovery<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let names = names_with(member, expect, &[]);
            let stdout = self
                .run(
                    member,
                    |session| admin_script(session, &names, &link_sql::clear_recovery_input()),
                    &[("DBE_POSTGRES_ADMIN_PASSWORD", &member.admin_password)],
                )
                .await?;
            match sql::verdict(&stdout, "recovery") {
                Some("cleared") => Ok(()),
                Some("standby") => Err(EngineError::rejected(
                    "not_primary",
                    "The server is still a standby.",
                )),
                _ => Err(unreadable("the receiver settings")),
            }
        })
    }

    fn convert_identity<'a>(
        &'a self,
        member: &'a MemberTarget,
        expect: &'a ClusterIdentity,
        plan: &'a ConversionPlan,
        original_admin: &'a SecretString,
        original_tenant: &'a SecretString,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            let names = names_with(
                member,
                expect,
                &[
                    ("DBE_DB_OID", plan.database_oid.to_string()),
                    ("DBE_OWNER_OID", plan.owner_oid.to_string()),
                    ("DBE_CANON_DB", plan.canonical_database.clone()),
                    ("DBE_CANON_OWNER", plan.canonical_owner.clone()),
                    ("DBE_ORIG_DB", plan.original_database.clone()),
                    ("DBE_ORIG_OWNER", plan.original_owner.clone()),
                    ("DBE_PROXY_MARKER", plan.proxy_marker.clone()),
                    ("DBE_LINK_PREFIX", plan.link_marker_prefix.clone()),
                ],
            );
            let (tenant, admin) = (verifier_of(original_tenant)?, verifier_of(original_admin)?);
            let (drain, rename, cleanup, finish) = (
                link_sql::convert_drain_input(),
                link_sql::convert_rename_input(),
                link_sql::convert_cleanup_input(),
                link_sql::convert_finish_input(),
            );
            let stdout = self
                .run(
                    member,
                    |session| {
                        scripts::convert_script(
                            session,
                            &names,
                            [&drain, &rename, &cleanup, &finish],
                        )
                    },
                    &[
                        ("DBE_POSTGRES_ADMIN_PASSWORD", &member.admin_password),
                        ("DBE_TENANT_VERIFIER", &tenant),
                        ("DBE_ADMIN_VERIFIER", &admin),
                    ],
                )
                .await?;
            match sql::verdict(&stdout, "convert") {
                Some("done") => Ok(()),
                Some("collision") => Err(EngineError::rejected(
                    "identity_collision",
                    "A database or role with the member's original name already exists in the cluster.",
                )),
                Some("sessions") => Err(EngineError::unavailable(
                    "sessions are still open on the database being renamed",
                )),
                _ => Err(unreadable("the identity conversion")),
            }
        })
    }

    fn probe_admin<'a>(
        &'a self,
        member: &'a MemberTarget,
        password: &'a SecretString,
    ) -> EngineResult<'a, bool> {
        Box::pin(async move {
            let names = [
                ("DBE_DATABASE", "postgres"),
                (
                    "DBE_ADMIN_USER",
                    super::super::docker::INTERNAL_ADMIN_USERNAME,
                ),
            ];
            let stdout = self
                .run(
                    member,
                    |session| {
                        login_script(
                            session,
                            &names,
                            "DBE_ADMIN_USER",
                            "DBE_ADMIN_PASSWORD",
                            "SELECT 'DBEV_RESULT:admin:ok';\n",
                        )
                    },
                    &[("DBE_ADMIN_PASSWORD", password)],
                )
                .await?;
            if !super::read_login_verdict(&stdout)? {
                return Ok(false);
            }
            Ok(sql::verdict(&stdout, "admin") == Some("ok"))
        })
    }

    fn stop<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move { self.host_stop(instance_id).await })
    }

    fn layout<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, Layout> {
        Box::pin(async move { self.host_layout(instance_id, op_id).await })
    }

    fn fingerprint<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, String> {
        Box::pin(async move { self.host_fingerprint(instance_id).await })
    }

    fn prepare_stage<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move { self.host_prepare_stage(instance_id, op_id).await })
    }

    fn copy_stage<'a>(
        &'a self,
        member: &'a MemberTarget,
        request: CopyRequest<'a>,
    ) -> EngineResult<'a, CopyOutcome> {
        Box::pin(async move { self.host_copy_stage(&member.instance_id, request).await })
    }

    fn kill_copy<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move { self.host_kill_copy(instance_id, op_id).await })
    }

    fn configure_standby<'a>(
        &'a self,
        instance_id: &'a str,
        op_id: &'a str,
        link: &'a LinkNames,
        secret: &'a SecretString,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            self.host_configure_standby(instance_id, op_id, link, secret)
                .await
        })
    }

    fn save_old<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move { self.host_save_old(instance_id, op_id).await })
    }

    fn install_stage<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move { self.host_install_stage(instance_id, op_id).await })
    }

    fn restore_old<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move { self.host_restore_old(instance_id, op_id).await })
    }

    fn discard_stage<'a>(
        &'a self,
        instance_id: &'a str,
        op_id: &'a str,
        expect_sysid: Option<&'a str>,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            self.host_discard_stage(instance_id, op_id, expect_sysid)
                .await
        })
    }

    fn container_identity<'a>(
        &'a self,
        instance_id: &'a str,
    ) -> EngineResult<'a, Option<crate::subsystems::replicas::engine::ContainerIdentity>> {
        Box::pin(async move { self.host_container_identity(instance_id).await })
    }

    fn reconcile_container<'a>(
        &'a self,
        instance_id: &'a str,
        identity: &'a crate::subsystems::replicas::engine::ContainerIdentity,
        mounted: bool,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            self.host_reconcile_container(instance_id, identity, mounted)
                .await
        })
    }

    fn delete_old<'a>(&'a self, instance_id: &'a str, op_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move { self.host_delete_old(instance_id, op_id).await })
    }

    fn park_as_standby<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move { self.host_park(instance_id, true).await })
    }

    fn unpark<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move { self.host_park(instance_id, false).await })
    }

    fn headroom<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, u64> {
        Box::pin(async move { self.host_headroom(instance_id).await })
    }

    fn image_id<'a>(&'a self, instance_id: &'a str) -> EngineResult<'a, String> {
        Box::pin(async move {
            self.docker
                .container_immutable_image_id(Protocol::Postgres, instance_id)
                .await
                .map_err(|_| unreadable("the member's image"))?
                .ok_or_else(|| unreadable("the member's image"))
        })
    }

    fn harden_standalone<'a>(&'a self, member: &'a MemberTarget) -> EngineResult<'a, ()> {
        Box::pin(async move {
            super::super::hardening::harden_instance_auth(
                &self.docker,
                &member.instance_id,
                &member.database,
                &member.owner,
                &member.tenant_password,
                &member.admin_password,
                ExecRecovery::CallerHandles,
            )
            .await
            .map(|_| ())
            .map_err(|error| {
                tracing::warn!(%error, "hardening a released member failed");
                EngineError::unavailable("the released database could not be hardened")
            })
        })
    }

    fn relay_open<'a>(
        &'a self,
        member_id: &'a str,
        serving_id: &'a str,
        link: &'a LinkNames,
        secret: &'a SecretString,
    ) -> EngineResult<'a, ()> {
        Box::pin(async move {
            self.host_relay_open(member_id, serving_id, link, secret)
                .await
        })
    }

    fn relay_close<'a>(&'a self, member_id: &'a str) -> EngineResult<'a, ()> {
        Box::pin(async move { self.host_relay_close(member_id).await })
    }
}
