//! A node with no replica rows pays one atomic load on every lifecycle, creation, backup and
//! gateway path: none of them takes the ownership lock, whether the feature is on or off. The
//! lock is held by a writer on another thread while each path runs; a path that needs it
//! cannot finish.

use super::{
    guards,
    tests::{LOGIN, PRIMARY, fixture},
};
use crate::databases::protocol::Protocol;

#[tokio::test]
async fn with_no_replica_rows_no_lifecycle_creation_or_backup_path_takes_the_ownership_lock()
-> anyhow::Result<()> {
    for enabled in [false, true] {
        let fixture = fixture(enabled).await?;
        let ownership = fixture.state.replicas.ownership().clone();
        let state = fixture.state.clone();
        let finished = ownership.finishes_while_write_locked(move || {
            let index = state.replicas.ownership();
            let queries = (
                index.owner_of(PRIMARY).ok().flatten(),
                index.login_owner(LOGIN).ok().flatten(),
                index.members().map(|members| members.len()).ok(),
                index.is_owned(PRIMARY),
                index.is_proxy_login(LOGIN),
                index.is_empty(),
            );
            // Lifecycle (power, delete, resize, image, password, jobs) and backup guards.
            let lifecycle = guards::member_refusal(&state, PRIMARY, "powering it off")
                .map(|refusal| refusal.is_none());
            let backup = futures::executor::block_on(guards::ensure_not_member(
                &state,
                PRIMARY,
                "panel",
                "a manual backup",
            ))
            .is_ok();
            // Creation: an ordinary login, and one in the reserved proxy namespace.
            let ordinary = futures::executor::block_on(guards::ensure_login_available(
                &state,
                Protocol::Postgres,
                "app_user",
            ))
            .is_ok();
            let namespaced = futures::executor::block_on(guards::ensure_login_available(
                &state,
                Protocol::Postgres,
                LOGIN,
            ))
            .is_ok();
            (queries, lifecycle, backup, ordinary, namespaced)
        });
        let Some((queries, lifecycle, backup, ordinary, namespaced)) = finished else {
            anyhow::bail!("enabled={enabled}: a path waited for the ownership lock");
        };
        assert_eq!(queries, (None, None, Some(0), false, false, true));
        assert!(matches!(lifecycle, Ok(true)));
        assert!(backup && ordinary);
        // New ordinary logins in the generated proxy namespace are refused only while the
        // feature is on (documented in config/example.yml); a node without it accepts them.
        assert_eq!(namespaced, !enabled, "enabled={enabled}");
    }
    Ok(())
}

#[tokio::test]
async fn once_a_replica_row_exists_the_same_paths_do_take_the_lock() -> anyhow::Result<()> {
    // The positive control: the check above can tell a path that takes the lock.
    let fixture = fixture(true).await?;
    fixture.proxy().await?;
    let ownership = fixture.state.replicas.ownership().clone();
    let index = ownership.clone();
    assert!(
        ownership
            .finishes_while_write_locked(move || index.owner_of(PRIMARY).ok())
            .is_none()
    );
    let index = ownership.clone();
    assert!(
        ownership
            .finishes_while_write_locked(move || index.login_owner(LOGIN).ok())
            .is_none()
    );
    let index = ownership.clone();
    assert!(
        ownership
            .finishes_while_write_locked(move || index.members().ok())
            .is_none()
    );
    Ok(())
}
