//! Runs a journaled operation to completion on its own task. An HTTP client that gives up
//! must not cancel a half-applied change, and a daemon that is shutting down must not start
//! one it cannot finish.

use std::future::Future;

use crate::routes::http::{response::ApiError, router::AppState};

/// Runs `work` on a task that outlives the request. `guards` (instance lock, admission
/// permit) are held until the work is finished.
pub(super) async fn owned<G, T>(
    state: &AppState,
    guards: G,
    work: impl Future<Output = Result<T, ApiError>> + Send + 'static,
) -> Result<T, ApiError>
where
    G: Send + 'static,
    T: Send + 'static,
{
    let mutation = state
        .daemon_shutdown
        .try_admit_background_mutation()
        .ok_or_else(|| {
            ApiError::ServiceUnavailable(
                "daemon shutdown has started; replica operations are not accepted".to_string(),
            )
        })?;
    tokio::spawn(async move {
        let _mutation = mutation;
        let _guards = guards;
        work.await
    })
    .await
    .map_err(|error| {
        ApiError::Runtime(format!(
            "replica operation supervisor stopped unexpectedly: {error}; the operation is journaled and resumes on retry or restart"
        ))
    })?
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::*;
    use crate::subsystems::replicas::tests::fixture;

    #[tokio::test]
    async fn work_is_refused_before_it_starts_once_shutdown_began_and_survives_a_dropped_caller()
    -> anyhow::Result<()> {
        let fixture = fixture(true).await?;
        // A caller that is dropped does not stop the work it admitted.
        let ran = std::sync::Arc::new(tokio::sync::Notify::new());
        let (started, finished) = (std::sync::Arc::clone(&ran), std::sync::Arc::clone(&ran));
        let state = fixture.state.clone();
        let caller = tokio::spawn(async move {
            owned(&state, (), async move {
                started.notify_one();
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                finished.notify_one();
                Ok::<_, ApiError>(())
            })
            .await
        });
        ran.notified().await;
        caller.abort();
        assert!(caller.await.is_err());
        tokio::time::timeout(std::time::Duration::from_secs(5), ran.notified()).await?;

        fixture.state.daemon_shutdown.trigger();
        let executed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&executed);
        let refused = owned(&fixture.state, (), async move {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok::<_, ApiError>(())
        })
        .await;
        assert_eq!(
            refused.err().map(|error| error.status()),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
        assert!(!executed.load(std::sync::atomic::Ordering::SeqCst));
        Ok(())
    }
}
