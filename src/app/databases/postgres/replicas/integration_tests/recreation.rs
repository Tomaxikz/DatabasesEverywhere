//! Real replica fixtures use the same container spec builder as the daemon, backed by the
//! instance store used by the API. Tests run on ordinary temporary storage with a soft quota.
use super::*;
use crate::{
    config::{DiskLimitMode, DiskLimitSelection, RuntimeConfig},
    databases::postgres::replicas::{DataRoot, DataRoots},
    server::state::InstanceStore,
    subsystems::replicas::{
        engine::ContainerIdentity,
        roots::StoreRoots,
        tests::{build_fixture, config as fixture_config},
    },
};
use futures::future::BoxFuture;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Simulates a crash between removal and creation. While the fault is active, retries find
/// the same absent container. Afterward the normal production spec builder handles recovery.
struct InterruptedRecreation {
    roots: StoreRoots,
    docker: DockerRuntime,
    fail: Arc<AtomicBool>,
}

impl DataRoots for InterruptedRecreation {
    fn root<'a>(&'a self, instance_id: &'a str) -> BoxFuture<'a, Result<DataRoot, String>> {
        self.roots.root(instance_id)
    }

    fn container_spec<'a>(
        &'a self,
        instance_id: &'a str,
        identity: &'a ContainerIdentity,
        relay: Option<&'a Path>,
    ) -> BoxFuture<'a, Result<crate::runtime::docker::DockerInstanceSpec, String>> {
        Box::pin(async move {
            if self.fail.load(Ordering::Acquire) {
                match self.docker.delete(Protocol::Postgres, instance_id).await {
                    Ok(_) => {}
                    Err(error) if error.is_not_found() => {}
                    Err(error) => return Err(error.to_string()),
                }
                return Err("interrupted after removing the container".to_string());
            }
            self.roots
                .container_spec(instance_id, identity, relay)
                .await
        })
    }
}

pub(super) async fn fixture(
    docker: DockerRuntime,
    config: PathConfig,
    fault: Option<Arc<AtomicBool>>,
) -> Fixture {
    if let Ok(filter) = tracing_subscriber::EnvFilter::try_from_default_env() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_test_writer()
            .try_init();
    }
    let store = InstanceStore::default();
    let mut settings = fixture_config(true);
    settings.paths = config.clone();
    settings.disk.mode = DiskLimitMode::SoftScanner;
    settings.disk.selection = DiskLimitSelection::SoftScanner;
    let roots = StoreRoots::new(
        store.clone(),
        Arc::new(RuntimeConfig::new(settings.clone()).expect("config")),
        docker.clone(),
    );
    let roots: Arc<dyn DataRoots> = match fault {
        Some(fail) => Arc::new(InterruptedRecreation {
            roots,
            docker: docker.clone(),
            fail,
        }),
        None => Arc::new(roots),
    };
    let engine = DockerPrimaryEngine::with_host(docker.clone(), config, roots);
    build_fixture(
        tempfile::tempdir().expect("test database"),
        settings,
        None,
        Some(EngineHandle::new(engine)),
        store,
        docker,
    )
    .await
    .expect("fixture")
}

fn copy_helper(
    staging: &Path,
    script: &str,
) -> anyhow::Result<crate::runtime::docker::BackupHelperSpec> {
    use std::os::unix::fs::MetadataExt;
    let owner = staging.metadata()?;
    Ok(crate::runtime::docker::BackupHelperSpec {
        owner: Some((owner.uid(), owner.gid())),
        name: super::super::host::helper_name(&uuid::Uuid::new_v4().simple().to_string()),
        instance_id: uuid::Uuid::new_v4().to_string(),
        image: IMAGE.to_string(),
        socket: None,
        data: None,
        staging_dir: staging.to_path_buf(),
        staging_read_only: false,
        script: script.to_owned(),
        environment: vec![],
        timeout: Duration::from_secs(90),
        max_staging_bytes: 4096,
    })
}

#[tokio::test]
#[ignore = "requires a local Docker daemon and the postgres:18.4 image"]
async fn the_copy_helper_checks_the_mounted_directory_before_writing() -> anyhow::Result<()> {
    use crate::runtime::docker::{BackupHelperError, DockerEnv};
    let docker = DockerRuntime::new(&DaemonConfig::default(), false)?
        .with_node_id("dbev-replica-integration-tests");
    let staging = tempfile::tempdir()?;
    let sentinel = staging.path().join("verified");
    std::fs::write(&sentinel, b"keep")?;
    let mut spec = copy_helper(staging.path(), super::super::host::COPY_SCRIPT)?;
    spec.environment
        .push(DockerEnv::plain("DBE_STAGE_ID", "0:0"));
    let result = docker.run_backup_helper(&spec).await;
    assert!(
        matches!(result, Err(BackupHelperError::Failed { output, .. }) if output.contains("unexpected staging mount"))
    );
    assert_eq!(std::fs::read(sentinel)?, b"keep");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a local Docker daemon and the postgres:18.4 image"]
async fn cancelling_a_running_copy_helper_removes_it_before_its_name_can_be_reused()
-> anyhow::Result<()> {
    let docker = DockerRuntime::new(&DaemonConfig::default(), false)?
        .with_node_id("dbev-replica-integration-tests");
    let staging = tempfile::tempdir()?;
    let mut spec = copy_helper(
        staging.path(),
        "touch /dbev/staging/running && exec sleep 60",
    )?;
    let run = tokio::spawn({
        let runtime = docker.clone();
        let spec = spec.clone();
        async move { runtime.run_backup_helper(&spec).await }
    });
    let started = tokio::time::timeout(Duration::from_secs(30), async {
        while !staging.path().join("running").is_file() && !run.is_finished() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    run.abort();
    let result = run.await;
    docker.remove_backup_helper(&spec.name).await?;
    started?;
    assert!(
        staging.path().join("running").is_file(),
        "the helper exited before its script ran: {result:?}"
    );
    assert!(result.is_err_and(|error| error.is_cancelled()));
    // A replacement with the same name must be able to create, run and clean up normally.
    spec.script = "test -f /dbev/staging/running".to_string();
    docker.run_backup_helper(&spec).await?;
    Ok(())
}
