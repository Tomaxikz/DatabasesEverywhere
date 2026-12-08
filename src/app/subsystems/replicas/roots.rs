//! Where a member's data lives for the host-side replication work: the directory its
//! container's data bind points at (which is not the instance's own volume when a FUSE quota
//! stands in front of it) and its disk limit. The instance store is the source, so a member that
//! was resized or moved to another enforcement method is found where it is now.

use std::sync::Arc;

use futures::future::BoxFuture;

use crate::{
    config::RuntimeConfig,
    databases::postgres::replicas::{DataRoot, DataRoots},
    server::{disk::DiskLimiter, paths::InstancePaths, state::InstanceStore},
};

pub(crate) struct StoreRoots {
    store: InstanceStore,
    config: Arc<RuntimeConfig>,
    docker: crate::runtime::docker::DockerRuntime,
}

impl StoreRoots {
    pub(crate) fn new(
        store: InstanceStore,
        config: Arc<RuntimeConfig>,
        docker: crate::runtime::docker::DockerRuntime,
    ) -> Self {
        Self {
            store,
            config,
            docker,
        }
    }
}

impl DataRoots for StoreRoots {
    fn root<'a>(&'a self, instance_id: &'a str) -> BoxFuture<'a, Result<DataRoot, String>> {
        Box::pin(async move {
            let metadata = self
                .store
                .get(instance_id)
                .await
                .ok_or_else(|| "the instance is not loaded".to_string())?;
            let paths = InstancePaths::new(&self.config.paths, instance_id)
                .map_err(|error| error.to_string())?;
            let limiter = DiskLimiter::with_fuse_root(
                self.config.disk.clone(),
                self.config.paths.fuse_root(),
            )
            .for_protocol(metadata.protocol)
            .for_persisted_method(&metadata.limits.disk_enforcement_method);
            let path = limiter
                .container_data_path(&paths.data)
                .map_err(|error| error.to_string())?;
            Ok(DataRoot {
                path,
                limit_bytes: metadata.limits.disk_mib.saturating_mul(1 << 20),
            })
        })
    }

    fn container_spec<'a>(
        &'a self,
        instance_id: &'a str,
        identity: &'a super::engine::ContainerIdentity,
        relay: Option<&'a std::path::Path>,
    ) -> BoxFuture<'a, Result<crate::runtime::docker::DockerInstanceSpec, String>> {
        Box::pin(async move {
            let metadata = self
                .store
                .get(instance_id)
                .await
                .ok_or_else(|| "the instance is not loaded".to_string())?;
            let paths = InstancePaths::new(&self.config.paths, instance_id)
                .map_err(|error| error.to_string())?;
            // The same preparation an image replacement does, on the same volume and under the
            // disk enforcement the instance already has.
            let user = crate::subsystems::instances::create::prepare_instance_container_user(
                &self.docker,
                &paths,
                metadata.protocol,
            )
            .await
            .map_err(|error| error.to_string())?;
            let limiter = DiskLimiter::with_fuse_root(
                self.config.disk.clone(),
                self.config.paths.fuse_root(),
            )
            .for_protocol(metadata.protocol)
            .for_persisted_method(&metadata.limits.disk_enforcement_method);
            limiter
                .apply_instance_limit(instance_id, &paths.data, metadata.limits.disk_mib)
                .await
                .map_err(|error| error.to_string())?;
            let data_path = limiter
                .container_data_path(&paths.data)
                .map_err(|error| error.to_string())?;
            let pids = metadata
                .protocol
                .engine()
                .pids_limit(&self.config.security.pids_limits)
                .unwrap_or(self.config.security.pids_limit);
            let password = metadata
                .tenant_password
                .clone()
                .map(secrecy::SecretString::from);
            let mut spec = crate::subsystems::instances::image_update_spec(
                &metadata,
                &paths,
                data_path,
                &identity.image_id,
                password,
                pids,
            )
            .await
            .map_err(|error| error.to_string())?;
            spec.user = Some(user);
            spec.project_id.clone_from(&identity.project_id);
            if let Some(relay) = relay {
                spec.extra_mounts.push(crate::runtime::docker::DockerMount {
                    source: relay.to_path_buf(),
                    target: crate::runtime::docker::RELAY_MOUNT_TARGET.to_string(),
                    read_only: true,
                });
            }
            Ok(spec)
        })
    }
}
