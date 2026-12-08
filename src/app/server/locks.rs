use std::{
    collections::HashMap,
    sync::{Arc, Weak},
};

use tokio::sync::{Mutex, OwnedMutexGuard};

/// Keyed locks (one per instance, and `replica-proxy:<id>` per replica proxy's topology) and
/// the node-wide creation lock. When more than one is needed they are taken in this order,
/// and never the other way round: creation, then a proxy's topology lock, then instance
/// locks (several instance locks in sorted order). Paths that hold only an instance lock (boot
/// containment, the disabled-stop worker) never wait for a topology lock while holding it.
#[derive(Debug, Clone, Default)]
pub struct InstanceLocks {
    locks: Arc<Mutex<HashMap<String, Weak<Mutex<()>>>>>,
    creation: Arc<Mutex<()>>,
}

impl InstanceLocks {
    pub async fn lock(&self, instance_id: &str) -> OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self.locks.lock().await;
            locks.retain(|_, lock| lock.strong_count() > 0);
            if let Some(lock) = locks.get(instance_id).and_then(Weak::upgrade) {
                lock
            } else {
                let lock = Arc::new(Mutex::new(()));
                locks.insert(instance_id.to_string(), Arc::downgrade(&lock));
                lock
            }
        };
        lock.lock_owned().await
    }

    pub async fn lock_creation(&self) -> OwnedMutexGuard<()> {
        Arc::clone(&self.creation).lock_owned().await
    }

    /// How many tasks hold or wait for the keyed lock: lets a test queue requests behind one
    /// that is paused without sleeping.
    #[cfg(test)]
    pub(crate) fn contenders(&self, instance_id: &str) -> usize {
        self.locks
            .try_lock()
            .ok()
            .and_then(|locks| locks.get(instance_id).and_then(Weak::upgrade))
            .map_or(0, |lock| Arc::strong_count(&lock) - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn same_instance_operations_are_serialized() -> anyhow::Result<()> {
        let locks = InstanceLocks::default();
        let first = locks.lock("inst_one").await;
        let contender = tokio::spawn({
            let locks = locks.clone();
            async move { locks.lock("inst_one").await }
        });
        tokio::task::yield_now().await;
        assert!(!contender.is_finished());

        drop(first);
        contender.await?;

        Ok(())
    }

    #[tokio::test]
    async fn different_instances_can_run_concurrently() -> anyhow::Result<()> {
        let locks = InstanceLocks::default();
        let _first = locks.lock("inst_one").await;

        tokio::time::timeout(std::time::Duration::from_secs(1), locks.lock("inst_two")).await?;

        Ok(())
    }
}
