use std::{collections::HashSet, path::Path};

use super::{METADATA_KEY_SUFFIX, S3BackupDriver, multipart::UploadScope};
use crate::server::backup::{
    BackupBundle, BackupInventory, BackupStoreError, MAX_METADATA_BYTES, StoredBackup,
    UnsupportedBackup,
    drivers::{PublicationJournal, PublicationResource},
    io_error, sha256_file, validate_backup_id,
};

// Replacing the manifest hides the backup in one PUT. Keep this marker until
// both data objects are gone so a retry never has to guess about an unpublished upload.
const DELETE_PENDING: &[u8] = br#"{"dbev_delete_pending":true}"#;

impl S3BackupDriver {
    pub async fn preflight(&self) -> Result<(), BackupStoreError> {
        if self.client.credentials.access_key_id().is_empty()
            || self.client.credentials.secret_access_key().is_empty()
        {
            return Err(BackupStoreError::InvalidConfiguration(
                "S3 credentials are empty".to_string(),
            ));
        }
        Ok(())
    }

    pub async fn commit(
        &self,
        bundle: &BackupBundle,
        manifest: &StoredBackup,
        journal: &dyn PublicationJournal,
    ) -> Result<(), BackupStoreError> {
        manifest.validate(&manifest.instance_id)?;
        let archive_key = self.archive_key(&manifest.instance_id, &manifest.backup_id)?;
        let catalog_key = self.catalog_key(&manifest.instance_id, &manifest.backup_id)?;
        let metadata_key = self.metadata_key(&manifest.instance_id, &manifest.backup_id)?;

        if let Err(error) = self
            .put_file(
                &archive_key,
                &bundle.archive,
                manifest.size_bytes,
                &manifest.sha256,
                journal,
            )
            .await
        {
            // A timed-out PUT can have reached S3 even when the client never
            // received its response. Keep such an object out of the inventory.
            self.cleanup_incomplete(&archive_key, None, None).await;
            return Err(error);
        }
        if manifest.catalog_available {
            let catalog_metadata = tokio::fs::metadata(&bundle.catalog)
                .await
                .map_err(|source| io_error("inspect backup catalog", source))?;
            let catalog_sha = sha256_file(&bundle.catalog).await?;
            if let Err(error) = self
                .put_file(
                    &catalog_key,
                    &bundle.catalog,
                    catalog_metadata.len(),
                    &catalog_sha,
                    journal,
                )
                .await
            {
                // Include the catalog key: its PUT may have committed before a transport error.
                self.cleanup_incomplete(&archive_key, Some(&catalog_key), None)
                    .await;
                return Err(error);
            }
        }
        let metadata = manifest.to_json()?;
        if let Err(error) = self.put_bytes(&metadata_key, metadata).await {
            self.cleanup_incomplete(
                &archive_key,
                manifest.catalog_available.then_some(catalog_key.as_str()),
                Some(&metadata_key),
            )
            .await;
            return Err(error);
        }
        Ok(())
    }

    pub fn identity(&self) -> String {
        format!(
            "s3:{}|{}|{}",
            self.base,
            self.config.bucket,
            self.config.prefix.trim_matches('/')
        )
    }

    pub async fn list(&self, instance_id: &str) -> Result<Vec<StoredBackup>, BackupStoreError> {
        Ok(self.inventory(instance_id).await?.backups)
    }

    pub async fn inventory(&self, instance_id: &str) -> Result<BackupInventory, BackupStoreError> {
        self.scan_inventory(instance_id, false).await
    }

    pub(crate) async fn inventory_for_retention(
        &self,
        instance_id: &str,
    ) -> Result<BackupInventory, BackupStoreError> {
        self.scan_inventory(instance_id, true).await
    }

    async fn scan_inventory(
        &self,
        instance_id: &str,
        resume_deletions: bool,
    ) -> Result<BackupInventory, BackupStoreError> {
        let prefix = self.instance_prefix(instance_id)?;
        let keys = self.list_keys(&prefix).await?;
        let listed: HashSet<_> = keys.iter().map(String::as_str).collect();
        let mut inventory = BackupInventory::default();
        for key in &keys {
            let Some(archive) = key.strip_suffix(METADATA_KEY_SUFFIX) else {
                continue;
            };
            match self.get_manifest_by_key(instance_id, key).await {
                Ok(Some(manifest)) if listed.contains(archive) => inventory.backups.push(manifest),
                // Older daemons could leave a manifest behind after removing the archive.
                // Never prune another backup on its behalf or infer a delete from a listing.
                Ok(Some(manifest)) => tracing::warn!(
                    backup_id = %manifest.backup_id,
                    "ignored S3 backup metadata without a listed archive"
                ),
                Ok(None) => {
                    if resume_deletions && let Some(id) = backup_id_from_metadata_key(&prefix, key)
                    {
                        self.finish_delete(instance_id, &id).await?;
                    }
                }
                Err(BackupStoreError::NotFound) => {}
                // Newer formats are listed opaquely; retention keeps them.
                Err(BackupStoreError::UnsupportedFormat(reason)) => {
                    match backup_id_from_metadata_key(&prefix, key) {
                        Some(backup_id) => inventory.unsupported.push(UnsupportedBackup {
                            backup_id,
                            diagnostic: reason,
                        }),
                        None => tracing::warn!(
                            "ignored unsupported S3 backup metadata with an invalid key"
                        ),
                    }
                }
                Err(error @ (BackupStoreError::InvalidBackupId | BackupStoreError::Corrupt(_))) => {
                    tracing::warn!(
                        %error,
                        "ignored invalid S3 backup metadata"
                    )
                }
                Err(error) => return Err(error),
            }
        }
        Ok(inventory)
    }

    /// Hides metadata first, aborts multipart uploads of archive and catalog, then removes both; any may be absent.
    pub async fn purge_unpublished(
        &self,
        instance_id: &str,
        backup_id: &str,
        resources: &[PublicationResource],
    ) -> Result<(), BackupStoreError> {
        let metadata = self.metadata_key(instance_id, backup_id)?;
        let catalog = self.catalog_key(instance_id, backup_id)?;
        let archive = self.archive_key(instance_id, backup_id)?;
        let journaled = journaled_uploads(resources, &[&archive, &catalog])?;
        self.delete_object(&metadata, true).await?;
        for key in [&archive, &catalog] {
            let uploads = journaled
                .iter()
                .filter(|(upload_key, _)| upload_key == key)
                .map(|(_, upload_id)| (key.clone(), (*upload_id).to_owned()));
            self.purge_multipart_uploads(UploadScope::Exact(key), uploads)
                .await?;
        }
        for key in [catalog, archive] {
            self.delete_object(&key, true).await?;
        }
        Ok(())
    }

    pub async fn find(
        &self,
        instance_id: &str,
        backup_id: &str,
    ) -> Result<StoredBackup, BackupStoreError> {
        let manifest = self.published_manifest(instance_id, backup_id).await?;
        let archive = self.archive_key(instance_id, backup_id)?;
        self.require_object(&archive).await?;
        Ok(manifest)
    }

    async fn published_manifest(
        &self,
        instance_id: &str,
        backup_id: &str,
    ) -> Result<StoredBackup, BackupStoreError> {
        let key = self.metadata_key(instance_id, backup_id)?;
        self.get_manifest_by_key(instance_id, &key)
            .await?
            .ok_or(BackupStoreError::NotFound)
    }

    pub async fn delete(&self, instance_id: &str, backup_id: &str) -> Result<(), BackupStoreError> {
        let metadata = self.metadata_key(instance_id, backup_id)?;
        match self.get_manifest_by_key(instance_id, &metadata).await {
            // Only explicit deletion may remove a backup in a newer format.
            Ok(Some(_)) | Err(BackupStoreError::UnsupportedFormat(_)) => {
                self.put_bytes(&metadata, DELETE_PENDING.to_vec()).await?;
            }
            Ok(None) => {} // A previous attempt already hid the backup.
            Err(error) => return Err(error),
        }
        self.finish_delete(instance_id, backup_id).await
    }

    async fn finish_delete(
        &self,
        instance_id: &str,
        backup_id: &str,
    ) -> Result<(), BackupStoreError> {
        let archive = self.archive_key(instance_id, backup_id)?;
        let catalog = self.catalog_key(instance_id, backup_id)?;
        let metadata = self.metadata_key(instance_id, backup_id)?;
        for key in [archive, catalog, metadata] {
            self.delete_object(&key, true).await?;
        }
        Ok(())
    }

    pub async fn materialize(
        &self,
        instance_id: &str,
        backup_id: &str,
        destination: &Path,
    ) -> Result<(), BackupStoreError> {
        // The download itself checks that the archive exists.
        let manifest = self.published_manifest(instance_id, backup_id).await?;
        let key = self.archive_key(instance_id, backup_id)?;
        self.download_file(&key, destination, &manifest).await
    }

    pub async fn read_catalog(
        &self,
        instance_id: &str,
        backup_id: &str,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, BackupStoreError> {
        let manifest = self.find(instance_id, backup_id).await?;
        if !manifest.catalog_available {
            return Ok(None);
        }
        let key = self.catalog_key(instance_id, backup_id)?;
        self.get_bytes(&key, max_bytes).await.map(Some)
    }

    pub async fn delete_instance(&self, instance_id: &str) -> Result<usize, BackupStoreError> {
        let prefix = self.instance_prefix(instance_id)?;
        // Uploads go first, so a completion that wins the abort race is still listed below.
        // A store that refuses multipart listing (missing permission, unsupported call) must
        // not keep the instance's stored backups alive: remove the objects, then report it.
        let uploads = self
            .purge_multipart_uploads(UploadScope::InstancePrefix(&prefix), [])
            .await;
        let objects = self.delete_instance_objects(&prefix).await;
        uploads?;
        objects
    }

    async fn delete_instance_objects(&self, prefix: &str) -> Result<usize, BackupStoreError> {
        let mut keys = self.list_keys(prefix).await?;
        let published = keys
            .iter()
            .filter(|key| key.ends_with(METADATA_KEY_SUFFIX))
            .count();
        // Hide published entries first, then remove archives, catalogs and orphans.
        keys.sort_by_key(|key| !key.ends_with(METADATA_KEY_SUFFIX));
        for key in keys {
            self.delete_object(&key, true).await?;
        }
        Ok(published)
    }

    /// Only a pending deletion returns `None`. A missing key is still `NotFound`.
    async fn get_manifest_by_key(
        &self,
        instance_id: &str,
        key: &str,
    ) -> Result<Option<StoredBackup>, BackupStoreError> {
        let bytes = self.get_bytes(key, MAX_METADATA_BYTES).await?;
        if bytes == DELETE_PENDING {
            return Ok(None);
        }
        let manifest = StoredBackup::from_json(&bytes, instance_id, "S3 backup metadata").map_err(
            |error| match error {
                BackupStoreError::Corrupt(_) => {
                    BackupStoreError::Corrupt("invalid S3 backup metadata".into())
                }
                BackupStoreError::UnsupportedFormat(_) => BackupStoreError::UnsupportedFormat(
                    "unsupported S3 backup metadata format".into(),
                ),
                other => other,
            },
        )?;
        if self.metadata_key(instance_id, &manifest.backup_id)? != key {
            return Err(BackupStoreError::Corrupt(
                "S3 backup metadata key does not match its backup id".to_string(),
            ));
        }
        Ok(Some(manifest))
    }
}

/// Journaled `(key, upload id)` pairs. A resource of another provider or of
/// a key this backup does not own is never acted on.
fn journaled_uploads<'a>(
    resources: &'a [PublicationResource],
    owned: &[&str],
) -> Result<Vec<(&'a str, &'a str)>, BackupStoreError> {
    resources
        .iter()
        .map(|resource| match resource {
            PublicationResource::S3MultipartUpload { key, upload_id }
                if owned.contains(&key.as_str()) =>
            {
                Ok((key.as_str(), upload_id.as_str()))
            }
            _ => Err(BackupStoreError::Corrupt(
                "publication journal holds a resource this S3 backup does not own".into(),
            )),
        })
        .collect()
}

fn backup_id_from_metadata_key(prefix: &str, key: &str) -> Option<String> {
    let backup_id = key
        .strip_prefix(prefix)?
        .strip_suffix(METADATA_KEY_SUFFIX)?;
    validate_backup_id(backup_id).ok()?;
    Some(backup_id.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_entries_take_their_id_from_the_metadata_key() {
        let prefix = "dbev/instances/inst_one/backups/";
        assert_eq!(
            backup_id_from_metadata_key(
                prefix,
                "dbev/instances/inst_one/backups/new.physical.tar.gz.metadata.json"
            )
            .as_deref(),
            Some("new.physical.tar.gz")
        );
        for key in [
            "dbev/instances/inst_two/backups/new.physical.tar.gz.metadata.json",
            "dbev/instances/inst_one/backups/new.physical.tar.gz",
            "dbev/instances/inst_one/backups/../x.metadata.json",
            "dbev/instances/inst_one/backups/.metadata.json",
        ] {
            assert!(backup_id_from_metadata_key(prefix, key).is_none(), "{key}");
        }
    }

    #[test]
    fn only_journaled_uploads_of_owned_keys_are_aborted() -> anyhow::Result<()> {
        let upload = |key: &str| PublicationResource::S3MultipartUpload {
            key: key.to_string(),
            upload_id: "id".to_string(),
        };
        let owned = ["p/a", "p/a.catalog.json"];
        assert_eq!(
            journaled_uploads(&[upload("p/a")], &owned)?,
            vec![("p/a", "id")]
        );
        assert!(journaled_uploads(&[upload("p/other")], &owned).is_err());
        assert!(
            journaled_uploads(
                &[PublicationResource::KopiaSourcePath("/p".to_string())],
                &owned
            )
            .is_err()
        );

        Ok(())
    }
}
