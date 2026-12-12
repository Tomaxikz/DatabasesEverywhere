use std::sync::{Arc, Mutex};

use super::{
    client::{bucket_endpoint, endpoint_base},
    objects::object_path,
    *,
};
use crate::{
    config::{BackupS3Config, SensitiveString},
    databases::protocol::Protocol,
    server::backup::{
        BackupBundle, BackupLayout, BackupStorage, build_manifest, drivers::DiscardJournal,
        new_backup_id, test_details,
    },
};
use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{HeaderMap, StatusCode},
    response::Response,
};
use http::Method;

mod fixture;
mod listing;
mod retries;
mod wire;

use fixture::Fixture;

const PREFIX: &str = "dbev/instances/inst_one/backups/";

fn config() -> BackupS3Config {
    BackupS3Config {
        bucket: "bkt".to_string(),
        region: "eu-west-1".to_string(),
        access_key_id: "AKID".to_string(),
        secret_access_key: serde_json::from_str::<SensitiveString>("\"secret\"")
            .expect("from str should succeed"),
        ..BackupS3Config::default()
    }
}

#[derive(Default)]
pub(super) struct RecordingJournal(pub(super) Mutex<Vec<PublicationResource>>);

impl PublicationJournal for RecordingJournal {
    fn record<'a>(
        &'a self,
        resource: &'a PublicationResource,
    ) -> BoxFuture<'a, Result<(), BackupStoreError>> {
        self.0
            .lock()
            .expect("lock should succeed")
            .push(resource.clone());
        Box::pin(async { Ok(()) })
    }
}

pub(super) async fn bundle_with_archive(
    root: &std::path::Path,
    instance_id: &str,
    archive: &[u8],
    catalog: bool,
) -> (BackupBundle, StoredBackup) {
    let backup_id = new_backup_id(BackupLayout::Physical);
    let bundle = BackupBundle::create(root, instance_id, &backup_id)
        .await
        .expect("create should succeed");
    tokio::fs::write(&bundle.archive, archive)
        .await
        .expect("write should succeed");
    if catalog {
        bundle
            .write_catalog(br#"{"objects":[]}"#)
            .await
            .expect("write catalog should succeed");
    }
    let manifest = build_manifest(
        backup_id,
        instance_id.to_string(),
        Protocol::Postgres,
        BackupLayout::Physical,
        &bundle.archive,
        catalog,
        test_details(BackupLayout::Physical),
    )
    .await
    .expect("test details should succeed");
    (bundle, manifest)
}

#[tokio::test]
async fn round_trips_a_backup_with_its_catalog() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let (driver, store) = Fixture::start().await;
    let (bundle, manifest) = bundle_with_archive(temp.path(), "inst_one", b"archive", true).await;
    let id = manifest.backup_id.clone();

    driver.commit(&bundle, &manifest, &DiscardJournal).await?;

    assert_eq!(
        store.keys(),
        vec![
            format!("{PREFIX}{id}"),
            format!("{PREFIX}{id}.catalog.json"),
            format!("{PREFIX}{id}.metadata.json"),
        ]
    );
    let listed = driver.list("inst_one").await?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].sha256, manifest.sha256);
    assert_eq!(
        driver.read_catalog("inst_one", &id, 1024).await?,
        Some(br#"{"objects":[]}"#.to_vec())
    );
    let destination = temp.path().join("restored");
    driver.materialize("inst_one", &id, &destination).await?;
    assert_eq!(tokio::fs::read(&destination).await?, b"archive");

    driver.delete("inst_one", &id).await?;
    assert!(store.keys().is_empty());
    assert!(matches!(
        driver.find("inst_one", &id).await,
        Err(BackupStoreError::NotFound)
    ));

    Ok(())
}

#[tokio::test]
async fn failed_delete_marker_leaves_the_backup_restorable() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let (driver, store) = Fixture::start().await;
    let (bundle, manifest) = bundle_with_archive(temp.path(), "inst_one", b"archive", true).await;
    let id = &manifest.backup_id;
    driver.commit(&bundle, &manifest, &DiscardJournal).await?;
    store.fail_once(Method::PUT, driver.metadata_key("inst_one", id)?);

    let error = driver
        .delete("inst_one", id)
        .await
        .expect_err("injected 503");
    assert!(error.to_string().contains("HTTP 503"), "{error}");
    assert_eq!(driver.list("inst_one").await?.len(), 1);
    let restored = temp.path().join("restored");
    driver.materialize("inst_one", id, &restored).await?;
    assert_eq!(tokio::fs::read(restored).await?, b"archive");
    assert!(driver.read_catalog("inst_one", id, 1024).await?.is_some());
    Ok(())
}

#[tokio::test]
async fn interrupted_deletes_hide_the_backup_and_can_be_retried() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    for suffix in ["", ".catalog.json", ".metadata.json"] {
        let (driver, store) = Fixture::start().await;
        let (bundle, manifest) =
            bundle_with_archive(temp.path(), "inst_one", b"archive", true).await;
        let id = &manifest.backup_id;
        driver.commit(&bundle, &manifest, &DiscardJournal).await?;
        store.fail_once(Method::DELETE, format!("{PREFIX}{id}{suffix}"));

        let error = driver
            .delete("inst_one", id)
            .await
            .expect_err("injected 503");
        assert!(error.to_string().contains("HTTP 503"), "{error}");
        let inventory = driver.inventory("inst_one").await?;
        assert!(inventory.backups.is_empty() && inventory.unsupported.is_empty());
        assert!(matches!(
            driver.find("inst_one", id).await,
            Err(BackupStoreError::NotFound)
        ));
        assert!(matches!(
            driver.read_catalog("inst_one", id, 1024).await,
            Err(BackupStoreError::NotFound)
        ));
        let restored = temp.path().join("restored");
        assert!(matches!(
            driver.materialize("inst_one", id, &restored).await,
            Err(BackupStoreError::NotFound)
        ));
        assert!(!restored.exists());
        assert!(!store.keys().is_empty(), "reads must not resume a delete");

        driver.delete("inst_one", id).await?;
        assert!(store.keys().is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn retention_resumes_only_marked_deletes_and_keeps_usable_backups() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let (driver, store) = Fixture::start().await;
    let (old_bundle, old) = bundle_with_archive(temp.path(), "inst_one", b"keep", false).await;
    let (bundle, latest) = bundle_with_archive(temp.path(), "inst_one", b"delete", true).await;
    driver.commit(&old_bundle, &old, &DiscardJournal).await?;
    driver.commit(&bundle, &latest, &DiscardJournal).await?;
    let id = &latest.backup_id;
    store.fail_once(Method::DELETE, driver.catalog_key("inst_one", id)?);
    assert!(driver.delete("inst_one", id).await.is_err());

    // The failed cleanup must not consume a retention slot or authorize deletion of
    // an archive that is still being published.
    let uploading = format!("{PREFIX}in-progress");
    store.insert(uploading.clone(), "upload".into());
    assert!(matches!(
        driver.delete("inst_one", "in-progress").await,
        Err(BackupStoreError::NotFound)
    ));
    let storage = BackupStorage::S3(Box::new(driver));
    let inventory = storage.inventory_for_retention("inst_one").await?;
    assert_eq!(inventory.backups.len(), 1);
    assert_eq!(inventory.backups[0].backup_id, old.backup_id);
    assert!(!store.keys().iter().any(|key| key.contains(id)));
    assert_eq!(store.get(&uploading), "upload");
    Ok(())
}

#[tokio::test]
async fn legacy_missing_archives_do_not_count_towards_retention() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let (driver, store) = Fixture::start().await;
    let (bundle, manifest) = bundle_with_archive(temp.path(), "inst_one", b"archive", true).await;
    let id = &manifest.backup_id;
    driver.commit(&bundle, &manifest, &DiscardJournal).await?;
    let archive = driver.archive_key("inst_one", id)?;
    store.fail_once(Method::HEAD, archive.clone());
    assert!(matches!(
        driver.find("inst_one", id).await,
        Err(BackupStoreError::Remote(_))
    ));
    driver.delete_object(&archive, false).await?;

    assert!(
        driver
            .inventory_for_retention("inst_one")
            .await?
            .backups
            .is_empty()
    );
    assert!(matches!(
        driver.find("inst_one", id).await,
        Err(BackupStoreError::NotFound)
    ));
    assert_eq!(
        store.keys().len(),
        2,
        "missing data is not a deletion marker"
    );
    driver.delete("inst_one", id).await?;
    assert!(store.keys().is_empty());
    Ok(())
}

#[tokio::test]
async fn only_explicit_delete_can_mark_an_unsupported_backup() -> anyhow::Result<()> {
    let (driver, store) = Fixture::start().await;
    let id = "future.physical.tar.gz";
    let archive = driver.archive_key("inst_one", id)?;
    let metadata = driver.metadata_key("inst_one", id)?;
    store.insert(archive.clone(), "archive".into());
    store.insert(metadata, r#"{"schema_version":99}"#.into());
    let inventory = driver.inventory_for_retention("inst_one").await?;
    assert_eq!(inventory.unsupported[0].backup_id, id);
    assert_eq!(store.keys().len(), 2);

    store.fail_once(Method::DELETE, archive);
    assert!(driver.delete("inst_one", id).await.is_err());
    assert!(driver.inventory("inst_one").await?.unsupported.is_empty());
    driver.delete("inst_one", id).await?;
    assert!(store.keys().is_empty());
    Ok(())
}

#[tokio::test]
async fn commit_refuses_an_archive_that_does_not_match_its_manifest() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let (driver, store) = Fixture::start().await;
    let (bundle, mut manifest) =
        bundle_with_archive(temp.path(), "inst_one", b"archive", false).await;
    manifest.sha256 = "00".repeat(32);

    let error = driver
        .commit(&bundle, &manifest, &DiscardJournal)
        .await
        .expect_err("commit should return an error");

    assert!(error.to_string().contains("SHA-256"), "{error}");
    assert!(store.keys().is_empty());

    Ok(())
}

#[tokio::test]
async fn large_archives_use_a_journaled_verified_multipart_upload() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let (driver, store) = Fixture::start().await;
    let archive: Vec<u8> = (0..MULTIPART_THRESHOLD_BYTES + 1)
        .map(|index| (index % 251) as u8)
        .collect();
    let (bundle, manifest) = bundle_with_archive(temp.path(), "inst_one", &archive, false).await;
    let journal = RecordingJournal::default();

    driver.commit(&bundle, &manifest, &journal).await?;

    let archive_key = format!("{PREFIX}{}", manifest.backup_id);
    let recorded = journal
        .0
        .lock()
        .map_err(|_| anyhow::anyhow!("test mutex was poisoned"))?
        .clone();
    assert!(matches!(
        recorded.as_slice(),
        [PublicationResource::S3MultipartUpload { key, upload_id }]
            if *key == archive_key && !upload_id.is_empty()
    ));
    let stored = store.get(&archive_key);
    assert_eq!(stored.as_ref(), archive.as_slice());

    // A changed source fails before the upload completes, and nothing stays.
    let (bundle, mut manifest) =
        bundle_with_archive(temp.path(), "inst_one", &archive, false).await;
    manifest.sha256 = "00".repeat(32);
    assert!(driver.commit(&bundle, &manifest, &journal).await.is_err());
    assert!(
        !store
            .keys()
            .contains(&format!("{PREFIX}{}", manifest.backup_id))
    );

    Ok(())
}

#[tokio::test]
async fn inventory_stays_inside_the_instance_prefix() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let (driver, store) = Fixture::start().await;
    for instance in ["inst_one", "inst_one_b", "inst_two"] {
        let (bundle, manifest) = bundle_with_archive(temp.path(), instance, b"a", false).await;
        driver.commit(&bundle, &manifest, &DiscardJournal).await?;
    }
    // Newer metadata is listed opaquely; a stray object is never a backup.
    let mut newer: serde_json::Value =
        serde_json::from_slice(&driver.get_bytes(&store.keys()[1], 1 << 20).await?)?;
    newer["schema_version"] = 99.into();
    newer["backup_id"] = "zz-newer.physical.tar.gz".into();
    store.insert(
        format!("{PREFIX}zz-newer.physical.tar.gz.metadata.json"),
        serde_json::to_vec(&newer)?.into(),
    );
    store.insert(format!("{PREFIX}orphan"), "x".into());
    let inventory = driver.inventory("inst_one").await?;

    assert_eq!(inventory.backups.len(), 1);
    assert_eq!(inventory.backups[0].instance_id, "inst_one");
    assert_eq!(inventory.unsupported.len(), 1);
    assert_eq!(
        inventory.unsupported[0].backup_id,
        "zz-newer.physical.tar.gz"
    );

    assert_eq!(driver.delete_instance("inst_one").await?, 2);
    let remaining = store.keys();
    assert!(remaining.iter().all(|key| !key.starts_with(PREFIX)));
    assert_eq!(remaining.len(), 4);

    Ok(())
}

#[tokio::test]
async fn purge_aborts_journaled_uploads_and_removes_every_object() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let (driver, store) = Fixture::start().await;
    let (bundle, manifest) = bundle_with_archive(temp.path(), "inst_one", b"a", false).await;
    driver.commit(&bundle, &manifest, &DiscardJournal).await?;
    let archive = format!("{PREFIX}{}", manifest.backup_id);
    let upload_id = driver.client.create_multipart(&archive).await?;
    driver
        .client
        .put_part(&archive, &upload_id, 1, "x".into())
        .await?;
    let resources = [PublicationResource::S3MultipartUpload {
        key: archive.clone(),
        upload_id: upload_id.clone(),
    }];

    driver
        .purge_unpublished("inst_one", &manifest.backup_id, &resources)
        .await?;

    assert!(store.keys().is_empty());
    assert!(driver.client.upload_gone(&archive, &upload_id).await?);
    // With no upload left, a repeated purge only confirms absence.
    driver
        .purge_unpublished("inst_one", &manifest.backup_id, &[])
        .await?;

    Ok(())
}

#[tokio::test]
async fn bounded_reads_refuse_oversized_objects() -> anyhow::Result<()> {
    let (driver, store) = Fixture::start().await;
    let key = format!("{PREFIX}big");
    store.insert(key.clone(), vec![0_u8; 16].into());
    let error = driver
        .get_bytes(&key, 15)
        .await
        .expect_err("get bytes should return an error");

    assert!(error.to_string().contains("exceeded its safety limit"));
    assert_eq!(driver.get_bytes(&key, 16).await?.len(), 16);

    Ok(())
}

#[test]
fn keys_must_be_normalized_object_paths() -> anyhow::Result<()> {
    assert_eq!(object_path(PREFIX)?, PREFIX.trim_end_matches('/'));
    assert_eq!(object_path("a/b c+d")?, "a/b c+d");
    for key in ["a//b", "a/../b", "/a", "a/\u{1}"] {
        assert!(object_path(key).is_err(), "{key}");
    }

    Ok(())
}

#[test]
fn config_maps_onto_identity_and_bucket_endpoints() -> anyhow::Result<()> {
    let cases = [
        // (endpoint, path_style, identity base, bucket endpoint)
        (
            "",
            false,
            "https://bkt.s3.eu-west-1.amazonaws.com/",
            "https://bkt.s3.eu-west-1.amazonaws.com",
        ),
        (
            "",
            true,
            "https://s3.eu-west-1.amazonaws.com/",
            "https://s3.eu-west-1.amazonaws.com/bkt",
        ),
        (
            "http://minio:9000",
            true,
            "http://minio:9000/",
            "http://minio:9000/bkt",
        ),
        (
            "https://r2.example.com/",
            false,
            "https://bkt.r2.example.com/",
            "https://bkt.r2.example.com",
        ),
        (
            "https://gw.example.com/s3/",
            true,
            "https://gw.example.com/s3/",
            "https://gw.example.com/s3/bkt",
        ),
    ];
    for (endpoint, path_style, identity, bucket) in cases {
        let config = BackupS3Config {
            endpoint: endpoint.to_string(),
            path_style,
            ..config()
        };
        let base = endpoint_base(&config)?;
        assert_eq!(base.as_str(), identity, "{endpoint}");
        assert_eq!(bucket_endpoint(&base, &config), bucket, "{endpoint}");
        let driver = S3BackupDriver::new(config)?;
        assert_eq!(driver.identity(), format!("s3:{identity}|bkt|dbev"));
    }

    Ok(())
}

#[test]
fn signed_requests_preserve_s3_key_and_query_encoding() -> anyhow::Result<()> {
    let config = BackupS3Config {
        endpoint: "http://minio:9000".to_string(),
        path_style: true,
        allow_http: true,
        ..config()
    };
    let driver = S3BackupDriver::new(config)?;
    let uploads = &driver.client;
    assert_eq!(
        uploads
            .url("dbev/a b+c", &[("max-parts", "1"), ("uploadId", "x/y")])?
            .as_str(),
        "http://minio:9000/bkt/dbev/a%20b%2Bc?max-parts=1&uploadId=x%2Fy"
    );
    assert_eq!(
        uploads.url("", &[("uploads", "")])?.as_str(),
        "http://minio:9000/bkt?uploads="
    );

    Ok(())
}

struct MockS3 {
    endpoint: String,
    requests: Arc<Mutex<Vec<(String, String, HeaderMap)>>>,
}

async fn mock_s3(respond: fn(&str, &str) -> (StatusCode, Vec<u8>)) -> MockS3 {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let app = Router::new().fallback(move |request: Request| {
        let seen = seen.clone();
        async move {
            let method = request.method().to_string();
            let uri = request.uri().to_string();
            seen.lock().expect("lock should succeed").push((
                method.clone(),
                uri.clone(),
                request.headers().clone(),
            ));
            let (status, body) = respond(&method, &uri);
            Response::builder()
                .status(status)
                .body(Body::from(body))
                .expect("body should succeed")
        }
    });
    MockS3 {
        endpoint: wire::serve(app).await,
        requests,
    }
}

fn mock_driver(mock: &MockS3, max_retries: usize) -> S3BackupDriver {
    S3BackupDriver::new(BackupS3Config {
        endpoint: mock.endpoint.clone(),
        path_style: true,
        allow_http: true,
        max_retries,
        request_timeout_seconds: 5,
        ..config()
    })
    .expect("config should succeed")
}

fn list_page(key: &str) -> Vec<u8> {
    format!(
        "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>{key}</Key>\
         <LastModified>2026-10-18T00:00:00.000Z</LastModified><ETag>\"e\"</ETag>\
         <Size>1</Size></Contents></ListBucketResult>"
    )
    .into_bytes()
}

#[tokio::test]
async fn listings_are_signed_and_must_stay_inside_the_prefix() -> anyhow::Result<()> {
    let mock = mock_s3(|_, uri| {
        let key = if uri.contains("inst_one") {
            "dbev/instances/inst_two/backups/x"
        } else {
            "dbev/instances/inst_three/backups/x.metadata.json"
        };
        (StatusCode::OK, list_page(key))
    })
    .await;
    let driver = mock_driver(&mock, 0);

    let error = driver
        .list_keys(PREFIX)
        .await
        .expect_err("list keys should return an error");

    assert!(
        error
            .to_string()
            .contains("outside the requested backup prefix"),
        "{error}"
    );
    let requests = mock
        .requests
        .lock()
        .map_err(|_| anyhow::anyhow!("test mutex was poisoned"))?;
    let (method, uri, headers) = &requests[0];
    assert_eq!(method, "GET");
    assert!(uri.starts_with("/bkt?"), "{uri}");
    assert!(uri.contains("list-type=2"), "{uri}");
    assert!(
        uri.contains("prefix=dbev%2Finstances%2Finst_one%2Fbackups%2F"),
        "{uri}"
    );
    let authorization = headers["authorization"].to_str()?;
    assert!(
        authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKID/"),
        "{authorization}"
    );
    assert!(authorization.contains("/eu-west-1/s3/aws4_request"));

    Ok(())
}

#[tokio::test]
async fn api_responses_beyond_the_safety_limit_are_refused() {
    let mock = mock_s3(|_, _| {
        let padding = " ".repeat(MAX_RESPONSE_BYTES as usize + 1);
        let mut page = list_page("dbev/instances/inst_one/backups/x");
        page.extend_from_slice(padding.as_bytes());
        (StatusCode::OK, page)
    })
    .await;
    let driver = mock_driver(&mock, 0);

    assert!(driver.list_keys(PREFIX).await.is_err());
}

#[tokio::test]
async fn server_errors_are_retried_up_to_max_retries() -> anyhow::Result<()> {
    let mock = mock_s3(|_, _| (StatusCode::SERVICE_UNAVAILABLE, Vec::new())).await;
    let driver = mock_driver(&mock, 2);

    assert!(driver.get_bytes(&format!("{PREFIX}x"), 10).await.is_err());
    assert_eq!(
        mock.requests
            .lock()
            .map_err(|_| anyhow::anyhow!("test mutex was poisoned"))?
            .len(),
        3
    );

    mock.requests
        .lock()
        .map_err(|_| anyhow::anyhow!("test mutex was poisoned"))?
        .clear();
    let uploads = &driver.client;
    let response = uploads
        .discovery_get("", &[("uploads", "")], "list")
        .await?;
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        mock.requests
            .lock()
            .map_err(|_| anyhow::anyhow!("test mutex was poisoned"))?
            .len(),
        3
    );

    Ok(())
}

#[tokio::test]
async fn missing_objects_map_to_not_found() -> anyhow::Result<()> {
    let mock = mock_s3(|_, _| {
        (
            StatusCode::NOT_FOUND,
            b"<Error><Code>NoSuchKey</Code></Error>".to_vec(),
        )
    })
    .await;
    let driver = mock_driver(&mock, 0);

    assert!(matches!(
        driver.find("inst_one", "a.physical.tar.gz").await,
        Err(BackupStoreError::NotFound)
    ));
    driver.delete_object(&format!("{PREFIX}a"), true).await?;

    Ok(())
}

#[tokio::test]
async fn only_no_such_upload_confirms_an_abort() -> anyhow::Result<()> {
    let mock = mock_s3(|_, uri| {
        let code = if uri.contains("gone") {
            "NoSuchUpload"
        } else {
            "NoSuchBucket"
        };
        (
            StatusCode::NOT_FOUND,
            format!("<Error><Code>{code}</Code></Error>").into_bytes(),
        )
    })
    .await;
    let driver = mock_driver(&mock, 0);
    let uploads = &driver.client;

    assert!(uploads.upload_gone(&format!("{PREFIX}a"), "gone").await?);
    assert!(
        uploads
            .upload_gone(&format!("{PREFIX}a"), "other")
            .await
            .is_err()
    );

    Ok(())
}
