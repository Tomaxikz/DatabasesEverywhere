# CI and local checks

Run on Linux/WSL with the pinned Rust toolchain:

```bash
cargo install --locked cargo-machete --version 0.9.2
bash .github/ci/check.sh pre-push
```

This runs unused-dependency detection, formatting, strict Clippy, source-size
checks, and workspace tests. `cargo-machete` failures block CI and releases;
review any false positives rather than broadly ignoring dependencies.
Use `lint`, `test`, `coverage`, or `audit` instead of `pre-push` for individual checks.
To enable the pre-push hook:

```bash
chmod +x .githooks/pre-push
git config core.hooksPath .githooks
```

## GitHub Actions

Require the final `CI gate` in branch rules. [CI](../workflows/ci.yml) defines
the check matrix; [release](../workflows/release.yml) independently validates
versions and repeats required checks before publishing. Release runs are serialized.
Protect the `production-release` environment with reviewers and main/version-tag refs.

The Linux build workflow handles architecture packaging.
Use the workflows as the source for tool versions, matrices, and deadlines.

## Socket

[socket.yml](../../socket.yml) configures Socket's GitHub App to publish PR
alerts and commit checks without extra dependency overview comments.
Existing organization security rules remain authoritative;
no alert types or source paths are suppressed by this file.

To activate Socket, install or configure the
[Socket Security GitHub App](https://github.com/apps/socket-security) and grant
access to **Tomaxikz/DatabasesEverywhere** only. Repository YAML cannot grant that
access. This integration needs no workflow API-key secret and does not add a
second CLI scanner. Verify that Socket produces a check on a dependency PR
before making that check required in branch rules. Existing `cargo-audit`,
CodeQL, and Trivy checks stay enabled.

## Coverage

The existing Linux test job runs workspace tests under `cargo-llvm-cov` and
retains a separate doctest run on stable Rust. It uploads LCOV, HTML, and text
reports as the `rust-coverage` artifact and adds a summary to the job output.
Coverage percentages are informational: there is no minimum threshold, but
test failures still block CI. Doctests and opt-in external-service tests are
not included in the coverage percentages.

To reproduce locally:

```bash
rustup component add llvm-tools-preview
cargo install --locked cargo-llvm-cov --version 0.9.1
bash .github/ci/check.sh coverage
cargo llvm-cov report --html --output-dir target/coverage
```

## Docker vulnerability gate

Release builds export the Docker image to a local OCI layout with its existing
SBOM and provenance. A checksum-pinned Trivy scans that image before registry
login or publishing. HIGH/CRITICAL vulnerabilities (including those without
fixes) and scanner errors block Docker publishing. The JSON results are kept
as the `docker-vulnerability-report` artifact, including on vulnerability failure.
The `Print image vulnerability report` step also renders those same findings in
the job log after a failed scan, including package names, CVEs, and fixed versions
when available. Missing reports are reported explicitly; printing the report
does not override the failed scan or permit publication.
Skopeo copies the scanned image and attestations with digest preservation;
there is no second build or unscanned push path. This gate applies to Docker
publishing, not the independently published native GitHub release binaries.

## Real database tests

Requires Linux, Docker, Maven, JDK 21, and OpenSSL:

```bash
bash .github/ci/mysql-driver-matrix.sh mysql mysql:8.4 26.10.0
```

The MySQL driver matrix is shared by CI and release.
It checks CLI/JDBC/Hikari, explicit/deferred catalogs, and TLS.

## Replica proxy tests

The proxy lifecycle and physical replication run against real `postgres:18.4` containers
(three instances with different database names and passwords), the daemon's HTTP handlers, its
worker and a real gateway listener: attach, seed with and without `wipe`, relay isolation,
planned switchover under a connected client, rejoin, detach and proxy delete with each member
authenticating with its original credentials, and restarts during the copy and afterwards.
Requires Linux, Docker, the image and `psql`:

```bash
cargo test --locked --lib -- --ignored --test-threads=1 databases::postgres::replicas::integration_tests databases::postgres::integration_tests
```

The end-to-end replica scenarios alone:

```bash
cargo test --locked --lib -- --ignored --test-threads=1 databases::postgres::replicas::integration_tests::physical
```

The unit tests drive every operation through every engine call with the runtime dying there
(`subsystems::replicas::crash_group_tests`); run replica unit tests repeatedly and at high
parallelism with `cargo test --locked --lib subsystems::replicas -- --test-threads=64`.

They are opt-in and not part of the ordinary push gate.

## Shared-pool isolation

Gateway checks need no Docker:

```bash
cargo test --locked --lib gateway::
```

For real PostgreSQL, MySQL, MariaDB, MongoDB, and ClickHouse tenants:

```bash
bash .github/ci/shared-pool-isolation.sh postgres
bash .github/ci/shared-pool-isolation.sh all
```

These cover tenant isolation and backup/restore with peer-data preservation.
Local `all` runs sequentially; cleanup targets managed test containers only.
The shared-pool isolation workflow runs weekly/manually,
**not as an ordinary push/release gate**.

## Online backups without volume snapshots

Requires Linux, Docker, root, `curl`, `jq`, `openssl`, and `ss`:

```bash
cargo build --locked
sudo bash .github/ci/online-backup-e2e.sh all
```

A throwaway daemon (own node id, paths under `/var/lib/dbev-online-e2e` and
`/run/dbev-online-e2e`, ports between 23307 and 29000) runs with `disk.mode: soft_scanner`,
so MySQL, ClickHouse and Qdrant take their native online strategies. Each case
checks the refusal of what a strategy cannot capture, backs up while a writer
keeps writing, then changes the data, restores, and compares fingerprints.
Pass `mysql`, `clickhouse` or `qdrant` for one engine. `DBEV_E2E_KEEP=1` keeps
a failed run; `cleanup` removes it.

For Docker-free provisioning checks with an official ClickHouse 26.4+ binary:

```bash
DBE_CLICKHOUSE_BINARY=/path/to/clickhouse cargo test --locked --lib \
  databases::clickhouse::integration_tests::shared_sql_executes_and_reapplies_on_clickhouse_local \
  -- --exact --ignored
```

This checks SQL execution/reapplication, preserved table data, and access cleanup
in `clickhouse local`, with no listeners or live data. It does not test gateway auth.
Older binaries can use `shared_sql_parses_on_clickhouse` with the same prefix
for syntax only. `hosted_console_config_removes_inherited_file_logging` uses the
same binary variable to test the actual config merge without starting a server.

## FuseQuota mounts

Requires Linux, `/dev/fuse`, and `fusermount3`:

```bash
cargo test --locked --lib --no-run
sudo /path/to/the/printed-test-binary \
  disk::fuse_quota::tests::mounted_helper_enforces_quota_and_reuses_process \
  --exact --ignored
```

Uses disposable data to check append/sync integrity, quota rejection/recovery,
safe helper reuse, and refusal to remount unsafe helpers beneath open files.
Excluded from ordinary CI.

## Native project quotas

Use a disposable Linux host with passwordless sudo, loop/mount privileges,
the pinned Rust toolchain, `xfsprogs`, `e2fsprogs`, and `quota`:

```bash
bash .github/ci/project-quota-smoke.sh xfs
bash .github/ci/project-quota-smoke.sh ext4
```

The weekly/manual project quota workflow checks
adoption, isolation, accounting, exhaustion, resize, and cleanup, temporarily
backing up/restoring XFS project files. Optional `f2fs` needs kernel support
and `f2fs-tools`; use `all` for every backend.

Shared MariaDB uses the pool disk budget. Tenant disk sizes reserve capacity for placement. New tenants can grow beyond their reservation, and a full pool affects every tenant. Existing native tenant quotas keep their enforcement and separate allocation until the tenant is migrated to a fresh pool. The MariaDB engine checks verify that tenant growth is charged to the pool on both XFS and ext4.

## Rootless Podman smoke

The `podman_smoke` job in [CI](../workflows/ci.yml) (named "Rootless Podman
compatibility") runs `.github/ci/podman-smoke.sh` on Linux. The script starts
`podman system service` on `$XDG_RUNTIME_DIR/podman/podman.sock` with
`--cgroup-manager=cgroupfs`, waits for the API to answer `_ping`, then runs the
ignored test `rootless_podman_compatibility_smoke` against it, with a 10-minute
timeout. The test uses one Alpine container. The CI gate requires this job.

To run it locally, use an unprivileged account with Podman 4.3 or newer, the
`newuidmap`/`newgidmap` tools, and a subuid/subgid range, plus the pinned Rust
toolchain:

```bash
bash .github/ci/podman-smoke.sh
```

The job uses the cgroupfs manager, so it does not prove that resource limits
are enforced. It checks API compatibility only.

## Release notes

Empty `release_notes` uses generated notes. To supply a local Markdown file:

```bash
gh workflow run release.yml --ref main -f version=vX.Y.Z \
  -F release_notes=@CHANGELOG.md
```

The version must match Cargo.toml. The notes file need not be committed.

Publishing manually from `main` builds the commit selected when the run starts.
If the version tag already points elsewhere, the workflow archives the original
tag at `archive/releases/<version>/<old-tag-object-id>` and moves the version
tag after the release checks pass. It updates the existing release and its Linux
binaries. Draft runs require a new version or a tag on the selected commit.

GitHub can require `Workflows: write` to create an archive tag on a commit
with older workflow files. For automatic archiving in that case, set
`RELEASE_ARCHIVE_TOKEN` in the `production-release` environment to a
fine-grained token scoped to this repository with `Contents: write` and
`Workflows: write`. Only the archive push uses it. If publication later fails,
the archive can remain and a retry reuses it.

For a one-time recovery, an authorized maintainer can run the archive-only
`git push` printed by the failed tag step, then rerun the failed job.
The job checks the previous version tag before moving it.
