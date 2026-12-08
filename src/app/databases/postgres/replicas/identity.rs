//! What the daemon records about a cluster when its database joins a proxy, and the rules
//! that make a cluster eligible. The record holds identifiers and names only, never secrets.

use serde::{Deserialize, Serialize};

const VERSION: u32 = 1;

/// Stored as the proxy's `cluster_json` while it has a primary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ClusterIdentity {
    pub(crate) v: u32,
    pub(crate) system_identifier: String,
    pub(crate) database: String,
    pub(crate) database_oid: u32,
    pub(crate) owner: String,
    pub(crate) owner_oid: u32,
}

/// What the inspection query reports; every field is checked before a cluster is accepted.
#[derive(Debug, Deserialize)]
struct Inspection {
    system_identifier: String,
    database: String,
    database_oid: u32,
    owner: String,
    owner_oid: u32,
    owner_restricted: bool,
    owner_memberships: u32,
    maintenance_trusted: bool,
    other_databases: Vec<String>,
    tablespaces: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum IdentityError {
    #[error("the database could not be inspected")]
    Unreadable,
    #[error("the database does not match the identity stored for the instance")]
    Mismatch,
    #[error("the database's login role is not restricted to a tenant role")]
    UnrestrictedOwner,
    #[error("the database's login role belongs to other roles")]
    OwnerMemberships,
    #[error("the cluster's maintenance database is not owned by a superuser")]
    UntrustedMaintenance,
    #[error("the cluster holds more than the one application database")]
    ExtraDatabases,
    #[error("the cluster uses tablespaces outside the stock layout")]
    Tablespaces,
}

impl ClusterIdentity {
    /// Parses and validates the inspection output for an instance whose stored identity is
    /// `database` owned by `owner`.
    pub(crate) fn from_inspection(
        json: &str,
        database: &str,
        owner: &str,
    ) -> Result<Self, IdentityError> {
        let inspection: Inspection =
            serde_json::from_str(json).map_err(|_| IdentityError::Unreadable)?;
        if inspection.database != database || inspection.owner != owner {
            return Err(IdentityError::Mismatch);
        }
        if !inspection.owner_restricted {
            return Err(IdentityError::UnrestrictedOwner);
        }
        if inspection.owner_memberships > 0 {
            return Err(IdentityError::OwnerMemberships);
        }
        if !inspection.maintenance_trusted {
            return Err(IdentityError::UntrustedMaintenance);
        }
        if !inspection.other_databases.is_empty() {
            return Err(IdentityError::ExtraDatabases);
        }
        if !inspection.tablespaces.is_empty() {
            return Err(IdentityError::Tablespaces);
        }
        Ok(Self {
            v: VERSION,
            system_identifier: inspection.system_identifier,
            database: inspection.database,
            database_oid: inspection.database_oid,
            owner: inspection.owner,
            owner_oid: inspection.owner_oid,
        })
    }

    /// Whether `other` is the same physical database: the same cluster, the same database and
    /// owner role, by identifier and by name.
    pub(crate) fn same_target(&self, other: &Self) -> bool {
        self.system_identifier == other.system_identifier
            && self.database == other.database
            && self.database_oid == other.database_oid
            && self.owner == other.owner
            && self.owner_oid == other.owner_oid
    }

    pub(crate) fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    pub(crate) fn from_json(json: &str) -> Option<Self> {
        serde_json::from_str::<Self>(json)
            .ok()
            .filter(|cluster| cluster.v == VERSION)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inspection(patch: impl FnOnce(&mut serde_json::Value)) -> String {
        let mut value = serde_json::json!({
            "system_identifier": "7500000000000000001",
            "database": "app_db",
            "database_oid": 16384,
            "owner": "app_user",
            "owner_oid": 16385,
            "owner_restricted": true,
            "owner_memberships": 0,
            "maintenance_trusted": true,
            "other_databases": [],
            "tablespaces": [],
        });
        patch(&mut value);
        value.to_string()
    }

    #[test]
    fn a_stock_single_tenant_cluster_is_accepted_and_round_trips() -> anyhow::Result<()> {
        let cluster = ClusterIdentity::from_inspection(&inspection(|_| {}), "app_db", "app_user")?;
        assert_eq!(cluster.database_oid, 16384);
        assert_eq!(
            ClusterIdentity::from_json(&cluster.to_json()),
            Some(cluster)
        );
        assert_eq!(ClusterIdentity::from_json("{}"), None);
        Ok(())
    }

    #[test]
    fn every_unsupported_layout_has_its_own_refusal() {
        type Patch = Box<dyn FnOnce(&mut serde_json::Value)>;
        let cases: [(Patch, IdentityError); 7] = [
            (
                Box::new(|v| v["database"] = "other".into()),
                IdentityError::Mismatch,
            ),
            (
                Box::new(|v| v["owner"] = "other".into()),
                IdentityError::Mismatch,
            ),
            (
                Box::new(|v| v["owner_restricted"] = false.into()),
                IdentityError::UnrestrictedOwner,
            ),
            (
                Box::new(|v| v["owner_memberships"] = 1.into()),
                IdentityError::OwnerMemberships,
            ),
            (
                Box::new(|v| v["maintenance_trusted"] = false.into()),
                IdentityError::UntrustedMaintenance,
            ),
            (
                Box::new(|v| v["other_databases"] = serde_json::json!(["second"])),
                IdentityError::ExtraDatabases,
            ),
            (
                Box::new(|v| v["tablespaces"] = serde_json::json!(["ts"])),
                IdentityError::Tablespaces,
            ),
        ];
        for (patch, expected) in cases {
            assert_eq!(
                ClusterIdentity::from_inspection(&inspection(patch), "app_db", "app_user"),
                Err(expected.clone()),
                "{expected}"
            );
        }
        assert_eq!(
            ClusterIdentity::from_inspection("not json", "app_db", "app_user"),
            Err(IdentityError::Unreadable)
        );
    }
}
