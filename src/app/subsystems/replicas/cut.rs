//! Every cut that promises to preserve the contents of a database (a switchover, a replica's
//! detach, a new replica's catch-up barrier) is preceded by the same survey of the server it is
//! taken from: unlogged relations and prepared transactions in every retained database cannot be
//! carried by WAL, and a database that cannot be inspected is a refusal.

use super::{engine::MemberTarget, operations::StepError};
use crate::{
    databases::postgres::replicas::identity::ClusterIdentity, routes::http::router::AppState,
};

pub(super) async fn require_preservable(
    state: &AppState,
    server: &MemberTarget,
    cluster: &ClusterIdentity,
) -> Result<(), StepError> {
    let held = state.replica_engine.capacity(server, cluster).await?;
    if held.unlogged_relations > 0 {
        return Err(StepError::refused(
            "unlogged_data_unsupported",
            "The primary holds unlogged tables, whose contents a standby cannot have.",
        ));
    }
    if held.prepared_transactions > 0 {
        return Err(StepError::refused(
            "prepared_transactions_present",
            "Prepared transactions are open on the primary; resolve them first.",
        ));
    }
    Ok(())
}
