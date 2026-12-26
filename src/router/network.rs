//! Address pools and who holds what.

use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::hypervisor::MacAddress;
use crate::machine::Manager;
use crate::router::{ApiError, ApiResult};

/// Every pool this node owns, with how much of each is in use.
pub async fn get_pools(State(manager): State<Arc<Manager>>) -> Json<Value> {
    Json(json!({ "data": manager.network().usage() }))
}

#[derive(Deserialize)]
pub struct BindingQuery {
    /// Restricts the listing to the addresses of one machine.
    pub machine: Option<String>,
}

pub async fn get_bindings(
    State(manager): State<Arc<Manager>>,
    Query(query): Query<BindingQuery>,
) -> Json<Value> {
    let network = manager.network();
    let bindings = match &query.machine {
        Some(machine) => network.bindings_for(machine),
        None => network.bindings(),
    };
    Json(json!({ "data": bindings }))
}

#[derive(Deserialize)]
pub struct AllocateBody {
    /// MAC of the interface the address is for.
    pub mac: String,
    /// Pool to take it from. One of `pool` or `bridge` must be given.
    #[serde(default)]
    pub pool: Option<String>,
    /// Bridge the interface is attached to, when the caller does not care
    /// which of its pools answers.
    #[serde(default)]
    pub bridge: Option<String>,
    /// Machine the address belongs to.
    #[serde(default)]
    pub machine: Option<String>,
    /// A particular address. Absent takes the first free one.
    #[serde(default)]
    pub address: Option<IpAddr>,
}

/// Reserves an address for a machine.
///
/// Reserving again for the same interface replaces the previous reservation,
/// which is how an address is moved without a release first — and what keeps
/// a retried request from failing on its own earlier success.
pub async fn post_binding(
    State(manager): State<Arc<Manager>>,
    Json(body): Json<AllocateBody>,
) -> ApiResult<Json<Value>> {
    let mac: MacAddress =
        body.mac.parse().map_err(|_| ApiError::bad_request(format!("{} is not a MAC address.", body.mac)))?;
    let network = manager.network();

    let binding = match (&body.pool, &body.bridge) {
        (Some(pool), _) => network.allocate(pool, mac, body.machine.as_deref(), body.address),
        (None, Some(bridge)) => network.allocate_on_bridge(bridge, mac, body.machine.as_deref(), body.address),
        (None, None) => return Err(ApiError::bad_request("Either a pool or a bridge must be given.")),
    };
    // Running out of addresses, or asking for one somebody else holds, is the
    // caller's problem to see and act on, not an internal failure.
    let binding = binding.map_err(|e| ApiError::conflict(format!("{e:#}")))?;
    Ok(Json(json!(binding)))
}

/// Gives an address back to its pool.
pub async fn delete_binding(
    State(manager): State<Arc<Manager>>,
    Path(mac): Path<String>,
) -> ApiResult<Json<Value>> {
    let parsed: MacAddress =
        mac.parse().map_err(|_| ApiError::bad_request(format!("{mac} is not a MAC address.")))?;
    let released = manager.network().release(parsed).map_err(ApiError::internal)?;
    match released {
        Some(binding) => Ok(Json(json!({ "released": true, "address": binding.address }))),
        None => Err(ApiError::not_found("No address is held by this interface.")),
    }
}
