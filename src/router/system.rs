//! What this node is, what it offers, and the few things the Panel changes
//! about it.

use axum::Json;
use axum::extract::{Path, Query, State};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::machine::Manager;
use crate::router::{ApiError, ApiResult};
use crate::stats::Collector;
use crate::{config, jwt, utils};
use std::sync::Arc;

/// Identity, version and inventory summary of this node.
pub async fn get_system(State(manager): State<Arc<Manager>>) -> ApiResult<Json<Value>> {
    let hypervisor = manager.hypervisor();
    let info = hypervisor.info().await?;
    let cfg = config::get();
    Ok(Json(json!({
        "name": cfg.app_name,
        "uuid": cfg.uuid,
        "version": crate::VERSION,
        "uptime": utils::uptime().as_secs(),
        "driver": hypervisor.driver_name(),
        // Which drivers this build carries, so the Panel can tell a node that
        // cannot be switched to another hypervisor from one that can.
        "drivers": crate::hypervisor::DRIVERS,
        "hypervisor": info,
        "capabilities": hypervisor.capabilities(),
        "machines": {
            "id_range": cfg.machines.id_range,
            "storage": cfg.machines.storage,
            "bridge": cfg.machines.bridge,
        },
    })))
}

/// The latest metrics pass.
///
/// Answers 503 rather than blocking until the first pass finishes: a
/// dashboard that opened a second after the agent started is better told to
/// come back than left hanging.
pub async fn get_utilization(State(stats): State<Arc<Collector>>) -> ApiResult<Json<Value>> {
    let snapshot = stats.latest().ok_or_else(|| {
        ApiError::new(axum::http::StatusCode::SERVICE_UNAVAILABLE, "No metrics have been collected yet.")
    })?;
    Ok(Json(json!(*snapshot)))
}

/// The node's recent usage, for a graph that does not need the Panel's
/// database.
pub async fn get_history(State(stats): State<Arc<Collector>>) -> Json<Value> {
    Json(json!({ "data": stats.history() }))
}

/// Everything an administrator would otherwise ask for one at a time when a
/// node misbehaves. Secrets are masked.
pub async fn get_diagnostics(State(manager): State<Arc<Manager>>) -> ApiResult<Json<Value>> {
    let hypervisor = manager.hypervisor();
    let cfg = config::get();
    // A hypervisor that cannot be reached is the single most useful thing a
    // diagnostic can say, so its failure is reported rather than returned.
    let (info, status) = match hypervisor.info().await {
        Ok(info) => {
            let status = hypervisor.node_status(hypervisor.local_node()).await.ok();
            (json!(info), json!(status))
        }
        Err(e) => (json!({ "error": e.to_string() }), Value::Null),
    };
    Ok(Json(json!({
        "version": crate::VERSION,
        "uptime": utils::uptime().as_secs(),
        "configuration_path": config::path().display().to_string(),
        "configuration": cfg.masked(),
        "hypervisor": info,
        "node": status,
        "panel": {
            "configured": !cfg.remote.is_empty(),
            "url": cfg.remote,
        },
        "network": {
            "dhcp": cfg.network.dhcp.enabled,
            "pools": manager.network().usage(),
        },
    })))
}

/// Applies a configuration the Panel pushed.
///
/// Only the keys present in the body change; everything else keeps the value
/// the node already had. That is what makes it safe for the Panel to push a
/// rotated token without knowing, or overwriting, the hypervisor credentials
/// an administrator set locally.
pub async fn post_update(Json(patch): Json<Value>) -> ApiResult<Json<Value>> {
    if config::get().ignore_panel_config_updates {
        return Err(ApiError::forbidden("This node ignores configuration pushed by the panel."));
    }
    if !patch.is_object() {
        return Err(ApiError::bad_request("The configuration must be an object."));
    }

    let mut merged = serde_json::to_value(&*config::get()).map_err(ApiError::internal)?;
    merge(&mut merged, patch);
    let mut updated: config::Config =
        serde_json::from_value(merged).map_err(|e| ApiError::unprocessable(format!("Invalid configuration: {e}")))?;
    updated.normalise();
    updated.validate().map_err(|e| ApiError::unprocessable(format!("Invalid configuration: {e:#}")))?;

    // In memory first so the running agent is already consistent, then to
    // disk: a node that applied a new token and failed to write it still
    // works until it restarts, which is the better of the two failures.
    config::set(updated);
    if let Err(e) = config::save_current() {
        tracing::error!(error = %format!("{e:#}"), "unable to write the configuration pushed by the panel");
        return Err(ApiError::internal(e));
    }
    tracing::info!("applied a configuration pushed by the panel");
    Ok(Json(json!({ "applied": true })))
}

/// Deep merge: an object is merged key by key, anything else replaces.
///
/// A list replaces rather than merging. There is no sensible way to merge
/// `allowed_origins` or a list of address pools element by element, and
/// guessing would quietly keep entries the Panel meant to remove.
fn merge(base: &mut Value, patch: Value) {
    match (base, patch) {
        (Value::Object(base), Value::Object(patch)) => {
            for (key, value) in patch {
                match base.get_mut(&key) {
                    Some(existing) => merge(existing, value),
                    None => {
                        base.insert(key, value);
                    }
                }
            }
        }
        (base, patch) => *base = patch,
    }
}

#[derive(Deserialize)]
pub struct Revoke {
    /// The token's `jti`.
    pub jti: String,
    /// When the token would have expired anyway, so the agent can forget the
    /// entry instead of remembering it for ever.
    #[serde(default)]
    pub expires_at: Option<i64>,
}

/// Invalidates one console token.
///
/// Used when the Panel cancels a console it has already handed out — a user
/// who closed the tab before connecting, a session an administrator ended.
pub async fn post_revoke(Json(body): Json<Revoke>) -> ApiResult<Json<Value>> {
    if body.jti.trim().is_empty() {
        return Err(ApiError::bad_request("A token identifier must be given."));
    }
    jwt::revoke(&body.jti, body.expires_at);
    Ok(Json(json!({ "revoked": true })))
}

#[derive(Deserialize)]
pub struct Deauthorize {
    pub user: String,
}

/// Invalidates every console token issued to a user.
///
/// Called when the Panel removes someone's access. Tokens are short lived but
/// not instant, and a console session is exactly the thing that must not
/// outlive the permission that opened it.
pub async fn post_deauthorize(Json(body): Json<Deauthorize>) -> ApiResult<Json<Value>> {
    if body.user.trim().is_empty() {
        return Err(ApiError::bad_request("A user must be given."));
    }
    jwt::deauthorize_user(&body.user);
    tracing::info!(user = %body.user, "deauthorized a user");
    Ok(Json(json!({ "deauthorized": true })))
}

// --- inventory -------------------------------------------------------------

pub async fn list_nodes(State(manager): State<Arc<Manager>>) -> ApiResult<Json<Value>> {
    let hypervisor = manager.hypervisor();
    Ok(Json(json!({ "data": hypervisor.nodes().await?, "local": hypervisor.local_node() })))
}

pub async fn get_node_status(State(manager): State<Arc<Manager>>, Path(node): Path<String>) -> ApiResult<Json<Value>> {
    Ok(Json(json!(manager.hypervisor().node_status(&node).await?)))
}

pub async fn get_storages(State(manager): State<Arc<Manager>>, Path(node): Path<String>) -> ApiResult<Json<Value>> {
    Ok(Json(json!({ "data": manager.hypervisor().storages(&node).await? })))
}

#[derive(Deserialize)]
pub struct VolumeQuery {
    /// `iso`, `vztmpl`, `backup`, `images`… Absent lists everything.
    pub content: Option<String>,
}

pub async fn get_volumes(
    State(manager): State<Arc<Manager>>,
    Path((node, storage)): Path<(String, String)>,
    Query(query): Query<VolumeQuery>,
) -> ApiResult<Json<Value>> {
    let volumes = manager.hypervisor().volumes(&node, &storage, query.content.as_deref()).await?;
    Ok(Json(json!({ "data": volumes })))
}

pub async fn get_bridges(State(manager): State<Arc<Manager>>, Path(node): Path<String>) -> ApiResult<Json<Value>> {
    Ok(Json(json!({ "data": manager.hypervisor().bridges(&node).await? })))
}

/// Processor models guests may be given.
pub async fn get_cpu_models(State(manager): State<Arc<Manager>>, Path(node): Path<String>) -> ApiResult<Json<Value>> {
    Ok(Json(json!({ "data": manager.hypervisor().cpu_models(&node).await? })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_patch_only_changes_what_it_mentions() {
        let mut base = json!({
            "token": "old",
            "api": { "port": 8090, "ssl": { "enabled": false, "cert": "/etc/cert.pem" } },
            "allowed_origins": ["https://a.example"],
        });
        merge(&mut base, json!({ "token": "new", "api": { "ssl": { "enabled": true } } }));

        assert_eq!(base["token"], "new");
        assert_eq!(base["api"]["ssl"]["enabled"], true);
        assert_eq!(base["api"]["ssl"]["cert"], "/etc/cert.pem", "a key the patch left out keeps its value");
        assert_eq!(base["api"]["port"], 8090);
    }

    #[test]
    fn a_list_is_replaced_rather_than_appended_to() {
        let mut base = json!({ "allowed_origins": ["https://a.example", "https://b.example"] });
        merge(&mut base, json!({ "allowed_origins": ["https://c.example"] }));
        assert_eq!(base["allowed_origins"], json!(["https://c.example"]));
    }

    #[test]
    fn a_patch_may_add_a_key_the_node_did_not_have() {
        let mut base = json!({ "api": {} });
        merge(&mut base, json!({ "api": { "port": 9000 } }));
        assert_eq!(base["api"]["port"], 9000);
    }

    #[test]
    fn a_pushed_configuration_round_trips_through_the_real_type() {
        let mut merged = serde_json::to_value(config::Config::default()).unwrap();
        merge(&mut merged, json!({ "token": "secret", "api": { "port": 9001 } }));
        let updated: config::Config = serde_json::from_value(merged).unwrap();
        assert_eq!(updated.token, "secret");
        assert_eq!(updated.api.port, 9001);
        assert_eq!(updated.machines.id_range, config::Config::default().machines.id_range);
        updated.validate().unwrap();
    }
}
