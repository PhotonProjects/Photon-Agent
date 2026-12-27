//! Machines: creating them, changing them, and everything done to one.
//!
//! Handlers stay thin on purpose. Locking, address bookkeeping, reporting to
//! the Panel and the audit log all live in the manager, so that an operation
//! behaves the same whether it was asked for over HTTP or decided by the
//! reconcile loop.

use std::sync::Arc;

use axum::Json;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::HeaderMap;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::hypervisor::{
    Backup, BackupOptions, CloneOptions, CreateRequest, DeleteOptions, MachineSpec, MigrateOptions, PowerAction,
    RestoreOptions, SnapshotOptions,
};
use crate::machine::import::ImportRequest;
use crate::machine::{Actor, Manager};
use crate::router::{ApiError, ApiResult, client_ip};
use crate::stats::Collector;

/// Who is asking, as far as the Panel told us.
///
/// The Panel passes the user on behalf of whom it is calling in
/// `X-Photon-User`; without it the operation is the Panel's own.
fn actor(headers: &HeaderMap, peer: std::net::SocketAddr) -> Actor {
    let user = headers.get("x-photon-user").and_then(|v| v.to_str().ok()).map(str::to_string);
    Actor { user, ip: Some(client_ip(headers, peer)) }
}

/// A JSON body that may simply not be there.
///
/// `DELETE /machines/{uuid}` and `POST /backups` take options nobody has to
/// supply, and a client that sends no body at all is making a perfectly
/// ordinary request — not one worth a 400 about a missing content type.
pub struct MaybeJson<T>(pub T);

impl<S, T> axum::extract::FromRequest<S> for MaybeJson<T>
where
    T: serde::de::DeserializeOwned + Default,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(request: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        let body = axum::body::Bytes::from_request(request, state)
            .await
            .map_err(|e| ApiError::bad_request(format!("Unreadable body: {e}")))?;
        if body.iter().all(u8::is_ascii_whitespace) {
            return Ok(MaybeJson(T::default()));
        }
        serde_json::from_slice(&body).map(MaybeJson).map_err(|e| ApiError::unprocessable(format!("Invalid body: {e}")))
    }
}

pub async fn list_machines(State(manager): State<Arc<Manager>>) -> ApiResult<Json<Value>> {
    Ok(Json(json!({ "data": manager.list().await? })))
}

pub async fn get_machine(State(manager): State<Arc<Manager>>, Path(machine): Path<String>) -> ApiResult<Json<Value>> {
    Ok(Json(json!(manager.get(&machine).await?)))
}

/// Creates a machine and answers once the hypervisor has finished building
/// it, not once it has accepted the request.
///
/// The Panel asked for a machine, not for a task identifier it would then
/// have to poll; a creation that fails halfway through is an error here
/// rather than a machine in an unknown state there.
pub async fn post_machine(
    State(manager): State<Arc<Manager>>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Json(request): Json<CreateRequest>,
) -> ApiResult<Json<Value>> {
    if request.uuid.trim().is_empty() {
        return Err(ApiError::bad_request("A machine must be given a uuid."));
    }
    let actor = actor(&headers, peer);
    let machine = manager.create(&request, &actor).await?;
    Ok(Json(json!(machine)))
}

/// Guests of the hypervisor that belong to no Panel.
///
/// What the Panel shows when someone asks to link a machine they already
/// have: each entry is a complete machine, so the chooser can say what it is
/// — four cores, two disks, running since Tuesday — rather than just a
/// number.
pub async fn list_importable(State(manager): State<Arc<Manager>>) -> ApiResult<Json<Value>> {
    Ok(Json(json!({ "data": manager.importable().await? })))
}

/// Takes over one of them.
///
/// Answers with the whole machine — specification, snapshots, archives and
/// the addresses the guest reports — because the Panel has nothing on record
/// for a machine it did not create, and this is the one call that fills it in.
pub async fn post_import(
    State(manager): State<Arc<Manager>>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Json(request): Json<ImportRequest>,
) -> ApiResult<Json<Value>> {
    if request.uuid.trim().is_empty() {
        return Err(ApiError::bad_request("A machine must be given a uuid."));
    }
    if request.id.is_empty() || request.id.number() == Some(0) {
        return Err(ApiError::bad_request("The guest to import must be named by its hypervisor id."));
    }
    let actor = actor(&headers, peer);
    Ok(Json(json!(manager.import(&request, &actor).await?)))
}

/// Stops managing a machine, without deleting anything.
///
/// Deliberately not `DELETE`: nothing is destroyed, the guest keeps running,
/// and it can be imported again afterwards.
pub async fn post_release(
    State(manager): State<Arc<Manager>>,
    Path(machine): Path<String>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
) -> ApiResult<Json<Value>> {
    let actor = actor(&headers, peer);
    let released = manager.release(&machine, &actor).await?;
    Ok(Json(json!({ "released": true, "machine": released })))
}

pub async fn patch_machine(
    State(manager): State<Arc<Manager>>,
    Path(machine): Path<String>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Json(spec): Json<MachineSpec>,
) -> ApiResult<Json<Value>> {
    let actor = actor(&headers, peer);
    Ok(Json(json!(manager.reconfigure(&machine, &spec, &actor).await?)))
}

/// Options a deletion may carry in the query string rather than in a body.
#[derive(Debug, Default, Deserialize)]
pub struct DeleteQuery {
    #[serde(default)]
    pub keep_backups: bool,
}

pub async fn delete_machine(
    State(manager): State<Arc<Manager>>,
    Path(machine): Path<String>,
    Query(query): Query<DeleteQuery>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    MaybeJson(mut options): MaybeJson<DeleteOptions>,
) -> ApiResult<Json<Value>> {
    let actor = actor(&headers, peer);
    // Either form says to keep them; a client that sends no body at all still
    // has a way to ask.
    options.keep_backups |= query.keep_backups;
    manager.delete(&machine, &options, &actor).await?;
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
pub struct PowerBody {
    pub action: PowerAction,
}

pub async fn post_power(
    State(manager): State<Arc<Manager>>,
    Path(machine): Path<String>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Json(body): Json<PowerBody>,
) -> ApiResult<Json<Value>> {
    let actor = actor(&headers, peer);
    Ok(Json(json!(manager.power(&machine, body.action, &actor).await?)))
}

/// Usage of one machine, from the last metrics pass.
///
/// Served from the collector rather than asked of the hypervisor: a Panel
/// polling fifty machines must not become fifty calls to the hypervisor every
/// few seconds.
pub async fn get_stats(State(stats): State<Arc<Collector>>, Path(machine): Path<String>) -> ApiResult<Json<Value>> {
    let usage = stats
        .machine(&machine)
        .ok_or_else(|| ApiError::not_found("No metrics have been collected for this machine yet."))?;
    Ok(Json(json!(usage)))
}

/// Interfaces as the guest itself reports them, through the guest agent.
pub async fn get_interfaces(
    State(manager): State<Arc<Manager>>,
    Path(machine): Path<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(json!({ "data": manager.guest_interfaces(&machine).await? })))
}

pub async fn post_clone(
    State(manager): State<Arc<Manager>>,
    Path(machine): Path<String>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Json(options): Json<CloneOptions>,
) -> ApiResult<Json<Value>> {
    if options.uuid.trim().is_empty() {
        return Err(ApiError::bad_request("The copy must be given a uuid."));
    }
    let actor = actor(&headers, peer);
    Ok(Json(json!(manager.clone_machine(&machine, &options, &actor).await?)))
}

pub async fn post_template(
    State(manager): State<Arc<Manager>>,
    Path(machine): Path<String>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
) -> ApiResult<Json<Value>> {
    let actor = actor(&headers, peer);
    Ok(Json(json!(manager.make_template(&machine, &actor).await?)))
}

pub async fn post_migrate(
    State(manager): State<Arc<Manager>>,
    Path(machine): Path<String>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Json(options): Json<MigrateOptions>,
) -> ApiResult<Json<Value>> {
    let actor = actor(&headers, peer);
    Ok(Json(json!(manager.migrate(&machine, &options, &actor).await?)))
}

#[derive(Deserialize)]
pub struct ResizeBody {
    /// New size in bytes. Only growing is possible.
    pub size: u64,
}

pub async fn post_resize_disk(
    State(manager): State<Arc<Manager>>,
    Path((machine, slot)): Path<(String, String)>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Json(body): Json<ResizeBody>,
) -> ApiResult<Json<Value>> {
    if body.size == 0 {
        return Err(ApiError::bad_request("A size must be given."));
    }
    let actor = actor(&headers, peer);
    manager.resize_disk(&machine, &slot, body.size, &actor).await?;
    Ok(Json(json!({ "resized": true })))
}

#[derive(Deserialize)]
pub struct MoveDiskBody {
    pub storage: String,
    /// Deletes the disk from the storage it came from once the copy is done.
    #[serde(default)]
    pub delete_source: bool,
}

pub async fn post_move_disk(
    State(manager): State<Arc<Manager>>,
    Path((machine, slot)): Path<(String, String)>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Json(body): Json<MoveDiskBody>,
) -> ApiResult<Json<Value>> {
    let actor = actor(&headers, peer);
    manager.move_disk(&machine, &slot, &body.storage, body.delete_source, &actor).await?;
    Ok(Json(json!({ "moved": true })))
}

// --- snapshots -------------------------------------------------------------

pub async fn get_snapshots(State(manager): State<Arc<Manager>>, Path(machine): Path<String>) -> ApiResult<Json<Value>> {
    Ok(Json(json!({ "data": manager.snapshots(&machine).await? })))
}

#[derive(Deserialize)]
pub struct SnapshotBody {
    pub name: String,
    #[serde(flatten)]
    pub options: SnapshotOptions,
}

pub async fn post_snapshot(
    State(manager): State<Arc<Manager>>,
    Path(machine): Path<String>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Json(body): Json<SnapshotBody>,
) -> ApiResult<Json<Value>> {
    if body.name.trim().is_empty() {
        return Err(ApiError::bad_request("A snapshot must be given a name."));
    }
    let actor = actor(&headers, peer);
    manager.snapshot_create(&machine, &body.name, &body.options, &actor).await?;
    Ok(Json(json!({ "created": true })))
}

pub async fn delete_snapshot(
    State(manager): State<Arc<Manager>>,
    Path((machine, snapshot)): Path<(String, String)>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
) -> ApiResult<Json<Value>> {
    let actor = actor(&headers, peer);
    manager.snapshot_delete(&machine, &snapshot, &actor).await?;
    Ok(Json(json!({ "deleted": true })))
}

pub async fn post_rollback(
    State(manager): State<Arc<Manager>>,
    Path((machine, snapshot)): Path<(String, String)>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
) -> ApiResult<Json<Value>> {
    let actor = actor(&headers, peer);
    Ok(Json(json!(manager.snapshot_rollback(&machine, &snapshot, &actor).await?)))
}

// --- backups ---------------------------------------------------------------

pub async fn get_backups(State(manager): State<Arc<Manager>>, Path(machine): Path<String>) -> ApiResult<Json<Value>> {
    Ok(Json(json!({ "data": manager.backups(Some(&machine)).await? })))
}

pub async fn post_backup(
    State(manager): State<Arc<Manager>>,
    Path(machine): Path<String>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    MaybeJson(options): MaybeJson<BackupOptions>,
) -> ApiResult<Json<Value>> {
    let actor = actor(&headers, peer);
    let task = manager.backup_create(&machine, &options, &actor).await?;
    Ok(Json(json!({ "created": true, "task": task })))
}

/// Finds an archive of a machine by the identifier the storage gave it.
async fn find_backup(manager: &Manager, machine: &str, backup: &str) -> ApiResult<Backup> {
    manager
        .backups(Some(machine))
        .await?
        .into_iter()
        .find(|b| b.id == backup)
        .ok_or_else(|| ApiError::not_found("No such backup exists for this machine."))
}

pub async fn delete_backup(
    State(manager): State<Arc<Manager>>,
    Path((machine, backup)): Path<(String, String)>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
) -> ApiResult<Json<Value>> {
    let found = find_backup(&manager, &machine, &backup).await?;
    if found.protected {
        return Err(ApiError::conflict("This backup is protected and cannot be deleted."));
    }
    let actor = actor(&headers, peer);
    manager.backup_delete(&found, &actor).await?;
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
pub struct ProtectBody {
    pub protected: bool,
}

pub async fn post_protect(
    State(manager): State<Arc<Manager>>,
    Path((machine, backup)): Path<(String, String)>,
    Json(body): Json<ProtectBody>,
) -> ApiResult<Json<Value>> {
    let found = find_backup(&manager, &machine, &backup).await?;
    manager.backup_protect(&found, body.protected).await?;
    Ok(Json(json!({ "protected": body.protected })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct RestoreBody {
    pub storage: Option<String>,
    pub overwrite: bool,
    pub start: bool,
    pub keep_networks: bool,
}

/// Restores an archive over the machine it was taken from.
pub async fn post_restore(
    State(manager): State<Arc<Manager>>,
    Path((machine, backup)): Path<(String, String)>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    MaybeJson(body): MaybeJson<RestoreBody>,
) -> ApiResult<Json<Value>> {
    // The archive is named in the path; the body only says how to restore it,
    // so a mismatch between the two is impossible by construction.
    let found = find_backup(&manager, &machine, &backup).await?;
    let options = RestoreOptions {
        backup: found.id,
        storage: body.storage,
        overwrite: body.overwrite,
        start: body.start,
        keep_networks: body.keep_networks,
    };
    let actor = actor(&headers, peer);
    Ok(Json(json!(manager.backup_restore(&machine, &options, &actor).await?)))
}

#[derive(Deserialize)]
pub struct BackupQuery {
    /// Restricts the listing to one machine.
    pub machine: Option<String>,
}

/// Every archive held on this node, for the Panel's backup browser.
pub async fn list_backups(
    State(manager): State<Arc<Manager>>,
    Query(query): Query<BackupQuery>,
) -> ApiResult<Json<Value>> {
    Ok(Json(json!({ "data": manager.backups(query.machine.as_deref()).await? })))
}

/// Deletes an archive by its own identifier, machine or no machine.
///
/// An archive kept when its machine was deleted belongs to no machine any
/// more, so the route under one cannot reach it; this is how the Panel
/// clears what it decided to keep.
pub async fn delete_any_backup(
    State(manager): State<Arc<Manager>>,
    Path(backup): Path<String>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
) -> ApiResult<Json<Value>> {
    let found = manager
        .backups(None)
        .await?
        .into_iter()
        .find(|b| b.id == backup)
        .ok_or_else(|| ApiError::not_found("No such backup is held on this node."))?;
    if found.protected {
        return Err(ApiError::conflict("This backup is protected and cannot be deleted."));
    }
    let actor = actor(&headers, peer);
    manager.backup_delete(&found, &actor).await?;
    Ok(Json(json!({ "deleted": true })))
}
