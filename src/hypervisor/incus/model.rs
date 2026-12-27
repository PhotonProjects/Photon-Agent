//! The shapes the Incus API answers with.
//!
//! Only the fields the agent reads are modelled, and every one of them is
//! optional: Incus adds keys between releases, and a driver that refused to
//! parse an answer carrying one it had never seen would break on an upgrade
//! that changed nothing it cares about.
//!
//! The one place that is not true is [`Instance`], which is also written back.
//! An instance is reconfigured by reading it whole, changing what the Panel
//! asked for and putting it back, so anything this file forgets would be
//! erased on the next write. That is why [`InstancePut`] keeps `profiles`,
//! `architecture` and the free-form config map intact rather than rebuilding
//! them from the Panel's model.

use std::collections::BTreeMap;

use chrono::Datelike as _;
use serde::{Deserialize, Serialize};

use super::client::Config;

/// Devices of an instance, keyed by the name Incus knows each one by.
pub type Devices = BTreeMap<String, Config>;

/// An instance, as `GET /1.0/instances/{name}` returns it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Instance {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub architecture: String,
    #[serde(default)]
    pub config: Config,
    #[serde(default)]
    pub devices: Devices,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default)]
    pub profiles: Vec<String>,
    /// `Running`, `Stopped`, `Frozen`, `Starting`…
    #[serde(default)]
    pub status: String,
    /// Config with everything the instance's profiles contribute folded in.
    /// What the instance actually runs with, which is not what is written
    /// back.
    #[serde(default)]
    pub expanded_config: Config,
    #[serde(default)]
    pub expanded_devices: Devices,
    /// Cluster member the instance runs on. `none` on a standalone daemon.
    #[serde(default)]
    pub location: String,
    /// `container` or `virtual-machine`.
    #[serde(rename = "type", default)]
    pub kind: String,
    /// Present with `recursion=2`, which is how the whole inventory and its
    /// live usage are read in one call.
    #[serde(default)]
    pub state: Option<InstanceState>,
}

/// The writable half of an instance, which is what a reconfiguration puts.
///
/// Built from an [`Instance`] that was just read, so the fields the Panel does
/// not model travel through untouched.
#[derive(Debug, Clone, Default, Serialize)]
pub struct InstancePut {
    pub architecture: String,
    pub config: Config,
    pub devices: Devices,
    pub ephemeral: bool,
    pub profiles: Vec<String>,
    pub description: String,
    /// Names the snapshot to roll back to. Only set by a rollback, which is a
    /// write of the instance like any other as far as Incus is concerned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restore: Option<String>,
}

impl From<&Instance> for InstancePut {
    fn from(i: &Instance) -> Self {
        Self {
            architecture: i.architecture.clone(),
            config: i.config.clone(),
            devices: i.devices.clone(),
            ephemeral: i.ephemeral,
            profiles: i.profiles.clone(),
            description: i.description.clone(),
            restore: None,
        }
    }
}

/// What a new instance is made of.
#[derive(Debug, Clone, Default, Serialize)]
pub struct InstancesPost {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub description: String,
    pub config: Config,
    pub devices: Devices,
    pub profiles: Vec<String>,
    pub source: InstanceSource,
}

/// Where a new instance comes from.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum InstanceSource {
    /// An empty instance. Only a virtual machine can be built this way; a
    /// container needs a filesystem to start from.
    None {},
    /// An image, named by an alias or a fingerprint, from the local store or
    /// a remote one.
    Image {
        #[serde(skip_serializing_if = "Option::is_none")]
        alias: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        fingerprint: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        server: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        protocol: Option<String>,
    },
    /// Another instance of this daemon.
    Copy {
        source: String,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        instance_only: bool,
        /// Copies the disks instead of sharing them with the source.
        #[serde(skip_serializing_if = "Option::is_none")]
        allow_inconsistent: Option<bool>,
    },
}

impl Default for InstanceSource {
    fn default() -> Self {
        InstanceSource::None {}
    }
}

/// Live state of one instance.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct InstanceState {
    #[serde(default)]
    pub disk: BTreeMap<String, DiskState>,
    #[serde(default)]
    pub memory: MemoryState,
    #[serde(default)]
    pub network: Option<BTreeMap<String, NetworkState>>,
    #[serde(default)]
    pub cpu: CpuState,
    /// Seconds since the instance started. Incus reports `-1` when it is not
    /// running.
    #[serde(default)]
    pub start_time: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
pub struct DiskState {
    #[serde(default)]
    pub usage: i64,
    #[serde(default)]
    pub total: i64,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
pub struct MemoryState {
    #[serde(default)]
    pub usage: i64,
    #[serde(default)]
    pub total: i64,
}

/// Processor time the instance has used, in nanoseconds since it started.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
pub struct CpuState {
    #[serde(default)]
    pub usage: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct NetworkState {
    #[serde(default)]
    pub addresses: Vec<NetworkAddress>,
    #[serde(default)]
    pub counters: NetworkCounters,
    #[serde(default)]
    pub hwaddr: String,
    #[serde(rename = "type", default)]
    pub kind: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct NetworkAddress {
    #[serde(default)]
    pub address: String,
    /// `global`, `link` or `local`.
    #[serde(default)]
    pub scope: String,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
pub struct NetworkCounters {
    #[serde(default)]
    pub bytes_received: i64,
    #[serde(default)]
    pub bytes_sent: i64,
}

/// What a power action asks for.
#[derive(Debug, Clone, Serialize)]
pub struct StatePut {
    /// `start`, `stop`, `restart`, `freeze` or `unfreeze`.
    pub action: &'static str,
    /// Seconds a graceful stop may take. `-1` waits forever, `0` uses the
    /// daemon's own default.
    pub timeout: i64,
    /// Cuts the power rather than asking the guest.
    pub force: bool,
    /// Writes the guest's memory to disk instead of discarding it.
    pub stateful: bool,
}

/// One snapshot of an instance.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Snapshot {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub created_at: Option<String>,
    /// Whether the guest's memory was captured with it.
    #[serde(default)]
    pub stateful: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotsPost {
    pub name: String,
    pub stateful: bool,
}

/// One backup archive of an instance.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Backup {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    /// Whether the instance's snapshots were left out of the archive.
    #[serde(default)]
    pub instance_only: bool,
    /// Whether the storage driver's own fast export was used, which ties the
    /// archive to a storage of the same kind.
    #[serde(default)]
    pub optimized_storage: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupsPost {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compression_algorithm: Option<String>,
    pub instance_only: bool,
    pub optimized_storage: bool,
}

/// A long running operation.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Operation {
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    /// `Pending`, `Running`, `Success`, `Failure` or `Cancelled`.
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub metadata: serde_json::Value,
    #[serde(default)]
    pub err: String,
}

impl Operation {
    /// Whether the operation is still doing its work.
    pub fn running(&self) -> bool {
        matches!(self.status.as_str(), "Pending" | "Running" | "Started" | "")
    }

    /// Why it ended badly, if it did.
    pub fn failure(&self) -> Option<&str> {
        match self.status.as_str() {
            "Failure" | "Cancelled" => Some(if self.err.is_empty() { self.status.as_str() } else { &self.err }),
            _ => None,
        }
    }

    /// The websocket secrets a console operation hands out, one per file
    /// descriptor: `"0"` is the console itself and `"control"` the channel
    /// terminal resizes are sent on.
    pub fn secrets(&self) -> BTreeMap<String, String> {
        self.metadata
            .get("fds")
            .and_then(|f| f.as_object())
            .map(|fds| {
                fds.iter().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).collect::<BTreeMap<_, _>>()
            })
            .unwrap_or_default()
    }
}

/// Identity and capabilities of the daemon, from `GET /1.0`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Server {
    #[serde(default)]
    pub environment: Environment,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Environment {
    #[serde(default)]
    pub kernel_version: String,
    #[serde(default)]
    pub server_clustered: bool,
    #[serde(default)]
    pub server_name: String,
    #[serde(default)]
    pub server_version: String,
}

/// One member of a cluster.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ClusterMember {
    #[serde(default)]
    pub server_name: String,
}

/// A profile, which is a set of config keys and devices several instances
/// share. The `default` one is what an instance gets when the request that
/// made it said nothing about its hardware.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Profile {
    #[serde(default)]
    pub devices: Devices,
}

/// A storage pool.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct StoragePool {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub driver: String,
    #[serde(default)]
    pub status: String,
}

/// How much of a pool is in use, from `/storage-pools/{pool}/resources`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PoolResources {
    #[serde(default)]
    pub space: Space,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
pub struct Space {
    #[serde(default)]
    pub used: u64,
    #[serde(default)]
    pub total: u64,
}

/// A volume on a storage pool.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct StorageVolume {
    #[serde(default)]
    pub name: String,
    /// `container`, `virtual-machine`, `image` or `custom`.
    #[serde(rename = "type", default)]
    pub kind: String,
    /// `filesystem`, `block` or `iso`.
    #[serde(default)]
    pub content_type: String,
    #[serde(default)]
    pub config: Config,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub description: String,
}

/// An image the daemon holds.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Image {
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub aliases: Vec<ImageAlias>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub properties: BTreeMap<String, String>,
    /// `container` or `virtual-machine`.
    #[serde(rename = "type", default)]
    pub kind: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ImageAlias {
    #[serde(default)]
    pub name: String,
}

/// A network the daemon knows about, managed or not.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Network {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// `bridge`, `ovn`, `physical`, `macvlan`…
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub config: Config,
}

/// What the host is made of, from `GET /1.0/resources`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Resources {
    #[serde(default)]
    pub cpu: CpuResources,
    #[serde(default)]
    pub memory: MemoryResources,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CpuResources {
    #[serde(default)]
    pub sockets: Vec<CpuSocket>,
    /// Threads across every socket.
    #[serde(default)]
    pub total: u32,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CpuSocket {
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
pub struct MemoryResources {
    #[serde(default)]
    pub used: u64,
    #[serde(default)]
    pub total: u64,
}

/// Parses one of the daemon's timestamps into a unix time.
///
/// Incus writes RFC 3339, and writes `0001-01-01T00:00:00Z` for "never",
/// which becomes `0` rather than a date two thousand years ago.
pub fn timestamp(value: &Option<String>) -> i64 {
    let Some(text) = value else { return 0 };
    match chrono::DateTime::parse_from_rfc3339(text) {
        Ok(t) if t.year() > 1 => t.timestamp(),
        _ => 0,
    }
}

/// Seconds since an instance started.
///
/// Incus records the moment rather than the duration, and writes the zero
/// date for an instance that is not running.
pub fn uptime_of(state: &InstanceState) -> u64 {
    crate::hypervisor::host::since(timestamp(&state.start_time))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_instance_that_never_started_has_no_uptime() {
        let stopped = InstanceState { start_time: Some("0001-01-01T00:00:00Z".into()), ..Default::default() };
        assert_eq!(uptime_of(&stopped), 0);
        assert_eq!(uptime_of(&InstanceState::default()), 0);
    }

    #[test]
    fn an_operation_knows_when_it_is_over_and_why() {
        let running = Operation { status: "Running".into(), ..Default::default() };
        assert!(running.running() && running.failure().is_none());

        let done = Operation { status: "Success".into(), ..Default::default() };
        assert!(!done.running() && done.failure().is_none());

        let failed = Operation { status: "Failure".into(), err: "Failed to start device".into(), ..Default::default() };
        assert!(!failed.running());
        assert_eq!(failed.failure(), Some("Failed to start device"));

        // Cancelled is not success, however quietly it ended.
        let cancelled = Operation { status: "Cancelled".into(), ..Default::default() };
        assert_eq!(cancelled.failure(), Some("Cancelled"));
    }

    #[test]
    fn a_console_operation_hands_out_one_secret_per_descriptor() {
        let op =
            Operation { metadata: serde_json::json!({"fds": {"0": "aaa", "control": "bbb"}}), ..Default::default() };
        let secrets = op.secrets();
        assert_eq!(secrets.get("0").map(String::as_str), Some("aaa"));
        assert_eq!(secrets.get("control").map(String::as_str), Some("bbb"));
        assert!(Operation::default().secrets().is_empty());
    }

    #[test]
    fn never_is_not_a_date() {
        assert_eq!(timestamp(&Some("2024-03-01T10:00:00Z".into())), 1_709_287_200);
        assert_eq!(timestamp(&Some("0001-01-01T00:00:00Z".into())), 0, "incus writes this for never");
        assert_eq!(timestamp(&None), 0);
        assert_eq!(timestamp(&Some("rubbish".into())), 0);
    }

    #[test]
    fn an_instance_survives_a_key_it_has_never_seen() {
        // A driver that refused an answer carrying a new field would break on
        // an upgrade that changed nothing it reads.
        let json = serde_json::json!({
            "name": "web-01",
            "type": "container",
            "status": "Running",
            "config": {"limits.memory": "2GiB", "user.photon.uuid": "abc"},
            "devices": {"root": {"type": "disk", "path": "/", "pool": "default"}},
            "something_incus_added_last_week": {"nested": true}
        });
        let instance: Instance = serde_json::from_value(json).expect("unknown keys are ignored");
        assert_eq!(instance.name, "web-01");
        assert_eq!(instance.config.get("limits.memory").map(String::as_str), Some("2GiB"));
        assert_eq!(instance.devices["root"]["pool"], "default");
    }

    #[test]
    fn a_write_keeps_what_the_panel_does_not_model() {
        let instance = Instance {
            name: "web-01".into(),
            architecture: "x86_64".into(),
            profiles: vec!["default".into(), "hosting".into()],
            config: Config::from([
                ("limits.memory".into(), "2GiB".into()),
                ("boot.host_shutdown_timeout".into(), "90".into()),
            ]),
            ..Default::default()
        };
        let put = InstancePut::from(&instance);
        assert_eq!(put.profiles, ["default", "hosting"]);
        assert_eq!(put.architecture, "x86_64");
        assert_eq!(
            put.config.get("boot.host_shutdown_timeout").map(String::as_str),
            Some("90"),
            "a key the agent has no opinion about travels through a write untouched"
        );
    }
}
