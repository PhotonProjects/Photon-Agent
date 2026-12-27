//! The Incus driver, which also drives the LXD it was forked from.
//!
//! # How a Panel machine is matched to an Incus one
//!
//! Incus names its instances, and a name is unique within a project for as
//! long as the instance exists. The Panel identifies a machine by a UUID, so
//! the agent writes one onto every instance it owns, in the namespace Incus
//! promises never to interpret:
//!
//! ```text
//! user.photon.uuid: 7f1d2e1e-0000-4000-8000-000000000001
//! ```
//!
//! An instance that carries none belongs to whoever built it. It is never
//! listed as the Panel's, never counted in its metrics, and nothing the Panel
//! asks for can reach it — until it is adopted, which writes that one key and
//! changes nothing else about it.
//!
//! # Projects
//!
//! Every call names a project, and the agent only ever sees inside its own.
//! That is how one daemon hosts a Panel's machines next to the host's own
//! without either being able to see, count or delete the other's.
//!
//! # One call rather than one call per instance
//!
//! `GET /1.0/instances?recursion=2` returns every instance with its full
//! configuration *and* its live state, so the whole inventory and all of its
//! metrics cost one request. Incus is better than Proxmox here, and the
//! driver is shorter for it: there is no second read per machine.
//!
//! # What Incus does not do
//!
//! Told to the Panel through [`Capabilities`] rather than discovered by
//! failing: there are no templates (an instance is copied directly, so there
//! is nothing to turn into a model), no VNC (the graphical console is SPICE),
//! no choice of CPU model, no restoring a backup onto an existing instance —
//! an Incus backup is a tarball, and putting it back creates an instance
//! rather than overwriting one.

mod client;
mod cloudinit;
mod model;
mod spec;

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use futures_util::StreamExt;

use self::client::{Client, escape};
use self::spec::{Defaults, UUID_KEY, kind_name, kind_of, sanitise_name, state_of};
use super::error::{HypervisorError, Result};
use super::host;
use super::types::*;
use super::{
    BackupOptions, Capabilities, CloneOptions, CreateRequest, CreateSource, DeleteOptions, GuestInterface, Hypervisor,
    MigrateOptions, RestoreOptions, SnapshotOptions,
};
use crate::config;

pub struct Driver {
    client: Client,
    /// Cluster member this agent is attached to, or the daemon's own name on
    /// a standalone host.
    node: String,
    /// Whether instances on other members of the cluster are managed too.
    cluster_wide: bool,
    /// Storage pool and network a new device lands on, resolved against what
    /// the daemon actually has the first time one is created.
    defaults: tokio::sync::OnceCell<Defaults>,
    /// Last processor reading of each instance, so a cumulative counter can be
    /// turned into the fraction the Panel shows.
    usage: Mutex<HashMap<String, (Instant, i64)>>,
    /// Last reading of the host's own processors, for the same reason.
    host_usage: Mutex<Option<host::Sample>>,
}

impl Driver {
    pub fn new(cfg: &config::Config) -> anyhow::Result<Self> {
        let node = if cfg.hypervisor.incus.node.is_empty() { host::name() } else { cfg.hypervisor.incus.node.clone() };
        Ok(Self {
            client: Client::new(&cfg.hypervisor.incus)?,
            node,
            cluster_wide: cfg.hypervisor.incus.cluster_wide,
            defaults: tokio::sync::OnceCell::new(),
            usage: Mutex::new(HashMap::new()),
            host_usage: Mutex::new(None),
        })
    }

    /// `/1.0/instances/{name}`, the prefix of almost every call.
    fn base(&self, id: &MachineId) -> String {
        format!("/1.0/instances/{}", escape(id.id.as_str()))
    }

    /// Where a device lands when the request does not say.
    ///
    /// Resolved against the daemon rather than taken from the configuration
    /// as written, because the defaults in it are named for Proxmox — and
    /// because a root disk device Incus accepts has to name a pool. Writing
    /// one without would be refused with "no root device could be found",
    /// which is a confusing way to learn that `machines.storage` says
    /// `local-lvm` on a host that has never heard of it.
    ///
    /// So, in order: what the configuration names if the daemon has it, what
    /// the `default` profile uses, the first pool there is. Nothing at all
    /// only on a daemon with no storage, where there is nothing to choose.
    async fn defaults(&self) -> &Defaults {
        self.defaults
            .get_or_init(|| async {
                let cfg = config::get();
                let pools: Vec<String> = self
                    .client
                    .get::<Vec<model::StoragePool>>("/1.0/storage-pools?recursion=1")
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|p| p.name)
                    .collect();
                let networks: Vec<String> = self
                    .client
                    .get::<Vec<model::Network>>("/1.0/networks?recursion=1")
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|n| matches!(n.kind.as_str(), "bridge" | "ovn"))
                    .map(|n| n.name)
                    .collect();
                let profile: model::Profile = self.client.get("/1.0/profiles/default").await.unwrap_or_default();

                let pool = pick(&cfg.machines.storage, &pools, profile_pool(&profile));
                let network = pick(&cfg.machines.bridge, &networks, profile_network(&profile));
                tracing::debug!(%pool, %network, "where a device lands when a request does not say");
                Defaults { pool, network }
            })
            .await
    }

    /// Every instance of the project, with its configuration.
    async fn instances(&self, with_state: bool) -> Result<Vec<model::Instance>> {
        let recursion = if with_state { 2 } else { 1 };
        self.client.get(&format!("/1.0/instances?recursion={recursion}")).await
    }

    /// Whether this agent is responsible for an instance's member.
    fn ours(&self, location: &str) -> bool {
        // A standalone daemon answers `none`, and a cluster the member's name.
        self.cluster_wide || location.is_empty() || location == "none" || location == self.node
    }

    /// The member an instance runs on, as a node name.
    fn node_of(&self, instance: &model::Instance) -> String {
        match instance.location.as_str() {
            "" | "none" => self.node.clone(),
            member => member.to_string(),
        }
    }

    fn id_of(&self, instance: &model::Instance) -> Option<MachineId> {
        let uuid = instance.config.get(UUID_KEY)?;
        (!uuid.is_empty()).then(|| MachineId {
            uuid: uuid.clone(),
            node: self.node_of(instance),
            id: NativeId::from(instance.name.clone()),
            kind: kind_of(instance),
        })
    }

    /// The address of an instance whether or not it belongs to a Panel, for
    /// the listing that offers one for adoption.
    fn address_of(&self, instance: &model::Instance) -> MachineId {
        MachineId {
            uuid: instance.config.get(UUID_KEY).cloned().unwrap_or_default(),
            node: self.node_of(instance),
            id: NativeId::from(instance.name.clone()),
            kind: kind_of(instance),
        }
    }

    /// Turns an instance into the model the rest of the agent works with.
    fn machine_from(&self, instance: &model::Instance) -> Machine {
        let effective = spec::effective(instance);
        let mut folded = instance.clone();
        // The specification is read from what the instance actually runs
        // with, profiles folded in: a memory limit a profile sets is a memory
        // limit, and reporting an empty one would be a lie.
        folded.config = effective;
        if !instance.expanded_devices.is_empty() {
            folded.devices = instance.expanded_devices.clone();
        }
        Machine {
            id: self.address_of(instance),
            name: instance.name.clone(),
            state: state_of(&instance.status),
            uptime: instance.state.as_ref().map(model::uptime_of).unwrap_or(0),
            // Incus copies an instance directly, so it has no object that is
            // a model and not a machine.
            template: false,
            // An instance held by an operation is reported by the operation,
            // not by a field of its own.
            lock: None,
            tags: spec::tags_of(&instance.config),
            spec: spec::read(&folded),
        }
    }

    /// Reads one instance, with the version needed to write it back.
    async fn read(&self, id: &MachineId) -> Result<(model::Instance, Option<String>)> {
        let (instance, etag): (model::Instance, _) = self.client.get_versioned(&self.base(id)).await?;
        Ok((instance, etag))
    }

    /// Writes an instance back, refusing if it changed since it was read.
    async fn write(&self, id: &MachineId, put: &model::InstancePut, etag: Option<&str>) -> Result<TaskRef> {
        let body = serde_json::to_value(put).map_err(|e| HypervisorError::Invalid(e.to_string()))?;
        let answer = self.client.put(&self.base(id), &body, etag).await?;
        Ok(self.task(answer.operation_id()?))
    }

    fn task(&self, id: String) -> TaskRef {
        TaskRef { id, node: self.node.clone() }
    }

    /// Waits for an operation, used internally where a step depends on the
    /// previous one having finished (starting an instance right after making
    /// it).
    async fn await_task(&self, t: &TaskRef) -> Result<()> {
        let cfg = config::get();
        let interval = std::time::Duration::from_millis(cfg.hypervisor.task_poll_interval);
        let budget = std::time::Duration::from_secs(cfg.hypervisor.task_timeout);
        let started = Instant::now();
        loop {
            let status = self.task_status(t).await?;
            if !status.running {
                return match status.failure() {
                    Some(reason) => Err(HypervisorError::task(&t.id, reason)),
                    None => Ok(()),
                };
            }
            if started.elapsed() >= budget {
                return Err(HypervisorError::TaskTimeout { id: t.id.clone(), waited: started.elapsed() });
            }
            tokio::time::sleep(interval).await;
        }
    }

    /// Changes the power state of an instance.
    async fn set_state(&self, id: &MachineId, state: &model::StatePut) -> Result<TaskRef> {
        let body = serde_json::to_value(state).map_err(|e| HypervisorError::Invalid(e.to_string()))?;
        let answer = self.client.put(&format!("{}/state", self.base(id)), &body, None).await?;
        Ok(self.task(answer.operation_id()?))
    }

    /// The device a slot names, as Incus knows it.
    async fn device_named(&self, id: &MachineId, slot: &str) -> Result<(model::Instance, Option<String>, String)> {
        let (instance, etag) = self.read(id).await?;
        let found = spec::disk_devices(&instance.devices)
            .into_iter()
            .enumerate()
            .find(|(position, (_, device))| {
                let root = device.get("path").map(String::as_str) == Some("/");
                if root { slot == "rootfs" || slot == "root" } else { slot == format!("mp{}", position - 1) }
            })
            .map(|(_, (name, _))| name.clone());
        match found {
            Some(name) => Ok((instance, etag, name)),
            None => Err(HypervisorError::not_found("disk", slot)),
        }
    }
}

/// Chooses where a device lands: what was asked for if it exists, what the
/// profile already uses, or the first thing available.
fn pick(wanted: &str, available: &[String], profile: Option<&String>) -> String {
    if available.iter().any(|n| n == wanted) {
        return wanted.to_string();
    }
    if let Some(from_profile) = profile.filter(|p| available.iter().any(|n| &n == p)) {
        return from_profile.clone();
    }
    available.first().cloned().unwrap_or_default()
}

/// The pool the `default` profile puts a root filesystem on.
fn profile_pool(profile: &model::Profile) -> Option<&String> {
    profile
        .devices
        .values()
        .find(|d| d.get("type").map(String::as_str) == Some("disk") && d.get("path").map(String::as_str) == Some("/"))
        .and_then(|d| d.get("pool"))
}

/// The network the `default` profile attaches an interface to.
fn profile_network(profile: &model::Profile) -> Option<&String> {
    profile
        .devices
        .values()
        .find(|d| d.get("type").map(String::as_str) == Some("nic"))
        .and_then(|d| d.get("network").or_else(|| d.get("parent")))
}

/// What there is to say about one archive beyond when it was taken.
fn notes(backup: &model::Backup) -> Option<String> {
    let expiry = model::timestamp(&backup.expires_at);
    let said = [
        backup.instance_only.then(|| "without the instance's snapshots".to_string()),
        (expiry > 0).then(|| format!("expires at {expiry}")),
    ];
    let said: Vec<String> = said.into_iter().flatten().collect();
    (!said.is_empty()).then(|| said.join(", "))
}

/// A name no instance of the project holds right now.
fn free_name(taken: &[model::Instance], wanted: &str) -> String {
    let base = if wanted.is_empty() { "photon".to_string() } else { wanted.to_string() };
    if !taken.iter().any(|i| i.name == base) {
        return base;
    }
    // A suffix rather than a refusal: the Panel asked for a machine, not for
    // a lecture about a name it cannot see the other users of.
    for suffix in 1..1000u32 {
        let candidate: String = format!("{base}-{suffix}").chars().take(63).collect();
        if !taken.iter().any(|i| i.name == candidate) {
            return candidate;
        }
    }
    format!("photon-{}", &uuid::Uuid::new_v4().simple().to_string()[..12])
}

/// The archive identifier the Panel carries, which has to say both which
/// instance an archive belongs to and what it is called.
fn backup_id(instance: &str, backup: &str) -> String {
    format!("{instance}/{backup}")
}

/// Splits one back apart.
fn split_backup(id: &str) -> Result<(&str, &str)> {
    id.split_once('/').ok_or_else(|| HypervisorError::Invalid(format!("{id} does not name an Incus backup")))
}

/// Whether a refused power action was only asking for what has already
/// happened.
fn already_there(error: &HypervisorError, action: PowerAction) -> bool {
    let text = error.to_string().to_ascii_lowercase();
    match action {
        PowerAction::Stop | PowerAction::Shutdown => text.contains("already stopped") || text.contains("not running"),
        PowerAction::Start => text.contains("already running"),
        _ => false,
    }
}

impl Hypervisor for Driver {
    fn driver_name(&self) -> &'static str {
        "incus"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            kinds: &[MachineKind::Qemu, MachineKind::Container],
            // The graphical console of an Incus virtual machine is SPICE;
            // there is no VNC to offer.
            consoles: &[ConsoleKind::Spice, ConsoleKind::Serial],
            cloud_init: true,
            snapshots: true,
            live_snapshots: true,
            backups: true,
            // An archive is a tarball, and putting it back makes an instance
            // rather than overwriting one.
            restore: false,
            backup_server: false,
            migration: true,
            live_migration: true,
            // Incus copies an instance directly, so nothing has to be turned
            // into a model first.
            templates: false,
            import: true,
            cpu_models: false,
            firewall: false,
            disk_move: false,
        }
    }

    fn local_node(&self) -> &str {
        &self.node
    }

    // --- node and inventory ------------------------------------------------

    async fn info(&self) -> Result<HypervisorInfo> {
        let server: model::Server = self.client.get("/1.0").await?;
        let nodes = self.nodes().await.unwrap_or_else(|_| vec![self.node.clone()]);
        Ok(HypervisorInfo {
            driver: "incus".into(),
            version: server.environment.server_version.clone(),
            node: self.node.clone(),
            nodes,
            cluster: server
                .environment
                .server_clustered
                .then(|| server.environment.server_name.clone())
                .filter(|n| !n.is_empty()),
        })
    }

    async fn nodes(&self) -> Result<Vec<String>> {
        let server: model::Server = self.client.get("/1.0").await?;
        if !server.environment.server_clustered {
            return Ok(vec![self.node.clone()]);
        }
        let members: Vec<model::ClusterMember> = self.client.get("/1.0/cluster/members?recursion=1").await?;
        Ok(members.into_iter().map(|m| m.server_name).filter(|n| !n.is_empty()).collect())
    }

    async fn node_status(&self, node: &str) -> Result<NodeStatus> {
        let resources: model::Resources = self.client.get("/1.0/resources").await?;
        let server: model::Server = self.client.get("/1.0").await?;
        // Incus reports what the host is made of but not how busy it is, so
        // that part is read from the host itself — which the agent is
        // installed on, and which is the only place the answer exists.
        let (cpu, sample) = host::cpu_usage(self.host_usage.lock().ok().and_then(|g| *g));
        if let Ok(mut guard) = self.host_usage.lock() {
            *guard = sample;
        }
        let root = host::root_filesystem();
        Ok(NodeStatus {
            name: node.to_string(),
            uptime: host::uptime(),
            cpu,
            cpu_count: resources.cpu.total,
            cpu_model: resources.cpu.sockets.first().map(|s| s.name.clone()).filter(|n| !n.is_empty()),
            memory_used: resources.memory.used,
            memory_total: resources.memory.total,
            swap_used: host::swap().0,
            swap_total: host::swap().1,
            disk_used: root.0,
            disk_total: root.1,
            load: host::load(),
            kernel: Some(server.environment.kernel_version.clone()).filter(|k| !k.is_empty()),
            version: Some(server.environment.server_version.clone()).filter(|v| !v.is_empty()),
        })
    }

    async fn storages(&self, _node: &str) -> Result<Vec<Storage>> {
        let pools: Vec<model::StoragePool> = self.client.get("/1.0/storage-pools?recursion=1").await?;
        let mut out = Vec::with_capacity(pools.len());
        for pool in pools {
            // Usage is a call of its own, and a pool that will not answer is
            // still a pool worth offering.
            let space: model::PoolResources = self
                .client
                .get(&format!("/1.0/storage-pools/{}/resources", escape(&pool.name)))
                .await
                .unwrap_or_default();
            let shared = matches!(pool.driver.as_str(), "ceph" | "cephfs" | "cephobject" | "linstor");
            out.push(Storage {
                name: pool.name,
                kind: pool.driver,
                // An Incus pool holds anything that can be stored, so saying
                // otherwise would only hide options the daemon would accept.
                content: vec!["rootdir".into(), "images".into(), "backup".into(), "iso".into()],
                total: space.space.total,
                used: space.space.used,
                available: space.space.total.saturating_sub(space.space.used),
                enabled: true,
                active: pool.status.is_empty() || pool.status == "Created",
                shared,
            });
        }
        Ok(out)
    }

    async fn volumes(&self, _node: &str, storage: &str, content: Option<&str>) -> Result<Vec<Volume>> {
        // What a Panel asks for when it wants something to build a machine
        // from is an image, which on Incus is not a volume of a pool.
        if matches!(content, Some("vztmpl" | "iso")) {
            let images: Vec<model::Image> = self.client.get("/1.0/images?recursion=1").await?;
            return Ok(images
                .into_iter()
                .map(|image| Volume {
                    id: image
                        .aliases
                        .first()
                        .map(|a| a.name.clone())
                        .unwrap_or_else(|| image.fingerprint.chars().take(12).collect()),
                    storage: storage.to_string(),
                    content: "vztmpl".into(),
                    size: image.size.max(0) as u64,
                    format: Some(image.kind.clone()).filter(|k| !k.is_empty()),
                    machine_id: None,
                    created: Some(model::timestamp(&image.created_at)).filter(|t| *t > 0),
                    notes: image.properties.get("description").cloned(),
                    protected: false,
                    verified: None,
                    encrypted: false,
                })
                .collect());
        }

        let volumes: Vec<model::StorageVolume> =
            self.client.get(&format!("/1.0/storage-pools/{}/volumes?recursion=1", escape(storage))).await?;
        Ok(volumes
            .into_iter()
            .filter(|v| match content {
                Some("images") => v.kind != "image",
                Some(_) => true,
                None => true,
            })
            .map(|v| Volume {
                id: format!("{}/{}", v.kind, v.name),
                storage: storage.to_string(),
                content: match v.kind.as_str() {
                    "image" => "vztmpl".into(),
                    _ if v.content_type == "iso" => "iso".into(),
                    _ => "images".into(),
                },
                size: v.config.get("size").and_then(|s| spec::bytes(s)).unwrap_or(0),
                format: Some(v.content_type.clone()).filter(|f| !f.is_empty()),
                // A volume belongs to the instance it is named for.
                machine_id: matches!(v.kind.as_str(), "container" | "virtual-machine")
                    .then(|| NativeId::from(v.name.clone())),
                created: Some(model::timestamp(&v.created_at)).filter(|t| *t > 0),
                notes: Some(v.description.clone()).filter(|d| !d.is_empty()),
                protected: false,
                verified: None,
                encrypted: false,
            })
            .collect())
    }

    async fn bridges(&self, _node: &str) -> Result<Vec<Bridge>> {
        let networks: Vec<model::Network> = self.client.get("/1.0/networks?recursion=1").await?;
        Ok(networks
            .into_iter()
            .filter(|n| matches!(n.kind.as_str(), "bridge" | "ovn" | "physical" | "macvlan" | "sriov"))
            .map(|n| Bridge {
                address: n.config.get("ipv4.address").and_then(|a| a.parse().ok()),
                gateway: None,
                ports: n
                    .config
                    .get("bridge.external_interfaces")
                    .map(|p| p.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
                    .unwrap_or_default(),
                vlan_aware: n.config.contains_key("bridge.vlan") || n.kind == "ovn",
                comment: Some(n.description.clone()).filter(|d| !d.is_empty()),
                active: n.status.is_empty() || n.status == "Created",
                name: n.name,
            })
            .collect())
    }

    async fn cpu_models(&self, _node: &str) -> Result<Vec<String>> {
        // An Incus virtual machine is always given the host's processor.
        Ok(Vec::new())
    }

    async fn next_id(&self) -> Result<NativeId> {
        let taken = self.instances(false).await?;
        Ok(NativeId::from(free_name(&taken, "photon")))
    }

    // --- machines ----------------------------------------------------------

    async fn list(&self) -> Result<Vec<Machine>> {
        Ok(self
            .instances(false)
            .await?
            .iter()
            .filter(|i| self.id_of(i).is_some() && self.ours(&i.location))
            .map(|i| self.machine_from(i))
            .collect())
    }

    async fn discover(&self) -> Result<Vec<Machine>> {
        Ok(self
            .instances(false)
            .await?
            .iter()
            .filter(|i| self.id_of(i).is_none() && self.ours(&i.location))
            .map(|i| self.machine_from(i))
            .collect())
    }

    async fn resolve(&self, uuid: &str) -> Result<MachineId> {
        self.instances(false)
            .await?
            .iter()
            .filter_map(|i| self.id_of(i))
            .find(|id| id.uuid == uuid)
            .ok_or_else(|| HypervisorError::not_found("machine", uuid))
    }

    async fn get(&self, id: &MachineId) -> Result<Machine> {
        let (instance, _) = self.read(id).await?;
        let mut machine = self.machine_from(&instance);
        // The caller already knows which machine it asked for, and an
        // instance that has just been adopted may still answer without the
        // identifier if the read raced the write.
        if machine.id.uuid.is_empty() {
            machine.id.uuid = id.uuid.clone();
        }
        Ok(machine)
    }

    async fn adopt(&self, id: &MachineId, uuid: &str) -> Result<()> {
        // A merge rather than a write of the whole instance: nothing else
        // about the guest is read, touched or risked.
        let body = serde_json::json!({ "config": { UUID_KEY: uuid } });
        self.client.patch(&self.base(id), &body).await?;
        Ok(())
    }

    async fn release(&self, id: &MachineId) -> Result<()> {
        // Taking a key away needs the whole object: a merge can only add.
        let (instance, etag) = self.read(id).await?;
        let mut put = model::InstancePut::from(&instance);
        put.config.remove(UUID_KEY);
        self.write(id, &put, etag.as_deref()).await?;
        Ok(())
    }

    async fn create(&self, req: &CreateRequest) -> Result<(MachineId, TaskRef)> {
        let taken = self.instances(false).await?;
        let wanted = match &req.id {
            Some(given) if !given.is_empty() => sanitise_name(given.as_str()),
            _ => sanitise_name(&req.spec.name),
        };
        let name = free_name(&taken, &wanted);
        let id = MachineId {
            uuid: req.uuid.clone(),
            node: req.node.clone().unwrap_or_else(|| self.node.clone()),
            id: NativeId::from(name.clone()),
            kind: req.kind,
        };

        // A copy is its own source rather than a separate endpoint, so unlike
        // Proxmox there is nothing special to do for one here.
        let source = match &req.source {
            CreateSource::Blank if req.kind == MachineKind::Container => {
                return Err(HypervisorError::Invalid(
                    "an Incus container needs an image to unpack; name one as the source".into(),
                ));
            }
            CreateSource::Blank => model::InstanceSource::None {},
            CreateSource::Image { volume } => image_source(volume),
            // Incus has no linked clone: a copy stands on its own, and `full`
            // names a choice the daemon does not offer.
            CreateSource::Clone { from, snapshot, .. } => model::InstanceSource::Copy {
                source: match snapshot {
                    Some(snapshot) => format!("{}/{snapshot}", from.id),
                    None => from.id.to_string(),
                },
                instance_only: false,
                allow_inconsistent: None,
            },
            CreateSource::Restore { .. } => {
                return Err(HypervisorError::Unsupported(
                    "building a machine from a backup archive, which Incus imports as a tarball rather than through \
                     its API",
                ));
            }
        };

        // A copy arrives configured, and the request only says what should be
        // different about it. Writing the request whole would hand the copy a
        // single core and no disks.
        let copying = matches!(req.source, CreateSource::Clone { .. });
        let blank = model::Instance { name: name.clone(), kind: kind_name(req.kind).into(), ..Default::default() };
        let (mut config, devices) = if copying {
            (blank.config.clone(), blank.devices.clone())
        } else {
            spec::write(&req.spec, req.kind, &blank, self.defaults().await)
        };
        config.insert(UUID_KEY.into(), req.uuid.clone());

        let body = model::InstancesPost {
            name: name.clone(),
            kind: kind_name(req.kind),
            description: req.spec.description.clone().unwrap_or_default(),
            config,
            devices,
            // The default profile carries a root disk and an interface, which
            // is what an instance the request said nothing about should get.
            profiles: vec!["default".into()],
            source,
        };
        let body = serde_json::to_value(&body).map_err(|e| HypervisorError::Invalid(e.to_string()))?;
        let path = match &req.node {
            Some(target) if target != &self.node => format!("/1.0/instances?target={}", escape(target)),
            _ => "/1.0/instances".to_string(),
        };
        let answer = self.client.post(&path, &body).await?;
        let task = self.task(answer.operation_id()?);
        tracing::info!(machine = %id, task = %task.id, "creating an instance");

        if copying {
            self.await_task(&task).await?;
            let copied = self.get(&id).await?.spec;
            self.reconfigure(&id, &req.spec.over(&copied)).await?;
        }
        if req.start {
            self.await_task(&task).await?;
            self.set_state(&id, &model::StatePut { action: "start", timeout: 0, force: false, stateful: false })
                .await?;
        }
        Ok((id, task))
    }

    async fn reconfigure(&self, id: &MachineId, wanted: &MachineSpec) -> Result<()> {
        let (instance, etag) = self.read(id).await?;
        // An interface sent without its hardware address would otherwise lose
        // the one the daemon handed it, and the guest would see a new card.
        let wanted = keep_hardware_addresses(wanted, &instance);
        let (config, devices) = spec::write(&wanted, kind_of(&instance), &instance, self.defaults().await);

        let mut put = model::InstancePut::from(&instance);
        put.config = config;
        put.devices = devices;
        // The identifier is the agent's and is never the specification's to
        // change: a Panel that sends a machine back must not be able to make
        // it answer to another name.
        match instance.config.get(UUID_KEY) {
            Some(uuid) => put.config.insert(UUID_KEY.into(), uuid.clone()),
            None => put.config.remove(UUID_KEY),
        };
        if let Some(description) = &wanted.description {
            put.description = description.clone();
        }

        let task = self.write(id, &put, etag.as_deref()).await?;
        self.await_task(&task).await
    }

    async fn delete(&self, id: &MachineId, opts: &DeleteOptions) -> Result<TaskRef> {
        if opts.force {
            // Incus refuses to delete an instance that is running or marked
            // as protected, and `force` is the Panel saying it means it.
            let (instance, etag) = self.read(id).await?;
            if spec::truth(instance.config.get("security.protection.delete")) {
                let mut put = model::InstancePut::from(&instance);
                put.config.remove("security.protection.delete");
                let task = self.write(id, &put, etag.as_deref()).await?;
                self.await_task(&task).await?;
            }
            if state_of(&instance.status).is_running() {
                let stop = self
                    .set_state(id, &model::StatePut { action: "stop", timeout: 0, force: true, stateful: false })
                    .await?;
                self.await_task(&stop).await?;
            }
        }
        let answer = self.client.delete(&self.base(id)).await?;
        Ok(self.task(answer.operation_id()?))
    }

    async fn clone_machine(&self, id: &MachineId, opts: &CloneOptions) -> Result<(MachineId, TaskRef)> {
        let taken = self.instances(false).await?;
        let wanted = match (&opts.id, &opts.name) {
            (Some(given), _) if !given.is_empty() => sanitise_name(given.as_str()),
            (_, Some(name)) => sanitise_name(name),
            _ => sanitise_name(&format!("{}-copy", id.id)),
        };
        let name = free_name(&taken, &wanted);
        let copy = MachineId {
            uuid: opts.uuid.clone(),
            node: id.node.clone(),
            id: NativeId::from(name.clone()),
            kind: id.kind,
        };

        let source = match &opts.snapshot {
            Some(snapshot) => format!("{}/{snapshot}", id.id),
            None => id.id.to_string(),
        };
        let body = serde_json::json!({
            "name": name,
            "description": opts.description.clone().unwrap_or_default(),
            // The copy is the Panel's own machine and answers to its own
            // identifier, never the one it was copied from.
            "config": { UUID_KEY: opts.uuid.clone() },
            "profiles": serde_json::Value::Null,
            "source": {
                "type": "copy",
                "source": source,
                // A snapshot of the source is a snapshot of a machine that no
                // longer is this one.
                "instance_only": true,
            },
        });
        let mut body = body;
        // `null` profiles would be written as a removal; leaving the key out
        // makes the copy keep the source's.
        body.as_object_mut().map(|o| o.remove("profiles"));
        let path = match &opts.target_node {
            Some(target) if target != &self.node => format!("/1.0/instances?target={}", escape(target)),
            _ => "/1.0/instances".to_string(),
        };
        let answer = self.client.post(&path, &body).await?;
        Ok((copy, self.task(answer.operation_id()?)))
    }

    async fn make_template(&self, _id: &MachineId) -> Result<TaskRef> {
        Err(HypervisorError::Unsupported(
            "turning a machine into a template: Incus copies an instance directly, so there is nothing to turn one \
             into",
        ))
    }

    async fn resize_disk(&self, id: &MachineId, slot: &str, size: u64) -> Result<TaskRef> {
        let (instance, etag, device) = self.device_named(id, slot).await?;
        let current = instance.devices.get(&device).and_then(|d| d.get("size")).and_then(|s| spec::bytes(s));
        if current.is_some_and(|c| c > size) {
            return Err(HypervisorError::Invalid(format!(
                "a disk can only grow: {slot} already holds {}",
                crate::utils::human_bytes(current.unwrap_or(0))
            )));
        }
        let mut put = model::InstancePut::from(&instance);
        put.devices.entry(device).or_default().insert("size".into(), format!("{size}B"));
        self.write(id, &put, etag.as_deref()).await
    }

    async fn move_disk(&self, _id: &MachineId, _slot: &str, _storage: &str, _delete_source: bool) -> Result<TaskRef> {
        Err(HypervisorError::Unsupported(
            "moving one disk between storage pools: Incus moves a whole instance, and only while it is stopped",
        ))
    }

    async fn migrate(&self, id: &MachineId, opts: &MigrateOptions) -> Result<TaskRef> {
        let body = serde_json::json!({
            "name": id.id.as_str(),
            "migration": true,
            "live": opts.online,
            "instance_only": false,
        });
        let path = format!("{}?target={}", self.base(id), escape(&opts.target_node));
        let answer = self.client.post(&path, &body).await?;
        Ok(self.task(answer.operation_id()?))
    }

    async fn power(&self, id: &MachineId, action: PowerAction, timeout: Option<u64>) -> Result<Option<TaskRef>> {
        let cfg = config::get();
        let graceful = timeout.unwrap_or(cfg.machines.shutdown_timeout) as i64;
        let state = match action {
            PowerAction::Start => model::StatePut { action: "start", timeout: 0, force: false, stateful: false },
            PowerAction::Shutdown => {
                model::StatePut { action: "stop", timeout: graceful, force: false, stateful: false }
            }
            PowerAction::Stop => model::StatePut { action: "stop", timeout: 0, force: true, stateful: false },
            PowerAction::Reboot => {
                model::StatePut { action: "restart", timeout: graceful, force: false, stateful: false }
            }
            PowerAction::Reset => model::StatePut { action: "restart", timeout: 0, force: true, stateful: false },
            PowerAction::Pause => model::StatePut { action: "freeze", timeout: 0, force: false, stateful: false },
            PowerAction::Resume => model::StatePut { action: "unfreeze", timeout: 0, force: false, stateful: false },
            // Incus writes the memory of a virtual machine to disk when it is
            // stopped statefully, which is what suspending means here.
            PowerAction::Suspend => model::StatePut { action: "stop", timeout: 0, force: false, stateful: true },
        };
        match self.set_state(id, &state).await {
            Ok(task) => Ok(Some(task)),
            Err(e) if already_there(&e, action) => {
                tracing::debug!(machine = %id, action = action.as_str(), "the machine was already there");
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    // --- metrics -----------------------------------------------------------

    async fn stats(&self) -> Result<Vec<MachineStats>> {
        let instances = self.instances(true).await?;
        let now = Instant::now();
        let mut previous =
            self.usage.lock().map_err(|_| HypervisorError::Decode("the usage index is poisoned".into()))?;
        let mut out = Vec::with_capacity(instances.len());

        for instance in &instances {
            let Some(id) = self.id_of(instance) else { continue };
            if !self.ours(&instance.location) {
                continue;
            }
            let state = instance.state.clone().unwrap_or_default();
            let read = spec::read(instance);
            // A guest with no limit of its own sees every processor the host
            // has, which is what its usage has to be measured against.
            let cpu_count = if read.cpu.cores > 0 { read.cpu.total() } else { host::processors() };

            // Incus counts processor time since the instance started, so a
            // fraction needs two readings. The first one after a restart of
            // the agent reports nothing rather than a number invented from a
            // counter with no history.
            let fraction = match previous.insert(instance.name.clone(), (now, state.cpu.usage)) {
                Some((then, used)) if state.cpu.usage >= used && cpu_count > 0 => {
                    let elapsed = now.duration_since(then).as_nanos() as f64;
                    let busy = (state.cpu.usage - used) as f64;
                    if elapsed > 0.0 { (busy / elapsed / f64::from(cpu_count)).clamp(0.0, 1.0) } else { 0.0 }
                }
                _ => 0.0,
            };

            let root = state.disk.get("root").copied().unwrap_or_default();
            let counters = state
                .network
                .as_ref()
                .map(|n| {
                    n.values()
                        .filter(|i| i.kind != "loopback")
                        .fold((0i64, 0i64), |(rx, tx), i| (rx + i.counters.bytes_received, tx + i.counters.bytes_sent))
                })
                .unwrap_or((0, 0));

            out.push(MachineStats {
                uuid: id.uuid,
                id: id.id,
                node: id.node,
                state: state_of(&instance.status),
                cpu: fraction,
                cpu_count,
                memory: state.memory.usage.max(0) as u64,
                memory_total: if state.memory.total > 0 {
                    state.memory.total as u64
                } else {
                    read.memory.size * (1 << 20)
                },
                disk: root.usage.max(0) as u64,
                disk_total: root.total.max(0) as u64,
                network_in: counters.0.max(0) as u64,
                network_out: counters.1.max(0) as u64,
                // Incus counts an instance's input and output in its state,
                // but not its disk traffic.
                disk_read: 0,
                disk_write: 0,
                uptime: model::uptime_of(&state),
            });
        }

        // An instance that is gone has no readings worth keeping.
        previous.retain(|name, _| instances.iter().any(|i| &i.name == name));
        Ok(out)
    }

    // --- snapshots ---------------------------------------------------------

    async fn snapshots(&self, id: &MachineId) -> Result<Vec<Snapshot>> {
        let found: Vec<model::Snapshot> = self.client.get(&format!("{}/snapshots?recursion=1", self.base(id))).await?;
        Ok(found
            .into_iter()
            .map(|s| Snapshot {
                // Incus answers with the full `instance/snapshot` in places
                // and the bare name in others.
                name: s.name.rsplit('/').next().unwrap_or(&s.name).to_string(),
                description: None,
                created: model::timestamp(&s.created_at),
                with_memory: s.stateful,
                // Incus keeps its snapshots flat; none of them has a parent.
                parent: None,
                is_current: false,
            })
            .collect())
    }

    async fn snapshot_create(&self, id: &MachineId, name: &str, opts: &SnapshotOptions) -> Result<TaskRef> {
        let body = model::SnapshotsPost { name: name.to_string(), stateful: opts.with_memory };
        let body = serde_json::to_value(&body).map_err(|e| HypervisorError::Invalid(e.to_string()))?;
        let answer = self.client.post(&format!("{}/snapshots", self.base(id)), &body).await?;
        Ok(self.task(answer.operation_id()?))
    }

    async fn snapshot_delete(&self, id: &MachineId, name: &str) -> Result<TaskRef> {
        let answer = self.client.delete(&format!("{}/snapshots/{}", self.base(id), escape(name))).await?;
        Ok(self.task(answer.operation_id()?))
    }

    async fn snapshot_rollback(&self, id: &MachineId, name: &str) -> Result<TaskRef> {
        // A rollback is a write of the instance naming the snapshot to go
        // back to, not an endpoint of its own.
        let (instance, etag) = self.read(id).await?;
        let mut put = model::InstancePut::from(&instance);
        put.restore = Some(name.to_string());
        self.write(id, &put, etag.as_deref()).await
    }

    // --- backups -----------------------------------------------------------

    async fn backups(&self, machine: Option<&NativeId>) -> Result<Vec<Backup>> {
        let instances: Vec<model::Instance> = match machine {
            // An archive belongs to its instance here, so one machine is one
            // call and every machine is one call each.
            Some(name) => {
                let id = MachineId {
                    uuid: String::new(),
                    node: self.node.clone(),
                    id: name.clone(),
                    kind: MachineKind::Container,
                };
                vec![self.client.get(&self.base(&id)).await?]
            }
            None => self.instances(false).await?,
        };

        let mut out = Vec::new();
        for instance in &instances {
            let path = format!("/1.0/instances/{}/backups?recursion=1", escape(&instance.name));
            let found: Vec<model::Backup> = match self.client.get(&path).await {
                Ok(found) => found,
                // An instance that has gone since the listing is not a reason
                // to report none of the archives of the others.
                Err(e) if e.is_not_found() => continue,
                Err(e) => return Err(e),
            };
            out.extend(found.into_iter().map(|b| {
                Backup {
                    id: backup_id(&instance.name, &b.name),
                    storage: instance
                        .expanded_devices
                        .values()
                        .chain(instance.devices.values())
                        .find(|d| d.get("path").map(String::as_str) == Some("/"))
                        .and_then(|d| d.get("pool").cloned())
                        .unwrap_or_default(),
                    machine_id: NativeId::from(instance.name.clone()),
                    kind: kind_of(instance),
                    created: model::timestamp(&b.created_at),
                    // Incus does not weigh its archives, and guessing would be
                    // worse than saying nothing.
                    size: 0,
                    format: b.optimized_storage.then(|| "optimized".to_string()),
                    notes: notes(&b),
                    // There is nothing to protect an Incus archive with: it
                    // has an expiry and no more. Reporting one as protected
                    // would make it undeletable through the Panel for a
                    // reason that does not exist.
                    protected: false,
                    verified: None,
                    encrypted: false,
                }
            }));
        }
        Ok(out)
    }

    async fn backup_create(&self, id: &MachineId, opts: &BackupOptions) -> Result<TaskRef> {
        let cfg = config::get();
        let compression = opts.compression.clone().unwrap_or_else(|| cfg.backups.compression.clone());
        let name = format!("photon-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S"));
        let body = model::BackupsPost {
            name,
            compression_algorithm: Some(compression).filter(|c| !c.is_empty() && c != "none"),
            // The archive is the machine and its history, which is what a
            // backup is for.
            instance_only: false,
            optimized_storage: true,
        };
        let body = serde_json::to_value(&body).map_err(|e| HypervisorError::Invalid(e.to_string()))?;
        let answer = self.client.post(&format!("{}/backups", self.base(id)), &body).await?;
        Ok(self.task(answer.operation_id()?))
    }

    async fn backup_delete(&self, backup: &Backup) -> Result<()> {
        let (instance, name) = split_backup(&backup.id)?;
        self.client.delete(&format!("/1.0/instances/{}/backups/{}", escape(instance), escape(name))).await?;
        Ok(())
    }

    async fn backup_restore(&self, _id: &MachineId, _opts: &RestoreOptions) -> Result<TaskRef> {
        Err(HypervisorError::Unsupported(
            "restoring an archive onto an existing machine: an Incus backup is a tarball, and importing it makes a \
             new instance rather than overwriting one",
        ))
    }

    async fn backup_protect(&self, _backup: &Backup, _protected: bool) -> Result<()> {
        Err(HypervisorError::Unsupported("protecting a backup archive, which Incus expires by date instead"))
    }

    // --- console -----------------------------------------------------------

    async fn console(&self, id: &MachineId, kind: ConsoleKind) -> Result<ConsoleEndpoint> {
        let requested = match kind {
            ConsoleKind::Serial => "console",
            // Incus serves the graphical console of a virtual machine over
            // SPICE; there is no VNC behind it to ask for.
            ConsoleKind::Spice => "vga",
            ConsoleKind::Vnc => {
                return Err(HypervisorError::Unsupported(
                    "a VNC console: the graphical console of an Incus machine is SPICE",
                ));
            }
        };
        // Incus allows one console session per instance and refuses the next
        // one until the first lets go — and a session whose browser went away
        // without closing cleanly holds on for as long as the daemon runs.
        // Without `force` a single abandoned tab would lock the console of
        // that machine for good, so the newest viewer takes it over, which is
        // what a panel's user expects of a console they just asked for.
        let body = serde_json::json!({ "type": requested, "width": 80, "height": 25, "force": true });
        let answer = self.client.post(&format!("{}/console", self.base(id)), &body).await?;
        let operation = answer.operation_id()?;
        let secrets: model::Operation =
            serde_json::from_value(answer.metadata).map_err(|e| HypervisorError::Decode(e.to_string()))?;
        let secrets = secrets.secrets();
        let ticket = secrets
            .get("0")
            .cloned()
            .ok_or_else(|| HypervisorError::Decode("the console operation handed out no secret".into()))?;

        Ok(ConsoleEndpoint {
            kind,
            node: id.node.clone(),
            // A path rather than an absolute address, because the daemon is
            // usually behind a unix socket that has no address to give. Only
            // this driver reads it, and it knows where to dial.
            url: format!("/1.0/operations/{}/websocket?secret={}", escape(&operation), escape(&ticket)),
            ticket,
            user: String::new(),
            // The control channel, which terminal resizes are sent on.
            password: secrets.get("control").cloned(),
            port: 0,
        })
    }

    async fn console_connect(&self, endpoint: &ConsoleEndpoint) -> Result<ConsoleStream> {
        if endpoint.kind == ConsoleKind::Spice {
            // The same refusal the Proxmox driver makes: a SPICE session is
            // not something a browser consumes, and the agent is a pump
            // rather than a protocol translator.
            return Err(HypervisorError::Unsupported("proxying a SPICE console"));
        }
        // The daemon holds the console back until every channel the operation
        // declared has someone on it: the mirror onto the terminal waits for
        // the control channel to be claimed before it writes a single byte.
        // Nothing here resizes a terminal, so the channel is opened and then
        // drained until the session ends — but opened it must be, or the
        // console stays silent.
        if let Some(control) = control_url(endpoint) {
            match self.client.websocket(&control).await {
                Ok(stream) => {
                    tokio::spawn(async move {
                        let mut stream = stream;
                        while let Some(Ok(_)) = stream.next().await {}
                    });
                }
                Err(e) => tracing::warn!(error = %e, "could not claim the console control channel"),
            }
        }
        self.client.websocket(&endpoint.url).await
    }

    // --- tasks -------------------------------------------------------------

    async fn task_status(&self, t: &TaskRef) -> Result<TaskStatus> {
        let path = format!("/1.0/operations/{}", escape(&t.id));
        let operation: model::Operation = match self.client.get(&path).await {
            Ok(operation) => operation,
            // Incus forgets a finished operation after a few minutes. A task
            // the agent was waiting on and can no longer find has ended, and
            // reporting a failure it never had would be worse than this.
            Err(e) if e.is_not_found() => {
                tracing::debug!(task = %t.id, "the daemon has already forgotten this operation");
                return Ok(TaskStatus::finished(t.clone()));
            }
            Err(e) => return Err(e),
        };
        Ok(TaskStatus {
            task: t.clone(),
            kind: operation.description.clone(),
            running: operation.running(),
            exit_status: match (operation.running(), operation.failure()) {
                (true, _) => None,
                (false, Some(reason)) => Some(reason.to_string()),
                (false, None) => Some("OK".into()),
            },
            started: model::timestamp(&operation.created_at),
            ended: (!operation.running()).then(|| model::timestamp(&operation.updated_at)).filter(|t| *t > 0),
        })
    }

    async fn task_log(&self, t: &TaskRef, _start: u64, _limit: u64) -> Result<Vec<String>> {
        // Incus keeps no log per operation: what it has to say about one is
        // its description and, if it went wrong, why.
        let path = format!("/1.0/operations/{}", escape(&t.id));
        let operation: model::Operation = match self.client.get(&path).await {
            Ok(operation) => operation,
            Err(e) if e.is_not_found() => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut lines = Vec::new();
        if !operation.description.is_empty() {
            lines.push(operation.description);
        }
        if !operation.status.is_empty() {
            lines.push(operation.status);
        }
        if !operation.err.is_empty() {
            lines.push(operation.err);
        }
        Ok(lines)
    }

    async fn task_stop(&self, t: &TaskRef) -> Result<()> {
        self.client.delete(&format!("/1.0/operations/{}", escape(&t.id))).await?;
        Ok(())
    }

    // --- guest agent -------------------------------------------------------

    async fn guest_interfaces(&self, id: &MachineId) -> Result<Vec<GuestInterface>> {
        let state: model::InstanceState = self.client.get(&format!("{}/state", self.base(id))).await?;
        let Some(network) = state.network else {
            return Err(HypervisorError::Unsupported(
                "reading a guest's own addresses, which needs the instance to be running and its agent to answer",
            ));
        };
        Ok(network
            .into_iter()
            .filter(|(_, i)| i.kind != "loopback")
            .map(|(name, i)| GuestInterface {
                name,
                mac: i.hwaddr.parse().ok(),
                addresses: i
                    .addresses
                    .iter()
                    // A link local address says nothing about where a guest
                    // can be reached.
                    .filter(|a| a.scope == "global")
                    .filter_map(|a| a.address.parse().ok())
                    .collect(),
            })
            .collect())
    }
}

/// The source of an instance built from an image.
///
/// An image is named by an alias (`images:debian/12`) or by its fingerprint,
/// and a name carrying a colon names a remote to fetch it from.
fn image_source(volume: &str) -> model::InstanceSource {
    match volume.split_once(':') {
        Some((remote, alias)) if !remote.is_empty() && !alias.is_empty() => model::InstanceSource::Image {
            alias: Some(alias.to_string()),
            fingerprint: None,
            server: Some(remote_url(remote)),
            protocol: Some("simplestreams".into()),
        },
        // A bare 64 character hexadecimal name is a fingerprint, and anything
        // else is a local alias.
        _ if volume.len() == 64 && volume.chars().all(|c| c.is_ascii_hexdigit()) => model::InstanceSource::Image {
            alias: None,
            fingerprint: Some(volume.to_string()),
            server: None,
            protocol: None,
        },
        _ => model::InstanceSource::Image {
            alias: Some(volume.to_string()),
            fingerprint: None,
            server: None,
            protocol: None,
        },
    }
}

/// The address of one of the image servers Incus ships with.
fn remote_url(remote: &str) -> String {
    match remote {
        "images" => "https://images.linuxcontainers.org".into(),
        "ubuntu" => "https://cloud-images.ubuntu.com/releases".into(),
        "ubuntu-daily" => "https://cloud-images.ubuntu.com/daily".into(),
        other if other.starts_with("https://") => other.to_string(),
        other => format!("https://{other}"),
    }
}

/// The address of the control channel of a console session.
///
/// Both channels are the same websocket of the same operation, told apart by
/// the secret they are claimed with, so the control address is the one that
/// was handed out with the other secret in it.
fn control_url(endpoint: &ConsoleEndpoint) -> Option<String> {
    let secret = endpoint.password.as_deref()?;
    let (path, _) = endpoint.url.split_once("?secret=")?;
    Some(format!("{path}?secret={}", escape(secret)))
}

/// Keeps the hardware address an interface was given.
///
/// A specification that came back from the Panel without one would otherwise
/// have the daemon hand out a new card, and the guest would wake up with an
/// interface it has never configured.
fn keep_hardware_addresses(wanted: &MachineSpec, instance: &model::Instance) -> MachineSpec {
    let mut wanted = wanted.clone();
    let current = spec::nic_devices(&instance.devices);
    for (index, nic) in wanted.networks.iter_mut().enumerate() {
        if nic.mac.is_none()
            && let Some((name, device)) = current.get(index)
            // An address the daemon generated itself is not on the device: it
            // lives in a volatile key of the instance.
            && let Some(address) = device
                .get("hwaddr")
                .or_else(|| instance.config.get(&format!("volatile.{name}.hwaddr")))
                .and_then(|m| m.parse().ok())
        {
            nic.mac = Some(address);
        }
    }
    wanted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn instance(name: &str, config: serde_json::Value) -> model::Instance {
        model::Instance {
            name: name.into(),
            kind: "container".into(),
            status: "Running".into(),
            config: serde_json::from_value(config).unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn an_instance_without_an_identifier_is_not_one_of_the_panels() {
        let driver = driver();
        let theirs = instance("nas", serde_json::json!({"limits.memory": "8GiB"}));
        assert!(driver.id_of(&theirs).is_none(), "a guest the agent never made is not the Panel's");
        // It is still addressable, which is what offering it for adoption
        // needs.
        let address = driver.address_of(&theirs);
        assert_eq!(address.id.as_str(), "nas");
        assert!(address.uuid.is_empty());

        let ours = instance("web-01", serde_json::json!({UUID_KEY: "7f1d2e1e-0000-4000-8000-000000000001"}));
        let id = driver.id_of(&ours).expect("an identifier makes it the Panel's");
        assert_eq!(id.uuid, "7f1d2e1e-0000-4000-8000-000000000001");
        assert_eq!(id.id.as_str(), "web-01");

        // An identifier written as an empty value is no identifier.
        let blank = instance("ghost", serde_json::json!({UUID_KEY: ""}));
        assert!(driver.id_of(&blank).is_none());
    }

    fn driver() -> Driver {
        Driver {
            client: Client::new(&crate::config::IncusConfiguration::default()).expect("a local client needs nothing"),
            node: "node-1".into(),
            cluster_wide: false,
            defaults: tokio::sync::OnceCell::new(),
            usage: Mutex::new(HashMap::new()),
            host_usage: Mutex::new(None),
        }
    }

    #[test]
    fn a_name_that_is_taken_gets_one_of_its_own() {
        let taken = vec![instance("web", serde_json::json!({})), instance("web-1", serde_json::json!({}))];
        assert_eq!(free_name(&taken, "api"), "api");
        assert_eq!(free_name(&taken, "web"), "web-2");
        assert_eq!(free_name(&[], ""), "photon");
    }

    #[test]
    fn an_archive_says_which_instance_it_belongs_to() {
        assert_eq!(backup_id("web-01", "photon-20240301-100000"), "web-01/photon-20240301-100000");
        assert_eq!(split_backup("web-01/photon-20240301-100000").unwrap(), ("web-01", "photon-20240301-100000"));
        assert!(split_backup("nonsense").is_err());
    }

    #[test]
    fn an_image_is_named_by_an_alias_a_fingerprint_or_a_remote() {
        let local = image_source("debian-12");
        assert!(
            matches!(&local, model::InstanceSource::Image { alias: Some(a), server: None, .. } if a == "debian-12")
        );

        let remote = image_source("images:debian/12/cloud");
        match remote {
            model::InstanceSource::Image { alias, server, protocol, .. } => {
                assert_eq!(alias.as_deref(), Some("debian/12/cloud"));
                assert_eq!(server.as_deref(), Some("https://images.linuxcontainers.org"));
                assert_eq!(protocol.as_deref(), Some("simplestreams"));
            }
            _ => panic!("a remote alias names an image"),
        }

        let digest = "a".repeat(64);
        assert!(matches!(image_source(&digest), model::InstanceSource::Image { fingerprint: Some(_), .. }));
    }

    #[test]
    fn an_interface_keeps_the_address_the_daemon_gave_it() {
        let mut base = instance("web-01", serde_json::json!({}));
        base.devices = serde_json::from_value(serde_json::json!({
            "eth0": {"type": "nic", "network": "incusbr0", "hwaddr": "00:16:3e:aa:bb:cc"}
        }))
        .unwrap();

        let wanted = MachineSpec {
            networks: vec![NicSpec { index: 0, bridge: "incusbr0".into(), mac: None, ..NicSpec::default() }],
            ..MachineSpec::default()
        };
        let kept = keep_hardware_addresses(&wanted, &base);
        assert_eq!(kept.networks[0].mac.map(|m| m.to_string()).as_deref(), Some("00:16:3E:AA:BB:CC"));

        // One the Panel named is the Panel's to name.
        let asked: MacAddress = "02:00:00:00:00:01".parse().unwrap();
        let wanted = MachineSpec {
            networks: vec![NicSpec { index: 0, mac: Some(asked), ..NicSpec::default() }],
            ..MachineSpec::default()
        };
        assert_eq!(keep_hardware_addresses(&wanted, &base).networks[0].mac, Some(asked));
    }

    #[test]
    fn a_refusal_that_only_says_it_is_already_done_is_not_a_failure() {
        let running = HypervisorError::Conflict("The instance is already running".into());
        assert!(already_there(&running, PowerAction::Start));
        assert!(!already_there(&running, PowerAction::Stop));

        let stopped = HypervisorError::Conflict("The instance is already stopped".into());
        assert!(already_there(&stopped, PowerAction::Stop));
        assert!(already_there(&stopped, PowerAction::Shutdown));

        // A reboot of a stopped machine really is a mistake.
        assert!(!already_there(&stopped, PowerAction::Reboot));
    }

    #[test]
    fn only_the_members_this_agent_answers_for_are_listed() {
        let mut driver = driver();
        assert!(driver.ours(""), "a standalone daemon has no member name");
        assert!(driver.ours("none"));
        assert!(driver.ours("node-1"));
        assert!(!driver.ours("node-2"));

        driver.cluster_wide = true;
        assert!(driver.ours("node-2"), "a cluster-wide agent answers for every member");
    }

    #[test]
    fn the_control_channel_is_the_same_socket_claimed_with_the_other_secret() {
        let mut endpoint = ConsoleEndpoint {
            kind: ConsoleKind::Serial,
            node: "node-1".into(),
            url: "/1.0/operations/a-b-c/websocket?secret=aaaa".into(),
            ticket: "aaaa".into(),
            user: String::new(),
            port: 0,
            password: Some("bbbb".into()),
        };
        assert_eq!(control_url(&endpoint).as_deref(), Some("/1.0/operations/a-b-c/websocket?secret=bbbb"));

        // An operation that declared no control channel is left alone rather
        // than claimed twice with the same secret.
        endpoint.password = None;
        assert_eq!(control_url(&endpoint), None);
    }
}
