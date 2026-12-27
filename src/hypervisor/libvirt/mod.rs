//! The libvirt driver, which drives plain QEMU/KVM on a host that runs no
//! management stack at all.
//!
//! # What libvirt is, and is not
//!
//! libvirt manages domains. It is not a management plane: it has no node
//! status, no backup catalogue, no templates, no cloud-init, and no idea what
//! a "task" is, because every call it offers returns when the work is done.
//! Proxmox and Incus are products built on top of that kind of layer; here
//! the agent *is* that layer, and what the hypervisor cannot do is told to
//! the Panel through [`Capabilities`] rather than discovered by failing.
//!
//! # How a Panel machine is matched to a domain
//!
//! A domain has a UUID of its own, which libvirt generates and which is not
//! the Panel's. The Panel's identifier is written into the domain's
//! `<metadata>`, in a namespace of this agent's own:
//!
//! ```xml
//! <metadata>
//!   <photon:machine xmlns:photon="https://photonpanel.dev/agent/1.0"
//!                   uuid="7f1d2e1e-0000-4000-8000-000000000001"
//!                   tags="web,production"
//!                   protected="false"/>
//! </metadata>
//! ```
//!
//! A domain carrying none belongs to whoever built it: never listed as the
//! Panel's, never counted, never touched — until it is adopted, which writes
//! that one element and changes nothing else.
//!
//! # Why the configuration is edited rather than generated
//!
//! libvirt replaces a domain's whole definition on every write. A driver that
//! rebuilt the document from a [`MachineSpec`] would delete everything the
//! specification has no field for the first time the Panel changed the
//! memory: a passed-through card, a TPM, hand-written qemu arguments. So the
//! document is parsed into a tree, the few elements a specification describes
//! are edited in place, and the rest goes back untouched. See [`xml`].

mod conn;
mod spec;
mod sys;
mod xml;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use self::conn::{Connection, Domain};
use super::error::{HypervisorError, Result};
use super::host;
use super::types::*;
use super::{
    BackupOptions, Capabilities, CloneOptions, CreateRequest, CreateSource, DeleteOptions, GuestInterface, Hypervisor,
    MigrateOptions, RestoreOptions, SnapshotOptions,
};
use crate::config;

pub struct Driver {
    /// Opened the first time the agent has something to ask, rather than at
    /// start-up: a node whose libvirtd is being restarted should find an
    /// agent that waits for it, not one that refused to start. It is also
    /// what lets a build be checked on a machine that has no libvirt at all.
    connection: tokio::sync::OnceCell<Arc<Connection>>,
    uri: String,
    /// The node's name, which is the host's: libvirt has no cluster and no
    /// name for the machine it runs on beyond its hostname.
    node: String,
    /// Where a new disk is created when the specification names no pool.
    pool: String,
    /// What a new interface is attached to when it names no bridge.
    network: String,
    /// Last processor reading of each domain, so a cumulative nanosecond
    /// counter can be turned into the fraction the Panel shows.
    usage: Mutex<HashMap<String, (Instant, u64)>>,
    /// Last reading of the host's own processors, for the same reason.
    host_usage: Mutex<Option<host::Sample>>,
}

impl Driver {
    pub fn new(cfg: &config::Config) -> anyhow::Result<Self> {
        let settings = &cfg.hypervisor.libvirt;
        let node = if settings.node.is_empty() { host::name() } else { settings.node.clone() };
        Ok(Self {
            connection: tokio::sync::OnceCell::new(),
            uri: settings.uri.clone(),
            node,
            pool: settings.pool.clone(),
            network: settings.network.clone(),
            usage: Mutex::new(HashMap::new()),
            host_usage: Mutex::new(None),
        })
    }

    /// The open connection, opening it if this is the first call.
    ///
    /// Opening the library and dialling the daemon both block, so both
    /// happen on the blocking pool.
    async fn link(&self) -> Result<&Arc<Connection>> {
        self.connection
            .get_or_try_init(|| async {
                let uri = self.uri.clone();
                tokio::task::spawn_blocking(move || {
                    let library =
                        Arc::new(sys::Library::open().map_err(|e| HypervisorError::Transport(e.to_string()))?);
                    let connection = Connection::open(library, &uri)?;
                    tracing::debug!(%uri, "opened a libvirt connection");
                    Ok(Arc::new(connection))
                })
                .await
                .map_err(|e| HypervisorError::Transport(format!("the connection to libvirt did not finish: {e}")))?
            })
            .await
    }

    /// Runs a blocking libvirt call, opening the connection if needed.
    async fn run<T, F>(&self, what: &'static str, work: F) -> Result<T>
    where
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        self.link().await?.run(what, work).await
    }

    /// The pool a disk should be created in.
    fn pool_for(&self, wanted: &str) -> String {
        if !wanted.trim().is_empty() {
            return wanted.trim().to_string();
        }
        if !self.pool.is_empty() {
            return self.pool.clone();
        }
        "default".into()
    }
}

/// The name of a machine on this hypervisor, which is a domain's name.
///
/// libvirt has no number to call a guest by that survives a restart:
/// `virDomainGetID` belongs to a running domain and is reused once it stops.
/// The name is the identifier, as it is for an Incus instance.
fn native(id: &MachineId) -> &str {
    id.id.as_str()
}

impl Driver {
    /// Waits for a domain to reach a state, for the calls libvirt returns
    /// from before the guest has caught up.
    ///
    /// `virDomainShutdown` asks the guest politely and returns at once; the
    /// guest may take a minute. Everything else here is synchronous.
    async fn settle(&self, name: &str, wanted: MachineState, timeout: Option<u64>) -> Result<()> {
        let budget = std::time::Duration::from_secs(timeout.unwrap_or(config::get().hypervisor.task_timeout));
        let started = Instant::now();
        let driver = self.snapshot();
        loop {
            let name_now = name.to_string();
            let driver = driver.clone();
            let state = self
                .run("read the state of a machine", move |c| {
                    Ok(spec::state_of(driver.lookup(c, &name_now)?.info()?.state))
                })
                .await?;
            if state == wanted {
                return Ok(());
            }
            if started.elapsed() >= budget {
                return Err(HypervisorError::TaskTimeout { id: name.to_string(), waited: started.elapsed() });
            }
            tokio::time::sleep(std::time::Duration::from_millis(config::get().hypervisor.task_poll_interval)).await;
        }
    }

    /// Where new volumes land and what new interfaces plug into, resolved
    /// against the pool the host actually has.
    ///
    /// A pool that is not there yields no directory rather than an error: the
    /// call that goes on to create a volume in it is the one that should say
    /// so, and it does.
    async fn defaults_for(&self, wanted_pool: &str) -> spec::Defaults {
        let pool = self.pool_for(wanted_pool);
        let wanted = pool.clone();
        let directory = self
            .run("read where a storage pool keeps its volumes", move |c| {
                let library = Arc::clone(c.library());
                let name = sys::cstring(&wanted)?;
                let pointer = unsafe { (library.storage_pool_lookup_by_name)(c.as_ptr(), name.as_ptr()) };
                if pointer.is_null() {
                    return Ok(String::new());
                }
                let found = unsafe { conn::Pool::new(library, pointer) };
                Ok(found
                    .xml()
                    .ok()
                    .and_then(|x| xml::parse(&x).ok())
                    .and_then(|x| x.at(&["target", "path"]).map(|p| p.text.trim().to_string()))
                    .unwrap_or_default())
            })
            .await
            .unwrap_or_default();
        spec::Defaults { pool, network: self.network.clone(), directory }
    }
}

/// The definition of a volume to create.
fn volume_xml(volume: &spec::Wanted) -> String {
    let mut root = xml::Node::new("volume");
    root.set_child_text("name", &volume.name);
    let capacity = root.ensure("capacity");
    capacity.set("unit", "bytes");
    // A disk of no stated size still has to be something: a guest cannot be
    // installed onto nothing, and this is the smallest sensible default.
    capacity.text = volume.bytes.max(1024 * 1024 * 1024).to_string();
    let target = root.ensure("target");
    target.children.push(xml::Node::with("format", &[("type", &volume.format)]));
    xml::render(&root)
}

/// A reference to work that is already over.
///
/// libvirt has no tasks: `virDomainCreate` returns when the guest is running
/// and `virStorageVolCreateXML` when the file exists. The Panel still asks
/// for a task to follow, so every operation hands back one that has already
/// finished rather than inventing a queue nothing feeds.
fn done(node: &str, what: &str) -> TaskRef {
    TaskRef { id: format!("{what}:{}", uuid::Uuid::new_v4()), node: node.to_string() }
}

impl Hypervisor for Driver {
    fn driver_name(&self) -> &'static str {
        "libvirt"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            // libvirt's LXC driver is a different connection to a different
            // daemon, and nothing of this one would work against it.
            kinds: &[MachineKind::Qemu],
            consoles: &[ConsoleKind::Vnc, ConsoleKind::Spice, ConsoleKind::Serial],
            // Nothing in libvirt seeds a guest. A NoCloud image is a disk
            // somebody else built, and this agent will not pretend to.
            cloud_init: false,
            snapshots: true,
            live_snapshots: true,
            // libvirt has no archive catalogue: `virDomainBackupBegin` writes
            // a file and forgets it, which is not something the Panel could
            // list, protect or restore from.
            backups: false,
            restore: false,
            backup_server: false,
            migration: true,
            live_migration: true,
            // No template flag either, so a machine kept as a model is one
            // this agent marks in its own metadata and refuses to start.
            templates: true,
            import: true,
            cpu_models: true,
            // libvirt's nwfilter is a different object with a different
            // model; the per-interface switch the Panel means is not it.
            firewall: false,
            disk_move: false,
        }
    }

    fn local_node(&self) -> &str {
        &self.node
    }

    // --- node and inventory ------------------------------------------------

    async fn info(&self) -> Result<HypervisorInfo> {
        let node = self.node.clone();
        self.run("read the daemon's version", move |c| {
            let library = c.library();
            let mut version: std::ffi::c_ulong = 0;
            c.ok(unsafe { (library.connect_get_version)(c.as_ptr(), &mut version) }, "read the daemon's version")?;
            // libvirt encodes a version as major * 1000000 + minor * 1000
            // + release, which is a number no one reads as one.
            let version = format!("{}.{}.{}", version / 1_000_000, (version % 1_000_000) / 1_000, version % 1_000);
            let kind = unsafe { sys::borrowed((library.connect_get_type)(c.as_ptr())) };
            Ok(HypervisorInfo {
                driver: "libvirt".into(),
                version: if kind.is_empty() { version } else { format!("{version} ({kind})") },
                node: node.clone(),
                nodes: vec![node.clone()],
                // libvirt has no cluster. A host is a host.
                cluster: None,
            })
        })
        .await
    }

    async fn nodes(&self) -> Result<Vec<String>> {
        Ok(vec![self.node.clone()])
    }

    async fn node_status(&self, _node: &str) -> Result<NodeStatus> {
        let (cpu, sample) = host::cpu_usage(self.host_usage.lock().ok().and_then(|g| *g));
        if let Ok(mut held) = self.host_usage.lock() {
            *held = sample;
        }
        let name = self.node.clone();
        let root = host::root_filesystem();
        let (swap_used, swap_total) = host::swap();
        self.run("read the host", move |c| {
            let library = c.library();
            let mut info = sys::NodeInfo::default();
            c.ok(unsafe { (library.node_get_info)(c.as_ptr(), &mut info) }, "read the host")?;
            let free = unsafe { (library.node_get_free_memory)(c.as_ptr()) };
            let total = (info.memory as u64) * 1024;
            Ok(NodeStatus {
                name,
                uptime: host::uptime(),
                cpu,
                cpu_count: info.cpus,
                cpu_model: Some(unsafe { sys::borrowed(info.model.as_ptr()) }).filter(|m| !m.is_empty()),
                memory_used: total.saturating_sub(free),
                memory_total: total,
                swap_used,
                swap_total,
                disk_used: root.0,
                disk_total: root.1,
                load: host::load(),
                kernel: None,
                version: None,
            })
        })
        .await
    }

    async fn storages(&self, _node: &str) -> Result<Vec<Storage>> {
        self.run("list the storage pools", |c| {
            let pools = conn::pools(c, c.as_ptr())?;
            let mut out = Vec::with_capacity(pools.len());
            for pool in &pools {
                let info = pool.info().unwrap_or_default();
                let kind = pool
                    .xml()
                    .ok()
                    .and_then(|x| xml::parse(&x).ok())
                    .and_then(|x| x.attribute("type").map(str::to_string))
                    .unwrap_or_else(|| "dir".into());
                out.push(Storage {
                    name: pool.name(),
                    kind,
                    // Every libvirt pool holds disk images, and a
                    // directory pool is also where an ISO would sit.
                    content: vec!["images".into(), "iso".into()],
                    total: info.capacity,
                    used: info.allocation,
                    available: info.available,
                    enabled: true,
                    // `VIR_STORAGE_POOL_RUNNING` is 2.
                    active: info.state == 2,
                    // libvirt knows nothing about other hosts, so it
                    // cannot know whether a pool is reachable from one.
                    shared: false,
                });
            }
            Ok(out)
        })
        .await
    }

    async fn volumes(&self, _node: &str, storage: &str, content: Option<&str>) -> Result<Vec<Volume>> {
        // libvirt has no container templates and no backup archives; a pool
        // holds disk images and whatever else was dropped in it.
        if matches!(content, Some("vztmpl" | "backup")) {
            return Ok(Vec::new());
        }
        let wanted = storage.to_string();
        let content = content.map(str::to_string);
        self.run("list the volumes of a storage pool", move |c| {
            let library = Arc::clone(c.library());
            let name = sys::cstring(&wanted)?;
            let pointer = unsafe { (library.storage_pool_lookup_by_name)(c.as_ptr(), name.as_ptr()) };
            if pointer.is_null() {
                return Err(HypervisorError::not_found("storage pool", &wanted));
            }
            let pool = unsafe { conn::Pool::new(Arc::clone(&library), pointer) };
            // A pool only knows what it knew when it was last walked, so
            // a file copied in by hand is invisible until this.
            unsafe { (library.storage_pool_refresh)(pool.as_ptr(), 0) };

            let volumes = conn::volumes(c, pool.as_ptr())?;
            let mut out = Vec::with_capacity(volumes.len());
            for volume in &volumes {
                let info = volume.info().unwrap_or_default();
                let path = volume.path().unwrap_or_default();
                let format = std::path::Path::new(&path)
                    .extension()
                    .map(|e| e.to_string_lossy().to_string())
                    .unwrap_or_else(|| "raw".into());
                let kind = if format == "iso" { "iso" } else { "images" };
                if content.as_deref().is_some_and(|c| c != kind) {
                    continue;
                }
                out.push(Volume {
                    id: path,
                    storage: wanted.clone(),
                    content: kind.into(),
                    size: info.capacity,
                    format: Some(format),
                    machine_id: None,
                    created: None,
                    notes: None,
                    protected: false,
                    verified: None,
                    encrypted: false,
                });
            }
            Ok(out)
        })
        .await
    }

    async fn bridges(&self, _node: &str) -> Result<Vec<Bridge>> {
        self.run("list the networks", |c| {
            let networks = conn::networks(c, c.as_ptr())?;
            let mut out = Vec::with_capacity(networks.len());
            for network in &networks {
                let document = network.xml().ok().and_then(|x| xml::parse(&x).ok());
                let ip = document.as_ref().and_then(|d| d.child("ip").cloned());
                let address = ip.as_ref().and_then(|ip| {
                    let base = ip.attribute("address")?;
                    let prefix = match ip.attribute("prefix") {
                        Some(prefix) => prefix.to_string(),
                        None => mask_to_prefix(ip.attribute("netmask")?)?.to_string(),
                    };
                    format!("{base}/{prefix}").parse().ok()
                });
                out.push(Bridge {
                    name: network.name(),
                    active: true,
                    address,
                    // The address libvirt holds on the bridge is the
                    // gateway of everything plugged into it.
                    gateway: ip.as_ref().and_then(|ip| ip.attribute("address")?.parse().ok()),
                    ports: document
                        .as_ref()
                        .and_then(|d| d.child("bridge").and_then(|b| b.attribute("name")).map(str::to_string))
                        .into_iter()
                        .collect(),
                    vlan_aware: document.as_ref().is_some_and(|d| d.child("portgroup").is_some()),
                    comment: None,
                });
            }
            Ok(out)
        })
        .await
    }

    async fn cpu_models(&self, _node: &str) -> Result<Vec<String>> {
        self.run("list the processor models", |c| {
            let library = c.library();
            let mut raw: *mut *mut std::ffi::c_char = std::ptr::null_mut();
            // A null architecture asks for the host's own.
            let count = unsafe { (library.connect_get_cpu_model_names)(c.as_ptr(), std::ptr::null(), &mut raw, 0) };
            if count < 0 {
                return Err(c.failure("list the processor models"));
            }
            let pointers = unsafe { library.take_array(raw, count as usize) };
            // The two modes come first, because they are what a node with
            // one kind of processor should be using.
            let mut models = vec!["host-passthrough".to_string(), "host-model".to_string()];
            for pointer in pointers {
                if let Some(name) = unsafe { library.take_string(pointer) } {
                    models.push(name);
                }
            }
            Ok(models)
        })
        .await
    }

    async fn next_id(&self) -> Result<NativeId> {
        let taken: Vec<String> = self
            .run("list the machines", |c| Ok(conn::domains(c, c.as_ptr())?.iter().map(|d| d.name()).collect()))
            .await?;
        Ok(NativeId::from(free_name(&taken, "photon")))
    }

    // --- machines ----------------------------------------------------------

    async fn list(&self) -> Result<Vec<Machine>> {
        let driver = self.snapshot();
        self.run("list the machines", move |c| {
            Ok(driver.on(c)?.into_iter().filter(|m| !m.id.uuid.is_empty()).collect())
        })
        .await
    }

    async fn discover(&self) -> Result<Vec<Machine>> {
        let driver = self.snapshot();
        self.run("list the machines", move |c| Ok(driver.on(c)?.into_iter().filter(|m| m.id.uuid.is_empty()).collect()))
            .await
    }

    async fn resolve(&self, uuid: &str) -> Result<MachineId> {
        let wanted = uuid.to_string();
        let driver = self.snapshot();
        self.run("find a machine", move |c| {
            let found = driver
                .on(c)?
                .into_iter()
                .find(|m| m.id.uuid == wanted)
                .ok_or_else(|| HypervisorError::not_found("machine", &wanted))?;
            Ok(found.id)
        })
        .await
    }

    async fn get(&self, id: &MachineId) -> Result<Machine> {
        let name = native(id).to_string();
        let driver = self.snapshot();
        self.run("read a machine", move |c| {
            let mut machine = driver.one(c, &name)?;
            driver.fill_disk_sizes(c, &mut machine);
            Ok(machine)
        })
        .await
    }

    async fn adopt(&self, id: &MachineId, uuid: &str) -> Result<()> {
        let name = native(id).to_string();
        let uuid = uuid.to_string();
        let driver = self.snapshot();
        self.run("write the identifier of a machine", move |c| {
            let mut document = driver.definition(c, &name)?;
            let mut identity = spec::identity(&document);
            identity.uuid = uuid;
            spec::write_identity(&mut document, &identity);
            driver.define(c, &document)?;
            Ok(())
        })
        .await
    }

    async fn release(&self, id: &MachineId) -> Result<()> {
        let name = native(id).to_string();
        let driver = self.snapshot();
        self.run("take the identifier off a machine", move |c| {
            let mut document = driver.definition(c, &name)?;
            // Everything of the Panel's goes at once: a machine it no
            // longer owns should not keep its tags or its protection.
            spec::write_identity(&mut document, &spec::Identity::default());
            driver.define(c, &document)?;
            Ok(())
        })
        .await
    }

    async fn create(&self, req: &CreateRequest) -> Result<(MachineId, TaskRef)> {
        let wanted = match &req.id {
            Some(id) if !id.as_str().is_empty() => id.as_str().to_string(),
            _ => match req.spec.name.trim() {
                "" => self.next_id().await?.as_str().to_string(),
                name => name.to_string(),
            },
        };
        if req.kind != MachineKind::Qemu {
            return Err(HypervisorError::Unsupported("a container: this libvirt connection drives virtual machines"));
        }
        let request = req.clone();
        let name = wanted.clone();
        let defaults =
            self.defaults_for(request.spec.disks.first().map(|d| d.storage.as_str()).unwrap_or_default()).await;
        let driver = self.snapshot();
        let node = self.node.clone();

        let id = self
            .run("create a machine", move |c| {
                if driver.lookup(c, &name).is_ok() {
                    return Err(HypervisorError::Conflict(format!("a machine named {name} already exists")));
                }
                let mut document = match &request.source {
                    CreateSource::Blank => blank_domain(&name),
                    CreateSource::Clone { from, full, .. } => {
                        if !full {
                            return Err(HypervisorError::Unsupported(
                                "a linked clone: libvirt copies a volume or leaves it where it is",
                            ));
                        }
                        driver.copy_of(c, from.id.as_str(), &name, &defaults)?
                    }
                    CreateSource::Image { volume } => {
                        let mut document = blank_domain(&name);
                        attach_image(&mut document, volume);
                        document
                    }
                    CreateSource::Restore { .. } => {
                        return Err(HypervisorError::Unsupported(
                            "restoring an archive: libvirt keeps no backup catalogue to restore one from",
                        ));
                    }
                };
                if request.spec.cloud_init.is_some() {
                    return Err(HypervisorError::Unsupported(
                        "cloud-init: libvirt seeds no guest, so an image with cloud-init in it has to be built first",
                    ));
                }

                // The specification is folded onto what the source brought,
                // so a clone keeps the hardware it was copied with.
                let base = spec::read(&document, &spec::Identity::default(), false);
                let merged = request.spec.over(&base);
                let wanted_volumes = spec::write(&mut document, &merged, &defaults);
                document.set_child_text("name", &name);
                // The source's own libvirt UUID must not be copied: two
                // domains with one UUID is a daemon that refuses both.
                document.remove_all("uuid");
                spec::write_identity(
                    &mut document,
                    &spec::Identity {
                        uuid: request.uuid.clone(),
                        tags: merged.tags.clone(),
                        protected: merged.protection,
                        template: false,
                    },
                );
                driver.allocate_on(c, &wanted_volumes)?;
                let domain = driver.define(c, &document)?;
                if merged.start_on_boot {
                    unsafe { (c.library().domain_set_autostart)(domain.as_ptr(), 1) };
                }
                Ok(MachineId {
                    uuid: request.uuid.clone(),
                    node: node.clone(),
                    id: NativeId::from(name.clone()),
                    kind: MachineKind::Qemu,
                })
            })
            .await?;

        if req.start {
            self.power(&id, PowerAction::Start, None).await?;
        }
        Ok((id.clone(), done(&id.node, "create")))
    }

    async fn reconfigure(&self, id: &MachineId, spec: &MachineSpec) -> Result<()> {
        let name = native(id).to_string();
        let wanted = spec.clone();
        let defaults = self.defaults_for(spec.disks.first().map(|d| d.storage.as_str()).unwrap_or_default()).await;
        let driver = self.snapshot();
        self.run("change a machine", move |c| {
            let mut document = driver.definition(c, &name)?;
            let identity = spec::identity(&document);
            let volumes = spec::write(&mut document, &wanted, &defaults);
            spec::write_identity(
                &mut document,
                &spec::Identity {
                    uuid: identity.uuid,
                    tags: wanted.tags.clone(),
                    protected: wanted.protection,
                    template: identity.template,
                },
            );
            driver.allocate_on(c, &volumes)?;
            let domain = driver.define(c, &document)?;
            unsafe { (c.library().domain_set_autostart)(domain.as_ptr(), i32::from(wanted.start_on_boot)) };
            Ok(())
        })
        .await
    }

    async fn delete(&self, id: &MachineId, opts: &DeleteOptions) -> Result<TaskRef> {
        let name = native(id).to_string();
        let purge = opts.purge;
        let driver = self.snapshot();
        let node = id.node.clone();
        self.run("delete a machine", move |c| {
            let document = driver.definition(c, &name)?;
            if spec::identity(&document).protected {
                return Err(HypervisorError::Conflict(
                    "this machine is protected; clear its protection before deleting it".into(),
                ));
            }
            let domain = driver.lookup(c, &name)?;
            // A running domain is cut off first: libvirt refuses to
            // undefine one that is still live and the Panel has already
            // decided this machine is going.
            if spec::state_of(domain.info()?.state) != MachineState::Stopped {
                unsafe { (c.library().domain_destroy)(domain.as_ptr()) };
            }
            if purge {
                driver.release_volumes_on(c, &document);
            }
            let flags = sys::UNDEFINE_MANAGED_SAVE
                | sys::UNDEFINE_SNAPSHOTS_METADATA
                | sys::UNDEFINE_NVRAM
                | sys::UNDEFINE_CHECKPOINTS_METADATA;
            c.ok(unsafe { (c.library().domain_undefine_flags)(domain.as_ptr(), flags) }, "delete a machine")?;
            Ok(())
        })
        .await?;
        Ok(done(&node, "delete"))
    }

    async fn clone_machine(&self, id: &MachineId, opts: &CloneOptions) -> Result<(MachineId, TaskRef)> {
        if !opts.full {
            return Err(HypervisorError::Unsupported(
                "a linked clone: libvirt copies a volume or leaves it where it is",
            ));
        }
        let source = native(id).to_string();
        let target = match opts.name.as_deref().unwrap_or_default().trim() {
            "" => format!("{source}-copy"),
            name => name.to_string(),
        };
        let uuid = opts.uuid.clone();
        let defaults = self.defaults_for(opts.storage.as_deref().unwrap_or_default()).await;
        let driver = self.snapshot();
        let node = id.node.clone();

        let id = self
            .run("copy a machine", move |c| {
                if driver.lookup(c, &target).is_ok() {
                    return Err(HypervisorError::Conflict(format!("a machine named {target} already exists")));
                }
                let mut document = driver.copy_of(c, &source, &target, &defaults)?;
                let tags = spec::identity(&document).tags;
                spec::write_identity(
                    &mut document,
                    &spec::Identity { uuid: uuid.clone(), tags, protected: false, template: false },
                );
                driver.define(c, &document)?;
                Ok(MachineId {
                    uuid: uuid.clone(),
                    node: node.clone(),
                    id: NativeId::from(target.clone()),
                    kind: MachineKind::Qemu,
                })
            })
            .await?;
        Ok((id.clone(), done(&id.node, "clone")))
    }

    async fn make_template(&self, id: &MachineId) -> Result<TaskRef> {
        let name = native(id).to_string();
        let driver = self.snapshot();
        let node = id.node.clone();
        self.run("turn a machine into a template", move |c| {
            let domain = driver.lookup(c, &name)?;
            if spec::state_of(domain.info()?.state) != MachineState::Stopped {
                return Err(HypervisorError::Conflict("a machine must be stopped before it becomes a template".into()));
            }
            let mut document = driver.definition(c, &name)?;
            let mut identity = spec::identity(&document);
            identity.template = true;
            spec::write_identity(&mut document, &identity);
            driver.define(c, &document)?;
            Ok(())
        })
        .await?;
        Ok(done(&node, "template"))
    }

    async fn resize_disk(&self, id: &MachineId, slot: &str, size: u64) -> Result<TaskRef> {
        let name = native(id).to_string();
        let slot = slot.to_string();
        let driver = self.snapshot();
        let node = id.node.clone();
        self.run("grow a disk", move |c| {
            let document = driver.definition(c, &name)?;
            let devices = document.child("devices").cloned().unwrap_or_else(|| xml::Node::new("devices"));
            let path = disk_path(&devices, &slot)?;
            let library = Arc::clone(c.library());
            let wanted = sys::cstring(&path)?;
            let pointer = unsafe { (library.storage_vol_lookup_by_path)(c.as_ptr(), wanted.as_ptr()) };
            if pointer.is_null() {
                return Err(HypervisorError::Invalid(format!(
                    "{slot} is {path}, which no storage pool of this daemon manages, so its size is not this \
                         agent's to change"
                )));
            }
            let volume = unsafe { conn::Volume::new(library, pointer) };
            let current = volume.info()?.capacity;
            if size < current {
                return Err(HypervisorError::Invalid(format!(
                    "{slot} is already {} and a disk cannot be shrunk",
                    crate::utils::human_bytes(current)
                )));
            }
            c.ok(unsafe { (c.library().storage_vol_resize)(volume.as_ptr(), size, 0) }, "grow a disk")?;
            Ok(())
        })
        .await?;
        Ok(done(&node, "resize"))
    }

    async fn move_disk(&self, _id: &MachineId, _slot: &str, _storage: &str, _delete: bool) -> Result<TaskRef> {
        Err(HypervisorError::Unsupported(
            "moving a disk between pools: libvirt copies a volume, but nothing in it swaps the copy under a running \
             guest the way a management plane would",
        ))
    }

    async fn migrate(&self, id: &MachineId, opts: &MigrateOptions) -> Result<TaskRef> {
        let name = native(id).to_string();
        let target = opts.target_node.clone();
        let online = opts.online;
        let driver = self.snapshot();
        let node = id.node.clone();
        self.run("migrate a machine", move |c| {
            let domain = driver.lookup(c, &name)?;
            // libvirt migrates to a URI rather than to a node, because
            // it has no cluster to look a node up in. A bare name is
            // taken for the host it names.
            let uri = if target.contains("://") { target.clone() } else { format!("qemu+ssh://{target}/system") };
            let address = sys::cstring(&uri)?;
            // LIVE | PERSIST_DEST | UNDEFINE_SOURCE, which is what makes
            // the move a move rather than a second copy.
            let flags: std::ffi::c_ulong = if online { 1 } else { 0 } | 8 | 16;
            c.ok(
                unsafe {
                    (c.library().domain_migrate_to_uri)(domain.as_ptr(), address.as_ptr(), flags, std::ptr::null(), 0)
                },
                "migrate a machine",
            )?;
            Ok(())
        })
        .await?;
        Ok(done(&node, "migrate"))
    }

    async fn power(&self, id: &MachineId, action: PowerAction, timeout: Option<u64>) -> Result<Option<TaskRef>> {
        let name = native(id).to_string();
        let driver = self.snapshot();
        let node = id.node.clone();
        let asked = action;
        self.run("change the power of a machine", move |c| {
            let domain = driver.lookup(c, &name)?;
            let state = spec::state_of(domain.info()?.state);
            if driver.is_template(c, &name)? && matches!(asked, PowerAction::Start | PowerAction::Reboot) {
                return Err(HypervisorError::Conflict("a template cannot be started".into()));
            }
            let library = c.library();
            let status = unsafe {
                match asked {
                    // Already there is not a failure: a Panel that asks
                    // twice should be told the machine is as it wanted.
                    PowerAction::Start if state == MachineState::Running => return Ok(()),
                    PowerAction::Start if state == MachineState::Paused => (library.domain_resume)(domain.as_ptr()),
                    PowerAction::Start => (library.domain_create)(domain.as_ptr()),
                    PowerAction::Shutdown if state == MachineState::Stopped => return Ok(()),
                    PowerAction::Shutdown => (library.domain_shutdown)(domain.as_ptr()),
                    PowerAction::Stop if state == MachineState::Stopped => return Ok(()),
                    PowerAction::Stop => (library.domain_destroy)(domain.as_ptr()),
                    PowerAction::Reboot => (library.domain_reboot)(domain.as_ptr(), 0),
                    PowerAction::Reset => (library.domain_reset)(domain.as_ptr(), 0),
                    PowerAction::Pause if state == MachineState::Paused => return Ok(()),
                    PowerAction::Pause => (library.domain_suspend)(domain.as_ptr()),
                    PowerAction::Resume if state == MachineState::Running => return Ok(()),
                    PowerAction::Resume => (library.domain_resume)(domain.as_ptr()),
                    // libvirt calls this a managed save: the memory goes
                    // to disk, the guest stops, and the next start picks
                    // it up again without the guest noticing.
                    PowerAction::Suspend if state == MachineState::Stopped => return Ok(()),
                    PowerAction::Suspend => (library.domain_managed_save)(domain.as_ptr(), 0),
                }
            };
            c.ok(status, "change the power of a machine")
        })
        .await?;

        // Only the polite shutdown returns before the guest has caught up;
        // everything else libvirt does before it answers.
        if action == PowerAction::Shutdown {
            self.settle(native(id), MachineState::Stopped, timeout).await?;
        }
        Ok(Some(done(&node, "power")))
    }

    // --- metrics -----------------------------------------------------------

    async fn stats(&self) -> Result<Vec<MachineStats>> {
        let driver = self.snapshot();
        let node = self.node.clone();
        let readings = self
            .run("read the usage of every machine", move |c| {
                let domains = conn::domains(c, c.as_ptr())?;
                let mut out = Vec::with_capacity(domains.len());
                for domain in &domains {
                    let Ok(document) = domain.xml(sys::XML_INACTIVE).and_then(|x| xml::parse(&x)) else { continue };
                    let identity = spec::identity(&document);
                    if identity.uuid.is_empty() {
                        continue;
                    }
                    let Ok(info) = domain.info() else { continue };
                    out.push((identity.uuid, domain.name(), info, driver.counters(c, domain, &document)));
                }
                Ok(out)
            })
            .await?;

        let now = Instant::now();
        let mut usage =
            self.usage.lock().map_err(|_| HypervisorError::Transport("the usage lock is poisoned".into()))?;
        let mut out = Vec::with_capacity(readings.len());
        for (uuid, name, info, counters) in readings {
            // libvirt counts processor time in nanoseconds since the guest
            // started, so a fraction needs two readings and the time between
            // them. The first reading of a machine's life reports nothing.
            let cpu = match usage.insert(name.clone(), (now, info.cpu_time)) {
                Some((then, before)) => {
                    let elapsed = now.duration_since(then).as_nanos() as f64;
                    let used = info.cpu_time.saturating_sub(before) as f64;
                    let processors = info.processors.max(1) as f64;
                    if elapsed > 0.0 { (used / (elapsed * processors)).clamp(0.0, 1.0) } else { 0.0 }
                }
                None => 0.0,
            };
            out.push(MachineStats {
                uuid,
                id: NativeId::from(name),
                node: node.clone(),
                state: spec::state_of(info.state),
                cpu,
                cpu_count: info.processors,
                memory: u64::from(info.memory) * 1024,
                memory_total: u64::from(info.max_memory) * 1024,
                disk: counters.disk_used,
                disk_total: counters.disk_total,
                network_in: counters.network_in,
                network_out: counters.network_out,
                disk_read: counters.disk_read,
                disk_write: counters.disk_write,
                uptime: 0,
            });
        }
        // A machine that is gone must not keep its reading forever.
        let alive: std::collections::HashSet<&str> = out.iter().map(|m| m.id.as_str()).collect();
        usage.retain(|name, _| alive.contains(name.as_str()));
        Ok(out)
    }

    // --- snapshots ---------------------------------------------------------

    async fn snapshots(&self, id: &MachineId) -> Result<Vec<Snapshot>> {
        let name = native(id).to_string();
        let driver = self.snapshot();
        self.run("list the snapshots of a machine", move |c| {
            let domain = driver.lookup(c, &name)?;
            let found = conn::snapshots(c, domain.as_ptr())?;
            let mut out = Vec::with_capacity(found.len());
            for snapshot in &found {
                let document = snapshot.xml().ok().and_then(|x| xml::parse(&x).ok());
                let document = document.unwrap_or_else(|| xml::Node::new("domainsnapshot"));
                out.push(Snapshot {
                    name: snapshot.name(),
                    description: Some(document.child_text("description").to_string()).filter(|d| !d.is_empty()),
                    created: document.child_text("creationTime").trim().parse().unwrap_or(0),
                    // libvirt says what it captured: `disk-snapshot` left
                    // the memory behind, anything else took it too.
                    with_memory: document.at(&["memory"]).and_then(|m| m.attribute("snapshot")) != Some("no"),
                    parent: document
                        .at(&["parent", "name"])
                        .map(|n| n.text.trim().to_string())
                        .filter(|p| !p.is_empty()),
                    is_current: document.child_text("state") == "running"
                        && document.child_text("active").trim() == "1",
                });
            }
            Ok(out)
        })
        .await
    }

    async fn snapshot_create(&self, id: &MachineId, name: &str, opts: &SnapshotOptions) -> Result<TaskRef> {
        let machine = native(id).to_string();
        let wanted = name.to_string();
        let description = opts.description.clone();
        let with_memory = opts.with_memory;
        let driver = self.snapshot();
        let node = id.node.clone();
        self.run("take a snapshot", move |c| {
            let domain = driver.lookup(c, &machine)?;
            if conn::snapshots(c, domain.as_ptr())?.iter().any(|s| s.name() == wanted) {
                return Err(HypervisorError::Conflict(format!("a snapshot named {wanted} already exists")));
            }
            let mut document = xml::Node::new("domainsnapshot");
            document.set_child_text("name", &wanted);
            if let Some(text) = description.as_deref().filter(|d| !d.is_empty()) {
                document.set_child_text("description", text);
            }
            let running = spec::state_of(domain.info()?.state) == MachineState::Running;
            // A snapshot of a stopped guest has no memory to keep, and
            // asking libvirt for one of a guest that is running without
            // its memory is a different kind of snapshot entirely.
            let flags = if running && !with_memory { sys::SNAPSHOT_DISK_ONLY } else { 0 };
            let rendered = sys::cstring(&xml::render(&document))?;
            let pointer =
                unsafe { (c.library().domain_snapshot_create_xml)(domain.as_ptr(), rendered.as_ptr(), flags) };
            let pointer = c.owned(pointer, "take a snapshot")?;
            drop(unsafe { conn::Snapshot::new(Arc::clone(c.library()), pointer) });
            Ok(())
        })
        .await?;
        Ok(done(&node, "snapshot"))
    }

    async fn snapshot_delete(&self, id: &MachineId, name: &str) -> Result<TaskRef> {
        let machine = native(id).to_string();
        let wanted = name.to_string();
        let driver = self.snapshot();
        let node = id.node.clone();
        self.run("delete a snapshot", move |c| {
            let snapshot = driver.snapshot_of(c, &machine, &wanted)?;
            c.ok(unsafe { (c.library().domain_snapshot_delete)(snapshot.as_ptr(), 0) }, "delete a snapshot")
        })
        .await?;
        Ok(done(&node, "snapshot-delete"))
    }

    async fn snapshot_rollback(&self, id: &MachineId, name: &str) -> Result<TaskRef> {
        let machine = native(id).to_string();
        let wanted = name.to_string();
        let driver = self.snapshot();
        let node = id.node.clone();
        self.run("roll a machine back to a snapshot", move |c| {
            let snapshot = driver.snapshot_of(c, &machine, &wanted)?;
            c.ok(
                unsafe { (c.library().domain_revert_to_snapshot)(snapshot.as_ptr(), 0) },
                "roll a machine back to a snapshot",
            )
        })
        .await?;
        Ok(done(&node, "rollback"))
    }

    // --- backups -----------------------------------------------------------

    async fn backups(&self, _machine: Option<&NativeId>) -> Result<Vec<Backup>> {
        // Not a refusal: a Panel asking what archives a machine has should be
        // told it has none, not handed an error on every page load. The
        // capability already says this hypervisor takes none.
        Ok(Vec::new())
    }

    async fn backup_create(&self, _id: &MachineId, _opts: &BackupOptions) -> Result<TaskRef> {
        Err(HypervisorError::Unsupported(
            "taking a backup: libvirt writes an archive and forgets it, so there would be nothing for the Panel to \
             list, protect or restore from",
        ))
    }

    async fn backup_delete(&self, _backup: &Backup) -> Result<()> {
        Err(HypervisorError::Unsupported("deleting a backup: this hypervisor takes none"))
    }

    async fn backup_restore(&self, _id: &MachineId, _opts: &RestoreOptions) -> Result<TaskRef> {
        Err(HypervisorError::Unsupported("restoring a backup: this hypervisor takes none"))
    }

    async fn backup_protect(&self, _backup: &Backup, _protected: bool) -> Result<()> {
        Err(HypervisorError::Unsupported("protecting a backup: this hypervisor takes none"))
    }

    // --- console -----------------------------------------------------------

    async fn console(&self, id: &MachineId, kind: ConsoleKind) -> Result<ConsoleEndpoint> {
        let name = native(id).to_string();
        let driver = self.snapshot();
        let node = id.node.clone();
        self.run("open a console", move |c| {
            let domain = driver.lookup(c, &name)?;
            if spec::state_of(domain.info()?.state) != MachineState::Running {
                return Err(HypervisorError::Conflict("a machine that is not running has no console to open".into()));
            }
            // The live document, not the definition: a port of `-1` in
            // the definition means "pick one", and which one it picked is
            // only in what the domain is actually running.
            let document = xml::parse(&domain.xml(sys::XML_SECURE)?)?;
            let devices = document
                .child("devices")
                .ok_or_else(|| HypervisorError::Decode("libvirt described a machine with no devices".into()))?;
            let (host, port, password) = console_socket(devices, kind)?;
            Ok(ConsoleEndpoint {
                kind,
                node: node.clone(),
                // A bare address, because there is no websocket and no
                // ticket: only this driver reads it, and it dials a port.
                url: format!("{host}:{port}"),
                ticket: String::new(),
                user: String::new(),
                port,
                password,
            })
        })
        .await
    }

    async fn console_connect(&self, endpoint: &ConsoleEndpoint) -> Result<ConsoleStream> {
        let stream = tokio::net::TcpStream::connect(&endpoint.url)
            .await
            .map_err(|e| HypervisorError::Transport(format!("unable to reach the console at {}: {e}", endpoint.url)))?;
        // No framing to negotiate: the port speaks VNC, SPICE or a serial
        // line, and the agent is a pipe for whichever it is.
        Ok(ConsoleStream::raw(Transport::Plain(stream)))
    }

    // --- tasks -------------------------------------------------------------

    async fn task_status(&self, t: &TaskRef) -> Result<TaskStatus> {
        // Every call this driver makes has already finished by the time it
        // answers; a task reference exists so the Panel has something to
        // follow, and following it finds the work done.
        Ok(TaskStatus::finished(t.clone()))
    }

    async fn task_log(&self, _t: &TaskRef, _start: u64, _limit: u64) -> Result<Vec<String>> {
        Ok(Vec::new())
    }

    async fn task_stop(&self, _t: &TaskRef) -> Result<()> {
        Err(HypervisorError::Unsupported("stopping a task: libvirt finishes its work before it answers"))
    }

    // --- guest agent -------------------------------------------------------

    async fn guest_interfaces(&self, id: &MachineId) -> Result<Vec<GuestInterface>> {
        let name = native(id).to_string();
        let driver = self.snapshot();
        self.run("read the addresses of a machine", move |c| {
            let domain = driver.lookup(c, &name)?;
            if spec::state_of(domain.info()?.state) != MachineState::Running {
                return Err(HypervisorError::Conflict(
                    "this machine is not running, so its guest has nothing to report".into(),
                ));
            }
            // The guest agent knows every address the guest configured;
            // the DHCP leases of a libvirt network know only the ones it
            // handed out, which is still better than nothing.
            match read_addresses(c, &domain, sys::ADDRESSES_FROM_AGENT) {
                Ok(found) if !found.is_empty() => Ok(found),
                _ => read_addresses(c, &domain, sys::ADDRESSES_FROM_LEASE),
            }
        })
        .await
    }
}

/// What the driver needs inside a blocking call, without the driver itself.
///
/// A closure handed to [`Connection::run`] has to be `'static`, and the
/// driver is not: this carries the few settings those closures read.
#[derive(Clone)]
struct Reader {
    node: String,
    pool: String,
}

impl Driver {
    fn snapshot(&self) -> Reader {
        Reader { node: self.node.clone(), pool: self.pool.clone() }
    }
}

/// Counters of one machine, as far as libvirt reports them.
#[derive(Debug, Default, Clone, Copy)]
struct Counters {
    disk_used: u64,
    disk_total: u64,
    disk_read: u64,
    disk_write: u64,
    network_in: u64,
    network_out: u64,
}

impl Reader {
    /// Opens a domain by name.
    fn lookup(&self, c: &Connection, name: &str) -> Result<Domain> {
        let wanted = sys::cstring(name)?;
        let library = Arc::clone(c.library());
        let pointer = unsafe { (library.domain_lookup_by_name)(c.as_ptr(), wanted.as_ptr()) };
        if pointer.is_null() {
            return Err(HypervisorError::not_found("machine", name));
        }
        Ok(unsafe { Domain::new(library, pointer) })
    }

    /// The definition of a domain, as a tree.
    fn definition(&self, c: &Connection, name: &str) -> Result<xml::Node> {
        xml::parse(&self.lookup(c, name)?.xml(sys::XML_INACTIVE)?)
    }

    /// Writes a definition back, replacing whatever was there.
    fn define(&self, c: &Connection, document: &xml::Node) -> Result<Domain> {
        let rendered = sys::cstring(&xml::render(document))?;
        let library = Arc::clone(c.library());
        let pointer = unsafe { (library.domain_define_xml)(c.as_ptr(), rendered.as_ptr()) };
        let pointer = c.owned(pointer, "write the configuration of a machine")?;
        Ok(unsafe { Domain::new(library, pointer) })
    }

    /// Reads one domain into the machine the Panel sees.
    fn one(&self, c: &Connection, name: &str) -> Result<Machine> {
        let domain = self.lookup(c, name)?;
        self.read(&domain)
    }

    fn read(&self, domain: &Domain) -> Result<Machine> {
        let document = xml::parse(&domain.xml(sys::XML_INACTIVE)?)?;
        let info = domain.info()?;
        let identity = spec::identity(&document);
        Ok(Machine {
            id: MachineId {
                uuid: identity.uuid.clone(),
                node: self.node.clone(),
                id: NativeId::from(domain.name()),
                kind: MachineKind::Qemu,
            },
            name: document.child_text("name").to_string(),
            state: spec::state_of(info.state),
            uptime: 0,
            template: identity.template,
            lock: None,
            tags: identity.tags.clone(),
            spec: spec::read(&document, &identity, domain.autostart()),
        })
    }

    /// Every domain this daemon has, read in full.
    fn on(&self, c: &Connection) -> Result<Vec<Machine>> {
        let domains = conn::domains(c, c.as_ptr())?;
        let mut machines = Vec::with_capacity(domains.len());
        for domain in &domains {
            // A transient domain has no definition to write a specification
            // back to: it would vanish at the next restart of the daemon, so
            // the Panel is never offered one to take over.
            if !domain.persistent() {
                continue;
            }
            match self.read(domain) {
                Ok(machine) => machines.push(machine),
                Err(e) => {
                    tracing::warn!(domain = %domain.name(), error = %e, "skipped a machine that could not be read")
                }
            }
        }
        Ok(machines)
    }

    fn is_template(&self, c: &Connection, name: &str) -> Result<bool> {
        Ok(spec::identity(&self.definition(c, name)?).template)
    }

    /// Fills in the sizes of the disks, which live in the volumes rather than
    /// in the domain.
    fn fill_disk_sizes(&self, c: &Connection, machine: &mut Machine) {
        let Ok(document) = self.definition(c, machine.id.id.as_str()) else { return };
        let Some(devices) = document.child("devices") else { return };
        for (disk, node) in machine.spec.disks.iter_mut().zip(spec::disk_nodes(devices)) {
            let Some(path) = spec::volume_of(node) else { continue };
            if let Some(volume) = volume_at(c, &path) {
                disk.size = volume.info().map(|i| i.capacity).unwrap_or(0);
            }
        }
    }

    /// Creates the volumes a specification asked for.
    fn allocate_on(&self, c: &Connection, wanted: &[spec::Wanted]) -> Result<()> {
        for volume in wanted {
            let library = Arc::clone(c.library());
            let name = sys::cstring(&volume.pool)?;
            let pool = unsafe { (library.storage_pool_lookup_by_name)(c.as_ptr(), name.as_ptr()) };
            if pool.is_null() {
                return Err(HypervisorError::not_found("storage pool", &volume.pool));
            }
            let pool = unsafe { conn::Pool::new(Arc::clone(&library), pool) };
            let rendered = sys::cstring(&volume_xml(volume))?;
            let created = unsafe { (library.storage_vol_create_xml)(pool.as_ptr(), rendered.as_ptr(), 0) };
            let created = c.owned(created, &format!("create the volume {}", volume.name))?;
            drop(unsafe { conn::Volume::new(library, created) });
            tracing::debug!(volume = %volume.name, pool = %volume.pool, "created a volume");
        }
        Ok(())
    }

    /// Deletes the volumes a domain's disks point at, where a pool owns them.
    fn release_volumes_on(&self, c: &Connection, document: &xml::Node) {
        let Some(devices) = document.child("devices") else { return };
        for disk in spec::disk_nodes(devices) {
            let Some(path) = spec::volume_of(disk) else { continue };
            let Some(volume) = volume_at(c, &path) else {
                tracing::debug!(%path, "left a disk alone: no pool of this daemon owns it");
                continue;
            };
            if unsafe { (c.library().storage_vol_delete)(volume.as_ptr(), 0) } < 0 {
                tracing::warn!(%path, "a disk was left behind: {}", c.failure("delete a volume"));
            }
        }
    }

    /// Builds the definition of a copy of a machine, with its disks already
    /// copied.
    ///
    /// libvirt has no clone of its own — `virt-clone` is a separate program —
    /// so this is what one is: copy each volume, point the copy's disks at
    /// the new files, and let it be given fresh hardware addresses.
    fn copy_of(&self, c: &Connection, source: &str, target: &str, defaults: &spec::Defaults) -> Result<xml::Node> {
        let mut document = self.definition(c, source)?;
        document.set_child_text("name", target);
        // Both identities go: libvirt's, because two domains may not share
        // one, and the agent's because the copy belongs to whoever asked for
        // it.
        document.remove_all("uuid");

        let pool_name = if defaults.pool.is_empty() { self.pool.clone() } else { defaults.pool.clone() };
        let library = Arc::clone(c.library());
        let pool_cname = sys::cstring(&pool_name)?;
        let pool = unsafe { (library.storage_pool_lookup_by_name)(c.as_ptr(), pool_cname.as_ptr()) };
        if pool.is_null() {
            return Err(HypervisorError::not_found("storage pool", &pool_name));
        }
        let pool = unsafe { conn::Pool::new(Arc::clone(&library), pool) };

        let directory = defaults.directory.trim_end_matches('/');
        if let Some(devices) = document.child_mut("devices") {
            let mut index = 0usize;
            for disk in devices.children.iter_mut() {
                if disk.name != "disk" || disk.attribute("device").unwrap_or("disk") != "disk" {
                    continue;
                }
                let Some(path) = spec::volume_of(disk) else { continue };
                let Some(from) = volume_at(c, &path) else {
                    return Err(HypervisorError::Invalid(format!(
                        "{path} is not in a storage pool of this daemon, so it cannot be copied"
                    )));
                };
                let format = disk.child("driver").and_then(|d| d.attribute("type")).unwrap_or("qcow2").to_string();
                let name = format!("{target}-{index}.{format}");
                let destination = if directory.is_empty() {
                    format!("/var/lib/libvirt/images/{name}")
                } else {
                    format!("{directory}/{name}")
                };

                let wanted = spec::Wanted {
                    pool: pool_name.clone(),
                    name: name.clone(),
                    path: destination.clone(),
                    bytes: from.info().map(|i| i.capacity).unwrap_or(0),
                    format: format.clone(),
                };
                let rendered = sys::cstring(&volume_xml(&wanted))?;
                let copy = unsafe {
                    (library.storage_vol_create_xml_from)(pool.as_ptr(), rendered.as_ptr(), from.as_ptr(), 0)
                };
                let copy = c.owned(copy, &format!("copy the disk {path}"))?;
                drop(unsafe { conn::Volume::new(Arc::clone(&library), copy) });

                disk.set("type", "file");
                let source = disk.ensure("source");
                source.unset("dev");
                source.set("file", &destination);
                index += 1;
            }
            // A copy must not wake up on the addresses of the machine it was
            // copied from: libvirt generates new ones for an interface that
            // names none.
            for nic in devices.children.iter_mut().filter(|d| d.name == "interface") {
                nic.remove_all("mac");
            }
        }
        Ok(document)
    }

    /// Opens one snapshot of one machine.
    fn snapshot_of(&self, c: &Connection, machine: &str, name: &str) -> Result<conn::Snapshot> {
        let domain = self.lookup(c, machine)?;
        let wanted = sys::cstring(name)?;
        let library = Arc::clone(c.library());
        let pointer = unsafe { (library.domain_snapshot_lookup_by_name)(domain.as_ptr(), wanted.as_ptr(), 0) };
        if pointer.is_null() {
            return Err(HypervisorError::not_found("snapshot", name));
        }
        Ok(unsafe { conn::Snapshot::new(library, pointer) })
    }

    /// What libvirt counts of a machine's disks and interfaces.
    ///
    /// One call per device, and a device that refuses to answer is left at
    /// zero: a guest that is not running has no counters, and a dashboard
    /// missing a number is better than an inventory that fails.
    fn counters(&self, c: &Connection, domain: &Domain, document: &xml::Node) -> Counters {
        let mut counters = Counters::default();
        let Some(devices) = document.child("devices") else { return counters };
        let library = c.library();

        for disk in spec::disk_nodes(devices) {
            if let Some(path) = spec::volume_of(disk)
                && let Some(volume) = volume_at(c, &path)
                && let Ok(info) = volume.info()
            {
                counters.disk_total += info.capacity;
                counters.disk_used += info.allocation;
            }
            let Some(target) = disk.at(&["target"]).and_then(|t| t.attribute("dev")) else { continue };
            let Ok(name) = sys::cstring(target) else { continue };
            let mut stats = sys::BlockStats::default();
            let size = std::mem::size_of::<sys::BlockStats>();
            if unsafe { (library.domain_block_stats)(domain.as_ptr(), name.as_ptr(), &mut stats, size) } == 0 {
                counters.disk_read += stats.read_bytes.max(0) as u64;
                counters.disk_write += stats.write_bytes.max(0) as u64;
            }
        }

        for nic in spec::nic_nodes(devices) {
            let Some(target) = nic.at(&["target"]).and_then(|t| t.attribute("dev")) else { continue };
            let Ok(name) = sys::cstring(target) else { continue };
            let mut stats = sys::InterfaceStats::default();
            let size = std::mem::size_of::<sys::InterfaceStats>();
            if unsafe { (library.domain_interface_stats)(domain.as_ptr(), name.as_ptr(), &mut stats, size) } == 0 {
                // libvirt counts from the host's side of the pair, so what it
                // received is what the guest sent.
                counters.network_in += stats.rx_bytes.max(0) as u64;
                counters.network_out += stats.tx_bytes.max(0) as u64;
            }
        }
        counters
    }
}

/// Opens the volume a path points at, if a pool of this daemon owns it.
fn volume_at(c: &Connection, path: &str) -> Option<conn::Volume> {
    let wanted = sys::cstring(path).ok()?;
    let library = Arc::clone(c.library());
    let pointer = unsafe { (library.storage_vol_lookup_by_path)(c.as_ptr(), wanted.as_ptr()) };
    (!pointer.is_null()).then(|| unsafe { conn::Volume::new(library, pointer) })
}

/// The addresses of a running guest, from one source.
fn read_addresses(c: &Connection, domain: &Domain, source: std::ffi::c_uint) -> Result<Vec<GuestInterface>> {
    let library = c.library();
    let mut raw: *mut *mut sys::Interface = std::ptr::null_mut();
    let count = unsafe { (library.domain_interface_addresses)(domain.as_ptr(), &mut raw, source, 0) };
    if count < 0 {
        return Err(c.failure("read the addresses of a machine"));
    }
    let pointers = unsafe { library.take_array(raw, count as usize) };

    let mut out = Vec::with_capacity(pointers.len());
    for pointer in pointers {
        if pointer.is_null() {
            continue;
        }
        // Read before it is freed, and freed exactly once: the array is
        // gone, each entry is this agent's to release.
        let interface = unsafe { &*pointer };
        let name = unsafe { sys::borrowed(interface.name) };
        let mac = unsafe { sys::borrowed(interface.hwaddr) }.parse().ok();
        let mut addresses = Vec::new();
        if !interface.addrs.is_null() {
            let found = unsafe { std::slice::from_raw_parts(interface.addrs, interface.naddrs as usize) };
            for address in found {
                if let Ok(parsed) = unsafe { sys::borrowed(address.addr) }.parse() {
                    addresses.push(parsed);
                }
            }
        }
        unsafe { (library.domain_interface_free)(pointer) };
        out.push(GuestInterface { name, mac, addresses });
    }
    Ok(out)
}

/// Where a console of this kind listens, and what it is guarded by.
fn console_socket(devices: &xml::Node, kind: ConsoleKind) -> Result<(String, u16, Option<String>)> {
    if kind == ConsoleKind::Serial {
        // Only a serial device backed by a socket can be reached from here.
        // The usual one is a pty, which belongs to the host's own terminal
        // and is not something to proxy to a browser.
        for device in devices.children.iter().filter(|d| d.name == "serial" || d.name == "console") {
            if device.attribute("type") != Some("tcp") {
                continue;
            }
            let Some(source) = device.child("source") else { continue };
            let host = source.attribute("host").unwrap_or("127.0.0.1").to_string();
            let Some(port) = source.attribute("service").and_then(|p| p.parse().ok()) else { continue };
            return Ok((host, port, None));
        }
        return Err(HypervisorError::Unsupported(
            "a serial console over a pty: give the machine a serial device backed by a socket \
             (<serial type='tcp'>) for the agent to have something to connect to",
        ));
    }

    let wanted = if kind == ConsoleKind::Spice { "spice" } else { "vnc" };
    let graphics =
        devices.children_named("graphics").find(|g| g.attribute("type") == Some(wanted)).ok_or(match kind {
            ConsoleKind::Spice => HypervisorError::Unsupported("a SPICE console: this machine has no SPICE display"),
            _ => HypervisorError::Unsupported("a VNC console: this machine has no VNC display"),
        })?;

    let port: u16 = graphics
        .attribute("port")
        .and_then(|p| p.parse().ok())
        .filter(|p| *p > 0)
        .ok_or_else(|| HypervisorError::Conflict("this machine's display has not been given a port yet".into()))?;
    // A display listening on every address is reached here through the
    // loopback one, which is the one this agent is on.
    let host =
        match graphics.attribute("listen").or_else(|| graphics.at(&["listen"]).and_then(|l| l.attribute("address"))) {
            Some("0.0.0.0") | Some("::") | None => "127.0.0.1".to_string(),
            Some(address) => address.to_string(),
        };
    Ok((host, port, graphics.attribute("passwd").map(str::to_string)))
}

/// The file a slot's disk points at.
fn disk_path(devices: &xml::Node, slot: &str) -> Result<String> {
    let (bus, index) = split_slot(slot)?;
    let mut seen = 0u8;
    for disk in spec::disk_nodes(devices) {
        let this = spec::bus_of(disk.at(&["target"]).and_then(|t| t.attribute("bus")).unwrap_or("virtio"));
        if this != bus {
            continue;
        }
        if seen == index {
            return spec::volume_of(disk)
                .ok_or_else(|| HypervisorError::Invalid(format!("{slot} points at nothing this agent can find")));
        }
        seen += 1;
    }
    Err(HypervisorError::not_found("disk", slot))
}

/// `virtio0` into the bus and the position on it.
fn split_slot(slot: &str) -> Result<(DiskBus, u8)> {
    let digits = slot.len() - slot.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    if digits == 0 {
        return Err(HypervisorError::Invalid(format!("{slot} is not a disk of a machine")));
    }
    let (name, index) = slot.split_at(slot.len() - digits);
    let index = index.parse().map_err(|_| HypervisorError::Invalid(format!("{slot} is not a disk of a machine")))?;
    Ok((spec::bus_of(name), index))
}

/// The definition a machine starts from before a specification is applied.
fn blank_domain(name: &str) -> xml::Node {
    let mut domain = xml::Node::with("domain", &[("type", "kvm")]);
    domain.set_child_text("name", name);
    let memory = domain.ensure("memory");
    memory.set("unit", "KiB");
    memory.text = (1024 * 1024).to_string();
    domain.ensure("vcpu").text = "1".into();

    let os = domain.ensure("os");
    let kind = os.ensure("type");
    kind.set("arch", std::env::consts::ARCH);
    // `q35` is the machine every current guest expects; `pc` is twenty years
    // of compatibility nobody installing a new machine wants.
    kind.set("machine", "q35");
    kind.text = "hvm".into();

    // Without these a guest ignores the power button and never shuts down
    // when the Panel asks it to politely.
    domain.set_child_text("on_poweroff", "destroy");
    domain.set_child_text("on_reboot", "restart");
    domain.set_child_text("on_crash", "destroy");
    domain.ensure("features").ensure("acpi");
    domain.ensure("features").ensure("apic");

    let devices = domain.ensure("devices");
    devices.children.push(xml::Node::with("graphics", &[("type", "vnc"), ("port", "-1"), ("listen", "127.0.0.1")]));
    devices.children.push(xml::Node::with("video", &[]));
    if let Some(video) = devices.children.last_mut() {
        video.children.push(xml::Node::with("model", &[("type", "virtio")]));
    }
    domain
}

/// Attaches an image as the machine's installation medium.
fn attach_image(domain: &mut xml::Node, volume: &str) {
    let devices = domain.ensure("devices");
    let mut cdrom = xml::Node::with("disk", &[("type", "file"), ("device", "cdrom")]);
    cdrom.children.push(xml::Node::with("driver", &[("name", "qemu"), ("type", "raw")]));
    cdrom.children.push(xml::Node::with("source", &[("file", volume)]));
    cdrom.children.push(xml::Node::with("target", &[("dev", "sda"), ("bus", "sata")]));
    cdrom.children.push(xml::Node::new("readonly"));
    devices.children.push(cdrom);
}

/// A name no machine holds right now.
fn free_name(taken: &[String], prefix: &str) -> String {
    for n in 1..100_000u32 {
        let candidate = format!("{prefix}-{n}");
        if !taken.iter().any(|t| t == &candidate) {
            return candidate;
        }
    }
    format!("{prefix}-{}", uuid::Uuid::new_v4().simple())
}

/// A dotted netmask as the prefix length libvirt could have written instead.
fn mask_to_prefix(mask: &str) -> Option<u8> {
    let address: std::net::Ipv4Addr = mask.parse().ok()?;
    let bits = u32::from(address);
    // A mask is ones then zeros; anything else is not one, and guessing at
    // what it meant would put a wrong network in front of an operator.
    (bits.leading_ones() + bits.trailing_zeros() == 32).then(|| bits.leading_ones() as u8)
}
