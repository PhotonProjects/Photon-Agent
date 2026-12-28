//! The hypervisor abstraction.
//!
//! Everything above this module — the HTTP API, the machine manager, the
//! metrics collector, the DHCP server — works with [`Backend`] and the neutral
//! types of [`types`]. No other module knows which hypervisor is in use, nor
//! what its API looks like.
//!
//! # Adding a hypervisor
//!
//! 1. Write a module next to [`proxmox`] holding a driver type.
//! 2. Implement [`Hypervisor`] for it. The compiler then lists exactly what is
//!    missing, so nothing can be forgotten quietly.
//! 3. Add a variant to [`Backend`] and to [`crate::config::Driver`], a cargo
//!    feature named after it, and an entry in [`DRIVERS`].
//!
//! # One driver per build
//!
//! Each driver sits behind a cargo feature, and a release is built once per
//! hypervisor. A node runs one of them, so carrying the other three costs it
//! download size, disk, build time and attack surface in exchange for nothing.
//! [`Backend::from_config`] answers a configuration naming a driver this build
//! left out with a sentence that says which build to install, rather than
//! failing somewhere deeper with no explanation.
//!
//! [`Backend`] dispatches statically: there is no trait object and no boxed
//! future on the path to the hypervisor, which matters on a node that polls
//! its machines every few seconds for the lifetime of the host.
//!
//! # Why a trait at all, with one implementation
//!
//! The trait is the checklist. It is what makes "supports several
//! hypervisors" a property the compiler enforces rather than a promise in a
//! README, and it keeps driver-shaped assumptions from leaking upwards one
//! convenience method at a time.

pub mod error;
#[cfg(any(feature = "incus", feature = "libvirt", feature = "virtualizor"))]
pub mod host;
#[cfg(feature = "incus")]
pub mod incus;
#[cfg(feature = "libvirt")]
pub mod libvirt;
#[cfg(any(feature = "proxmox", feature = "virtualizor"))]
pub mod notes;
#[cfg(feature = "proxmox")]
pub mod proxmox;
#[cfg(any(feature = "proxmox", feature = "incus", feature = "virtualizor"))]
pub mod tls;
pub mod types;
#[cfg(feature = "virtualizor")]
pub mod virtualizor;

#[cfg(not(any(feature = "proxmox", feature = "incus", feature = "libvirt", feature = "virtualizor")))]
compile_error!(
    "photon-agent needs at least one hypervisor driver: build with --features proxmox, --features incus, \
     --features libvirt, --features virtualizor, or --features all-drivers"
);

/// The drivers this build carries, in the order they are offered.
///
/// Reported to the Panel and printed by `photon-agent --version`, so an
/// operator looking at a node can tell which build is installed without
/// reading its configuration.
pub const DRIVERS: &[&str] = &[
    #[cfg(feature = "proxmox")]
    "proxmox",
    #[cfg(feature = "incus")]
    "incus",
    #[cfg(feature = "libvirt")]
    "libvirt",
    #[cfg(feature = "virtualizor")]
    "virtualizor",
];

pub use error::{HypervisorError, Result};
pub use types::*;

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::config;

/// What a driver can and cannot do.
///
/// Reported to the Panel so it can hide what this node will never accept,
/// instead of offering a button that always fails.
#[derive(Debug, Clone, Serialize)]
pub struct Capabilities {
    /// Guest kinds this hypervisor runs.
    pub kinds: &'static [MachineKind],
    /// Console protocols that can be opened.
    pub consoles: &'static [ConsoleKind],
    /// Seeds virtual machines through cloud-init.
    pub cloud_init: bool,
    pub snapshots: bool,
    /// Captures the memory of a running guest in a snapshot.
    pub live_snapshots: bool,
    pub backups: bool,
    /// Puts an archive back onto the machine it was taken from. Not every
    /// hypervisor that takes backups can: Incus restores one by importing its
    /// tarball as a new instance, which is a creation, not a restore.
    pub restore: bool,
    /// Backs up to a deduplicating backup server with verification.
    pub backup_server: bool,
    pub migration: bool,
    /// Migrates a guest without stopping it.
    pub live_migration: bool,
    /// Machines can be turned into models to clone from.
    pub templates: bool,
    /// Guests that already exist on the node can be taken over by the Panel
    /// without being rebuilt.
    pub import: bool,
    /// The processor model shown to the guest can be chosen.
    pub cpu_models: bool,
    /// Per-interface firewall.
    pub firewall: bool,
    /// Disks can be moved between storages while the guest runs.
    pub disk_move: bool,
}

/// What to build a new machine from.
///
/// Tagged by `type` on the wire, so a request names its shape — `{"type":
/// "clone", "from": …}` — rather than leaving the Panel and the agent to
/// guess which variant a bag of fields meant.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum CreateSource {
    /// A machine built from the specification alone, with empty disks.
    #[default]
    Blank,
    /// A copy of an existing machine or template.
    Clone {
        from: MachineId,
        /// A full clone copies the disks and stands on its own; a linked
        /// clone shares the parent's disks and cannot outlive it.
        #[serde(default)]
        full: bool,
        /// Storage the copied disks land on. `None` keeps the source's.
        #[serde(default)]
        storage: Option<String>,
        /// Clone this snapshot rather than the current state.
        #[serde(default)]
        snapshot: Option<String>,
    },
    /// A machine restored from a backup archive.
    Restore {
        backup: String,
        #[serde(default)]
        storage: Option<String>,
    },
    /// A container unpacked from a template image.
    Image { volume: String },
}

/// Everything needed to create one machine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRequest {
    /// Identifier the Panel knows the machine by. Written to the machine's
    /// metadata so the two can be matched again after a local index is lost.
    pub uuid: String,
    pub kind: MachineKind,
    /// Node to create it on. `None` means the node this agent runs on.
    #[serde(default)]
    pub node: Option<String>,
    /// Identifier to use on the hypervisor. `None` asks it for a free one.
    #[serde(default)]
    pub id: Option<NativeId>,
    #[serde(default)]
    pub source: CreateSource,
    #[serde(default)]
    pub spec: MachineSpec,
    /// Starts the machine once it is ready.
    #[serde(default)]
    pub start: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DeleteOptions {
    /// Also removes the machine from backup jobs, replication and HA.
    pub purge: bool,
    /// Deletes volumes that belong to the machine but are not attached to it.
    pub destroy_unreferenced: bool,
    /// Keeps the backup archives taken from this machine.
    pub keep_backups: bool,
    /// Deletes even a machine marked as protected.
    pub force: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloneOptions {
    /// Identifier the Panel will know the copy by.
    pub uuid: String,
    #[serde(default)]
    pub id: Option<NativeId>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub full: bool,
    #[serde(default)]
    pub storage: Option<String>,
    #[serde(default)]
    pub snapshot: Option<String>,
    #[serde(default)]
    pub target_node: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SnapshotOptions {
    pub description: Option<String>,
    /// Captures the memory of a running guest, so rolling back resumes
    /// exactly where it was instead of booting again.
    pub with_memory: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupOptions {
    /// Storage that receives the archive. Falls back to `backups.storage`.
    pub storage: Option<String>,
    /// `snapshot`, `suspend` or `stop`.
    pub mode: Option<String>,
    pub compression: Option<String>,
    pub notes: Option<String>,
    pub protected: bool,
    /// Write speed limit in KiB/s.
    pub bandwidth_limit: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreOptions {
    /// Archive to restore, as [`Backup::id`] gives it.
    pub backup: String,
    /// Storage the restored disks land on. `None` keeps the archive's.
    #[serde(default)]
    pub storage: Option<String>,
    /// Replaces the machine's current disks. Without it, restoring onto an
    /// existing machine is refused.
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub start: bool,
    /// Keeps the machine's current network interfaces rather than the ones
    /// recorded in the archive, which is what you want when the archive comes
    /// from another node.
    #[serde(default)]
    pub keep_networks: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrateOptions {
    pub target_node: String,
    /// Moves the guest without stopping it.
    #[serde(default)]
    pub online: bool,
    /// Copies disks held on storage that only the source node can reach.
    #[serde(default)]
    pub with_local_disks: bool,
    #[serde(default)]
    pub target_storage: Option<String>,
}

/// One network interface as the guest itself sees it, read through the guest
/// agent. The hypervisor only knows the MAC it handed out; this is how the
/// Panel learns which address actually ended up configured.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct GuestInterface {
    pub name: String,
    pub mac: Option<MacAddress>,
    pub addresses: Vec<std::net::IpAddr>,
}

/// The operations every driver provides.
///
/// Implementors talk to one hypervisor and translate its vocabulary to the
/// types of [`types`]. They are expected to be cheap to clone and safe to call
/// from several tasks at once.
#[allow(async_fn_in_trait)]
pub trait Hypervisor: Send + Sync + 'static {
    /// Short name used in logs and reported to the Panel.
    fn driver_name(&self) -> &'static str;

    fn capabilities(&self) -> Capabilities;

    /// Node this driver acts on by default.
    fn local_node(&self) -> &str;

    // --- node and inventory ------------------------------------------------

    async fn info(&self) -> Result<HypervisorInfo>;
    async fn nodes(&self) -> Result<Vec<String>>;
    async fn node_status(&self, node: &str) -> Result<NodeStatus>;
    async fn storages(&self, node: &str) -> Result<Vec<Storage>>;
    /// Files held on a storage, optionally narrowed to one content type
    /// (`iso`, `vztmpl`, `backup`, `images`).
    async fn volumes(&self, node: &str, storage: &str, content: Option<&str>) -> Result<Vec<Volume>>;
    async fn bridges(&self, node: &str) -> Result<Vec<Bridge>>;
    /// Processor models the guests may be given.
    async fn cpu_models(&self, node: &str) -> Result<Vec<String>>;
    /// An identifier no machine holds right now: the next free number on a
    /// hypervisor that numbers its guests, a free name on one that names
    /// them.
    async fn next_id(&self) -> Result<NativeId>;

    // --- machines ----------------------------------------------------------

    /// Every machine the Panel owns on this hypervisor.
    async fn list(&self) -> Result<Vec<Machine>>;
    /// Machines that exist on the hypervisor but belong to no Panel: guests
    /// that were there before the agent, or made by hand since.
    ///
    /// Read exactly like [`Hypervisor::list`], specification and all, so the
    /// Panel can show what it would be taking on before it decides. Their
    /// [`MachineId::uuid`] is empty — they have none until they are adopted.
    async fn discover(&self) -> Result<Vec<Machine>>;
    /// Finds a machine by the Panel's identifier, asking the hypervisor
    /// rather than any index the agent keeps.
    async fn resolve(&self, uuid: &str) -> Result<MachineId>;
    async fn get(&self, id: &MachineId) -> Result<Machine>;
    /// Writes the Panel's identifier onto a machine that had none.
    ///
    /// Nothing else about the machine is touched. Whatever it was running
    /// keeps running, and an administrator who looks at it afterwards finds
    /// the guest they built, with one more tag on it.
    async fn adopt(&self, id: &MachineId, uuid: &str) -> Result<()>;
    /// Takes the Panel's identifier back off a machine, leaving the machine
    /// itself alone. The opposite of [`Hypervisor::adopt`], not of
    /// [`Hypervisor::create`].
    async fn release(&self, id: &MachineId) -> Result<()>;
    async fn create(&self, req: &CreateRequest) -> Result<(MachineId, TaskRef)>;
    /// Applies a specification to an existing machine. Fields the hypervisor
    /// only accepts on a stopped guest are refused while it runs.
    async fn reconfigure(&self, id: &MachineId, spec: &MachineSpec) -> Result<()>;
    async fn delete(&self, id: &MachineId, opts: &DeleteOptions) -> Result<TaskRef>;
    async fn clone_machine(&self, id: &MachineId, opts: &CloneOptions) -> Result<(MachineId, TaskRef)>;
    async fn make_template(&self, id: &MachineId) -> Result<TaskRef>;
    /// Grows a disk to `size` bytes. Shrinking is never allowed.
    async fn resize_disk(&self, id: &MachineId, slot: &str, size: u64) -> Result<TaskRef>;
    async fn move_disk(&self, id: &MachineId, slot: &str, storage: &str, delete_source: bool) -> Result<TaskRef>;
    async fn migrate(&self, id: &MachineId, opts: &MigrateOptions) -> Result<TaskRef>;
    /// `timeout` bounds a graceful shutdown, in seconds.
    async fn power(&self, id: &MachineId, action: PowerAction, timeout: Option<u64>) -> Result<Option<TaskRef>>;

    // --- metrics -----------------------------------------------------------

    /// Live usage of every machine, in as few calls as the hypervisor allows.
    async fn stats(&self) -> Result<Vec<MachineStats>>;

    // --- snapshots ---------------------------------------------------------

    async fn snapshots(&self, id: &MachineId) -> Result<Vec<Snapshot>>;
    async fn snapshot_create(&self, id: &MachineId, name: &str, opts: &SnapshotOptions) -> Result<TaskRef>;
    async fn snapshot_delete(&self, id: &MachineId, name: &str) -> Result<TaskRef>;
    async fn snapshot_rollback(&self, id: &MachineId, name: &str) -> Result<TaskRef>;

    // --- backups -----------------------------------------------------------

    /// Archives held on every storage that accepts backups, optionally only
    /// those of one machine.
    async fn backups(&self, machine: Option<&NativeId>) -> Result<Vec<Backup>>;
    async fn backup_create(&self, id: &MachineId, opts: &BackupOptions) -> Result<TaskRef>;
    async fn backup_delete(&self, backup: &Backup) -> Result<()>;
    async fn backup_restore(&self, id: &MachineId, opts: &RestoreOptions) -> Result<TaskRef>;
    async fn backup_protect(&self, backup: &Backup, protected: bool) -> Result<()>;

    // --- console -----------------------------------------------------------

    /// Opens a console session on the hypervisor and returns what is needed to
    /// reach it. The credential it carries is short lived and single use.
    async fn console(&self, id: &MachineId, kind: ConsoleKind) -> Result<ConsoleEndpoint>;

    /// Connects to an endpoint [`Hypervisor::console`] returned.
    ///
    /// The driver opens the stream itself because only it knows how its
    /// console socket is authenticated and which certificate the node is
    /// allowed to present. Everything above only pumps bytes.
    async fn console_connect(&self, endpoint: &ConsoleEndpoint) -> Result<ConsoleStream>;

    // --- tasks -------------------------------------------------------------

    async fn task_status(&self, task: &TaskRef) -> Result<TaskStatus>;
    /// Lines of a task's log, from `start`, at most `limit` of them.
    async fn task_log(&self, task: &TaskRef, start: u64, limit: u64) -> Result<Vec<String>>;
    async fn task_stop(&self, task: &TaskRef) -> Result<()>;

    // --- guest agent -------------------------------------------------------

    /// Interfaces as the guest reports them. Fails with
    /// [`HypervisorError::Unsupported`] when no guest agent answers.
    async fn guest_interfaces(&self, id: &MachineId) -> Result<Vec<GuestInterface>>;
}

/// The hypervisor this agent drives.
///
/// One variant per driver. Every method forwards to it, so this is the only
/// place in the agent that knows more than one hypervisor could exist.
pub enum Backend {
    #[cfg(feature = "proxmox")]
    Proxmox(proxmox::Driver),
    #[cfg(feature = "incus")]
    Incus(incus::Driver),
    #[cfg(feature = "libvirt")]
    Libvirt(libvirt::Driver),
    #[cfg(feature = "virtualizor")]
    Virtualizor(virtualizor::Driver),
}

/// The refusal a configuration earns when it names a driver this build does
/// not carry.
///
/// Worth a sentence of its own: the operator has the right agent and the
/// wrong build of it, and nothing else in the error would say so.
///
/// Unused in a build that carries every driver, which is the one case where
/// no configuration can name a driver that is missing.
#[allow(dead_code)]
fn not_in_this_build(driver: config::Driver) -> anyhow::Error {
    anyhow::anyhow!(
        "this build of the agent does not include the {driver} driver; it carries {}. Install the {driver} \
         release of photon-agent, or rebuild with --features {driver}.",
        DRIVERS.join(", ")
    )
}

impl Backend {
    /// Builds the driver named by the configuration.
    pub fn from_config(cfg: &config::Config) -> anyhow::Result<Self> {
        match cfg.hypervisor.driver {
            #[cfg(feature = "proxmox")]
            config::Driver::Proxmox => Ok(Backend::Proxmox(proxmox::Driver::new(cfg)?)),
            #[cfg(not(feature = "proxmox"))]
            config::Driver::Proxmox => Err(not_in_this_build(config::Driver::Proxmox)),
            #[cfg(feature = "incus")]
            config::Driver::Incus => Ok(Backend::Incus(incus::Driver::new(cfg)?)),
            #[cfg(not(feature = "incus"))]
            config::Driver::Incus => Err(not_in_this_build(config::Driver::Incus)),
            #[cfg(feature = "libvirt")]
            config::Driver::Libvirt => Ok(Backend::Libvirt(libvirt::Driver::new(cfg)?)),
            #[cfg(not(feature = "libvirt"))]
            config::Driver::Libvirt => Err(not_in_this_build(config::Driver::Libvirt)),
            #[cfg(feature = "virtualizor")]
            config::Driver::Virtualizor => Ok(Backend::Virtualizor(virtualizor::Driver::new(cfg)?)),
            #[cfg(not(feature = "virtualizor"))]
            config::Driver::Virtualizor => Err(not_in_this_build(config::Driver::Virtualizor)),
        }
    }

    /// Waits for a task to finish, polling at the configured interval.
    ///
    /// Lives here rather than in the trait because it is the same loop for
    /// every hypervisor: ask for the status, sleep, ask again. A driver only
    /// has to answer [`Hypervisor::task_status`] honestly.
    pub async fn wait_for_task(&self, task: &TaskRef) -> Result<TaskStatus> {
        let cfg = config::get();
        let interval = Duration::from_millis(cfg.hypervisor.task_poll_interval);
        let budget = Duration::from_secs(cfg.hypervisor.task_timeout);
        let started = Instant::now();
        loop {
            let status = self.task_status(task).await?;
            if !status.running {
                if let Some(warning) = status.warning() {
                    tracing::warn!(task = %task.id, kind = %status.kind, %warning, "a hypervisor task warned");
                }
                return match status.failure() {
                    Some(reason) => Err(HypervisorError::task(&task.id, reason)),
                    None => Ok(status),
                };
            }
            if started.elapsed() >= budget {
                return Err(HypervisorError::TaskTimeout { id: task.id.clone(), waited: started.elapsed() });
            }
            tokio::time::sleep(interval).await;
        }
    }
}

/// Forwards every [`Hypervisor`] method to the driver held by [`Backend`].
///
/// Written out rather than generated so that the set of operations stays
/// greppable, and so that a second variant is a compile error in exactly one
/// place.
macro_rules! dispatch {
    ($( $(#[$m:meta])* $name:ident ( $($arg:ident : $ty:ty),* ) -> $ret:ty );* $(;)?) => {
        impl Backend {
            $(
                $(#[$m])*
                pub async fn $name(&self, $($arg: $ty),*) -> Result<$ret> {
                    match self {
                        #[cfg(feature = "proxmox")]
                        Backend::Proxmox(d) => d.$name($($arg),*).await,
                        #[cfg(feature = "incus")]
                        Backend::Incus(d) => d.$name($($arg),*).await,
                        #[cfg(feature = "libvirt")]
                        Backend::Libvirt(d) => d.$name($($arg),*).await,
                        #[cfg(feature = "virtualizor")]
                        Backend::Virtualizor(d) => d.$name($($arg),*).await,
                    }
                }
            )*
        }
    };
}

impl Backend {
    pub fn driver_name(&self) -> &'static str {
        match self {
            #[cfg(feature = "proxmox")]
            Backend::Proxmox(d) => d.driver_name(),
            #[cfg(feature = "incus")]
            Backend::Incus(d) => d.driver_name(),
            #[cfg(feature = "libvirt")]
            Backend::Libvirt(d) => d.driver_name(),
            #[cfg(feature = "virtualizor")]
            Backend::Virtualizor(d) => d.driver_name(),
        }
    }

    pub fn capabilities(&self) -> Capabilities {
        match self {
            #[cfg(feature = "proxmox")]
            Backend::Proxmox(d) => d.capabilities(),
            #[cfg(feature = "incus")]
            Backend::Incus(d) => d.capabilities(),
            #[cfg(feature = "libvirt")]
            Backend::Libvirt(d) => d.capabilities(),
            #[cfg(feature = "virtualizor")]
            Backend::Virtualizor(d) => d.capabilities(),
        }
    }

    pub fn local_node(&self) -> &str {
        match self {
            #[cfg(feature = "proxmox")]
            Backend::Proxmox(d) => d.local_node(),
            #[cfg(feature = "incus")]
            Backend::Incus(d) => d.local_node(),
            #[cfg(feature = "libvirt")]
            Backend::Libvirt(d) => d.local_node(),
            #[cfg(feature = "virtualizor")]
            Backend::Virtualizor(d) => d.local_node(),
        }
    }
}

dispatch! {
    info() -> HypervisorInfo;
    nodes() -> Vec<String>;
    node_status(node: &str) -> NodeStatus;
    storages(node: &str) -> Vec<Storage>;
    volumes(node: &str, storage: &str, content: Option<&str>) -> Vec<Volume>;
    bridges(node: &str) -> Vec<Bridge>;
    cpu_models(node: &str) -> Vec<String>;
    next_id() -> NativeId;

    list() -> Vec<Machine>;
    discover() -> Vec<Machine>;
    resolve(uuid: &str) -> MachineId;
    get(id: &MachineId) -> Machine;
    adopt(id: &MachineId, uuid: &str) -> ();
    release(id: &MachineId) -> ();
    create(req: &CreateRequest) -> (MachineId, TaskRef);
    reconfigure(id: &MachineId, spec: &MachineSpec) -> ();
    delete(id: &MachineId, opts: &DeleteOptions) -> TaskRef;
    clone_machine(id: &MachineId, opts: &CloneOptions) -> (MachineId, TaskRef);
    make_template(id: &MachineId) -> TaskRef;
    resize_disk(id: &MachineId, slot: &str, size: u64) -> TaskRef;
    move_disk(id: &MachineId, slot: &str, storage: &str, delete_source: bool) -> TaskRef;
    migrate(id: &MachineId, opts: &MigrateOptions) -> TaskRef;
    power(id: &MachineId, action: PowerAction, timeout: Option<u64>) -> Option<TaskRef>;

    stats() -> Vec<MachineStats>;

    snapshots(id: &MachineId) -> Vec<Snapshot>;
    snapshot_create(id: &MachineId, name: &str, opts: &SnapshotOptions) -> TaskRef;
    snapshot_delete(id: &MachineId, name: &str) -> TaskRef;
    snapshot_rollback(id: &MachineId, name: &str) -> TaskRef;

    backups(machine: Option<&NativeId>) -> Vec<Backup>;
    backup_create(id: &MachineId, opts: &BackupOptions) -> TaskRef;
    backup_delete(backup: &Backup) -> ();
    backup_restore(id: &MachineId, opts: &RestoreOptions) -> TaskRef;
    backup_protect(backup: &Backup, protected: bool) -> ();

    console(id: &MachineId, kind: ConsoleKind) -> ConsoleEndpoint;
    console_connect(endpoint: &ConsoleEndpoint) -> ConsoleStream;

    task_status(task: &TaskRef) -> TaskStatus;
    task_log(task: &TaskRef, start: u64, limit: u64) -> Vec<String>;
    task_stop(task: &TaskRef) -> ();

    guest_interfaces(id: &MachineId) -> Vec<GuestInterface>;
}
