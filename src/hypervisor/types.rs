//! The machine model the rest of the agent works with.
//!
//! Nothing here mentions Proxmox, libvirt or any other product: these types
//! are the contract between the driver modules and everything above them
//! (`machine`, `router`, `stats`, `network`). A driver translates them to and
//! from whatever its hypervisor actually speaks.
//!
//! The model is deliberately a superset of what a single hypervisor exposes.
//! A driver that cannot honour a field reports it through
//! [`Capabilities`](super::Capabilities) instead of failing late, so the Panel
//! can grey out what this node cannot do.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// What kind of guest a machine is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MachineKind {
    /// A full virtual machine (QEMU/KVM).
    Qemu,
    /// A system container sharing the host kernel (LXC).
    Container,
}

impl MachineKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MachineKind::Qemu => "qemu",
            MachineKind::Container => "container",
        }
    }
}

impl fmt::Display for MachineKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle state of a machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MachineState {
    Stopped,
    Starting,
    Running,
    Stopping,
    /// Execution frozen, memory still resident.
    Paused,
    /// Memory written to disk, no longer resident.
    Suspended,
    /// The hypervisor reported something this agent does not model. Also the
    /// default, so a half-filled structure never claims a machine is stopped.
    #[default]
    Unknown,
}

impl MachineState {
    pub fn as_str(self) -> &'static str {
        match self {
            MachineState::Stopped => "stopped",
            MachineState::Starting => "starting",
            MachineState::Running => "running",
            MachineState::Stopping => "stopping",
            MachineState::Paused => "paused",
            MachineState::Suspended => "suspended",
            MachineState::Unknown => "unknown",
        }
    }

    /// Whether the guest is executing instructions right now.
    pub fn is_running(self) -> bool {
        matches!(self, MachineState::Running | MachineState::Stopping)
    }
}

impl fmt::Display for MachineState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a hypervisor calls a machine, in its own vocabulary.
///
/// Proxmox numbers its guests and reuses the numbers; Incus and libvirt name
/// theirs. Modelling this as a number was the first thing a second driver
/// broke, so it is a string that remembers whether it was written as a
/// number: a Proxmox node still sends and receives `"id": 110`, an Incus node
/// `"id": "web-01"`, and nothing above the driver has to care which.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct NativeId(String);

impl NativeId {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The identifier as a number, for a hypervisor whose own API insists on
    /// one. `None` when it was never a number to begin with.
    pub fn number(&self) -> Option<u32> {
        self.0.parse().ok()
    }
}

impl From<u32> for NativeId {
    fn from(value: u32) -> Self {
        Self(value.to_string())
    }
}

impl From<&str> for NativeId {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl From<String> for NativeId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<NativeId> for serde_json::Value {
    /// Keeps the shape [`NativeId::serialize`] gives it, for the audit log.
    fn from(id: NativeId) -> Self {
        match id.number() {
            Some(n) => n.into(),
            None => id.0.into(),
        }
    }
}

impl fmt::Display for NativeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for NativeId {
    /// A number stays a number on the wire.
    ///
    /// The Panel and the agent's own test scripts read a Proxmox machine's
    /// identifier as JSON number, and turning every one of them into a string
    /// to accommodate hypervisors that name their machines would break them
    /// for no gain.
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self.number() {
            Some(n) => serializer.serialize_u32(n),
            None => serializer.serialize_str(&self.0),
        }
    }
}

impl<'de> Deserialize<'de> for NativeId {
    /// Accepts both, so a Panel that has always sent numbers keeps working
    /// and one driving Incus can send names.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = NativeId;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a machine identifier: a number or a name")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<NativeId, E> {
                Ok(NativeId(v.to_string()))
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<NativeId, E> {
                Ok(NativeId(v.to_string()))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<NativeId, E> {
                Ok(NativeId(v.to_string()))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// Where a machine lives on the hypervisor.
///
/// `uuid` is the Panel's identifier and the only one the Panel ever sends;
/// `node` and `id` are how the hypervisor knows the same machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineId {
    pub uuid: String,
    pub node: String,
    pub id: NativeId,
    pub kind: MachineKind,
}

impl fmt::Display for MachineId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}:{}", self.node, self.kind.as_str(), self.id)
    }
}

/// A machine as the hypervisor currently reports it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Machine {
    #[serde(flatten)]
    pub id: MachineId,
    pub name: String,
    pub state: MachineState,
    /// Seconds since the guest started, `0` when it is not running.
    pub uptime: u64,
    /// A machine kept as a model to clone from cannot be started.
    pub template: bool,
    /// Set while the hypervisor holds the machine for an operation
    /// (`backup`, `migrate`, `clone`...). Most changes are refused meanwhile.
    pub lock: Option<String>,
    pub tags: Vec<String>,
    pub spec: MachineSpec,
}

/// Everything that can be configured on a machine.
///
/// Used both to create one and to describe one that already exists. Fields
/// that a hypervisor fills in itself (the generated MAC of an interface, the
/// real size of a disk) are populated when reading.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MachineSpec {
    pub name: String,
    pub cpu: CpuSpec,
    pub memory: MemorySpec,
    pub disks: Vec<DiskSpec>,
    pub networks: Vec<NicSpec>,
    pub boot: BootSpec,
    pub os: OsSpec,
    pub cloud_init: Option<CloudInit>,
    /// Lets the hypervisor talk to the guest agent for clean shutdowns,
    /// filesystem freezes before a snapshot and reporting the guest's own view
    /// of its addresses.
    pub guest_agent: bool,
    pub start_on_boot: bool,
    /// Refuses destructive operations until it is cleared.
    pub protection: bool,
    pub description: Option<String>,
    pub tags: Vec<String>,
}

impl MachineSpec {
    /// Folds this specification onto one a machine already has.
    ///
    /// A machine built from a clone or from an archive arrives configured.
    /// The request that created it says what should be different about it,
    /// and a field left at its default says nothing at all — so applying the
    /// request whole would hand the copy a single core, no disks and no
    /// interfaces, stripping the very hardware it was copied with. Here a
    /// default keeps what the copy brought, and anything else replaces it.
    ///
    /// The cost of the rule is that a flag cannot be turned off and a list
    /// cannot be emptied at creation time; an update does both, on a machine
    /// whose configuration the Panel has actually read.
    pub fn over(&self, base: &MachineSpec) -> MachineSpec {
        let blank = MachineSpec::default();
        let mut out = base.clone();
        if !self.name.is_empty() {
            out.name = self.name.clone();
        }
        if self.cpu != blank.cpu {
            out.cpu = self.cpu.clone();
        }
        if self.memory != blank.memory {
            out.memory = self.memory.clone();
        }
        if !self.disks.is_empty() {
            out.disks = self.disks.clone();
        }
        if !self.networks.is_empty() {
            out.networks = self.networks.clone();
        }
        if self.boot != blank.boot {
            out.boot = self.boot.clone();
        }
        if self.os != blank.os {
            out.os = self.os.clone();
        }
        if self.cloud_init.is_some() {
            out.cloud_init = self.cloud_init.clone();
        }
        if self.description.is_some() {
            out.description = self.description.clone();
        }
        if !self.tags.is_empty() {
            out.tags = self.tags.clone();
        }
        out.guest_agent |= self.guest_agent;
        out.start_on_boot |= self.start_on_boot;
        out.protection |= self.protection;
        out
    }
}

/// Processor layout and tuning.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CpuSpec {
    pub cores: u32,
    pub sockets: u32,
    /// Model exposed to the guest: `host` passes the host's own flags through
    /// and is fastest, a named model such as `x86-64-v2-AES` keeps live
    /// migration possible across mismatched hosts.
    pub model: String,
    /// Individual flags added or removed on top of the model, `+aes`, `-pcid`.
    pub flags: Vec<String>,
    /// Hard ceiling in whole cores, `2.5` meaning two and a half. `None`
    /// leaves the guest free to use every core it was given.
    pub limit: Option<f32>,
    /// Relative weight when hosts contend for CPU time.
    pub units: Option<u32>,
    /// Host cores the guest is pinned to, as a list or range (`0-3,8`).
    pub affinity: Option<String>,
    pub numa: bool,
}

impl Default for CpuSpec {
    fn default() -> Self {
        Self {
            cores: 1,
            sockets: 1,
            model: "host".into(),
            flags: Vec::new(),
            limit: None,
            units: None,
            affinity: None,
            numa: false,
        }
    }
}

impl CpuSpec {
    /// Total number of virtual processors the guest sees.
    pub fn total(&self) -> u32 {
        self.cores.max(1).saturating_mul(self.sockets.max(1))
    }
}

/// Memory, in mebibytes throughout.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MemorySpec {
    pub size: u64,
    /// Floor the balloon driver may shrink the guest to. Equal to `size`, or
    /// `None`, disables ballooning.
    pub minimum: Option<u64>,
    /// Relative weight used when reclaiming memory from ballooning guests.
    pub shares: Option<u32>,
    /// Backs the guest with huge pages (`2` or `1024` MiB, or `any`).
    pub hugepages: Option<String>,
    /// Swap granted to a container. Meaningless for a full virtual machine.
    pub swap: Option<u64>,
}

impl Default for MemorySpec {
    fn default() -> Self {
        Self { size: 1024, minimum: None, shares: None, hugepages: None, swap: None }
    }
}

impl MemorySpec {
    pub fn ballooning(&self) -> bool {
        matches!(self.minimum, Some(m) if m < self.size)
    }
}

/// How a disk is attached to the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiskBus {
    #[default]
    Scsi,
    VirtIo,
    Sata,
    Ide,
    /// Root filesystem of a container.
    RootFs,
    /// Extra mount point of a container.
    Mount,
}

impl DiskBus {
    pub fn as_str(self) -> &'static str {
        match self {
            DiskBus::Scsi => "scsi",
            DiskBus::VirtIo => "virtio",
            DiskBus::Sata => "sata",
            DiskBus::Ide => "ide",
            DiskBus::RootFs => "rootfs",
            DiskBus::Mount => "mp",
        }
    }

    /// Whether several disks of this bus can coexist with an index suffix.
    pub fn is_indexed(self) -> bool {
        !matches!(self, DiskBus::RootFs)
    }
}

/// Throughput and operation limits applied to one disk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiskLimits {
    /// Bytes per second.
    pub read_bps: Option<u64>,
    pub write_bps: Option<u64>,
    /// Operations per second.
    pub read_iops: Option<u64>,
    pub write_iops: Option<u64>,
}

impl DiskLimits {
    pub fn is_unset(&self) -> bool {
        *self == Self::default()
    }
}

/// One disk of a machine.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DiskSpec {
    pub bus: DiskBus,
    /// Position on the bus: `scsi0` is bus `Scsi` index `0`.
    pub index: u8,
    /// Storage the volume lives on.
    pub storage: String,
    /// Size in bytes. Hypervisors speak in gibibytes here; the conversion is
    /// the driver's problem, not the Panel's.
    pub size: u64,
    /// `raw`, `qcow2`, `vmdk`... `None` lets the storage decide.
    pub format: Option<String>,
    /// Existing volume to attach instead of allocating a new one. Set when
    /// reading an existing machine.
    pub volume: Option<String>,
    /// Image to copy the contents from when creating the disk.
    pub import_from: Option<String>,
    /// Mount path inside a container, for `Mount` disks.
    pub mount_path: Option<String>,
    pub cache: Option<String>,
    /// Passes TRIM through to the storage so deleted blocks are freed.
    pub discard: bool,
    /// Advertises the disk as solid state to the guest.
    pub ssd: bool,
    /// Gives the disk its own I/O thread. Only meaningful on virtio and scsi.
    pub iothread: bool,
    /// Included in backups.
    pub backup: bool,
    pub read_only: bool,
    pub limits: DiskLimits,
}

impl Default for DiskSpec {
    fn default() -> Self {
        Self {
            bus: DiskBus::Scsi,
            index: 0,
            storage: String::new(),
            size: 0,
            format: None,
            volume: None,
            import_from: None,
            mount_path: None,
            cache: None,
            discard: true,
            ssd: false,
            iothread: true,
            backup: true,
            read_only: false,
            limits: DiskLimits::default(),
        }
    }
}

impl DiskSpec {
    /// Name of the slot the disk occupies, `scsi0`, `rootfs`, `mp2`.
    pub fn slot(&self) -> String {
        if self.bus.is_indexed() { format!("{}{}", self.bus.as_str(), self.index) } else { self.bus.as_str().into() }
    }
}

/// A network interface of a machine.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NicSpec {
    /// Position: `net0`, `net1`...
    pub index: u8,
    /// Device model shown to the guest. `virtio` is the fast path; `e1000`
    /// and `rtl8139` exist for guests without virtio drivers.
    pub model: String,
    pub bridge: String,
    /// Left empty on creation so the hypervisor generates one, then filled in
    /// when the machine is read back.
    pub mac: Option<MacAddress>,
    pub vlan: Option<u16>,
    /// Applies the hypervisor's firewall to this interface.
    pub firewall: bool,
    /// Rate limit in mebibytes per second.
    pub rate: Option<f32>,
    pub mtu: Option<u16>,
    /// Multiqueue depth. Worth setting to the core count on busy guests.
    pub queues: Option<u16>,
    /// Addressing for a container, which is configured directly rather than
    /// through cloud-init.
    pub ip: Option<IpConfig>,
    pub disconnected: bool,
}

impl Default for NicSpec {
    fn default() -> Self {
        Self {
            index: 0,
            model: "virtio".into(),
            bridge: String::new(),
            mac: None,
            vlan: None,
            firewall: false,
            rate: None,
            mtu: None,
            queues: None,
            ip: None,
            disconnected: false,
        }
    }
}

impl NicSpec {
    pub fn slot(&self) -> String {
        format!("net{}", self.index)
    }
}

/// How one address family is configured on an interface.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum AddressMode {
    /// Family left unconfigured.
    #[default]
    None,
    /// Ask a DHCP server, which may well be this agent's own.
    Dhcp,
    /// IPv6 stateless autoconfiguration.
    Auto,
    Static {
        address: IpNet,
        gateway: Option<IpAddr>,
    },
}

/// Addressing of one interface, both families at once.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpConfig {
    /// Interface this applies to, matching `NicSpec::index`.
    pub index: u8,
    pub v4: AddressMode,
    pub v6: AddressMode,
}

impl IpConfig {
    /// The statically configured IPv4 address, when there is one.
    pub fn static_v4(&self) -> Option<Ipv4Addr> {
        match &self.v4 {
            AddressMode::Static { address: IpNet::V4(n), .. } => Some(n.addr()),
            _ => None,
        }
    }

    /// The statically configured IPv6 address, when there is one.
    pub fn static_v6(&self) -> Option<Ipv6Addr> {
        match &self.v6 {
            AddressMode::Static { address: IpNet::V6(n), .. } => Some(n.addr()),
            _ => None,
        }
    }
}

/// Firmware the machine boots with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Firmware {
    /// Legacy BIOS.
    #[default]
    Bios,
    /// UEFI. Needs a small extra volume to keep its variables in, which the
    /// driver allocates alongside the first disk.
    Uefi,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BootSpec {
    /// Devices tried in order, by slot name: `scsi0`, `net0`, `ide2`.
    pub order: Vec<String>,
    pub firmware: Firmware,
    /// Chipset generation, `q35` or `i440fx`. `None` keeps the hypervisor's
    /// default.
    pub machine: Option<String>,
    /// Adds a virtual TPM, which recent Windows releases insist on.
    pub tpm: bool,
    /// Storage for the UEFI variables and the TPM state.
    pub firmware_storage: Option<String>,
    /// Secure boot keys pre-enrolled in the UEFI variable store.
    pub secure_boot: bool,
}

impl Default for BootSpec {
    fn default() -> Self {
        Self {
            order: Vec::new(),
            firmware: Firmware::Bios,
            machine: None,
            tpm: false,
            firmware_storage: None,
            secure_boot: false,
        }
    }
}

/// What the machine is meant to run, and what it was built from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OsSpec {
    /// Hint the hypervisor uses to pick sensible devices: `l26`, `win11`...
    pub os_type: Option<String>,
    /// Installation medium attached to a drive.
    pub iso: Option<String>,
    /// Container image this machine was created from.
    pub template: Option<String>,
}

/// Cloud-init configuration handed to a machine on first boot.
///
/// Only applies to full virtual machines; containers are configured directly
/// and ignore everything here.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CloudInit {
    /// Account created in the guest.
    pub user: Option<String>,
    /// Plain text password, hashed by the hypervisor before it is written to
    /// the drive. Never read back.
    pub password: Option<String>,
    pub ssh_keys: Vec<String>,
    /// Host name the guest gives itself. Proxmox has nowhere of its own to
    /// put this — it builds the guest's host name from the machine's name —
    /// so it only takes effect through a raw `user-data` document.
    pub hostname: Option<String>,
    pub nameservers: Vec<IpAddr>,
    pub search_domain: Option<String>,
    /// Addressing per interface.
    pub ip_configs: Vec<IpConfig>,
    /// Runs the distribution's package upgrade on first boot.
    pub upgrade_packages: bool,
    /// Raw `user-data`, replacing everything generated above when set.
    pub user_data: Option<String>,
    pub vendor_data: Option<String>,
    pub network_data: Option<String>,
}

/// A point in time a machine can be returned to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub name: String,
    pub description: Option<String>,
    /// Unix timestamp.
    pub created: i64,
    /// Whether the memory of a running guest was captured too, which lets it
    /// resume exactly where it was.
    pub with_memory: bool,
    /// Snapshot this one was taken from, which gives the tree its shape.
    pub parent: Option<String>,
    /// The synthetic entry hypervisors use for the live state. It cannot be
    /// deleted or rolled back to.
    pub is_current: bool,
}

/// A backup archive held on a storage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Backup {
    /// Identifier the storage knows it by, opaque to the Panel.
    pub id: String,
    pub storage: String,
    /// Identifier of the machine it was taken from, which may no longer
    /// exist.
    pub machine_id: NativeId,
    pub kind: MachineKind,
    /// Unix timestamp.
    pub created: i64,
    pub size: u64,
    pub format: Option<String>,
    pub notes: Option<String>,
    /// Kept out of the retention policy's reach.
    pub protected: bool,
    /// Whether the storage has checked the archive reads back correctly.
    /// Only a Proxmox Backup Server reports this.
    pub verified: Option<bool>,
    /// Whether the archive is encrypted at rest on the storage.
    pub encrypted: bool,
}

/// A storage the node can place volumes on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Storage {
    pub name: String,
    /// `dir`, `lvmthin`, `zfspool`, `cephfs`, `pbs`...
    pub kind: String,
    /// What it accepts: `images`, `rootdir`, `iso`, `vztmpl`, `backup`,
    /// `snippets`.
    pub content: Vec<String>,
    pub total: u64,
    pub used: u64,
    pub available: u64,
    pub enabled: bool,
    pub active: bool,
    /// Reachable from every node, so a machine on it can migrate without
    /// copying its disks.
    pub shared: bool,
}

impl Storage {
    pub fn accepts(&self, content: &str) -> bool {
        self.content.iter().any(|c| c == content)
    }

    /// Whether this storage is a Proxmox Backup Server, which supports
    /// deduplicated incremental backups and verification.
    pub fn is_backup_server(&self) -> bool {
        self.kind == "pbs"
    }
}

/// A file held on a storage: an installation image, a container template, a
/// disk or a backup archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Volume {
    pub id: String,
    pub storage: String,
    /// `images`, `iso`, `vztmpl`, `backup`, `snippets`.
    pub content: String,
    pub size: u64,
    pub format: Option<String>,
    /// Machine the volume belongs to, for disks and backups.
    pub machine_id: Option<NativeId>,
    pub created: Option<i64>,
    pub notes: Option<String>,
    pub protected: bool,
    /// Whether the storage has checked the volume reads back correctly.
    /// Backups on a Proxmox Backup Server are the only ones that report it,
    /// and only once a verification job has run.
    pub verified: Option<bool>,
    /// Whether the volume is encrypted at rest on the storage.
    pub encrypted: bool,
}

/// A bridge machines can be attached to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bridge {
    pub name: String,
    pub active: bool,
    pub address: Option<IpNet>,
    pub gateway: Option<IpAddr>,
    /// Physical interfaces or bonds the bridge is built on.
    pub ports: Vec<String>,
    /// Whether the bridge passes VLAN tags through.
    pub vlan_aware: bool,
    pub comment: Option<String>,
}

/// Live resource usage of one machine.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MachineStats {
    pub uuid: String,
    pub id: NativeId,
    pub node: String,
    pub state: MachineState,
    /// Fraction of the machine's own processors in use, `0.0` to `1.0`.
    pub cpu: f64,
    pub cpu_count: u32,
    /// Bytes.
    pub memory: u64,
    pub memory_total: u64,
    pub disk: u64,
    pub disk_total: u64,
    /// Bytes transferred since the guest started.
    pub network_in: u64,
    pub network_out: u64,
    pub disk_read: u64,
    pub disk_write: u64,
    pub uptime: u64,
}

/// Live resource usage of the node itself.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeStatus {
    pub name: String,
    pub uptime: u64,
    /// Fraction of all host cores in use, `0.0` to `1.0`.
    pub cpu: f64,
    pub cpu_count: u32,
    pub cpu_model: Option<String>,
    pub memory_used: u64,
    pub memory_total: u64,
    pub swap_used: u64,
    pub swap_total: u64,
    /// Root filesystem of the node, not the machines' storages.
    pub disk_used: u64,
    pub disk_total: u64,
    pub load: [f64; 3],
    pub kernel: Option<String>,
    pub version: Option<String>,
}

/// Identity and capabilities of the hypervisor the agent is attached to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HypervisorInfo {
    /// `proxmox`, and whatever comes next.
    pub driver: String,
    pub version: String,
    /// Node this agent is attached to.
    pub node: String,
    /// Every node of the cluster, the local one included.
    pub nodes: Vec<String>,
    pub cluster: Option<String>,
}

/// Which console protocol to open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConsoleKind {
    /// Framebuffer, what a browser shows with noVNC.
    #[default]
    Vnc,
    /// Richer remote desktop, needs a native client.
    Spice,
    /// Serial port or the container's own terminal.
    Serial,
}

impl ConsoleKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ConsoleKind::Vnc => "vnc",
            ConsoleKind::Spice => "spice",
            ConsoleKind::Serial => "serial",
        }
    }
}

/// Everything needed to reach one console session on the hypervisor.
///
/// Short lived and single use: it is created when a browser asks for the
/// console and is spent as soon as the agent opens the stream. The Panel and
/// the browser never see it, which is the point of proxying the console
/// through the agent at all.
#[derive(Debug, Clone)]
pub struct ConsoleEndpoint {
    pub kind: ConsoleKind,
    pub node: String,
    /// Absolute URL of the hypervisor's console socket.
    pub url: String,
    /// Credential the hypervisor expects on that socket.
    pub ticket: String,
    /// Identity the ticket belongs to, for a protocol that asks for both.
    pub user: String,
    pub port: u16,
    /// Session password, when the protocol uses one of its own.
    pub password: Option<String>,
}

/// A byte stream to a hypervisor, however that hypervisor listens.
///
/// Three, because they differ: Proxmox serves its API and its console sockets
/// over TLS on the management port, and Incus over the local unix socket of
/// its daemon, which needs no certificate at all because the file's
/// permissions already say who may speak to it. Everything above a driver only
/// pumps bytes, so the difference stops here.
pub enum Transport {
    Plain(tokio::net::TcpStream),
    /// Boxed because a TLS session is far larger than the other variants, and
    /// an enum is as big as its widest arm.
    Tls(Box<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

macro_rules! transport {
    ($self:ident, $stream:ident => $call:expr) => {
        match $self.get_mut() {
            Transport::Plain($stream) => $call,
            Transport::Tls($stream) => $call,
            #[cfg(unix)]
            Transport::Unix($stream) => $call,
        }
    };
}

impl tokio::io::AsyncRead for Transport {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        transport!(self, s => std::pin::Pin::new(s).poll_read(cx, buf))
    }
}

impl tokio::io::AsyncWrite for Transport {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        transport!(self, s => std::pin::Pin::new(s).poll_write(cx, buf))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        transport!(self, s => std::pin::Pin::new(s).poll_flush(cx))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        transport!(self, s => std::pin::Pin::new(s).poll_shutdown(cx))
    }
}

/// A console session, once it has been opened.
///
/// Two shapes, because hypervisors offer two. Proxmox and Incus both serve a
/// console over a websocket of their own, which is what a browser consumes
/// unchanged and what this agent only has to forward. libvirt serves none:
/// its domains listen on a bare TCP port for VNC, for SPICE, and for a serial
/// device told to be a socket, and a bare port has no framing at all.
///
/// So that the proxy above stays one loop over messages, the bare stream is
/// given the only framing that is correct for a byte stream: every read is one
/// binary message, and every binary message written is its payload and
/// nothing else. A console is a byte stream in both cases; this is where the
/// difference stops.
pub enum ConsoleStream {
    Websocket(Box<tokio_tungstenite::WebSocketStream<Transport>>),
    Raw(Box<RawConsole>),
}

impl ConsoleStream {
    pub fn websocket(stream: tokio_tungstenite::WebSocketStream<Transport>) -> Self {
        Self::Websocket(Box::new(stream))
    }

    pub fn raw(transport: Transport) -> Self {
        Self::Raw(Box::new(RawConsole { transport, buffer: vec![0; 16 * 1024], pending: Vec::new() }))
    }
}

/// A console that is a socket and nothing more.
pub struct RawConsole {
    transport: Transport,
    /// Reused across reads: a console delivers small bursts very often, and a
    /// fresh allocation per keystroke would be a waste of a node's memory
    /// bandwidth for no gain.
    buffer: Vec<u8>,
    /// What has been handed to the sink but not yet taken by the socket. A
    /// `Sink` accepts a message without being allowed to block, so the write
    /// itself has to wait for a flush.
    pending: Vec<u8>,
}

impl futures_util::Stream for ConsoleStream {
    type Item = Result<tokio_tungstenite::tungstenite::Message, tokio_tungstenite::tungstenite::Error>;

    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use tokio::io::AsyncRead as _;
        match self.get_mut() {
            ConsoleStream::Websocket(stream) => std::pin::Pin::new(stream.as_mut()).poll_next(cx),
            ConsoleStream::Raw(console) => {
                let console = console.as_mut();
                let mut buffer = tokio::io::ReadBuf::new(&mut console.buffer);
                match std::pin::Pin::new(&mut console.transport).poll_read(cx, &mut buffer) {
                    std::task::Poll::Pending => std::task::Poll::Pending,
                    std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Some(Err(e.into()))),
                    // A read of nothing is the far end closing, which on a
                    // socket is the only end-of-stream there is.
                    std::task::Poll::Ready(Ok(())) if buffer.filled().is_empty() => std::task::Poll::Ready(None),
                    std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Some(Ok(
                        tokio_tungstenite::tungstenite::Message::binary(buffer.filled().to_vec()),
                    ))),
                }
            }
        }
    }
}

impl futures_util::Sink<tokio_tungstenite::tungstenite::Message> for ConsoleStream {
    type Error = tokio_tungstenite::tungstenite::Error;

    fn poll_ready(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        match self.get_mut() {
            ConsoleStream::Websocket(stream) => std::pin::Pin::new(stream.as_mut()).poll_ready(cx),
            ConsoleStream::Raw(_) => std::task::Poll::Ready(Ok(())),
        }
    }

    fn start_send(
        self: std::pin::Pin<&mut Self>,
        message: tokio_tungstenite::tungstenite::Message,
    ) -> Result<(), Self::Error> {
        use tokio_tungstenite::tungstenite::Message;
        match self.get_mut() {
            ConsoleStream::Websocket(stream) => std::pin::Pin::new(stream.as_mut()).start_send(message),
            ConsoleStream::Raw(console) => {
                let payload = match message {
                    Message::Binary(data) => data,
                    Message::Text(text) => text.into(),
                    // Keep-alives and closes are the websocket's own
                    // housekeeping and mean nothing to a socket; the close
                    // the far end is owed is the one `poll_close` sends.
                    _ => return Ok(()),
                };
                console.pending.extend_from_slice(&payload);
                Ok(())
            }
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        use tokio::io::AsyncWrite as _;
        match self.get_mut() {
            ConsoleStream::Websocket(stream) => std::pin::Pin::new(stream.as_mut()).poll_flush(cx),
            ConsoleStream::Raw(console) => {
                let console = console.as_mut();
                while !console.pending.is_empty() {
                    match std::pin::Pin::new(&mut console.transport).poll_write(cx, &console.pending) {
                        std::task::Poll::Pending => return std::task::Poll::Pending,
                        std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e.into())),
                        // A socket that takes nothing is one that is going
                        // away; waiting for it to take more never ends.
                        std::task::Poll::Ready(Ok(0)) => {
                            return std::task::Poll::Ready(Err(
                                std::io::Error::from(std::io::ErrorKind::WriteZero).into()
                            ));
                        }
                        std::task::Poll::Ready(Ok(written)) => console.pending.drain(..written),
                    };
                }
                std::pin::Pin::new(&mut console.transport).poll_flush(cx).map_err(Into::into)
            }
        }
    }

    fn poll_close(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        use tokio::io::AsyncWrite as _;
        match self.get_mut() {
            ConsoleStream::Websocket(stream) => std::pin::Pin::new(stream.as_mut()).poll_close(cx),
            ConsoleStream::Raw(console) => {
                std::pin::Pin::new(&mut console.as_mut().transport).poll_shutdown(cx).map_err(Into::into)
            }
        }
    }
}

/// A long running operation the hypervisor accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRef {
    pub id: String,
    pub node: String,
}

/// Progress of a [`TaskRef`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskStatus {
    #[serde(flatten)]
    pub task: TaskRef,
    /// Operation being performed, as the hypervisor names it.
    pub kind: String,
    pub running: bool,
    /// `OK` when it succeeded, anything else is the failure reason. `None`
    /// while it is still running.
    pub exit_status: Option<String>,
    pub started: i64,
    pub ended: Option<i64>,
}

impl TaskStatus {
    /// The status of work that was already over when it was reported.
    ///
    /// Not every operation runs long enough to be given an identifier — a
    /// container becoming a template is done by the time the hypervisor
    /// answers — and waiting on one of those must not look like a task that
    /// has gone missing.
    pub fn finished(task: TaskRef) -> Self {
        Self { task, kind: String::new(), running: false, exit_status: Some("OK".into()), started: 0, ended: None }
    }

    /// Whether the task finished successfully.
    pub fn succeeded(&self) -> bool {
        !self.running && self.failure().is_none()
    }

    /// The failure reason, if the task finished and failed.
    ///
    /// A task that did its work but had something to say about it ends as
    /// `WARNINGS: 1` rather than `OK`. Starting a machine that warns is still
    /// a machine that started, so that is not a failure — see
    /// [`TaskStatus::warning`].
    pub fn failure(&self) -> Option<&str> {
        match self.exit_status.as_deref() {
            Some("OK") | None => None,
            Some(e) if e.starts_with("WARNINGS") => None,
            Some(e) => Some(e),
        }
    }

    /// What the hypervisor complained about while succeeding, if anything.
    pub fn warning(&self) -> Option<&str> {
        match self.exit_status.as_deref() {
            Some(e) if e.starts_with("WARNINGS") => Some(e),
            _ => None,
        }
    }
}

/// Power transitions a machine can be asked to make.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PowerAction {
    Start,
    /// Ask the guest to shut itself down, and wait.
    Shutdown,
    /// Cut the power. Data not yet written is lost.
    Stop,
    /// Shutdown then start.
    Reboot,
    /// Press the reset button.
    Reset,
    /// Freeze execution, memory stays resident.
    Pause,
    Resume,
    /// Write memory to disk and stop.
    Suspend,
}

impl PowerAction {
    pub fn as_str(self) -> &'static str {
        match self {
            PowerAction::Start => "start",
            PowerAction::Shutdown => "shutdown",
            PowerAction::Stop => "stop",
            PowerAction::Reboot => "reboot",
            PowerAction::Reset => "reset",
            PowerAction::Pause => "pause",
            PowerAction::Resume => "resume",
            PowerAction::Suspend => "suspend",
        }
    }

    /// The state a machine ends up in once the action completes.
    pub fn target_state(self) -> MachineState {
        match self {
            PowerAction::Start | PowerAction::Reboot | PowerAction::Reset | PowerAction::Resume => {
                MachineState::Running
            }
            PowerAction::Shutdown | PowerAction::Stop => MachineState::Stopped,
            PowerAction::Pause => MachineState::Paused,
            PowerAction::Suspend => MachineState::Suspended,
        }
    }

    /// Whether a machine in `state` has nothing left to do for this action.
    ///
    /// Asking a running machine to start is not a failure, however the
    /// hypervisor words its refusal — the machine is where it was asked to
    /// be. A reboot and a reset name no state: they are work to be done
    /// whatever the machine is doing, so they are never satisfied in advance.
    pub fn satisfied_by(self, state: MachineState) -> bool {
        !matches!(self, PowerAction::Reboot | PowerAction::Reset) && state == self.target_state()
    }
}

/// A hardware address.
///
/// Stored as six bytes rather than a string so that comparing one against a
/// DHCP packet is a memory comparison, and so that an invalid value cannot be
/// written to the hypervisor in the first place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacAddress(pub [u8; 6]);

impl MacAddress {
    pub const BROADCAST: MacAddress = MacAddress([0xff; 6]);

    pub fn octets(&self) -> [u8; 6] {
        self.0
    }

    pub fn is_broadcast(&self) -> bool {
        self.0 == [0xff; 6]
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0; 6]
    }

    /// Whether the address is one an administrator assigned rather than one a
    /// manufacturer burned in.
    pub fn is_locally_administered(&self) -> bool {
        self.0[0] & 0x02 != 0
    }

    pub fn is_multicast(&self) -> bool {
        self.0[0] & 0x01 != 0
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let o = self.0;
        write!(f, "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}", o[0], o[1], o[2], o[3], o[4], o[5])
    }
}

/// Reason a hardware address could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid MAC address")]
pub struct InvalidMac;

impl FromStr for MacAddress {
    type Err = InvalidMac;

    /// Accepts `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff` and `aabbccddeeff`,
    /// in either case.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hex: String = s.chars().filter(|c| *c != ':' && *c != '-' && *c != '.').collect();
        if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(InvalidMac);
        }
        let mut out = [0u8; 6];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| InvalidMac)?;
        }
        Ok(MacAddress(out))
    }
}

impl Serialize for MacAddress {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for MacAddress {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_identifier_is_whatever_its_hypervisor_calls_it() {
        // A hypervisor that numbers its guests sends and receives numbers,
        // before and after this type existed.
        let numbered: NativeId = serde_json::from_str("110").expect("a number is an identifier");
        assert_eq!(numbered.number(), Some(110));
        assert_eq!(numbered.as_str(), "110");
        assert_eq!(serde_json::to_string(&numbered).unwrap(), "110", "and goes back out as one");
        assert_eq!(numbered, NativeId::from(110u32));

        // One that names them sends names, which stay names.
        let named: NativeId = serde_json::from_str("\"web-01\"").expect("a name is an identifier");
        assert_eq!(named.number(), None);
        assert_eq!(serde_json::to_string(&named).unwrap(), "\"web-01\"");

        // A number written as a string is still a number: a Panel that quotes
        // its identifiers must not make a Proxmox node unaddressable.
        let quoted: NativeId = serde_json::from_str("\"110\"").unwrap();
        assert_eq!(quoted, numbered);
    }

    #[test]
    fn a_request_folded_onto_a_copy_only_changes_what_it_names() {
        let mut copy = MachineSpec {
            name: "template".into(),
            cpu: CpuSpec { cores: 4, model: "x86-64-v2-AES".into(), ..CpuSpec::default() },
            memory: MemorySpec { size: 8192, ..MemorySpec::default() },
            disks: vec![DiskSpec { storage: "local-lvm".into(), size: 32 << 30, ..DiskSpec::default() }],
            networks: vec![NicSpec::default()],
            guest_agent: true,
            tags: vec!["golden".into()],
            ..MachineSpec::default()
        };
        copy.description = Some("the model everything is cloned from".into());

        // A request naming only a name leaves the copy's hardware alone.
        let named = MachineSpec { name: "web-01".into(), ..MachineSpec::default() };
        let folded = named.over(&copy);
        assert_eq!(folded.name, "web-01");
        assert_eq!(folded.cpu.cores, 4);
        assert_eq!(folded.memory.size, 8192);
        assert_eq!(folded.disks.len(), 1);
        assert_eq!(folded.networks.len(), 1);
        assert!(folded.guest_agent);
        assert_eq!(folded.tags, ["golden"]);
        assert_eq!(folded.description.as_deref(), Some("the model everything is cloned from"));

        // What it does name replaces what the copy had.
        let changed = MachineSpec {
            memory: MemorySpec { size: 2048, ..MemorySpec::default() },
            tags: vec!["staging".into()],
            ..MachineSpec::default()
        };
        let folded = changed.over(&copy);
        assert_eq!(folded.memory.size, 2048);
        assert_eq!(folded.cpu.cores, 4);
        assert_eq!(folded.tags, ["staging"]);
        assert_eq!(folded.name, "template");
    }

    #[test]
    fn an_action_is_satisfied_only_by_the_state_it_names() {
        use MachineState::*;
        use PowerAction::*;
        assert!(Start.satisfied_by(Running));
        assert!(Resume.satisfied_by(Running));
        assert!(Stop.satisfied_by(Stopped));
        assert!(Shutdown.satisfied_by(Stopped));
        assert!(Pause.satisfied_by(Paused));
        assert!(Suspend.satisfied_by(Suspended));
        // A machine on its way somewhere has not arrived.
        assert!(!Start.satisfied_by(Starting));
        assert!(!Stop.satisfied_by(Stopping));
        assert!(!Start.satisfied_by(Stopped));
        assert!(!Start.satisfied_by(Unknown));
        // Restarting is work to be done whatever the machine is doing.
        assert!(!Reboot.satisfied_by(Running));
        assert!(!Reset.satisfied_by(Running));
    }

    #[test]
    fn mac_parsing_accepts_the_usual_spellings() {
        let expected = MacAddress([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert_eq!("aa:bb:cc:dd:ee:ff".parse::<MacAddress>().unwrap(), expected);
        assert_eq!("AA-BB-CC-DD-EE-FF".parse::<MacAddress>().unwrap(), expected);
        assert_eq!("aabbccddeeff".parse::<MacAddress>().unwrap(), expected);
        assert_eq!(expected.to_string(), "AA:BB:CC:DD:EE:FF");
    }

    #[test]
    fn mac_parsing_refuses_the_rest() {
        assert!("aa:bb:cc:dd:ee".parse::<MacAddress>().is_err());
        assert!("aa:bb:cc:dd:ee:gg".parse::<MacAddress>().is_err());
        assert!("".parse::<MacAddress>().is_err());
        assert!("aa:bb:cc:dd:ee:ff:00".parse::<MacAddress>().is_err());
    }

    #[test]
    fn mac_round_trips_through_json() {
        let m: MacAddress = "02:00:00:11:22:33".parse().unwrap();
        let s = serde_json::to_string(&m).unwrap();
        assert_eq!(s, "\"02:00:00:11:22:33\"");
        assert_eq!(serde_json::from_str::<MacAddress>(&s).unwrap(), m);
        assert!(m.is_locally_administered());
        assert!(!m.is_multicast());
    }

    #[test]
    fn disk_slots_follow_the_bus() {
        let d = DiskSpec { bus: DiskBus::Scsi, index: 3, ..Default::default() };
        assert_eq!(d.slot(), "scsi3");
        let root = DiskSpec { bus: DiskBus::RootFs, index: 0, ..Default::default() };
        assert_eq!(root.slot(), "rootfs");
        let mp = DiskSpec { bus: DiskBus::Mount, index: 2, ..Default::default() };
        assert_eq!(mp.slot(), "mp2");
    }

    #[test]
    fn cpu_total_never_collapses_to_zero() {
        assert_eq!(CpuSpec { cores: 4, sockets: 2, ..Default::default() }.total(), 8);
        assert_eq!(CpuSpec { cores: 0, sockets: 0, ..Default::default() }.total(), 1);
    }

    #[test]
    fn ballooning_needs_a_floor_below_the_ceiling() {
        assert!(!MemorySpec { size: 2048, minimum: None, ..Default::default() }.ballooning());
        assert!(!MemorySpec { size: 2048, minimum: Some(2048), ..Default::default() }.ballooning());
        assert!(MemorySpec { size: 2048, minimum: Some(1024), ..Default::default() }.ballooning());
    }

    #[test]
    fn task_outcomes_are_distinguished() {
        let base = TaskStatus {
            task: TaskRef { id: "UPID:x".into(), node: "pve".into() },
            kind: "qmstart".into(),
            running: true,
            exit_status: None,
            started: 0,
            ended: None,
        };
        assert!(!base.succeeded() && base.failure().is_none());

        let ok = TaskStatus { running: false, exit_status: Some("OK".into()), ..base.clone() };
        assert!(ok.succeeded() && ok.failure().is_none());

        let bad = TaskStatus { running: false, exit_status: Some("storage full".into()), ..base.clone() };
        assert!(!bad.succeeded());
        assert_eq!(bad.failure(), Some("storage full"));
        assert_eq!(bad.warning(), None);

        // A machine that started while the hypervisor grumbled did start.
        let noisy = TaskStatus { running: false, exit_status: Some("WARNINGS: 1".into()), ..base };
        assert!(noisy.succeeded(), "a warning is not a failure");
        assert_eq!(noisy.failure(), None);
        assert_eq!(noisy.warning(), Some("WARNINGS: 1"));

        // Work that was over before it was reported is not work in progress.
        let done = TaskStatus::finished(TaskRef { id: String::new(), node: "pve".into() });
        assert!(done.succeeded() && done.failure().is_none() && done.warning().is_none());
    }

    #[test]
    fn power_actions_know_where_they_lead() {
        assert_eq!(PowerAction::Start.target_state(), MachineState::Running);
        assert_eq!(PowerAction::Shutdown.target_state(), MachineState::Stopped);
        assert_eq!(PowerAction::Suspend.target_state(), MachineState::Suspended);
    }

    #[test]
    fn static_addresses_are_read_per_family() {
        let c = IpConfig {
            index: 0,
            v4: AddressMode::Static { address: "192.0.2.10/24".parse().unwrap(), gateway: None },
            v6: AddressMode::Dhcp,
        };
        assert_eq!(c.static_v4(), Some("192.0.2.10".parse().unwrap()));
        assert_eq!(c.static_v6(), None);
    }
}
