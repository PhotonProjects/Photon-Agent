//! Between a domain's XML and a [`MachineSpec`].
//!
//! # The rule
//!
//! Reading answers "what is this machine?"; writing changes only the elements
//! that answer it. Every other element of the document is left exactly where
//! it was — see [`super::xml`] for why that matters.
//!
//! # Slots
//!
//! The Panel addresses hardware by slot: `scsi0`, `net1`. libvirt addresses
//! it by target: `<target dev='vda' bus='virtio'/>`, `<target dev='vnet0'/>`.
//! The two are matched positionally, in the order the document lists them,
//! which is the order libvirt itself keeps stable across writes. So `scsi0`
//! is the first SCSI disk of the document and stays that disk as long as
//! nothing is removed before it.

use std::collections::BTreeMap;

use super::xml::Node;
use crate::hypervisor::types::*;

/// The namespace this agent writes its own element in. libvirt stores a
/// `<metadata>` child per namespace and never looks inside one.
pub const NAMESPACE: &str = "https://photonpanel.dev/agent/1.0";

/// The element the Panel's identity lives in.
pub const MACHINE_ELEMENT: &str = "photon:machine";

/// What this agent keeps about a machine beyond what libvirt models.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    /// The Panel's identifier. Empty on a domain the Panel does not own.
    pub uuid: String,
    pub tags: Vec<String>,
    /// Refuses destructive operations. libvirt has no such flag, so the
    /// agent keeps it and enforces it itself.
    pub protected: bool,
    /// A domain kept as a model to copy. libvirt has no templates either:
    /// this marks one, and the driver refuses to start it.
    pub template: bool,
}

/// Reads the agent's own element out of a domain's metadata.
pub fn identity(domain: &Node) -> Identity {
    let Some(machine) = domain.at(&["metadata", MACHINE_ELEMENT]) else { return Identity::default() };
    Identity {
        uuid: machine.attribute("uuid").unwrap_or_default().to_string(),
        tags: machine
            .attribute("tags")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect(),
        protected: machine.attribute("protected") == Some("true"),
        template: machine.attribute("template") == Some("true"),
    }
}

/// Writes the agent's own element into a domain's metadata.
///
/// The namespace declaration goes on the element itself rather than on
/// `<domain>`: libvirt rewrites the document it is given, and an element in a
/// namespace declared somewhere else is one it would drop.
pub fn write_identity(domain: &mut Node, identity: &Identity) {
    let metadata = domain.ensure("metadata");
    metadata.remove_all(MACHINE_ELEMENT);
    if identity.uuid.is_empty() && identity.tags.is_empty() && !identity.protected && !identity.template {
        // Nothing of the Panel's left to record: the element goes rather than
        // staying behind empty, so a released machine looks untouched.
        if metadata.children.is_empty() {
            domain.remove_all("metadata");
        }
        return;
    }
    let mut machine = Node::with(MACHINE_ELEMENT, &[("xmlns:photon", NAMESPACE)]);
    if !identity.uuid.is_empty() {
        machine.set("uuid", &identity.uuid);
    }
    if !identity.tags.is_empty() {
        machine.set("tags", identity.tags.join(","));
    }
    if identity.protected {
        machine.set("protected", "true");
    }
    if identity.template {
        machine.set("template", "true");
    }
    metadata.children.push(machine);
}

/// libvirt's domain states, as the Panel names them.
pub fn state_of(state: u8) -> MachineState {
    match i32::from(state) {
        super::sys::DOMAIN_RUNNING | super::sys::DOMAIN_BLOCKED => MachineState::Running,
        super::sys::DOMAIN_PAUSED | super::sys::DOMAIN_PMSUSPENDED => MachineState::Paused,
        // A domain being shut down is still running until it is not: telling
        // the Panel it has stopped while its disks are still in use is how a
        // caller ends up starting it twice.
        super::sys::DOMAIN_SHUTDOWN => MachineState::Running,
        super::sys::DOMAIN_SHUTOFF | super::sys::DOMAIN_CRASHED => MachineState::Stopped,
        _ => MachineState::Unknown,
    }
}

/// Reads a domain into the specification the Panel keeps.
pub fn read(domain: &Node, identity: &Identity, autostart: bool) -> MachineSpec {
    let devices = domain.child("devices").cloned().unwrap_or_else(|| Node::new("devices"));
    MachineSpec {
        name: domain.child_text("name").to_string(),
        cpu: read_cpu(domain),
        memory: read_memory(domain),
        disks: read_disks(&devices),
        networks: read_networks(&devices),
        boot: read_boot(domain, &devices),
        os: OsSpec {
            os_type: domain.at(&["os", "type"]).and_then(|t| t.attribute("arch")).map(str::to_string),
            iso: read_iso(&devices),
            template: None,
        },
        // libvirt has no cloud-init of its own: a NoCloud image is a disk
        // somebody else built, and this agent will not pretend otherwise.
        cloud_init: None,
        guest_agent: has_guest_agent(&devices),
        start_on_boot: autostart,
        protection: identity.protected,
        description: Some(domain.child_text("description").to_string()).filter(|d| !d.is_empty()),
        tags: identity.tags.clone(),
    }
}

fn read_cpu(domain: &Node) -> CpuSpec {
    let vcpu = domain.number("vcpu") as u32;
    let topology = domain.at(&["cpu", "topology"]);
    let sockets = topology.and_then(|t| t.attribute("sockets")).and_then(|s| s.parse().ok()).unwrap_or(1);
    let cores = topology
        .and_then(|t| t.attribute("cores"))
        .and_then(|c| c.parse::<u32>().ok())
        // Without a topology every vcpu is a core of its own, which is what
        // libvirt gives the guest.
        .unwrap_or(vcpu.max(1));

    let cpu = domain.child("cpu");
    let model = match cpu.and_then(|c| c.attribute("mode")) {
        // `host-passthrough` and `host-model` are modes rather than models,
        // and are what the Panel means by "host".
        Some("host-passthrough") => "host-passthrough".to_string(),
        Some("host-model") => "host-model".to_string(),
        _ => cpu
            .map(|c| c.child_text("model").to_string())
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "host-model".into()),
    };
    let flags = cpu
        .map(|c| {
            c.children_named("feature")
                .filter_map(|f| {
                    let name = f.attribute("name")?;
                    Some(match f.attribute("policy") {
                        Some("disable") | Some("forbid") => format!("-{name}"),
                        _ => format!("+{name}"),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    CpuSpec {
        cores,
        sockets,
        model,
        flags,
        // `<vcpu current=>` is a ceiling on how many of the guest's processors
        // are plugged in, which is the nearest thing libvirt has to a limit.
        limit: None,
        units: domain.at(&["cputune", "shares"]).map(|s| s.text.trim().parse().unwrap_or(0)).filter(|u| *u > 0),
        affinity: domain
            .at(&["cputune"])
            .and_then(|t| t.child("vcpupin"))
            .and_then(|p| p.attribute("cpuset"))
            .map(str::to_string),
        numa: domain.at(&["cpu", "numa"]).is_some(),
    }
}

fn read_memory(domain: &Node) -> MemorySpec {
    // libvirt writes kibibytes unless the element says otherwise; the Panel
    // counts mebibytes.
    let kib = |node: Option<&Node>| -> u64 {
        let Some(node) = node else { return 0 };
        let value: u64 = node.text.trim().parse().unwrap_or(0);
        match node.attribute("unit").unwrap_or("KiB") {
            "B" | "bytes" => value / 1024,
            "KiB" | "k" | "KB" => value,
            "MiB" | "M" | "MB" => value * 1024,
            "GiB" | "G" | "GB" => value * 1024 * 1024,
            _ => value,
        }
    };
    let total = kib(domain.child("memory")) / 1024;
    let current = kib(domain.child("currentMemory")) / 1024;
    MemorySpec {
        size: total,
        // A guest whose current memory is its maximum has no balloon to
        // speak of, which is what `None` means here.
        minimum: (current > 0 && current < total).then_some(current),
        // libvirt weighs memory reclaim with a soft limit in kibibytes rather
        // than with a share, and the two do not convert into each other.
        shares: None,
        hugepages: domain.at(&["memoryBacking", "hugepages", "page"]).map(|p| match p.attribute("size") {
            Some(size) => size.to_string(),
            None => "any".to_string(),
        }),
        swap: None,
    }
}

/// The disks of a domain, in the order the document lists them.
///
/// Only `device='disk'`: a `cdrom` is the installation medium and belongs to
/// [`OsSpec::iso`], and a `floppy` or `lun` is something the operator set up
/// that the Panel has no field for.
pub fn disk_nodes(devices: &Node) -> Vec<&Node> {
    devices.children_named("disk").filter(|d| d.attribute("device").unwrap_or("disk") == "disk").collect()
}

fn read_disks(devices: &Node) -> Vec<DiskSpec> {
    let mut counters: BTreeMap<&str, u8> = BTreeMap::new();
    disk_nodes(devices)
        .into_iter()
        .map(|disk| {
            let bus = bus_of(disk.at(&["target"]).and_then(|t| t.attribute("bus")).unwrap_or("virtio"));
            let index = counters.entry(bus.as_str()).or_insert(0);
            let slot = *index;
            *index += 1;

            let driver = disk.child("driver");
            let source = disk.child("source");
            DiskSpec {
                bus,
                index: slot,
                // The pool a volume belongs to, when libvirt put it there
                // itself; a disk pointed straight at a file has none.
                storage: source.and_then(|s| s.attribute("pool")).unwrap_or_default().to_string(),
                // The size lives in the volume, not in the domain: a disk
                // read here reports zero and the driver fills it in from the
                // pool when it has one.
                size: 0,
                format: driver.and_then(|d| d.attribute("type")).map(str::to_string),
                volume: volume_of(disk),
                import_from: None,
                mount_path: None,
                cache: driver.and_then(|d| d.attribute("cache")).map(str::to_string),
                discard: driver.and_then(|d| d.attribute("discard")) == Some("unmap"),
                // A rotation rate of one is how a disk tells the guest it is
                // solid state; anything else is a number of revolutions.
                ssd: disk.at(&["target"]).and_then(|t| t.attribute("rotation_rate")) == Some("1"),
                iothread: driver.and_then(|d| d.attribute("iothread")).is_some(),
                backup: true,
                read_only: disk.child("readonly").is_some(),
                limits: read_limits(disk),
            }
        })
        .collect()
}

/// Where a disk's data is, however the document points at it.
pub fn volume_of(disk: &Node) -> Option<String> {
    let source = disk.child("source")?;
    for attribute in ["file", "dev", "name", "volume"] {
        if let Some(value) = source.attribute(attribute) {
            return Some(value.to_string());
        }
    }
    None
}

fn read_limits(disk: &Node) -> DiskLimits {
    let Some(tune) = disk.child("iotune") else { return DiskLimits::default() };
    let read = |name: &str| -> Option<u64> { tune.child_text(name).trim().parse().ok().filter(|v| *v > 0) };
    DiskLimits {
        read_bps: read("read_bytes_sec"),
        write_bps: read("write_bytes_sec"),
        read_iops: read("read_iops_sec"),
        write_iops: read("write_iops_sec"),
    }
}

/// The interfaces of a domain, in the order the document lists them.
pub fn nic_nodes(devices: &Node) -> Vec<&Node> {
    devices.children_named("interface").collect()
}

fn read_networks(devices: &Node) -> Vec<NicSpec> {
    nic_nodes(devices)
        .into_iter()
        .enumerate()
        .map(|(index, nic)| {
            let source = nic.child("source");
            NicSpec {
                index: index as u8,
                model: nic.at(&["model"]).and_then(|m| m.attribute("type")).unwrap_or("virtio").to_string(),
                // A libvirt network and a host bridge are both "what this is
                // plugged into" as far as the Panel is concerned.
                bridge: source
                    .and_then(|s| s.attribute("network").or_else(|| s.attribute("bridge")))
                    .unwrap_or_default()
                    .to_string(),
                mac: nic.at(&["mac"]).and_then(|m| m.attribute("address")).and_then(|m| m.parse().ok()),
                vlan: nic.at(&["vlan", "tag"]).and_then(|t| t.attribute("id")).and_then(|i| i.parse().ok()),
                firewall: nic.child("filterref").is_some(),
                rate: nic
                    .at(&["bandwidth", "outbound"])
                    .and_then(|o| o.attribute("average"))
                    .and_then(|a| a.parse::<f32>().ok())
                    // libvirt counts kibibytes a second, the Panel mebibytes.
                    .map(|kib| kib / 1024.0),
                mtu: nic.at(&["mtu"]).and_then(|m| m.attribute("size")).and_then(|s| s.parse().ok()),
                queues: nic.at(&["driver"]).and_then(|d| d.attribute("queues")).and_then(|q| q.parse().ok()),
                ip: None,
                disconnected: nic.at(&["link"]).and_then(|l| l.attribute("state")) == Some("down"),
            }
        })
        .collect()
}

fn read_boot(domain: &Node, devices: &Node) -> BootSpec {
    // Two ways to say the same thing, and a domain uses one or the other:
    // `<os><boot dev='hd'/></os>` for a whole class of device, or
    // `<boot order='1'/>` inside each device.
    let mut order: Vec<(u32, String)> = Vec::new();
    for (index, disk) in disk_nodes(devices).iter().enumerate() {
        if let Some(position) = disk.child("boot").and_then(|b| b.attribute("order")).and_then(|o| o.parse().ok()) {
            order.push((
                position,
                format!(
                    "{}{index}",
                    bus_of(disk.at(&["target"]).and_then(|t| t.attribute("bus")).unwrap_or("virtio")).as_str()
                ),
            ));
        }
    }
    for (index, nic) in nic_nodes(devices).iter().enumerate() {
        if let Some(position) = nic.child("boot").and_then(|b| b.attribute("order")).and_then(|o| o.parse().ok()) {
            order.push((position, format!("net{index}")));
        }
    }
    order.sort_by_key(|(position, _)| *position);
    let order = if order.is_empty() {
        domain
            .at(&["os"])
            .map(|os| os.children_named("boot").filter_map(|b| b.attribute("dev").map(str::to_string)).collect())
            .unwrap_or_default()
    } else {
        order.into_iter().map(|(_, slot)| slot).collect()
    };

    let loader = domain.at(&["os", "loader"]);
    BootSpec {
        order,
        firmware: match loader.and_then(|l| l.attribute("type")) {
            Some("pflash") => Firmware::Uefi,
            _ if domain.at(&["os"]).and_then(|os| os.attribute("firmware")) == Some("efi") => Firmware::Uefi,
            _ => Firmware::Bios,
        },
        machine: domain.at(&["os", "type"]).and_then(|t| t.attribute("machine")).map(str::to_string),
        tpm: devices.child("tpm").is_some(),
        firmware_storage: domain.at(&["os", "nvram"]).map(|n| n.text.trim().to_string()).filter(|p| !p.is_empty()),
        secure_boot: loader.and_then(|l| l.attribute("secure")) == Some("yes"),
    }
}

/// The installation medium, if a cdrom is attached with one in it.
fn read_iso(devices: &Node) -> Option<String> {
    devices
        .children_named("disk")
        .find(|d| d.attribute("device") == Some("cdrom"))
        .and_then(volume_of)
        .filter(|path| !path.is_empty())
}

/// Whether the channel the QEMU guest agent speaks over is there.
fn has_guest_agent(devices: &Node) -> bool {
    devices.children_named("channel").any(|c| {
        c.at(&["target"]).and_then(|t| t.attribute("name")).is_some_and(|n| n.starts_with("org.qemu.guest_agent"))
    })
}

/// libvirt's bus names, as the Panel's.
pub fn bus_of(bus: &str) -> DiskBus {
    match bus {
        "virtio" => DiskBus::VirtIo,
        "sata" => DiskBus::Sata,
        "ide" => DiskBus::Ide,
        _ => DiskBus::Scsi,
    }
}

/// The Panel's bus names, as libvirt's.
pub fn bus_name(bus: DiskBus) -> &'static str {
    match bus {
        DiskBus::VirtIo => "virtio",
        DiskBus::Sata => "sata",
        DiskBus::Ide => "ide",
        // A container's disk has no bus at all on a hypervisor that has no
        // containers; it lands on the one a machine would have used.
        _ => "scsi",
    }
}

/// The device name a guest sees a disk as.
///
/// libvirt derives the device letter from this name, so the names have to be
/// allotted in order and without gaps: `vda`, `vdb`, `sda`, `hda`.
pub fn target_name(bus: DiskBus, index: u8) -> String {
    let prefix = match bus {
        DiskBus::VirtIo => "vd",
        DiskBus::Ide => "hd",
        _ => "sd",
    };
    // Twenty-six is as far as a single letter goes, and a domain with that
    // many disks of one bus is past what this naming can describe.
    let letter = (b'a' + (index % 26)) as char;
    format!("{prefix}{letter}")
}

/// Where a new volume is made, and what a new interface is plugged into.
#[derive(Debug, Clone, Default)]
pub struct Defaults {
    pub pool: String,
    pub network: String,
    /// Directory the pool keeps its volumes in, so a disk can be pointed at
    /// one that has just been created.
    pub directory: String,
}

/// Applies a specification to a domain's definition, in place.
///
/// What is not described is not touched. A disk the specification does not
/// mention keeps its cache mode, its serial number and its address on the
/// bus; a device the Panel has no field for at all is never even looked at.
///
/// Returns the volumes the caller must create: a disk the specification asks
/// for that has no file behind it yet.
pub fn write(domain: &mut Node, spec: &MachineSpec, defaults: &Defaults) -> Vec<Wanted> {
    if !spec.name.is_empty() {
        domain.set_child_text("name", &spec.name);
    }
    match &spec.description {
        Some(text) if !text.is_empty() => domain.set_child_text("description", text),
        _ => {
            domain.remove_all("description");
        }
    }
    write_cpu(domain, &spec.cpu);
    write_memory(domain, &spec.memory);
    let devices = domain.ensure("devices");
    let wanted = write_disks(devices, &spec.disks, defaults);
    write_networks(devices, &spec.networks, defaults);
    write_guest_agent(devices, spec.guest_agent);
    write_boot(domain, &spec.boot);
    wanted
}

/// A volume a disk needs before the domain can be defined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    pub pool: String,
    pub name: String,
    pub path: String,
    pub bytes: u64,
    pub format: String,
}

fn write_cpu(domain: &mut Node, cpu: &CpuSpec) {
    let total = (cpu.cores.max(1)) * (cpu.sockets.max(1));
    let vcpu = domain.ensure("vcpu");
    vcpu.text = total.to_string();

    let node = domain.ensure("cpu");
    match cpu.model.as_str() {
        "host" | "host-passthrough" => {
            node.set("mode", "host-passthrough");
            node.remove_all("model");
        }
        "" | "host-model" | "default" => {
            node.set("mode", "host-model");
            node.remove_all("model");
        }
        named => {
            node.set("mode", "custom");
            node.set("match", "exact");
            node.set_child_text("model", named);
        }
    }
    let topology = node.ensure("topology");
    topology.set("sockets", cpu.sockets.max(1));
    topology.set("cores", cpu.cores.max(1));
    topology.set("threads", 1);

    node.remove_all("feature");
    for flag in &cpu.flags {
        let (policy, name) = match flag.strip_prefix('-') {
            Some(name) => ("disable", name),
            None => ("require", flag.trim_start_matches('+')),
        };
        node.children.push(Node::with("feature", &[("policy", policy), ("name", name)]));
    }

    match &cpu.affinity {
        Some(cpuset) if !cpuset.is_empty() => {
            let tune = domain.ensure("cputune");
            tune.remove_all("vcpupin");
            for index in 0..total {
                tune.children.push(Node::with("vcpupin", &[("vcpu", &index.to_string()), ("cpuset", cpuset)]));
            }
        }
        _ => {
            if let Some(tune) = domain.child_mut("cputune") {
                tune.remove_all("vcpupin");
            }
        }
    }
    if let Some(units) = cpu.units {
        domain.ensure("cputune").set_child_text("shares", units);
    }
}

fn write_memory(domain: &mut Node, memory: &MemorySpec) {
    if memory.size == 0 {
        return;
    }
    let kib = memory.size * 1024;
    let node = domain.ensure("memory");
    node.set("unit", "KiB");
    node.text = kib.to_string();

    // The balloon floor, which libvirt calls the memory the guest has now.
    let current = memory.minimum.filter(|m| *m > 0 && *m <= memory.size).unwrap_or(memory.size) * 1024;
    let node = domain.ensure("currentMemory");
    node.set("unit", "KiB");
    node.text = current.to_string();

    match &memory.hugepages {
        Some(size) => {
            let backing = domain.ensure("memoryBacking");
            backing.remove_all("hugepages");
            let mut pages = Node::new("hugepages");
            if size != "any" {
                let mut page = Node::new("page");
                page.set("size", size.trim_end_matches("MB").trim_end_matches("MiB"));
                page.set("unit", "M");
                pages.children.push(page);
            }
            backing.children.push(pages);
        }
        None => {
            if let Some(backing) = domain.child_mut("memoryBacking") {
                backing.remove_all("hugepages");
            }
        }
    }
}

/// Writes the disks, keeping everything about the ones that stay.
fn write_disks(devices: &mut Node, disks: &[DiskSpec], defaults: &Defaults) -> Vec<Wanted> {
    if disks.is_empty() {
        return Vec::new();
    }
    let mut wanted = Vec::new();
    // Taken out and put back so that a disk keeps whatever the operator put
    // on it, and so that the order of the document follows the Panel's.
    let mut existing: Vec<Node> = devices
        .children
        .iter()
        .filter(|d| d.name == "disk" && d.attribute("device").unwrap_or("disk") == "disk")
        .cloned()
        .collect();
    let others: Vec<Node> = devices
        .children
        .iter()
        .filter(|d| !(d.name == "disk" && d.attribute("device").unwrap_or("disk") == "disk"))
        .cloned()
        .collect();

    let mut written = Vec::new();
    for (index, disk) in disks.iter().enumerate() {
        let mut node = if index < existing.len() { existing.remove(0) } else { new_disk() };
        apply_disk(&mut node, disk, index, defaults, &mut wanted);
        written.push(node);
    }

    devices.children = others;
    // Disks first, which is where libvirt writes them and where a person
    // reading the file expects them.
    for (index, disk) in written.into_iter().enumerate() {
        devices.children.insert(index, disk);
    }
    wanted
}

fn new_disk() -> Node {
    let mut disk = Node::with("disk", &[("type", "file"), ("device", "disk")]);
    disk.children.push(Node::with("driver", &[("name", "qemu"), ("type", "qcow2")]));
    disk
}

fn apply_disk(node: &mut Node, disk: &DiskSpec, index: usize, defaults: &Defaults, wanted: &mut Vec<Wanted>) {
    let format = disk.format.clone().unwrap_or_else(|| "qcow2".into());
    {
        let driver = node.ensure("driver");
        driver.set("name", "qemu");
        driver.set("type", &format);
        match &disk.cache {
            Some(cache) if !cache.is_empty() => {
                driver.set("cache", cache);
            }
            _ => driver.unset("cache"),
        }
        if disk.discard {
            driver.set("discard", "unmap");
        } else {
            driver.unset("discard");
        }
    }

    let target = node.ensure("target");
    target.set("bus", bus_name(disk.bus));
    target.set("dev", target_name(disk.bus, index as u8));
    if disk.ssd {
        target.set("rotation_rate", "1");
    } else {
        target.unset("rotation_rate");
    }

    if disk.read_only {
        node.ensure("readonly");
    } else {
        node.remove_all("readonly");
    }

    write_disk_limits(node, &disk.limits);

    // A disk that already points somewhere keeps pointing there: the Panel
    // does not move a volume by describing one.
    if volume_of(node).is_some() {
        return;
    }
    let pool = if disk.storage.is_empty() { defaults.pool.clone() } else { disk.storage.clone() };
    let name = format!("photon-disk-{index}-{}.{}", short_id(), format);
    let path = if defaults.directory.is_empty() {
        format!("/var/lib/libvirt/images/{name}")
    } else {
        format!("{}/{name}", defaults.directory.trim_end_matches('/'))
    };
    node.set("type", "file");
    let source = node.ensure("source");
    source.set("file", &path);
    wanted.push(Wanted { pool, name, path, bytes: disk.size, format });
}

fn write_disk_limits(node: &mut Node, limits: &DiskLimits) {
    if limits.is_unset() {
        node.remove_all("iotune");
        return;
    }
    let tune = node.ensure("iotune");
    let mut set = |name: &str, value: Option<u64>| match value {
        Some(value) => tune.set_child_text(name, value),
        None => {
            tune.remove_all(name);
        }
    };
    set("read_bytes_sec", limits.read_bps);
    set("write_bytes_sec", limits.write_bps);
    set("read_iops_sec", limits.read_iops);
    set("write_iops_sec", limits.write_iops);
}

fn write_networks(devices: &mut Node, networks: &[NicSpec], defaults: &Defaults) {
    if networks.is_empty() {
        return;
    }
    let mut existing: Vec<Node> = devices.children.iter().filter(|d| d.name == "interface").cloned().collect();
    let others: Vec<Node> = devices.children.iter().filter(|d| d.name != "interface").cloned().collect();

    let mut written = Vec::new();
    for nic in networks {
        let mut node =
            if existing.is_empty() { Node::with("interface", &[("type", "network")]) } else { existing.remove(0) };
        apply_nic(&mut node, nic, defaults);
        written.push(node);
    }
    devices.children = others;
    devices.children.extend(written);
}

fn apply_nic(node: &mut Node, nic: &NicSpec, defaults: &Defaults) {
    let bridge = if nic.bridge.is_empty() { defaults.network.clone() } else { nic.bridge.clone() };
    // A libvirt network is addressed by name and a host bridge by device, and
    // which one this is decides the interface's own type. An interface that
    // already names a bridge keeps being a bridge.
    let is_bridge = node.attribute("type") == Some("bridge");
    if !bridge.is_empty() {
        if !is_bridge {
            node.set("type", "network");
        }
        let source = node.ensure("source");
        if is_bridge {
            source.set("bridge", &bridge);
        } else {
            source.unset("bridge");
            source.set("network", &bridge);
        }
    }

    // An interface sent without an address keeps the one it has: libvirt
    // generates one for a new interface and writes it into the definition.
    if let Some(mac) = nic.mac {
        node.ensure("mac").set("address", mac.to_string());
    }

    if !nic.model.is_empty() {
        node.ensure("model").set("type", &nic.model);
    }
    match nic.mtu {
        Some(mtu) => {
            node.ensure("mtu").set("size", mtu);
        }
        None => {
            node.remove_all("mtu");
        }
    }
    match nic.queues {
        Some(queues) => {
            node.ensure("driver").set("queues", queues);
        }
        None => {
            if let Some(driver) = node.child_mut("driver") {
                driver.unset("queues");
            }
        }
    }
    match nic.vlan {
        Some(tag) => {
            node.remove_all("vlan");
            let mut vlan = Node::new("vlan");
            vlan.children.push(Node::with("tag", &[("id", &tag.to_string())]));
            node.children.push(vlan);
        }
        None => {
            node.remove_all("vlan");
        }
    }
    match nic.rate {
        Some(mib) if mib > 0.0 => {
            let bandwidth = node.ensure("bandwidth");
            let kib = (mib * 1024.0).round() as u64;
            bandwidth.ensure("inbound").set("average", kib);
            bandwidth.ensure("outbound").set("average", kib);
        }
        _ => {
            node.remove_all("bandwidth");
        }
    }
    if nic.disconnected {
        node.ensure("link").set("state", "down");
    } else {
        node.remove_all("link");
    }
}

/// Adds or removes the channel the QEMU guest agent speaks over.
fn write_guest_agent(devices: &mut Node, wanted: bool) {
    let present = devices.children_named("channel").any(|c| {
        c.at(&["target"]).and_then(|t| t.attribute("name")).is_some_and(|n| n.starts_with("org.qemu.guest_agent"))
    });
    if wanted == present {
        return;
    }
    if wanted {
        let mut channel = Node::with("channel", &[("type", "unix")]);
        channel.children.push(Node::with("target", &[("type", "virtio"), ("name", "org.qemu.guest_agent.0")]));
        devices.children.push(channel);
        return;
    }
    devices.children.retain(|c| {
        c.name != "channel"
            || !c
                .at(&["target"])
                .and_then(|t| t.attribute("name"))
                .is_some_and(|n| n.starts_with("org.qemu.guest_agent"))
    });
}

/// Writes the boot order onto the devices themselves.
///
/// Per-device order rather than `<os><boot dev=/>`, because the Panel names
/// slots — `virtio0`, `net1` — and a class of device cannot say which of two
/// disks comes first. libvirt refuses a document that uses both, so the
/// older form is removed when this one is written.
fn write_boot(domain: &mut Node, boot: &BootSpec) {
    if boot.order.is_empty() {
        return;
    }
    if let Some(os) = domain.child_mut("os") {
        os.remove_all("boot");
    }
    let mut positions: BTreeMap<String, u32> = BTreeMap::new();
    for (position, slot) in boot.order.iter().enumerate() {
        positions.insert(slot.to_ascii_lowercase(), position as u32 + 1);
    }

    let Some(devices) = domain.child_mut("devices") else { return };
    let mut counters: BTreeMap<String, u8> = BTreeMap::new();
    let mut nic = 0u8;
    for device in devices.children.iter_mut() {
        let slot = match device.name.as_str() {
            "disk" if device.attribute("device").unwrap_or("disk") == "disk" => {
                let bus = device.at(&["target"]).and_then(|t| t.attribute("bus")).unwrap_or("virtio").to_string();
                let index = counters.entry(bus.clone()).or_insert(0);
                let slot = format!("{}{}", bus_of(&bus).as_str(), index);
                *index += 1;
                slot
            }
            "interface" => {
                let slot = format!("net{nic}");
                nic += 1;
                slot
            }
            _ => continue,
        };
        device.remove_all("boot");
        if let Some(position) = positions.get(&slot) {
            device.children.push(Node::with("boot", &[("order", &position.to_string())]));
        }
    }
}

/// A short unique suffix, so that two disks created in the same second do not
/// land on the same file.
fn short_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..8].to_string()
}

#[cfg(test)]
mod tests {
    use super::super::xml;
    use super::*;

    const DOMAIN: &str = r#"
<domain type='kvm'>
  <name>photon-1</name>
  <uuid>8b1f0e5a-0000-4000-8000-000000000001</uuid>
  <metadata>
    <photon:machine xmlns:photon='https://photonpanel.dev/agent/1.0'
                    uuid='7f1d2e1e-0000-4000-8000-000000000001' tags='web,production' protected='true'/>
    <libosinfo:libosinfo xmlns:libosinfo='http://libosinfo.org/xmlns/libvirt/domain/1.0'>
      <libosinfo:os id='http://debian.org/debian/13'/>
    </libosinfo:libosinfo>
  </metadata>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static'>4</vcpu>
  <cpu mode='host-passthrough'>
    <topology sockets='2' cores='2' threads='1'/>
    <feature policy='disable' name='pcid'/>
  </cpu>
  <os firmware='efi'>
    <type arch='x86_64' machine='pc-q35-9.0'>hvm</type>
    <loader type='pflash' secure='yes'/>
  </os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' cache='none' discard='unmap'/>
      <source file='/var/lib/libvirt/images/photon-1.qcow2'/>
      <target dev='vda' bus='virtio'/>
      <boot order='1'/>
      <iotune><read_bytes_sec>52428800</read_bytes_sec></iotune>
    </disk>
    <disk type='file' device='cdrom'>
      <source file='/var/lib/libvirt/images/debian.iso'/>
      <target dev='sda' bus='sata'/>
      <readonly/>
    </disk>
    <interface type='network'>
      <mac address='52:54:00:11:22:33'/>
      <source network='default'/>
      <model type='virtio'/>
      <boot order='2'/>
    </interface>
    <channel type='unix'>
      <target type='virtio' name='org.qemu.guest_agent.0'/>
    </channel>
    <tpm model='tpm-crb'><backend type='emulator' version='2.0'/></tpm>
  </devices>
</domain>"#;

    fn parsed() -> Node {
        xml::parse(DOMAIN).expect("the sample domain parses")
    }

    #[test]
    fn a_domain_reads_as_the_machine_it_is() {
        let domain = parsed();
        let identity = identity(&domain);
        assert_eq!(identity.uuid, "7f1d2e1e-0000-4000-8000-000000000001");
        assert_eq!(identity.tags, ["web", "production"]);
        assert!(identity.protected && !identity.template);

        let spec = read(&domain, &identity, true);
        assert_eq!(spec.name, "photon-1");
        assert_eq!(spec.cpu.sockets, 2);
        assert_eq!(spec.cpu.cores, 2);
        assert_eq!(spec.cpu.model, "host-passthrough");
        assert_eq!(spec.cpu.flags, ["-pcid"]);
        assert_eq!(spec.memory.size, 2048, "libvirt counts kibibytes, the panel mebibytes");
        assert_eq!(spec.memory.minimum, Some(1024), "a balloon floor is a current memory below the maximum");
        assert!(spec.guest_agent);
        assert!(spec.start_on_boot);
        assert!(spec.protection);
        assert_eq!(spec.boot.firmware, Firmware::Uefi);
        assert!(spec.boot.secure_boot && spec.boot.tpm);
        assert_eq!(spec.boot.machine.as_deref(), Some("pc-q35-9.0"));
        assert_eq!(spec.boot.order, ["virtio0", "net0"], "the boot order is read off the devices");
    }

    #[test]
    fn a_cdrom_is_the_installation_medium_and_not_a_disk() {
        let domain = parsed();
        let spec = read(&domain, &identity(&domain), false);
        assert_eq!(spec.disks.len(), 1, "the cdrom is not one of the machine's disks");
        assert_eq!(spec.disks[0].bus, DiskBus::VirtIo);
        assert_eq!(spec.disks[0].index, 0);
        assert_eq!(spec.disks[0].volume.as_deref(), Some("/var/lib/libvirt/images/photon-1.qcow2"));
        assert_eq!(spec.disks[0].format.as_deref(), Some("qcow2"));
        assert!(spec.disks[0].discard);
        assert_eq!(spec.disks[0].limits.read_bps, Some(52_428_800));
        assert_eq!(spec.os.iso.as_deref(), Some("/var/lib/libvirt/images/debian.iso"));
    }

    #[test]
    fn an_interface_is_read_with_the_address_it_was_given() {
        let domain = parsed();
        let spec = read(&domain, &identity(&domain), false);
        assert_eq!(spec.networks.len(), 1);
        assert_eq!(spec.networks[0].bridge, "default");
        assert_eq!(spec.networks[0].mac.map(|m| m.to_string()), Some("52:54:00:11:22:33".into()));
        assert_eq!(spec.networks[0].model, "virtio");
    }

    #[test]
    fn a_domain_the_panel_does_not_own_has_no_identity() {
        let plain = xml::parse("<domain type='kvm'><name>someone-elses</name></domain>").expect("parses");
        let identity = identity(&plain);
        assert!(identity.uuid.is_empty() && identity.tags.is_empty() && !identity.protected);
    }

    #[test]
    fn adopting_and_releasing_leave_the_rest_of_the_metadata_alone() {
        let mut domain = parsed();
        write_identity(&mut domain, &Identity { uuid: "new-one".into(), ..Default::default() });
        let written = xml::render(&domain);
        assert!(written.contains("uuid=\"new-one\""), "{written}");
        assert!(written.contains("libosinfo:os"), "another tool's metadata is not this agent's to delete");
        assert!(!written.contains("protected"), "a cleared flag is not written");

        // Released: the agent's element goes, the other one stays.
        write_identity(&mut domain, &Identity::default());
        let released = xml::render(&domain);
        assert!(!released.contains("photon:machine"), "{released}");
        assert!(released.contains("libosinfo:os"), "{released}");
    }

    #[test]
    fn a_machine_with_no_topology_has_as_many_cores_as_processors() {
        let domain = xml::parse("<domain><name>n</name><vcpu>8</vcpu></domain>").expect("parses");
        let spec = read(&domain, &Identity::default(), false);
        assert_eq!(spec.cpu.cores, 8);
        assert_eq!(spec.cpu.sockets, 1);
    }

    #[test]
    fn devices_are_named_the_way_the_guest_will_see_them() {
        assert_eq!(target_name(DiskBus::VirtIo, 0), "vda");
        assert_eq!(target_name(DiskBus::VirtIo, 1), "vdb");
        assert_eq!(target_name(DiskBus::Scsi, 2), "sdc");
        assert_eq!(target_name(DiskBus::Ide, 0), "hda");
    }
}
