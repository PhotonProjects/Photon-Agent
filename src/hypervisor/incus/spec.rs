//! Translation between [`MachineSpec`] and the two flat maps Incus works in.
//!
//! Incus configures an instance with a map of string keys (`limits.memory`,
//! `boot.autostart`) and a map of devices, each itself a map of string keys. A
//! device is named by whatever its creator called it, and the name has no
//! meaning to the daemon beyond identifying it.
//!
//! # Slots
//!
//! The rest of the agent addresses a disk by a slot — `rootfs`, `mp0` — and an
//! interface by `net0`. Incus has nothing of the sort, so a slot is resolved
//! positionally: the root disk is the disk device mounted at `/`, `mp0` is the
//! first of the others in name order, `net0` the first network device. An
//! instance the agent created carries names that spell the same thing out, and
//! one it adopted keeps whatever names it already had — which is the point:
//! taking over a guest must not rename its devices.
//!
//! # What does not survive the round trip
//!
//! A hypervisor is not obliged to have an opinion about everything the model
//! can express, and Incus does not:
//!
//! - no device model per interface (it is always virtio), no CPU model (always
//!   the host's), no firmware choice, no boot order;
//! - a container's swap is a yes or no, not an amount;
//! - memory has no balloon floor.
//!
//! Those fields are read back at their defaults rather than invented, and the
//! driver reports them through
//! [`Capabilities`](crate::hypervisor::Capabilities) so the Panel never offers
//! them.

use std::collections::BTreeMap;

use super::client::Config;
use super::model::{Devices, Instance};
use crate::hypervisor::types::*;

/// Config key carrying the Panel's identifier.
///
/// `user.*` is the namespace Incus promises never to interpret, which is
/// exactly what an identifier belonging to something else needs.
pub const UUID_KEY: &str = "user.photon.uuid";

/// Keys the driver writes. Anything else an instance carries is left alone,
/// so a setting an administrator made by hand survives a reconfiguration.
const OWNED: &[&str] = &[
    "limits.cpu",
    "limits.cpu.allowance",
    "limits.cpu.priority",
    "limits.cpu.nodes",
    "limits.memory",
    "limits.memory.swap",
    "limits.memory.hugepages",
    "boot.autostart",
    "security.protection.delete",
    "cloud-init.user-data",
    "cloud-init.vendor-data",
    "cloud-init.network-config",
    "image.os",
];

/// Prefix of the config key a tag is written as.
///
/// Incus has no tags, so each one becomes a key of its own under the
/// namespace it promises not to touch. A key rather than a comma separated
/// list so that a tag holding a comma is still one tag.
const TAG_PREFIX: &str = "user.photon.tag.";

/// Reads an instance's kind.
pub fn kind_of(instance: &Instance) -> MachineKind {
    match instance.kind.as_str() {
        "virtual-machine" => MachineKind::Qemu,
        _ => MachineKind::Container,
    }
}

/// What Incus calls that kind.
pub fn kind_name(kind: MachineKind) -> &'static str {
    match kind {
        MachineKind::Qemu => "virtual-machine",
        MachineKind::Container => "container",
    }
}

/// Maps an Incus status to the agent's model.
pub fn state_of(status: &str) -> MachineState {
    match status {
        "Running" => MachineState::Running,
        "Stopped" => MachineState::Stopped,
        "Starting" => MachineState::Starting,
        "Stopping" | "Shutdown" => MachineState::Stopping,
        "Freezing" | "Frozen" => MachineState::Paused,
        "Thawed" => MachineState::Running,
        "Error" => MachineState::Unknown,
        _ => MachineState::Unknown,
    }
}

/// The tags an instance carries.
pub fn tags_of(config: &Config) -> Vec<String> {
    config.keys().filter_map(|k| k.strip_prefix(TAG_PREFIX)).map(str::to_string).collect()
}

/// Reads one instance into the model the rest of the agent works with.
pub fn read(instance: &Instance) -> MachineSpec {
    let c = &instance.config;
    let kind = kind_of(instance);
    MachineSpec {
        name: instance.name.clone(),
        cpu: read_cpu(c),
        memory: read_memory(c, kind),
        disks: read_disks(&instance.devices),
        networks: read_networks(&instance.devices, c),
        // Incus boots whatever the image put there; there is no order to read
        // and no firmware to choose.
        boot: BootSpec::default(),
        os: OsSpec { os_type: c.get("image.os").cloned(), iso: None, template: image_of(c) },
        cloud_init: read_cloud_init(c),
        // Both kinds answer the daemon through its own agent: `incus-agent`
        // in a virtual machine, the init system directly in a container.
        guest_agent: true,
        start_on_boot: truth(c.get("boot.autostart")),
        protection: truth(c.get("security.protection.delete")),
        description: Some(instance.description.clone()).filter(|d| !d.is_empty()),
        tags: tags_of(c),
    }
}

/// Writes a specification onto the config and devices of an instance.
///
/// `base` is what the instance holds right now, so that everything the agent
/// has no opinion about travels through untouched. Only the keys of [`OWNED`]
/// and the devices the specification names are rewritten.
pub fn write(spec: &MachineSpec, kind: MachineKind, base: &Instance, defaults: &Defaults) -> (Config, Devices) {
    let mut config = base.config.clone();
    for key in OWNED {
        config.remove(*key);
    }
    config.retain(|k, _| !k.starts_with(TAG_PREFIX));

    write_cpu(&spec.cpu, kind, &mut config);
    write_memory(&spec.memory, kind, &mut config);
    if spec.start_on_boot {
        config.insert("boot.autostart".into(), "true".into());
    }
    if spec.protection {
        config.insert("security.protection.delete".into(), "true".into());
    }
    if let Some(os) = &spec.os.os_type {
        config.insert("image.os".into(), os.clone());
    }
    for (key, value) in cloud_init_keys(spec, kind) {
        config.insert(key, value);
    }
    for tag in &spec.tags {
        config.insert(format!("{TAG_PREFIX}{tag}"), "true".into());
    }

    let devices = write_devices(spec, kind, base, defaults);
    (config, devices)
}

/// What a specification leaves unsaid.
pub struct Defaults {
    /// Storage pool a disk lands on when the request names none.
    pub pool: String,
    /// Network a interface is attached to when the request names none.
    pub network: String,
}

// --- processors -------------------------------------------------------------

/// Reads the processor settings of an instance.
///
/// `cores` is left at zero when the instance has no limit at all, which is
/// what an Incus guest gets by default: it sees every processor the host has.
/// Reading that back as one core would be a lie, and writing it back would
/// pin a guest that was never pinned.
fn read_cpu(c: &Config) -> CpuSpec {
    let mut cpu = CpuSpec { cores: 0, model: "host".into(), ..CpuSpec::default() };
    match c.get("limits.cpu").map(String::as_str) {
        // A plain count.
        Some(value) if value.parse::<u32>().is_ok() => cpu.cores = value.parse().unwrap_or(1),
        // A virtual machine's topology.
        Some(value) if value.contains('=') => {
            for part in value.split(',') {
                let Some((key, number)) = part.split_once('=') else { continue };
                let Ok(number) = number.trim().parse::<u32>() else { continue };
                match key.trim() {
                    "sockets" => cpu.sockets = number,
                    "cores" => cpu.cores = number,
                    // Threads multiply what the guest sees, and the model has
                    // nowhere else to put them.
                    "threads" => cpu.cores = cpu.cores.max(1) * number,
                    _ => {}
                }
            }
        }
        // A pinned set of host cores, `0-3,8`. The guest sees as many
        // processors as the set holds.
        Some(value) if !value.is_empty() => {
            cpu.affinity = Some(value.to_string());
            cpu.cores = count_cpus(value);
        }
        _ => {}
    }
    cpu.limit = c.get("limits.cpu.allowance").and_then(|a| allowance_to_cores(a));
    cpu.units = c.get("limits.cpu.priority").and_then(|p| p.parse().ok());
    cpu.numa = c.contains_key("limits.cpu.nodes");
    cpu
}

fn write_cpu(cpu: &CpuSpec, kind: MachineKind, config: &mut Config) {
    // No count and no pinning is a guest left to use the whole host, which is
    // said by writing nothing at all.
    if cpu.cores == 0 && cpu.affinity.as_deref().unwrap_or("").is_empty() {
        return;
    }
    match (&cpu.affinity, kind) {
        // Pinning is a container's; a virtual machine takes a count or a
        // topology and nothing else.
        (Some(set), MachineKind::Container) if !set.is_empty() => {
            config.insert("limits.cpu".into(), set.clone());
        }
        (_, MachineKind::Qemu) if cpu.sockets > 1 => {
            config.insert("limits.cpu".into(), format!("sockets={},cores={},threads=1", cpu.sockets, cpu.cores.max(1)));
        }
        _ => {
            config.insert("limits.cpu".into(), cpu.total().to_string());
        }
    }
    if let Some(limit) = cpu.limit.filter(|l| *l > 0.0) {
        // Incus takes a percentage of one core, so two and a half cores is
        // 250%.
        config.insert("limits.cpu.allowance".into(), format!("{}%", (limit * 100.0).round() as i64));
    }
    if let Some(units) = cpu.units {
        config.insert("limits.cpu.priority".into(), units.min(10).to_string());
    }
    if cpu.numa {
        config.insert("limits.cpu.nodes".into(), "balanced".into());
    }
}

/// How many host processors a set such as `0-3,8` names.
fn count_cpus(set: &str) -> u32 {
    set.split(',')
        .map(|part| match part.trim().split_once('-') {
            Some((from, to)) => match (from.trim().parse::<u32>(), to.trim().parse::<u32>()) {
                (Ok(a), Ok(b)) if b >= a => b - a + 1,
                _ => 0,
            },
            None => u32::from(part.trim().parse::<u32>().is_ok()),
        })
        .sum::<u32>()
        .max(1)
}

/// Reads `250%` or `50ms/100ms` as a number of whole cores.
fn allowance_to_cores(allowance: &str) -> Option<f32> {
    if let Some(percent) = allowance.trim().strip_suffix('%') {
        return percent.trim().parse::<f32>().ok().map(|p| p / 100.0);
    }
    // The other form is a slice of a period: `50ms/100ms` is half a core.
    let (slice, period) = allowance.split_once('/')?;
    let milliseconds = |v: &str| v.trim().trim_end_matches("ms").trim().parse::<f32>().ok();
    let (slice, period) = (milliseconds(slice)?, milliseconds(period)?);
    (period > 0.0).then_some(slice / period)
}

// --- memory -----------------------------------------------------------------

/// Reads the memory settings of an instance.
///
/// `size` is zero when the instance has no limit, for the same reason
/// [`read_cpu`] leaves the core count at zero: an unlimited guest reported as
/// a limited one would be given that limit the next time it was written back.
fn read_memory(c: &Config, kind: MachineKind) -> MemorySpec {
    MemorySpec {
        size: c.get("limits.memory").and_then(|v| bytes(v)).map(|b| b / (1 << 20)).unwrap_or(0),
        // Incus has no balloon floor: a guest is given an amount and keeps it.
        minimum: None,
        shares: None,
        hugepages: truth(c.get("limits.memory.hugepages")).then(|| "any".to_string()),
        // A container's swap is a yes or a no. `0` is the model's way of
        // saying none, and anything else would be inventing an amount.
        swap: match kind {
            MachineKind::Container if c.get("limits.memory.swap").is_some_and(|v| !truth(Some(v))) => Some(0),
            _ => None,
        },
    }
}

fn write_memory(memory: &MemorySpec, kind: MachineKind, config: &mut Config) {
    if memory.size > 0 {
        config.insert("limits.memory".into(), format!("{}MiB", memory.size));
    }
    if kind == MachineKind::Container && memory.swap == Some(0) {
        config.insert("limits.memory.swap".into(), "false".into());
    }
    if kind == MachineKind::Qemu && memory.hugepages.is_some() {
        config.insert("limits.memory.hugepages".into(), "true".into());
    }
}

/// Reads `2GiB`, `512MB`, `1024` as a number of bytes.
pub fn bytes(value: &str) -> Option<u64> {
    let value = value.trim();
    let split = value.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(value.len());
    let (number, unit) = value.split_at(split);
    let number: f64 = number.parse().ok()?;
    let scale: f64 = match unit.trim() {
        "" | "B" => 1.0,
        "KiB" => 1024.0,
        "MiB" => 1024f64.powi(2),
        "GiB" => 1024f64.powi(3),
        "TiB" => 1024f64.powi(4),
        "PiB" => 1024f64.powi(5),
        "kB" | "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        "TB" => 1e12,
        "PB" => 1e15,
        // A percentage of the host's memory, which is an amount this agent
        // cannot resolve without asking the host and is not worth guessing.
        _ => return None,
    };
    Some((number * scale) as u64)
}

// --- disks ------------------------------------------------------------------

/// Whether a device is the instance's root filesystem.
fn is_root(device: &Config) -> bool {
    device.get("type").map(String::as_str) == Some("disk") && device.get("path").map(String::as_str) == Some("/")
}

fn is_disk(device: &Config) -> bool {
    device.get("type").map(String::as_str) == Some("disk")
}

fn is_nic(device: &Config) -> bool {
    device.get("type").map(String::as_str) == Some("nic")
}

/// The disk devices of an instance, the root first and the rest in the order
/// their slots name them.
pub fn disk_devices(devices: &Devices) -> Vec<(&String, &Config)> {
    let mut found: Vec<_> = devices.iter().filter(|(_, d)| is_disk(d)).collect();
    found.sort_by(|(a, da), (b, db)| is_root(db).cmp(&is_root(da)).then_with(|| natural(a).cmp(&natural(b))));
    found
}

/// The network devices of an instance, in the order their slots name them.
pub fn nic_devices(devices: &Devices) -> Vec<(&String, &Config)> {
    let mut found: Vec<_> = devices.iter().filter(|(_, d)| is_nic(d)).collect();
    found.sort_by_key(|(name, _)| natural(name));
    found
}

/// A sort key that puts `mp2` before `mp10`.
///
/// A plain lexicographic order would not, and the slot a device answers to is
/// its position in this list — so `mp10` would quietly become `mp2` on an
/// instance with ten mounts.
fn natural(name: &str) -> (String, u64, String) {
    let digits = name.len() - name.chars().rev().take_while(char::is_ascii_digit).count();
    let (head, tail) = name.split_at(digits);
    (head.to_string(), tail.parse().unwrap_or(0), name.to_string())
}

fn read_disks(devices: &Devices) -> Vec<DiskSpec> {
    let mut mount = 0u8;
    disk_devices(devices)
        .into_iter()
        .map(|(_, d)| {
            let root = is_root(d);
            let index = if root {
                0
            } else {
                let i = mount;
                mount = mount.saturating_add(1);
                i
            };
            DiskSpec {
                bus: if root { DiskBus::RootFs } else { DiskBus::Mount },
                index,
                storage: d.get("pool").cloned().unwrap_or_default(),
                size: d.get("size").and_then(|v| bytes(v)).unwrap_or(0),
                format: None,
                // A disk device that names a source is attached rather than
                // allocated: a custom volume, or a path on the host.
                volume: d.get("source").cloned(),
                import_from: None,
                mount_path: (!root).then(|| d.get("path").cloned().unwrap_or_default()),
                cache: None,
                // Incus trims by default on the drivers that can.
                discard: true,
                ssd: false,
                iothread: false,
                backup: true,
                read_only: truth(d.get("readonly")),
                limits: DiskLimits {
                    read_bps: d.get("limits.read").and_then(|v| bytes(v)),
                    write_bps: d.get("limits.write").and_then(|v| bytes(v)),
                    read_iops: d.get("limits.read").and_then(|v| iops(v)),
                    write_iops: d.get("limits.write").and_then(|v| iops(v)),
                },
            }
        })
        .collect()
}

/// Reads `30iops` as a number of operations.
fn iops(value: &str) -> Option<u64> {
    value.trim().strip_suffix("iops")?.trim().parse().ok()
}

fn write_devices(spec: &MachineSpec, kind: MachineKind, base: &Instance, defaults: &Defaults) -> Devices {
    let mut devices = base.devices.clone();
    let existing_disks: Vec<String> = disk_devices(&base.devices).into_iter().map(|(n, _)| n.clone()).collect();
    let existing_nics: Vec<String> = nic_devices(&base.devices).into_iter().map(|(n, _)| n.clone()).collect();

    // Which device each disk of the specification lands on, worked out before
    // anything is removed: a slot is a position among the devices that are
    // there now.
    let mut disk_names: Vec<String> = Vec::with_capacity(spec.disks.len());
    let mut mount = 0usize;
    for disk in &spec.disks {
        let root = disk.bus == DiskBus::RootFs;
        let position = if root { 0 } else { mount + 1 };
        disk_names.push(match existing_disks.get(position) {
            Some(existing) => existing.clone(),
            None if root => "root".to_string(),
            None => format!("mp{mount}"),
        });
        if !root {
            mount += 1;
        }
    }
    let nic_names: Vec<String> = (0..spec.networks.len())
        .map(|index| match existing_nics.get(index) {
            Some(existing) => existing.clone(),
            None => format!("eth{index}"),
        })
        .collect();

    // Devices the specification no longer names go, and only those: anything
    // that is neither a disk nor an interface — a GPU, a proxy, a unix
    // character device an administrator attached — is none of the agent's
    // business. The root filesystem is never one of them: an instance cannot
    // be without one, so a specification that forgot to mention it is not
    // asking for it to be taken away.
    for (name, device) in existing_disks.iter().zip(disk_devices(&base.devices).into_iter().map(|(_, d)| d)) {
        if !is_root(device) && !disk_names.contains(name) {
            devices.remove(name);
        }
    }
    for name in existing_nics.iter().filter(|n| !nic_names.contains(n)) {
        devices.remove(name);
    }

    for (disk, name) in spec.disks.iter().zip(disk_names) {
        let root = disk.bus == DiskBus::RootFs;
        let pool = if disk.storage.is_empty() { defaults.pool.clone() } else { disk.storage.clone() };
        // A device of an instance replaces the profile's of the same name
        // rather than adding to it, and a root filesystem with no pool is one
        // Incus refuses outright. With nowhere to put it, the profile's own
        // root device is left to do its job.
        if root && pool.is_empty() && !devices.contains_key(&name) {
            continue;
        }

        let device = devices.entry(name).or_default();
        device.insert("type".into(), "disk".into());
        device.insert("path".into(), if root { "/".into() } else { disk.mount_path.clone().unwrap_or_default() });
        match &disk.volume {
            Some(source) if !source.is_empty() => {
                device.insert("source".into(), source.clone());
            }
            _ => {}
        }
        if !pool.is_empty() {
            device.insert("pool".into(), pool);
        }
        if disk.size > 0 {
            device.insert("size".into(), format!("{}B", disk.size));
        }
        set_or_clear(device, "readonly", disk.read_only.then(|| "true".to_string()));
        set_or_clear(device, "limits.read", throughput(disk.limits.read_bps, disk.limits.read_iops));
        set_or_clear(device, "limits.write", throughput(disk.limits.write_bps, disk.limits.write_iops));
    }

    for (nic, name) in spec.networks.iter().zip(nic_names) {
        let device = devices.entry(name.clone()).or_default();
        device.insert("type".into(), "nic".into());
        // A managed network takes `network`; anything else is a bridge the
        // daemon only sees, and takes `nictype` and `parent`.
        let bridge = if nic.bridge.is_empty() { defaults.network.clone() } else { nic.bridge.clone() };
        if !bridge.is_empty() {
            device.insert("network".into(), bridge);
        }
        device.insert("name".into(), name);
        set_or_clear(device, "hwaddr", nic.mac.map(|m| m.to_string().to_ascii_lowercase()));
        set_or_clear(device, "vlan", nic.vlan.map(|v| v.to_string()));
        set_or_clear(device, "mtu", nic.mtu.map(|m| m.to_string()));
        set_or_clear(device, "queue.tx.length", nic.queues.map(|q| q.to_string()));
        // A rate limit is one number in each direction on Incus.
        set_or_clear(device, "limits.ingress", nic.rate.map(|r| format!("{}Mbit", (r * 8.0).round() as i64)));
        set_or_clear(device, "limits.egress", nic.rate.map(|r| format!("{}Mbit", (r * 8.0).round() as i64)));
        set_or_clear(device, "security.mac_filtering", nic.firewall.then(|| "true".to_string()));

        // A container is addressed here rather than through cloud-init,
        // because the daemon writes the lease for it.
        let statics = (kind == MachineKind::Container).then_some(nic.ip.as_ref()).flatten();
        set_or_clear(device, "ipv4.address", statics.and_then(|c| c.static_v4()).map(|a| a.to_string()));
        set_or_clear(device, "ipv6.address", statics.and_then(|c| c.static_v6()).map(|a| a.to_string()));
    }

    devices
}

/// Writes a device key, or takes it away when the model has nothing to say.
fn set_or_clear(device: &mut Config, key: &str, value: Option<String>) {
    match value {
        Some(value) => {
            device.insert(key.to_string(), value);
        }
        None => {
            device.remove(key);
        }
    }
}

/// Incus expresses both limits of a disk in one key, so a specification that
/// names both has to choose. Bytes win: they are the limit an operator means
/// when they set one.
fn throughput(bps: Option<u64>, iops: Option<u64>) -> Option<String> {
    match (bps, iops) {
        (Some(b), _) if b > 0 => Some(format!("{b}B")),
        (_, Some(i)) if i > 0 => Some(format!("{i}iops")),
        _ => None,
    }
}

// --- interfaces -------------------------------------------------------------

/// Reads the interfaces of an instance.
///
/// An address the daemon handed out itself is not on the device: Incus keeps
/// it in `volatile.<device>.hwaddr`, where it survives a restart and a
/// rewrite of the device. Reading only the device key would report no address
/// at all for every instance whose address nobody chose — which is most of
/// them, and which is what the Panel's address bookkeeping is keyed on.
fn read_networks(devices: &Devices, config: &Config) -> Vec<NicSpec> {
    nic_devices(devices)
        .into_iter()
        .enumerate()
        .map(|(index, (name, d))| NicSpec {
            index: index as u8,
            // Incus gives a guest virtio and offers no choice.
            model: "virtio".into(),
            bridge: d.get("network").or_else(|| d.get("parent")).cloned().unwrap_or_default(),
            mac: d
                .get("hwaddr")
                .or_else(|| config.get(&format!("volatile.{name}.hwaddr")))
                .and_then(|m| m.parse().ok()),
            vlan: d.get("vlan").and_then(|v| v.parse().ok()),
            firewall: truth(d.get("security.mac_filtering")),
            rate: d.get("limits.egress").and_then(|r| bits(r)).map(|b| b / 8.0),
            mtu: d.get("mtu").and_then(|m| m.parse().ok()),
            queues: d.get("queue.tx.length").and_then(|q| q.parse().ok()),
            ip: read_addresses(index as u8, d),
            disconnected: false,
        })
        .collect()
}

fn read_addresses(index: u8, device: &Config) -> Option<IpConfig> {
    let parse = |key: &str, prefix: u8| -> AddressMode {
        match device.get(key).map(String::as_str) {
            Some(address) if !address.is_empty() => match format!("{address}/{prefix}").parse::<ipnet::IpNet>() {
                Ok(net) => AddressMode::Static { address: net, gateway: None },
                Err(_) => AddressMode::None,
            },
            // No address written means the managed network's DHCP hands one
            // out, which is Incus's default and not nothing.
            _ => AddressMode::Dhcp,
        }
    };
    let config = IpConfig { index, v4: parse("ipv4.address", 24), v6: parse("ipv6.address", 64) };
    Some(config)
}

/// Reads `100Mbit` as a number of bits per second, in mebibits.
fn bits(value: &str) -> Option<f32> {
    let value = value.trim();
    let split = value.find(|c: char| !c.is_ascii_digit() && c != '.')?;
    let (number, unit) = value.split_at(split);
    let number: f32 = number.parse().ok()?;
    match unit.trim() {
        "bit" => Some(number / 1e6),
        "kbit" => Some(number / 1e3),
        "Mbit" => Some(number),
        "Gbit" => Some(number * 1e3),
        _ => None,
    }
}

// --- cloud-init -------------------------------------------------------------

fn read_cloud_init(c: &Config) -> Option<CloudInit> {
    let user = c.get("cloud-init.user-data").cloned();
    let vendor = c.get("cloud-init.vendor-data").cloned();
    let network = c.get("cloud-init.network-config").cloned();
    if user.is_none() && vendor.is_none() && network.is_none() {
        return None;
    }
    Some(CloudInit { user_data: user, vendor_data: vendor, network_data: network, ..CloudInit::default() })
}

/// The cloud-init documents an instance is seeded with.
///
/// Incus has no structured cloud-init settings the way Proxmox does — no
/// `ciuser`, no `sshkeys`, no `ipconfig0` — only the three documents
/// themselves. So the structured half of [`CloudInit`] is rendered into a
/// document here, and a raw one the Panel supplied replaces it wholesale.
fn cloud_init_keys(spec: &MachineSpec, kind: MachineKind) -> Vec<(String, String)> {
    // A container is configured directly by the daemon and reads none of
    // this, except where its image happens to ship cloud-init.
    let Some(ci) = &spec.cloud_init else { return Vec::new() };
    let mut keys = Vec::new();
    if let Some(user) = ci.user_data.clone().or_else(|| super::cloudinit::user_data(ci)) {
        keys.push(("cloud-init.user-data".to_string(), user));
    }
    if let Some(vendor) = &ci.vendor_data {
        keys.push(("cloud-init.vendor-data".to_string(), vendor.clone()));
    }
    let network = ci.network_data.clone().or_else(|| {
        // A container takes its addresses on the device itself, so a
        // generated network document would only contradict them.
        (kind == MachineKind::Qemu).then(|| super::cloudinit::network_config(ci, &spec.networks)).flatten()
    });
    if let Some(network) = network {
        keys.push(("cloud-init.network-config".to_string(), network));
    }
    keys
}

// --- odds and ends ----------------------------------------------------------

/// Incus writes its booleans as words, and accepts several of them.
pub fn truth(value: Option<&String>) -> bool {
    matches!(value.map(|v| v.trim().to_ascii_lowercase()).as_deref(), Some("true" | "1" | "yes" | "on"))
}

/// The image an instance was made from, as its own config records it.
fn image_of(c: &Config) -> Option<String> {
    c.get("image.description")
        .or_else(|| c.get("image.serial"))
        .or_else(|| c.get("volatile.base_image"))
        .cloned()
        .filter(|v| !v.is_empty())
}

/// An instance name Incus will accept.
///
/// Names may hold letters, digits and hyphens, must start with a letter and
/// must be no longer than 63 characters — the rules of a DNS label, because
/// that is what an instance name becomes on a managed network.
pub fn sanitise_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len().min(63));
    for c in name.chars() {
        let c = if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' };
        // Never two separators in a row, and never one to start with.
        if c == '-' && (out.is_empty() || out.ends_with('-')) {
            continue;
        }
        out.push(c);
        if out.len() == 63 {
            break;
        }
    }
    let out = out.trim_end_matches('-').to_string();
    match out.chars().next() {
        Some(first) if first.is_ascii_alphabetic() => out,
        // A name that would start with a digit, or nothing at all, is given
        // something to start with rather than refused.
        Some(_) => format!("x{out}").chars().take(63).collect(),
        None => String::new(),
    }
}

/// Everything an instance's config says, with its profiles folded in.
///
/// Read from `expanded_config` when the daemon sent it, because a limit a
/// profile sets is a limit the instance runs with, and showing the Panel an
/// empty memory setting for an instance that plainly has one would be a lie.
pub fn effective(instance: &Instance) -> BTreeMap<String, String> {
    if instance.expanded_config.is_empty() { instance.config.clone() } else { instance.expanded_config.clone() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn instance(config: &[(&str, &str)], devices: serde_json::Value) -> Instance {
        Instance {
            name: "web-01".into(),
            kind: "container".into(),
            config: config.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            devices: serde_json::from_value(devices).unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn sizes_are_read_in_every_spelling_incus_writes() {
        assert_eq!(bytes("2GiB"), Some(2 << 30));
        assert_eq!(bytes("512MiB"), Some(512 << 20));
        assert_eq!(bytes("1GB"), Some(1_000_000_000));
        assert_eq!(bytes("4096"), Some(4096));
        assert_eq!(bytes(" 1.5GiB "), Some(1_610_612_736));
        // A share of the host's memory is an amount only the host can resolve.
        assert_eq!(bytes("50%"), None);
        assert_eq!(bytes("rubbish"), None);
    }

    #[test]
    fn a_processor_count_survives_both_spellings() {
        let four = read_cpu(&Config::from([("limits.cpu".into(), "4".into())]));
        assert_eq!(four.total(), 4);

        let topology = read_cpu(&Config::from([("limits.cpu".into(), "sockets=2,cores=4,threads=2".into())]));
        assert_eq!(topology.sockets, 2);
        assert_eq!(topology.total(), 16, "a thread is a processor the guest can use");

        // A pinned set names the host cores, and the guest sees as many.
        let pinned = read_cpu(&Config::from([("limits.cpu".into(), "0-3,8".into())]));
        assert_eq!(pinned.affinity.as_deref(), Some("0-3,8"));
        assert_eq!(pinned.cores, 5);
    }

    #[test]
    fn an_allowance_is_a_number_of_cores() {
        assert_eq!(allowance_to_cores("250%"), Some(2.5));
        assert_eq!(allowance_to_cores("100%"), Some(1.0));
        assert_eq!(allowance_to_cores("50ms/100ms"), Some(0.5));
        assert_eq!(allowance_to_cores("rubbish"), None);

        let mut config = Config::new();
        write_cpu(&CpuSpec { cores: 2, limit: Some(2.5), ..CpuSpec::default() }, MachineKind::Container, &mut config);
        assert_eq!(config.get("limits.cpu.allowance").map(String::as_str), Some("250%"));
    }

    #[test]
    fn a_slot_is_a_position_not_a_name() {
        // An instance someone else built names its devices as it pleases.
        let adopted = instance(
            &[],
            serde_json::json!({
                "root": {"type": "disk", "path": "/", "pool": "default", "size": "20GiB"},
                "logs": {"type": "disk", "path": "/var/log", "pool": "fast", "size": "5GiB"},
                "data": {"type": "disk", "path": "/srv", "pool": "bulk"},
                "eth0": {"type": "nic", "network": "incusbr0", "hwaddr": "00:16:3e:11:22:33"}
            }),
        );
        let spec = read(&adopted);
        assert_eq!(spec.disks.len(), 3);
        // The root comes first whatever it is called.
        assert_eq!(spec.disks[0].slot(), "rootfs");
        assert_eq!(spec.disks[0].size, 20 << 30);
        // The rest keep their own order, which is the order their slots mean.
        assert_eq!(spec.disks[1].slot(), "mp0");
        assert_eq!(spec.disks[1].mount_path.as_deref(), Some("/srv"));
        assert_eq!(spec.disks[2].slot(), "mp1");
        assert_eq!(spec.disks[2].storage, "fast");

        assert_eq!(spec.networks.len(), 1);
        assert_eq!(spec.networks[0].bridge, "incusbr0");
        assert_eq!(spec.networks[0].mac.map(|m| m.to_string()).as_deref(), Some("00:16:3E:11:22:33"));
    }

    #[test]
    fn ten_mounts_do_not_reorder_themselves() {
        let mut devices = serde_json::Map::new();
        devices.insert("root".into(), serde_json::json!({"type": "disk", "path": "/"}));
        for i in 0..11 {
            devices.insert(
                format!("mp{i}"),
                serde_json::json!({"type": "disk", "path": format!("/mnt/{i}"), "pool": "default"}),
            );
        }
        let spec = read(&instance(&[], serde_json::Value::Object(devices)));
        // Lexicographically mp10 would land between mp1 and mp2.
        assert_eq!(spec.disks[2].mount_path.as_deref(), Some("/mnt/1"));
        assert_eq!(spec.disks[3].mount_path.as_deref(), Some("/mnt/2"));
        assert_eq!(spec.disks[11].mount_path.as_deref(), Some("/mnt/10"));
    }

    #[test]
    fn a_write_leaves_alone_what_the_panel_never_asked_about() {
        let base = instance(
            &[("security.nesting", "true"), ("limits.memory", "1GiB"), ("user.owner", "ops")],
            serde_json::json!({
                "root": {"type": "disk", "path": "/", "pool": "default"},
                "gpu0": {"type": "gpu", "gputype": "physical"}
            }),
        );
        let spec = MachineSpec {
            memory: MemorySpec { size: 4096, ..MemorySpec::default() },
            cpu: CpuSpec { cores: 2, ..CpuSpec::default() },
            disks: vec![DiskSpec { bus: DiskBus::RootFs, storage: "default".into(), ..DiskSpec::default() }],
            tags: vec!["production".into()],
            ..MachineSpec::default()
        };
        let defaults = Defaults { pool: "default".into(), network: "incusbr0".into() };
        let (config, devices) = write(&spec, MachineKind::Container, &base, &defaults);

        assert_eq!(config.get("limits.memory").map(String::as_str), Some("4096MiB"));
        assert_eq!(config.get("security.nesting").map(String::as_str), Some("true"), "not the agent's to remove");
        assert_eq!(config.get("user.owner").map(String::as_str), Some("ops"));
        assert_eq!(config.get("user.photon.tag.production").map(String::as_str), Some("true"));
        assert!(devices.contains_key("gpu0"), "a device the agent does not model is not a device to delete");
        assert_eq!(devices["root"]["path"], "/");
    }

    #[test]
    fn a_tag_round_trips_and_an_untagging_takes_it_back() {
        let base = instance(&[("user.photon.tag.old", "true"), (UUID_KEY, "abc")], serde_json::json!({}));
        assert_eq!(tags_of(&base.config), ["old"]);

        let spec = MachineSpec { tags: vec!["new".into()], ..MachineSpec::default() };
        let defaults = Defaults { pool: String::new(), network: String::new() };
        let (config, _) = write(&spec, MachineKind::Container, &base, &defaults);
        assert_eq!(tags_of(&config), ["new"]);
        assert_eq!(config.get(UUID_KEY).map(String::as_str), Some("abc"), "the identifier is not a tag");
    }

    #[test]
    fn an_interface_added_to_an_adopted_instance_keeps_the_names_it_found() {
        let base = instance(
            &[],
            serde_json::json!({"enp5s0": {"type": "nic", "network": "br0", "hwaddr": "00:16:3e:00:00:01"}}),
        );
        let kept: MacAddress = "00:16:3e:00:00:01".parse().unwrap();
        let spec = MachineSpec {
            networks: vec![
                NicSpec { index: 0, bridge: "br0".into(), mac: Some(kept), ..NicSpec::default() },
                NicSpec { index: 1, bridge: "br1".into(), ..NicSpec::default() },
            ],
            ..MachineSpec::default()
        };
        let defaults = Defaults { pool: "default".into(), network: "incusbr0".into() };
        let (_, devices) = write(&spec, MachineKind::Container, &base, &defaults);
        assert_eq!(devices["enp5s0"]["network"], "br0", "an adopted interface is not renamed");
        assert_eq!(devices["enp5s0"]["hwaddr"], "00:16:3e:00:00:01");
        assert_eq!(devices["eth1"]["network"], "br1", "a new one is named for its slot");
        // A new interface is given no address, so the daemon hands out one.
        assert!(!devices["eth1"].contains_key("hwaddr"));
    }

    #[test]
    fn an_interface_sent_without_an_address_would_lose_the_one_it_had() {
        // Which is why the driver folds the current address in before it
        // writes; without that step this is what the write does, and the
        // guest would wake up to a card it has never configured.
        let base = instance(
            &[],
            serde_json::json!({"eth0": {"type": "nic", "network": "br0", "hwaddr": "00:16:3e:00:00:01"}}),
        );
        let spec = MachineSpec {
            networks: vec![NicSpec { index: 0, bridge: "br0".into(), mac: None, ..NicSpec::default() }],
            ..MachineSpec::default()
        };
        let defaults = Defaults { pool: String::new(), network: String::new() };
        let (_, devices) = write(&spec, MachineKind::Container, &base, &defaults);
        assert!(!devices["eth0"].contains_key("hwaddr"));
    }

    #[test]
    fn removing_an_interface_removes_its_device() {
        let base = instance(
            &[],
            serde_json::json!({
                "root": {"type": "disk", "path": "/"},
                "eth0": {"type": "nic", "network": "br0"},
                "eth1": {"type": "nic", "network": "br1"}
            }),
        );
        let spec = MachineSpec {
            disks: vec![DiskSpec { bus: DiskBus::RootFs, ..DiskSpec::default() }],
            networks: vec![NicSpec { bridge: "br0".into(), ..NicSpec::default() }],
            ..MachineSpec::default()
        };
        let defaults = Defaults { pool: "default".into(), network: String::new() };
        let (_, devices) = write(&spec, MachineKind::Container, &base, &defaults);
        assert!(devices.contains_key("eth0"));
        assert!(!devices.contains_key("eth1"));
        assert!(devices.contains_key("root"));
    }

    #[test]
    fn names_are_made_into_something_incus_accepts() {
        assert_eq!(sanitise_name("web-01"), "web-01");
        assert_eq!(sanitise_name("Web Server 01"), "web-server-01");
        assert_eq!(sanitise_name("my_app.example.com"), "my-app-example-com");
        // A name may not start with a digit.
        assert_eq!(sanitise_name("01-web"), "x01-web");
        assert_eq!(sanitise_name("--weird--"), "weird");
        assert_eq!(sanitise_name(""), "");
        assert!(sanitise_name(&"a".repeat(200)).len() <= 63);
    }

    #[test]
    fn a_container_is_addressed_on_its_device_and_a_machine_through_cloud_init() {
        let addresses = IpConfig {
            index: 0,
            v4: AddressMode::Static {
                address: "192.0.2.10/24".parse().unwrap(),
                gateway: Some("192.0.2.1".parse().unwrap()),
            },
            v6: AddressMode::None,
        };
        let spec = MachineSpec {
            networks: vec![NicSpec { bridge: "incusbr0".into(), ip: Some(addresses), ..NicSpec::default() }],
            cloud_init: Some(CloudInit { hostname: Some("web-01".into()), ..CloudInit::default() }),
            ..MachineSpec::default()
        };
        let base = instance(&[], serde_json::json!({}));
        let defaults = Defaults { pool: "default".into(), network: "incusbr0".into() };

        let (_, devices) = write(&spec, MachineKind::Container, &base, &defaults);
        assert_eq!(devices["eth0"]["ipv4.address"], "192.0.2.10");

        let (_, devices) = write(&spec, MachineKind::Qemu, &base, &defaults);
        assert!(!devices["eth0"].contains_key("ipv4.address"), "a machine is addressed by cloud-init");
    }

    #[test]
    fn a_guest_with_no_limits_keeps_none() {
        // The default on Incus is no limit at all: the guest sees the whole
        // host. Reading that back as one core and a gibibyte would hand it
        // those limits the next time the Panel wrote it back.
        let unlimited = instance(&[], serde_json::json!({"root": {"type": "disk", "path": "/", "pool": "default"}}));
        let spec = read(&unlimited);
        assert_eq!(spec.cpu.cores, 0, "no processor limit");
        assert_eq!(spec.memory.size, 0, "no memory limit");

        let defaults = Defaults { pool: "default".into(), network: "incusbr0".into() };
        let (config, _) = write(&spec, MachineKind::Container, &unlimited, &defaults);
        assert!(!config.contains_key("limits.cpu"), "and none is written back");
        assert!(!config.contains_key("limits.memory"));

        // A limit the Panel does name is written.
        let limited = MachineSpec {
            cpu: CpuSpec { cores: 4, ..CpuSpec::default() },
            memory: MemorySpec { size: 2048, ..MemorySpec::default() },
            ..MachineSpec::default()
        };
        let (config, _) = write(&limited, MachineKind::Container, &unlimited, &defaults);
        assert_eq!(config.get("limits.cpu").map(String::as_str), Some("4"));
        assert_eq!(config.get("limits.memory").map(String::as_str), Some("2048MiB"));
    }

    #[test]
    fn an_address_the_daemon_chose_is_still_the_interfaces_address() {
        // Incus keeps a hardware address it generated out of the device and
        // in a volatile key, so a driver reading only the device would report
        // no address for every instance whose address nobody chose.
        let generated = instance(
            &[("volatile.eth0.hwaddr", "10:66:6a:5c:33:ae")],
            serde_json::json!({"eth0": {"type": "nic", "network": "incusbr0"}}),
        );
        let spec = read(&generated);
        assert_eq!(spec.networks[0].mac.map(|m| m.to_string()).as_deref(), Some("10:66:6A:5C:33:AE"));

        // One written on the device wins: that one was chosen.
        let chosen = instance(
            &[("volatile.eth0.hwaddr", "10:66:6a:5c:33:ae")],
            serde_json::json!({"eth0": {"type": "nic", "network": "incusbr0", "hwaddr": "02:00:00:00:00:01"}}),
        );
        assert_eq!(read(&chosen).networks[0].mac.map(|m| m.to_string()).as_deref(), Some("02:00:00:00:00:01"));
    }

    #[test]
    fn booleans_are_read_the_way_incus_writes_them() {
        assert!(truth(Some(&"true".to_string())));
        assert!(truth(Some(&"TRUE".to_string())));
        assert!(truth(Some(&"1".to_string())));
        assert!(!truth(Some(&"false".to_string())));
        assert!(!truth(None));
    }
}
