//! Translation between a QEMU machine's Proxmox configuration and
//! [`MachineSpec`].
//!
//! Reading and writing are kept symmetrical on purpose: whatever
//! [`to_spec`] understands, [`spec_params`] writes back in the same shape, so
//! a machine read and written unchanged produces no diff on the node.
//!
//! Two Proxmox conventions are worth knowing before reading on.
//!
//! - A disk slot holds either a disk or a removable drive. `media=cdrom`
//!   marks the latter, and a volume ending in `cloudinit` is the generated
//!   seed drive. Neither is a disk the Panel should show as storage.
//! - A network interface hides its hardware address in the key that names the
//!   device model: `virtio=BC:24:11:3A:4F:01`, which is also how Proxmox
//!   writes one back. It is read by looking for the key whose value is a MAC
//!   address, but written as the explicit `model=` and `macaddr=` pair: the
//!   short form has no way to say "any address", and `virtio=` on its own is
//!   refused.

use std::fmt::Write as _;

use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};

use super::client::{Params, p};
use super::model::{RawConfig, indexed_keys, raw_bool, raw_str, raw_u32, raw_u64};
use super::propstring::{PropString, format_size, parse_size};
use crate::hypervisor::types::*;

/// Buses a QEMU machine can carry disks on, in the order the Panel should see
/// them.
const BUSES: [(&str, DiskBus); 4] =
    [("scsi", DiskBus::Scsi), ("virtio", DiskBus::VirtIo), ("sata", DiskBus::Sata), ("ide", DiskBus::Ide)];

/// Slot the generated cloud-init drive is attached to.
///
/// `ide2` is what the Proxmox documentation uses, so a machine created here
/// looks like one created by hand. An installation image, when there is one,
/// moves to `ide0` rather than fighting over the slot.
const CLOUDINIT_SLOT: &str = "ide2";
const ISO_SLOT_WITH_CLOUDINIT: &str = "ide0";

/// Whether a volume is the cloud-init seed drive Proxmox generates.
///
/// It is named after the machine — `vm-109-cloudinit` — but a file based
/// storage keeps it as an image in a directory of its own,
/// `109/vm-109-cloudinit.qcow2`. Reading only the end of the volume would
/// take that one for an installation image, and writing the specification
/// back would then try to attach it a second time.
pub fn is_cloudinit(volume: &str) -> bool {
    let file = volume.rsplit(['/', ':']).next().unwrap_or(volume);
    file.split('.').next().unwrap_or(file).ends_with("cloudinit")
}

/// Whether a machine already carries a cloud-init drive.
pub fn has_cloudinit_drive(cfg: &RawConfig) -> bool {
    BUSES.iter().any(|(prefix, _)| {
        indexed_keys(cfg, prefix)
            .into_iter()
            .filter_map(|(_, key)| raw_str(cfg, &key))
            .any(|value| PropString::parse(&value).bare.is_some_and(|v| is_cloudinit(&v)))
    })
}

/// Reads a machine's configuration into the agent's model.
pub fn to_spec(cfg: &RawConfig) -> MachineSpec {
    let mut spec = MachineSpec {
        name: raw_str(cfg, "name").unwrap_or_default(),
        cpu: cpu_from(cfg),
        memory: memory_from(cfg),
        guest_agent: agent_from(cfg),
        start_on_boot: raw_bool(cfg, "onboot").unwrap_or(false),
        protection: raw_bool(cfg, "protection").unwrap_or(false),
        description: raw_str(cfg, "description").filter(|d| !d.is_empty()),
        tags: tags_from(cfg),
        boot: boot_from(cfg),
        os: OsSpec { os_type: raw_str(cfg, "ostype"), iso: None, template: None },
        ..Default::default()
    };

    for (prefix, bus) in BUSES {
        for (index, key) in indexed_keys(cfg, prefix) {
            let Some(value) = raw_str(cfg, &key) else { continue };
            let props = PropString::parse(&value);
            let volume = props.bare.clone().unwrap_or_default();
            // A removable drive is either the installation image or the
            // generated cloud-init seed, never storage the Panel owns.
            if props.get("media").is_some_and(|m| m == "cdrom") {
                if !volume.ends_with("cloudinit") && volume != "none" && !volume.is_empty() {
                    spec.os.iso = Some(volume);
                }
                continue;
            }
            if volume.ends_with("cloudinit") {
                continue;
            }
            spec.disks.push(disk_from(bus, index, &props));
        }
    }

    for (index, key) in indexed_keys(cfg, "net") {
        if let Some(value) = raw_str(cfg, &key) {
            spec.networks.push(nic_from(index, &PropString::parse(&value)));
        }
    }

    spec.cloud_init = cloud_init_from(cfg);
    // Addressing belongs to the interface it configures, so the Panel does not
    // have to join two lists to show one network card.
    if let Some(ci) = &spec.cloud_init {
        for nic in &mut spec.networks {
            nic.ip = ci.ip_configs.iter().find(|c| c.index == nic.index).cloned();
        }
    }
    spec
}

fn cpu_from(cfg: &RawConfig) -> CpuSpec {
    let props = raw_str(cfg, "cpu").map(|v| PropString::parse(&v)).unwrap_or_default();
    CpuSpec {
        cores: raw_u32(cfg, "cores").unwrap_or(1),
        sockets: raw_u32(cfg, "sockets").unwrap_or(1),
        model: props.bare.clone().or_else(|| props.get("cputype").map(str::to_string)).unwrap_or_else(|| "kvm64".into()),
        // Proxmox separates processor flags with semicolons, not commas,
        // precisely because the whole value is already comma separated.
        flags: props
            .get("flags")
            .map(|f| f.split(';').filter(|s| !s.is_empty()).map(str::to_string).collect())
            .unwrap_or_default(),
        limit: raw_str(cfg, "cpulimit").and_then(|v| v.parse().ok()).filter(|v| *v > 0.0),
        units: raw_u32(cfg, "cpuunits"),
        affinity: raw_str(cfg, "affinity").filter(|v| !v.is_empty()),
        numa: raw_bool(cfg, "numa").unwrap_or(false),
    }
}

fn memory_from(cfg: &RawConfig) -> MemorySpec {
    let size = raw_u64(cfg, "memory").unwrap_or(512);
    MemorySpec {
        size,
        // `balloon=0` turns the device off; any other value is the floor the
        // guest may be shrunk to.
        minimum: raw_u64(cfg, "balloon").filter(|b| *b > 0),
        shares: raw_u32(cfg, "shares"),
        hugepages: raw_str(cfg, "hugepages"),
        swap: None,
    }
}

/// The guest agent switch is a property string whose bare value is the flag:
/// `agent: 1,fstrim_cloned_disks=1`.
fn agent_from(cfg: &RawConfig) -> bool {
    match raw_str(cfg, "agent") {
        Some(v) => {
            let props = PropString::parse(&v);
            props
                .bare
                .as_deref()
                .map(super::propstring::parse_bool)
                .or_else(|| props.get_bool("enabled"))
                .unwrap_or(false)
        }
        None => false,
    }
}

fn tags_from(cfg: &RawConfig) -> Vec<String> {
    raw_str(cfg, "tags")
        .map(|t| t.split([';', ',']).filter(|s| !s.is_empty()).map(str::to_string).collect())
        .unwrap_or_default()
}

fn boot_from(cfg: &RawConfig) -> BootSpec {
    let order = raw_str(cfg, "boot")
        .map(|v| PropString::parse(&v))
        .and_then(|p| p.get("order").map(|o| o.split(';').filter(|s| !s.is_empty()).map(str::to_string).collect()))
        .unwrap_or_default();
    let efi = raw_str(cfg, "efidisk0").map(|v| PropString::parse(&v));
    BootSpec {
        order,
        firmware: match raw_str(cfg, "bios").as_deref() {
            Some("ovmf") => Firmware::Uefi,
            _ => Firmware::Bios,
        },
        machine: raw_str(cfg, "machine"),
        tpm: cfg.contains_key("tpmstate0"),
        firmware_storage: efi
            .as_ref()
            .and_then(|e| e.bare.as_ref())
            .and_then(|v| v.split(':').next().map(str::to_string)),
        secure_boot: efi.as_ref().and_then(|e| e.get_bool("pre-enrolled-keys")).unwrap_or(false),
    }
}

fn disk_from(bus: DiskBus, index: u8, props: &PropString) -> DiskSpec {
    let volume = props.bare.clone().unwrap_or_default();
    DiskSpec {
        bus,
        index,
        storage: volume.split(':').next().unwrap_or_default().to_string(),
        size: props.get_size("size").unwrap_or(0),
        format: props.get("format").map(str::to_string),
        volume: Some(volume).filter(|v| !v.is_empty()),
        import_from: None,
        mount_path: None,
        cache: props.get("cache").map(str::to_string),
        discard: props.get_bool("discard").unwrap_or(false),
        ssd: props.get_bool("ssd").unwrap_or(false),
        iothread: props.get_bool("iothread").unwrap_or(false),
        // Proxmox includes a disk in backups unless told otherwise.
        backup: props.get_bool("backup").unwrap_or(true),
        read_only: props.get_bool("ro").unwrap_or(false),
        limits: DiskLimits {
            // The configuration speaks mebibytes per second, the model bytes.
            read_bps: props.get_u64("mbps_rd").map(|v| v * (1 << 20)),
            write_bps: props.get_u64("mbps_wr").map(|v| v * (1 << 20)),
            read_iops: props.get_u64("iops_rd"),
            write_iops: props.get_u64("iops_wr"),
        },
    }
}

/// Reads an interface, finding the device model by looking for the key whose
/// value is a hardware address.
fn nic_from(index: u8, props: &PropString) -> NicSpec {
    // `virtio=BC:24:…` is what Proxmox writes; `model=virtio,macaddr=…` is
    // what it accepts and what this driver sends, and a configuration may
    // still be in that form before Proxmox has rewritten it.
    let pair = props.keys().find_map(|k| {
        let mac: MacAddress = props.get(k)?.parse().ok()?;
        Some((k.to_string(), mac))
    });
    let (model, mac) = match (props.get("model"), pair) {
        (Some(model), pair) => {
            (model.to_string(), props.get("macaddr").and_then(|v| v.parse().ok()).or(pair.map(|(_, mac)| mac)))
        }
        (None, Some((model, mac))) => (model, Some(mac)),
        (None, None) => ("virtio".to_string(), None),
    };
    NicSpec {
        index,
        model,
        mac,
        bridge: props.get("bridge").unwrap_or_default().to_string(),
        vlan: props.get_u16("tag"),
        firewall: props.get_bool("firewall").unwrap_or(false),
        rate: props.get_f32("rate"),
        mtu: props.get_u16("mtu"),
        queues: props.get_u16("queues"),
        ip: None,
        disconnected: props.get_bool("link_down").unwrap_or(false),
    }
}

fn cloud_init_from(cfg: &RawConfig) -> Option<CloudInit> {
    let ip_configs: Vec<IpConfig> = indexed_keys(cfg, "ipconfig")
        .into_iter()
        .filter_map(|(index, key)| raw_str(cfg, &key).map(|v| ip_config_from(index, &PropString::parse(&v))))
        .collect();
    let user = raw_str(cfg, "ciuser");
    let keys = raw_str(cfg, "sshkeys")
        .map(|v| percent_decode_str(&v).decode_utf8_lossy().to_string())
        .map(|v| v.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect::<Vec<_>>())
        .unwrap_or_default();
    let nameservers = raw_str(cfg, "nameserver")
        .map(|v| v.split_whitespace().filter_map(|s| s.parse().ok()).collect::<Vec<_>>())
        .unwrap_or_default();
    let search = raw_str(cfg, "searchdomain");
    let upgrade = raw_bool(cfg, "ciupgrade").unwrap_or(false);

    // Nothing cloud-init related configured at all: say so rather than
    // returning an empty block the Panel would show as "configured".
    if ip_configs.is_empty() && user.is_none() && keys.is_empty() && nameservers.is_empty() && search.is_none() {
        return None;
    }
    Some(CloudInit {
        user,
        // Proxmox hashes the password into the drive and never gives it back.
        password: None,
        ssh_keys: keys,
        hostname: None,
        nameservers,
        search_domain: search,
        ip_configs,
        upgrade_packages: upgrade,
        user_data: None,
        vendor_data: None,
        network_data: None,
    })
}

fn ip_config_from(index: u8, props: &PropString) -> IpConfig {
    let mode = |value: Option<&str>, gw: Option<&str>| match value {
        None => AddressMode::None,
        Some("dhcp") => AddressMode::Dhcp,
        Some("auto") => AddressMode::Auto,
        Some(v) => match v.parse() {
            Ok(address) => AddressMode::Static { address, gateway: gw.and_then(|g| g.parse().ok()) },
            Err(_) => AddressMode::None,
        },
    };
    IpConfig {
        index,
        v4: mode(props.get("ip"), props.get("gw")),
        v6: mode(props.get("ip6"), props.get("gw6")),
    }
}

// --- writing ---------------------------------------------------------------

/// Parameters that describe `spec`, for creating or updating a machine.
///
/// `vmid` is needed because a new disk is asked for as `storage:SIZE`, and
/// the volume Proxmox then allocates carries the machine's number.
pub fn spec_params(spec: &MachineSpec, vmid: u32, cloudinit_storage: Option<&str>) -> Params {
    let mut out = Params::new();
    if !spec.name.is_empty() {
        out.push(p("name", &spec.name));
    }
    out.push(p("cores", spec.cpu.cores.max(1)));
    out.push(p("sockets", spec.cpu.sockets.max(1)));
    out.push(p("cpu", cpu_param(&spec.cpu)));
    if let Some(limit) = spec.cpu.limit {
        out.push(p("cpulimit", limit));
    }
    if let Some(units) = spec.cpu.units {
        out.push(p("cpuunits", units));
    }
    if let Some(affinity) = &spec.cpu.affinity {
        out.push(p("affinity", affinity));
    }
    if spec.cpu.numa {
        out.push(p("numa", 1));
    }

    out.push(p("memory", spec.memory.size));
    if let Some(min) = spec.memory.minimum {
        out.push(p("balloon", min));
    }
    if let Some(shares) = spec.memory.shares {
        out.push(p("shares", shares));
    }
    if let Some(h) = &spec.memory.hugepages {
        out.push(p("hugepages", h));
    }

    out.push(p("onboot", u8::from(spec.start_on_boot)));
    out.push(p("protection", u8::from(spec.protection)));
    out.push(p("agent", u8::from(spec.guest_agent)));
    if let Some(d) = &spec.description {
        out.push(p("description", d));
    }
    if !spec.tags.is_empty() {
        out.push(p("tags", spec.tags.join(";")));
    }
    if let Some(os) = &spec.os.os_type {
        out.push(p("ostype", os));
    }

    out.push(p("bios", match spec.boot.firmware {
        Firmware::Uefi => "ovmf",
        Firmware::Bios => "seabios",
    }));
    if let Some(m) = &spec.boot.machine {
        out.push(p("machine", m));
    }
    if !spec.boot.order.is_empty() {
        out.push(p("boot", format!("order={}", spec.boot.order.join(";"))));
    }
    if spec.boot.firmware == Firmware::Uefi
        && let Some(storage) = firmware_storage(spec)
    {
        let mut efi = PropString::new();
        efi.set_bare(format!("{storage}:1"));
        efi.set("efitype", "4m");
        efi.set_bool("pre-enrolled-keys", spec.boot.secure_boot);
        out.push(p("efidisk0", efi.to_string()));
    }
    if spec.boot.tpm
        && let Some(storage) = firmware_storage(spec)
    {
        out.push(p("tpmstate0", format!("{storage}:1,version=v2.0")));
    }

    // A SCSI controller that gives each disk its own thread only helps when
    // the disks ask for one.
    if spec.disks.iter().any(|d| d.bus == DiskBus::Scsi) {
        let single = spec.disks.iter().any(|d| d.bus == DiskBus::Scsi && d.iothread);
        out.push(p("scsihw", if single { "virtio-scsi-single" } else { "virtio-scsi-pci" }));
    }
    for disk in &spec.disks {
        out.push((disk.slot(), disk_param(disk, vmid)));
    }
    for nic in &spec.networks {
        out.push((nic.slot(), nic_param(nic)));
    }

    // The installation image steps aside when a cloud-init drive needs the
    // slot the documentation gives it.
    let seed = cloudinit_storage.filter(|_| spec.cloud_init.is_some());
    if let Some(storage) = seed {
        out.push(p(CLOUDINIT_SLOT, format!("{storage}:cloudinit")));
    }
    if let Some(iso) = &spec.os.iso {
        // Decided by the machine being cloud-init driven at all, not by this
        // call allocating the drive: one it already has holds the slot just
        // as firmly.
        let slot = if spec.cloud_init.is_some() { ISO_SLOT_WITH_CLOUDINIT } else { CLOUDINIT_SLOT };
        out.push(p(slot, format!("{iso},media=cdrom")));
    }
    if let Some(ci) = &spec.cloud_init {
        out.extend(cloud_init_params(ci));
    }
    out
}

/// Storage the UEFI variables and TPM state are placed on: the one the Panel
/// named, or failing that the storage of the first disk.
fn firmware_storage(spec: &MachineSpec) -> Option<String> {
    spec.boot
        .firmware_storage
        .clone()
        .or_else(|| spec.disks.first().map(|d| d.storage.clone()))
        .filter(|s| !s.is_empty())
}

fn cpu_param(cpu: &CpuSpec) -> String {
    let mut s = if cpu.model.is_empty() { "kvm64".to_string() } else { cpu.model.clone() };
    if !cpu.flags.is_empty() {
        let _ = write!(s, ",flags={}", cpu.flags.join(";"));
    }
    s
}

fn disk_param(disk: &DiskSpec, vmid: u32) -> String {
    let mut props = PropString::new();
    match (&disk.volume, &disk.import_from) {
        // An existing volume is attached as it is.
        (Some(volume), _) if !volume.is_empty() => {
            props.set_bare(volume);
            if disk.size > 0 {
                props.set("size", format_size(disk.size));
            }
        }
        // A disk copied from an image starts empty and is grown by the import.
        (_, Some(source)) => {
            props.set_bare(format!("{}:0", disk.storage));
            props.set("import-from", source);
        }
        // A new disk: Proxmox allocates it from a size in whole gibibytes.
        _ => {
            props.set_bare(format!("{}:{}", disk.storage, allocation_gib(disk.size)));
        }
    }
    let _ = vmid; // the volume name Proxmox allocates already carries it
    if let Some(f) = &disk.format {
        props.set("format", f);
    }
    if let Some(c) = &disk.cache {
        props.set("cache", c);
    }
    if let Some(path) = &disk.mount_path {
        props.set("mp", path);
    }
    // `discard` is not a flag but an enumeration of `ignore` and `on`, and
    // Proxmox refuses the `1` every other flag here is written as.
    if disk.discard {
        props.set("discard", "on");
    }
    props.set_bool_unless("ssd", disk.ssd, false);
    props.set_bool_unless("iothread", disk.iothread, false);
    props.set_bool_unless("ro", disk.read_only, false);
    // Proxmox backs a disk up unless told not to, so only the exclusion is
    // worth writing.
    if !disk.backup {
        props.set_bool("backup", false);
    }
    let l = &disk.limits;
    props.set_opt("mbps_rd", l.read_bps.map(|v| v / (1 << 20)));
    props.set_opt("mbps_wr", l.write_bps.map(|v| v / (1 << 20)));
    props.set_opt("iops_rd", l.read_iops);
    props.set_opt("iops_wr", l.write_iops);
    props.to_string()
}

/// Size Proxmox allocates a new disk with, in whole gibibytes, never zero.
fn allocation_gib(bytes: u64) -> u64 {
    const GIB: u64 = 1 << 30;
    bytes.div_ceil(GIB).max(1)
}

fn nic_param(nic: &NicSpec) -> String {
    let mut props = PropString::new();
    let model = if nic.model.is_empty() { "virtio" } else { &nic.model };
    // Written as a pair rather than as `virtio=<mac>`: an interface created
    // without an address needs Proxmox to generate one, and `virtio=` with
    // nothing after it is refused.
    props.set("model", model);
    if let Some(mac) = nic.mac {
        props.set("macaddr", mac);
    }
    if !nic.bridge.is_empty() {
        props.set("bridge", &nic.bridge);
    }
    props.set_opt("tag", nic.vlan);
    props.set_opt("rate", nic.rate);
    props.set_opt("mtu", nic.mtu);
    props.set_opt("queues", nic.queues);
    props.set_bool_unless("firewall", nic.firewall, false);
    props.set_bool_unless("link_down", nic.disconnected, false);
    props.to_string()
}

fn cloud_init_params(ci: &CloudInit) -> Params {
    let mut out = Params::new();
    if let Some(user) = &ci.user {
        out.push(p("ciuser", user));
    }
    if let Some(password) = &ci.password {
        out.push(p("cipassword", password));
    }
    if !ci.ssh_keys.is_empty() {
        // Proxmox stores the keys percent-encoded, one per line.
        let joined = ci.ssh_keys.join("\n");
        out.push(p("sshkeys", utf8_percent_encode(&joined, NON_ALPHANUMERIC).to_string()));
    }
    if !ci.nameservers.is_empty() {
        out.push(p("nameserver", ci.nameservers.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(" ")));
    }
    if let Some(domain) = &ci.search_domain {
        out.push(p("searchdomain", domain));
    }
    if ci.upgrade_packages {
        out.push(p("ciupgrade", 1));
    }
    for cfg in &ci.ip_configs {
        out.push((format!("ipconfig{}", cfg.index), ip_config_param(cfg)));
    }
    out
}

fn ip_config_param(cfg: &IpConfig) -> String {
    let mut props = PropString::new();
    match &cfg.v4 {
        AddressMode::None => {}
        AddressMode::Dhcp => {
            props.set("ip", "dhcp");
        }
        // There is no IPv4 autoconfiguration; treat it as DHCP rather than
        // writing something Proxmox would refuse.
        AddressMode::Auto => {
            props.set("ip", "dhcp");
        }
        AddressMode::Static { address, gateway } => {
            props.set("ip", address);
            props.set_opt("gw", gateway.as_ref());
        }
    }
    match &cfg.v6 {
        AddressMode::None => {}
        AddressMode::Dhcp => {
            props.set("ip6", "dhcp");
        }
        AddressMode::Auto => {
            props.set("ip6", "auto");
        }
        AddressMode::Static { address, gateway } => {
            props.set("ip6", address);
            props.set_opt("gw6", gateway.as_ref());
        }
    }
    props.to_string()
}

/// Keys of the current configuration that `spec` no longer mentions.
///
/// Proxmox only removes a device when it is named in `delete`; writing a
/// configuration without it leaves it in place. Without this, a machine would
/// never lose a disk or an interface.
pub fn removed_keys(current: &RawConfig, next: &Params) -> Vec<String> {
    let mut out = Vec::new();
    let has = |key: &str| next.iter().any(|(k, _)| k == key);
    for (prefix, _) in BUSES {
        for (_, key) in indexed_keys(current, prefix) {
            // Removable drives are managed through `os.iso`, which writes the
            // slot itself; leave untouched anything the spec does not own.
            let is_removable = raw_str(current, &key)
                .map(|v| {
                    let props = PropString::parse(&v);
                    props.get("media").is_some_and(|m| m == "cdrom")
                        || props.bare.as_deref().is_some_and(|b| b.ends_with("cloudinit"))
                })
                .unwrap_or(false);
            if !is_removable && !has(&key) {
                out.push(key);
            }
        }
    }
    for (_, key) in indexed_keys(current, "net") {
        if !has(&key) {
            out.push(key);
        }
    }
    for (_, key) in indexed_keys(current, "ipconfig") {
        if !has(&key) {
            out.push(key);
        }
    }
    out
}

/// Size of a disk slot as the hypervisor currently has it, in bytes.
pub fn disk_size(cfg: &RawConfig, slot: &str) -> Option<u64> {
    let value = raw_str(cfg, slot)?;
    PropString::parse(&value).get("size").and_then(parse_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(json: &str) -> RawConfig {
        serde_json::from_str(json).unwrap()
    }

    fn full() -> RawConfig {
        cfg(r#"{
            "name": "web-01",
            "cores": 4, "sockets": 2, "cpu": "host,flags=+aes;+pdpe1gb",
            "cpulimit": "2.5", "cpuunits": 2048, "numa": 1,
            "memory": 8192, "balloon": 4096,
            "onboot": 1, "protection": 0, "agent": "1,fstrim_cloned_disks=1",
            "ostype": "l26", "tags": "photon;production",
            "bios": "ovmf", "machine": "q35", "boot": "order=scsi0;net0",
            "efidisk0": "local-lvm:vm-101-disk-1,efitype=4m,pre-enrolled-keys=1,size=528K",
            "scsihw": "virtio-scsi-single",
            "scsi0": "local-lvm:vm-101-disk-0,size=32G,ssd=1,discard=on,iothread=1,mbps_rd=100",
            "scsi1": "ceph:vm-101-disk-2,size=500G,backup=0",
            "ide2": "local:iso/debian-13.iso,media=cdrom",
            "net0": "virtio=BC:24:11:3A:4F:01,bridge=vmbr0,firewall=1,tag=42,mtu=9000",
            "ipconfig0": "ip=192.0.2.10/24,gw=192.0.2.1,ip6=auto",
            "ciuser": "photon", "searchdomain": "example.com", "nameserver": "192.0.2.1 9.9.9.9"
        }"#)
    }

    #[test]
    fn reads_processor_layout_and_flags() {
        let s = to_spec(&full());
        assert_eq!(s.cpu.cores, 4);
        assert_eq!(s.cpu.sockets, 2);
        assert_eq!(s.cpu.total(), 8);
        assert_eq!(s.cpu.model, "host");
        assert_eq!(s.cpu.flags, vec!["+aes", "+pdpe1gb"]);
        assert_eq!(s.cpu.limit, Some(2.5));
        assert_eq!(s.cpu.units, Some(2048));
        assert!(s.cpu.numa);
    }

    #[test]
    fn reads_memory_and_ballooning() {
        let s = to_spec(&full());
        assert_eq!(s.memory.size, 8192);
        assert_eq!(s.memory.minimum, Some(4096));
        assert!(s.memory.ballooning());
    }

    #[test]
    fn a_disabled_balloon_is_not_a_floor_of_zero() {
        let s = to_spec(&cfg(r#"{"memory":2048,"balloon":0}"#));
        assert_eq!(s.memory.minimum, None);
        assert!(!s.memory.ballooning());
    }

    #[test]
    fn reads_disks_and_leaves_drives_alone() {
        let s = to_spec(&full());
        assert_eq!(s.disks.len(), 2, "the cdrom must not count as a disk");
        let root = &s.disks[0];
        assert_eq!(root.slot(), "scsi0");
        assert_eq!(root.storage, "local-lvm");
        assert_eq!(root.size, 32 * (1 << 30));
        assert!(root.ssd && root.discard && root.iothread && root.backup);
        assert_eq!(root.limits.read_bps, Some(100 * (1 << 20)));
        assert!(!s.disks[1].backup, "backup=0 must survive the round trip");
        assert_eq!(s.os.iso.as_deref(), Some("local:iso/debian-13.iso"));
    }

    #[test]
        fn the_cloudinit_drive_is_not_a_disk_either() {
        let s =
            to_spec(&cfg(r#"{"ide2":"local-lvm:vm-101-cloudinit,media=cdrom","scsi0":"local:vm-101-disk-0,size=8G"}"#));
        assert_eq!(s.disks.len(), 1);
        assert_eq!(s.os.iso, None);

        // The same drive on a storage that keeps images as files.
        let s = to_spec(&cfg(r#"{"ide2":"photon:101/vm-101-cloudinit.qcow2,media=cdrom"}"#));
        assert_eq!(s.os.iso, None, "a seed drive is not an installation image, whatever it is stored as");
        assert!(has_cloudinit_drive(&cfg(r#"{"ide2":"photon:101/vm-101-cloudinit.qcow2,media=cdrom"}"#)));
        assert!(!has_cloudinit_drive(&cfg(r#"{"ide2":"local:iso/debian-13.iso,media=cdrom"}"#)));
    }

    #[test]
    fn an_image_keeps_out_of_the_seed_drives_slot_even_when_it_is_already_there() {
        let spec = MachineSpec {
            os: OsSpec { iso: Some("local:iso/debian-13.iso".into()), ..Default::default() },
            cloud_init: Some(CloudInit::default()),
            ..Default::default()
        };
        // No storage to allocate on: the machine already carries the drive.
        let params = spec_params(&spec, 101, None);
        assert_eq!(param(&params, "ide0"), Some("local:iso/debian-13.iso,media=cdrom"));
        assert_eq!(param(&params, "ide2"), None, "the drive it has must not be written over");
    }

    #[test]
    fn reads_an_interface_and_finds_its_model() {
        let s = to_spec(&full());
        let nic = &s.networks[0];
        assert_eq!(nic.model, "virtio");
        assert_eq!(nic.mac.unwrap().to_string(), "BC:24:11:3A:4F:01");
        assert_eq!(nic.bridge, "vmbr0");
        assert_eq!(nic.vlan, Some(42));
        assert_eq!(nic.mtu, Some(9000));
        assert!(nic.firewall);
    }

    #[test]
    fn addressing_is_attached_to_the_interface_it_configures() {
        let s = to_spec(&full());
        let ip = s.networks[0].ip.as_ref().expect("ipconfig0 belongs to net0");
        assert_eq!(ip.static_v4(), Some("192.0.2.10".parse().unwrap()));
        assert_eq!(ip.v6, AddressMode::Auto);
    }

    #[test]
    fn reads_firmware_and_boot_order() {
        let s = to_spec(&full());
        assert_eq!(s.boot.firmware, Firmware::Uefi);
        assert_eq!(s.boot.machine.as_deref(), Some("q35"));
        assert_eq!(s.boot.order, vec!["scsi0", "net0"]);
        assert!(s.boot.secure_boot);
        assert_eq!(s.boot.firmware_storage.as_deref(), Some("local-lvm"));
    }

    #[test]
    fn a_machine_with_nothing_cloudinit_related_reports_none() {
        let s = to_spec(&cfg(r#"{"name":"bare","memory":1024}"#));
        assert!(s.cloud_init.is_none());
    }

    #[test]
    fn ssh_keys_survive_percent_encoding() {
        let raw = "ssh-ed25519 AAAAC3Nz user@host";
        let encoded = utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string();
        let s = to_spec(&cfg(&format!(r#"{{"sshkeys":"{encoded}"}}"#)));
        assert_eq!(s.cloud_init.unwrap().ssh_keys, vec![raw]);
    }

    fn param<'a>(params: &'a Params, key: &str) -> Option<&'a str> {
        params.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    #[test]
    fn writes_a_new_disk_as_a_size_in_gibibytes() {
        let spec = MachineSpec {
            disks: vec![DiskSpec {
                bus: DiskBus::Scsi,
                index: 0,
                storage: "local-lvm".into(),
                size: 32 * (1 << 30),
                ssd: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let params = spec_params(&spec, 101, None);
        assert_eq!(param(&params, "scsi0"), Some("local-lvm:32,discard=1,ssd=1,iothread=1"));
        assert_eq!(param(&params, "scsihw"), Some("virtio-scsi-single"));
    }

    #[test]
    fn a_disk_smaller_than_a_gibibyte_is_still_allocated() {
        assert_eq!(allocation_gib(0), 1);
        assert_eq!(allocation_gib(1), 1);
        assert_eq!(allocation_gib(1 << 30), 1);
        assert_eq!(allocation_gib((1 << 30) + 1), 2);
    }

    #[test]
    fn writes_an_interface_asking_proxmox_for_an_address() {
        let spec = MachineSpec {
            networks: vec![NicSpec { index: 0, bridge: "vmbr0".into(), vlan: Some(10), ..Default::default() }],
            ..Default::default()
        };
        let params = spec_params(&spec, 101, None);
        // Not `virtio=`: Proxmox refuses a model key with no address after it.
        assert_eq!(param(&params, "net0"), Some("model=virtio,bridge=vmbr0,tag=10"));

        let spec = MachineSpec {
            networks: vec![NicSpec {
                index: 0,
                bridge: "vmbr0".into(),
                mac: Some("BC:24:11:3A:4F:01".parse().unwrap()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let params = spec_params(&spec, 101, None);
        assert_eq!(param(&params, "net0"), Some("model=virtio,macaddr=BC:24:11:3A:4F:01,bridge=vmbr0"));
    }

    #[test]
    fn an_interface_reads_back_whichever_way_it_was_written() {
        // What Proxmox writes.
        let short = nic_from(0, &PropString::parse("virtio=BC:24:11:3A:4F:01,bridge=vmbr0"));
        // What this driver sends, before Proxmox has rewritten it.
        let long = nic_from(0, &PropString::parse("model=virtio,macaddr=BC:24:11:3A:4F:01,bridge=vmbr0"));
        assert_eq!(short.model, "virtio");
        assert_eq!(long.model, "virtio");
        assert_eq!(short.mac, long.mac);
        assert_eq!(short.mac.unwrap().to_string(), "BC:24:11:3A:4F:01");

        // An interface Proxmox has not given an address yet.
        let fresh = nic_from(0, &PropString::parse("model=e1000,bridge=vmbr1"));
        assert_eq!(fresh.model, "e1000");
        assert!(fresh.mac.is_none());
    }

    #[test]
    fn writes_cloud_init_addressing() {
        let ci = CloudInit {
            user: Some("photon".into()),
            ip_configs: vec![IpConfig {
                index: 0,
                v4: AddressMode::Static {
                    address: "192.0.2.10/24".parse().unwrap(),
                    gateway: Some("192.0.2.1".parse().unwrap()),
                },
                v6: AddressMode::Dhcp,
            }],
            ..Default::default()
        };
        let spec = MachineSpec { cloud_init: Some(ci), ..Default::default() };
        let params = spec_params(&spec, 101, Some("local-lvm"));
        assert_eq!(param(&params, "ipconfig0"), Some("ip=192.0.2.10/24,gw=192.0.2.1,ip6=dhcp"));
        assert_eq!(param(&params, "ide2"), Some("local-lvm:cloudinit"));
        assert_eq!(param(&params, "ciuser"), Some("photon"));
    }

    #[test]
    fn an_image_steps_aside_for_the_cloudinit_drive() {
        let spec = MachineSpec {
            os: OsSpec { iso: Some("local:iso/debian-13.iso".into()), ..Default::default() },
            cloud_init: Some(CloudInit::default()),
            ..Default::default()
        };
        let params = spec_params(&spec, 101, Some("local"));
        assert_eq!(param(&params, "ide2"), Some("local:cloudinit"));
        assert_eq!(param(&params, "ide0"), Some("local:iso/debian-13.iso,media=cdrom"));
    }

    #[test]
    fn an_image_takes_the_usual_slot_when_there_is_no_seed_drive() {
        let spec = MachineSpec {
            os: OsSpec { iso: Some("local:iso/debian-13.iso".into()), ..Default::default() },
            ..Default::default()
        };
        let params = spec_params(&spec, 101, None);
        assert_eq!(param(&params, "ide2"), Some("local:iso/debian-13.iso,media=cdrom"));
    }

    #[test]
    fn uefi_brings_its_own_variable_store() {
        let spec = MachineSpec {
            boot: BootSpec { firmware: Firmware::Uefi, secure_boot: true, ..Default::default() },
            disks: vec![DiskSpec { storage: "local-lvm".into(), size: 1 << 30, ..Default::default() }],
            ..Default::default()
        };
        let params = spec_params(&spec, 101, None);
        assert_eq!(param(&params, "bios"), Some("ovmf"));
        assert_eq!(param(&params, "efidisk0"), Some("local-lvm:1,efitype=4m,pre-enrolled-keys=1"));
    }

    #[test]
    fn removing_a_device_is_explicit_because_proxmox_never_infers_it() {
        let current = full();
        let mut spec = to_spec(&current);
        spec.disks.retain(|d| d.slot() != "scsi1");
        spec.networks.clear();
        let params = spec_params(&spec, 101, None);
        let removed = removed_keys(&current, &params);
        assert!(removed.contains(&"scsi1".to_string()));
        assert!(removed.contains(&"net0".to_string()));
        // The image and the seed drive are not the spec's to delete.
        assert!(!removed.contains(&"ide2".to_string()));
        assert!(!removed.contains(&"scsi0".to_string()));
    }

    #[test]
    fn reading_then_writing_keeps_the_machine_as_it_was() {
        let current = full();
        let spec = to_spec(&current);
        let params = spec_params(&spec, 101, None);
        assert_eq!(param(&params, "cpu"), Some("host,flags=+aes;+pdpe1gb"));
        assert_eq!(param(&params, "memory"), Some("8192"));
        assert_eq!(param(&params, "balloon"), Some("4096"));
        assert_eq!(param(&params, "boot"), Some("order=scsi0;net0"));
        assert_eq!(param(&params, "tags"), Some("photon;production"));
        assert_eq!(param(&params, "agent"), Some("1"));
        // The existing volumes are attached again rather than reallocated.
        assert_eq!(
            param(&params, "scsi0"),
            Some("local-lvm:vm-101-disk-0,size=32G,discard=1,ssd=1,iothread=1,mbps_rd=100")
        );
        assert!(removed_keys(&current, &params).is_empty(), "an unchanged machine must lose nothing");
    }

    #[test]
    fn disk_sizes_are_read_from_a_slot() {
        assert_eq!(disk_size(&full(), "scsi0"), Some(32 * (1 << 30)));
        assert_eq!(disk_size(&full(), "scsi9"), None);
    }
}
