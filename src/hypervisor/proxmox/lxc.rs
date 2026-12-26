//! Translation between a container's Proxmox configuration and
//! [`MachineSpec`].
//!
//! Containers look close enough to virtual machines from the Panel's side,
//! but their configuration differs in ways that matter:
//!
//! - the name is `hostname`, not `name`;
//! - the root filesystem is `rootfs`, with no index, and extra volumes are
//!   `mp0`, `mp1`, each carrying the path it is mounted at;
//! - there is no cloud-init. Addressing is written straight on the interface
//!   (`net0: name=eth0,bridge=vmbr0,ip=192.0.2.10/24,gw=192.0.2.1`), and the
//!   root password and SSH keys are only accepted while the container is
//!   being created;
//! - the hardware address is a plain `hwaddr=` key, since every interface is
//!   a veth pair and there is no device model to choose.

use super::client::{Params, p};
use super::model::{RawConfig, indexed_keys, raw_bool, raw_str, raw_u32, raw_u64};
use super::propstring::{PropString, format_size};
use crate::hypervisor::types::*;

/// Reads a container's configuration into the agent's model.
pub fn to_spec(cfg: &RawConfig) -> MachineSpec {
    let mut spec = MachineSpec {
        name: raw_str(cfg, "hostname").unwrap_or_default(),
        cpu: CpuSpec {
            cores: raw_u32(cfg, "cores").unwrap_or(1),
            sockets: 1,
            // A container runs on the host's own processor; there is no model
            // to choose and nothing to hide from it.
            model: "host".into(),
            flags: Vec::new(),
            limit: raw_str(cfg, "cpulimit").and_then(|v| v.parse().ok()).filter(|v| *v > 0.0),
            units: raw_u32(cfg, "cpuunits"),
            affinity: raw_str(cfg, "affinity").filter(|v| !v.is_empty()),
            numa: false,
        },
        memory: MemorySpec {
            size: raw_u64(cfg, "memory").unwrap_or(512),
            minimum: None,
            shares: None,
            hugepages: None,
            swap: raw_u64(cfg, "swap"),
        },
        start_on_boot: raw_bool(cfg, "onboot").unwrap_or(false),
        protection: raw_bool(cfg, "protection").unwrap_or(false),
        description: raw_str(cfg, "description").filter(|d| !d.is_empty()),
        tags: raw_str(cfg, "tags")
            .map(|t| t.split([';', ',']).filter(|s| !s.is_empty()).map(str::to_string).collect())
            .unwrap_or_default(),
        os: OsSpec {
            os_type: raw_str(cfg, "ostype"),
            iso: None,
            template: raw_str(cfg, "ostemplate"),
        },
        // Containers share the host kernel, so there is nothing for a guest
        // agent to do.
        guest_agent: false,
        ..Default::default()
    };

    if let Some(value) = raw_str(cfg, "rootfs") {
        spec.disks.push(volume_from(DiskBus::RootFs, 0, &PropString::parse(&value)));
    }
    for (index, key) in indexed_keys(cfg, "mp") {
        if let Some(value) = raw_str(cfg, &key) {
            spec.disks.push(volume_from(DiskBus::Mount, index, &PropString::parse(&value)));
        }
    }
    for (index, key) in indexed_keys(cfg, "net") {
        if let Some(value) = raw_str(cfg, &key) {
            spec.networks.push(nic_from(index, &PropString::parse(&value)));
        }
    }
    spec
}

fn volume_from(bus: DiskBus, index: u8, props: &PropString) -> DiskSpec {
    let volume = props.bare.clone().unwrap_or_default();
    DiskSpec {
        bus,
        index,
        storage: volume.split(':').next().unwrap_or_default().to_string(),
        size: props.get_size("size").unwrap_or(0),
        format: None,
        volume: Some(volume).filter(|v| !v.is_empty()),
        import_from: None,
        mount_path: props.get("mp").map(str::to_string),
        cache: None,
        // Containers do not advertise rotational media or I/O threads, and
        // discard is a property of the underlying storage.
        discard: false,
        ssd: false,
        iothread: false,
        backup: props.get_bool("backup").unwrap_or(true),
        read_only: props.get_bool("ro").unwrap_or(false),
        limits: DiskLimits::default(),
    }
}

/// Reads an interface, including the addressing that a virtual machine would
/// keep in a separate `ipconfig` entry.
fn nic_from(index: u8, props: &PropString) -> NicSpec {
    let mode = |value: Option<&str>, gw: Option<&str>| match value {
        None => AddressMode::None,
        Some("dhcp") => AddressMode::Dhcp,
        Some("auto") => AddressMode::Auto,
        Some("manual") => AddressMode::None,
        Some(v) => match v.parse() {
            Ok(address) => AddressMode::Static { address, gateway: gw.and_then(|g| g.parse().ok()) },
            Err(_) => AddressMode::None,
        },
    };
    let ip = IpConfig {
        index,
        v4: mode(props.get("ip"), props.get("gw")),
        v6: mode(props.get("ip6"), props.get("gw6")),
    };
    NicSpec {
        index,
        model: "veth".into(),
        mac: props.get("hwaddr").and_then(|v| v.parse().ok()),
        bridge: props.get("bridge").unwrap_or_default().to_string(),
        vlan: props.get_u16("tag"),
        firewall: props.get_bool("firewall").unwrap_or(false),
        rate: props.get_f32("rate"),
        mtu: props.get_u16("mtu"),
        queues: None,
        ip: Some(ip).filter(|c| c.v4 != AddressMode::None || c.v6 != AddressMode::None),
        disconnected: props.get_bool("link_down").unwrap_or(false),
    }
}

// --- writing ---------------------------------------------------------------

/// Parameters that describe `spec` for a container.
///
/// `creating` unlocks the options Proxmox only accepts while the container is
/// being made: the template it is unpacked from, the root password and the
/// SSH keys. Passing them to an update is refused by the hypervisor, so they
/// are left out rather than sent and rejected.
pub fn spec_params(spec: &MachineSpec, creating: bool) -> Params {
    let mut out = Params::new();
    if !spec.name.is_empty() {
        out.push(p("hostname", &spec.name));
    }
    out.push(p("cores", spec.cpu.cores.max(1)));
    if let Some(limit) = spec.cpu.limit {
        out.push(p("cpulimit", limit));
    }
    if let Some(units) = spec.cpu.units {
        out.push(p("cpuunits", units));
    }
    out.push(p("memory", spec.memory.size));
    // A container with no swap at all is a common and deliberate choice, so
    // zero is written rather than left out.
    out.push(p("swap", spec.memory.swap.unwrap_or(0)));
    out.push(p("onboot", u8::from(spec.start_on_boot)));
    out.push(p("protection", u8::from(spec.protection)));
    if let Some(d) = &spec.description {
        out.push(p("description", d));
    }
    if !spec.tags.is_empty() {
        out.push(p("tags", spec.tags.join(";")));
    }

    for disk in &spec.disks {
        match disk.bus {
            DiskBus::RootFs => out.push(p("rootfs", volume_param(disk))),
            DiskBus::Mount => out.push((disk.slot(), volume_param(disk))),
            // A container has no bus to put a virtual machine's disk on.
            _ => {}
        }
    }
    for nic in &spec.networks {
        out.push((nic.slot(), nic_param(nic)));
    }

    if creating {
        if let Some(template) = &spec.os.template {
            out.push(p("ostemplate", template));
        }
        if let Some(ci) = &spec.cloud_init {
            if let Some(password) = &ci.password {
                out.push(p("password", password));
            }
            if !ci.ssh_keys.is_empty() {
                // Unlike a virtual machine's `sshkeys`, this one is sent as
                // it is, newlines and all.
                out.push(p("ssh-public-keys", ci.ssh_keys.join("\n")));
            }
        }
    }
    if let Some(ci) = &spec.cloud_init {
        if !ci.nameservers.is_empty() {
            out.push(p("nameserver", ci.nameservers.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(" ")));
        }
        if let Some(domain) = &ci.search_domain {
            out.push(p("searchdomain", domain));
        }
    }
    out
}

fn volume_param(disk: &DiskSpec) -> String {
    let mut props = PropString::new();
    match &disk.volume {
        Some(volume) if !volume.is_empty() => {
            props.set_bare(volume);
            if disk.size > 0 {
                props.set("size", format_size(disk.size));
            }
        }
        // Proxmox allocates a container volume from a size in gibibytes, the
        // same way it does for a virtual machine's disk.
        _ => {
            props.set_bare(format!("{}:{}", disk.storage, (disk.size as f64 / (1u64 << 30) as f64).ceil().max(1.0)));
        }
    }
    if disk.bus == DiskBus::Mount
        && let Some(path) = &disk.mount_path
    {
        props.set("mp", path);
    }
    if !disk.backup {
        props.set_bool("backup", false);
    }
    props.set_bool_unless("ro", disk.read_only, false);
    props.to_string()
}

fn nic_param(nic: &NicSpec) -> String {
    let mut props = PropString::new();
    // The guest sees `eth0`, `eth1`, matching the slot it was given.
    props.set("name", format!("eth{}", nic.index));
    if !nic.bridge.is_empty() {
        props.set("bridge", &nic.bridge);
    }
    if let Some(mac) = nic.mac {
        props.set("hwaddr", mac);
    }
    props.set_opt("tag", nic.vlan);
    props.set_opt("rate", nic.rate);
    props.set_opt("mtu", nic.mtu);
    props.set_bool_unless("firewall", nic.firewall, false);
    props.set_bool_unless("link_down", nic.disconnected, false);

    if let Some(ip) = &nic.ip {
        match &ip.v4 {
            AddressMode::None => {}
            AddressMode::Dhcp | AddressMode::Auto => {
                props.set("ip", "dhcp");
            }
            AddressMode::Static { address, gateway } => {
                props.set("ip", address);
                props.set_opt("gw", gateway.as_ref());
            }
        }
        match &ip.v6 {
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
    }
    props.to_string()
}

/// Keys of the current configuration that `spec` no longer mentions.
pub fn removed_keys(current: &RawConfig, next: &Params) -> Vec<String> {
    let has = |key: &str| next.iter().any(|(k, _)| k == key);
    let mut out = Vec::new();
    for (_, key) in indexed_keys(current, "mp") {
        if !has(&key) {
            out.push(key);
        }
    }
    for (_, key) in indexed_keys(current, "net") {
        if !has(&key) {
            out.push(key);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(json: &str) -> RawConfig {
        serde_json::from_str(json).unwrap()
    }

    fn full() -> RawConfig {
        cfg(r#"{
            "hostname": "db-01",
            "cores": 2, "cpulimit": "1.5", "cpuunits": 1024,
            "memory": 2048, "swap": 512,
            "onboot": 1, "protection": 1, "tags": "photon;db",
            "ostype": "debian", "unprivileged": 1,
            "rootfs": "local-lvm:vm-200-disk-0,size=8G",
            "mp0": "ceph:vm-200-disk-1,mp=/var/lib/postgresql,size=100G,backup=0",
            "net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:AA:BB:CC,ip=192.0.2.20/24,gw=192.0.2.1,ip6=auto,tag=5",
            "nameserver": "192.0.2.1", "searchdomain": "example.com"
        }"#)
    }

    #[test]
    fn reads_the_container_name_from_hostname() {
        assert_eq!(to_spec(&full()).name, "db-01");
    }

    #[test]
    fn reads_processors_memory_and_swap() {
        let s = to_spec(&full());
        assert_eq!(s.cpu.cores, 2);
        assert_eq!(s.cpu.sockets, 1, "a container has no socket layout");
        assert_eq!(s.cpu.limit, Some(1.5));
        assert_eq!(s.memory.size, 2048);
        assert_eq!(s.memory.swap, Some(512));
        assert!(!s.guest_agent, "a container shares the host kernel");
    }

    #[test]
    fn reads_the_root_filesystem_and_its_mount_points() {
        let s = to_spec(&full());
        assert_eq!(s.disks.len(), 2);
        assert_eq!(s.disks[0].slot(), "rootfs");
        assert_eq!(s.disks[0].size, 8 * (1 << 30));
        assert_eq!(s.disks[1].slot(), "mp0");
        assert_eq!(s.disks[1].mount_path.as_deref(), Some("/var/lib/postgresql"));
        assert!(!s.disks[1].backup);
    }

    #[test]
    fn reads_addressing_from_the_interface_itself() {
        let s = to_spec(&full());
        let nic = &s.networks[0];
        assert_eq!(nic.model, "veth");
        assert_eq!(nic.mac.unwrap().to_string(), "BC:24:11:AA:BB:CC");
        assert_eq!(nic.bridge, "vmbr0");
        assert_eq!(nic.vlan, Some(5));
        let ip = nic.ip.as_ref().unwrap();
        assert_eq!(ip.static_v4(), Some("192.0.2.20".parse().unwrap()));
        assert_eq!(ip.v6, AddressMode::Auto);
    }

    #[test]
    fn an_interface_with_no_addressing_reports_none() {
        let s = to_spec(&cfg(r#"{"net0":"name=eth0,bridge=vmbr0"}"#));
        assert!(s.networks[0].ip.is_none());
    }

    fn param<'a>(params: &'a Params, key: &str) -> Option<&'a str> {
        params.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    #[test]
    fn writes_the_interface_with_its_addressing_inline() {
        let spec = to_spec(&full());
        let params = spec_params(&spec, false);
        assert_eq!(
            param(&params, "net0"),
            Some("name=eth0,bridge=vmbr0,hwaddr=BC:24:11:AA:BB:CC,tag=5,ip=192.0.2.20/24,gw=192.0.2.1,ip6=auto")
        );
    }

    #[test]
    fn writes_volumes_back_without_reallocating_them() {
        let spec = to_spec(&full());
        let params = spec_params(&spec, false);
        assert_eq!(param(&params, "rootfs"), Some("local-lvm:vm-200-disk-0,size=8G"));
        assert_eq!(param(&params, "mp0"), Some("ceph:vm-200-disk-1,size=100G,mp=/var/lib/postgresql,backup=0"));
    }

    #[test]
    fn no_swap_is_written_rather_than_left_to_a_default() {
        let spec = MachineSpec { memory: MemorySpec { size: 1024, swap: None, ..Default::default() }, ..Default::default() };
        assert_eq!(param(&spec_params(&spec, false), "swap"), Some("0"));
    }

    #[test]
    fn creation_only_options_are_left_out_of_an_update() {
        let spec = MachineSpec {
            os: OsSpec { template: Some("local:vztmpl/debian-13.tar.zst".into()), ..Default::default() },
            cloud_init: Some(CloudInit {
                password: Some("secret".into()),
                ssh_keys: vec!["ssh-ed25519 AAAA user@host".into()],
                ..Default::default()
            }),
            ..Default::default()
        };

        let creating = spec_params(&spec, true);
        assert_eq!(param(&creating, "ostemplate"), Some("local:vztmpl/debian-13.tar.zst"));
        assert_eq!(param(&creating, "password"), Some("secret"));
        assert_eq!(param(&creating, "ssh-public-keys"), Some("ssh-ed25519 AAAA user@host"));

        let updating = spec_params(&spec, false);
        assert_eq!(param(&updating, "ostemplate"), None);
        assert_eq!(param(&updating, "password"), None);
        assert_eq!(param(&updating, "ssh-public-keys"), None);
    }

    #[test]
    fn a_virtual_machines_disk_bus_is_ignored_on_a_container() {
        let spec = MachineSpec {
            disks: vec![DiskSpec { bus: DiskBus::Scsi, index: 0, storage: "local".into(), ..Default::default() }],
            ..Default::default()
        };
        let params = spec_params(&spec, false);
        assert_eq!(param(&params, "scsi0"), None);
        assert_eq!(param(&params, "rootfs"), None);
    }

    #[test]
    fn removing_a_mount_point_is_explicit() {
        let current = full();
        let mut spec = to_spec(&current);
        spec.disks.retain(|d| d.bus != DiskBus::Mount);
        let removed = removed_keys(&current, &spec_params(&spec, false));
        assert_eq!(removed, vec!["mp0".to_string()]);
    }
}
