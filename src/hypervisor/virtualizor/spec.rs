//! Translating between a [`MachineSpec`] and a Virtualizor virtual server.
//!
//! # Where the Panel's identifier lives
//!
//! Virtualizor has no tags, no labels and no free-form key/value store on a
//! virtual server. What it has is **notes**: a text field on the Manage VPS
//! page, visible to administrators and never to the end user, which the panel
//! itself only ever stores and shows. That is where the Panel's identity goes,
//! on one line the agent owns:
//!
//! ```text
//! [photon] uuid=7f1d2e1e-0000-4000-8000-000000000001 tags=web,prod protected
//! ```
//!
//! Everything else in the field is left exactly as it was found, and is read
//! back as the machine's description — so an administrator who had written a
//! note about a server still has it, with one more line above it.
//!
//! A virtual server carrying no such line belongs to whoever built it. It is
//! never listed as the Panel's, never counted in its metrics, and nothing the
//! Panel asks for can reach it, until it is adopted — which writes that one
//! line and changes nothing else.
//!
//! # Units
//!
//! Virtualizor counts memory in mebibytes, disks and bandwidth in gibibytes,
//! network speed in kibibytes per second and processor share as a percentage.
//! The model above counts bytes. Every conversion is in [`super::model`], in
//! one place, so there is nowhere for a stray factor of 1024 to hide.

use crate::hypervisor::types::*;

use super::model::{self, Record};

/// What marks the line of a note that belongs to this agent.
pub const MARKER: &str = "[photon]";

/// What the Panel knows about a machine that Virtualizor has nowhere to put.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    /// The Panel's identifier. Empty on a server the Panel does not own.
    pub uuid: String,
    pub tags: Vec<String>,
    /// Refuses destructive operations until it is cleared. Virtualizor has no
    /// protection of its own, so this is the only thing standing between a
    /// `DELETE` and a machine the Panel was told to keep.
    pub protected: bool,
}

impl Identity {
    /// Whether there is anything worth writing a line for.
    pub fn is_empty(&self) -> bool {
        self.uuid.is_empty() && self.tags.is_empty() && !self.protected
    }
}

/// A notes field, split into the line this agent owns and the rest of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Notes {
    pub identity: Identity,
    /// Everything that was not the agent's line, which is the machine's
    /// description as far as the Panel is concerned.
    pub description: Option<String>,
}

/// Reads a notes field.
///
/// Anything that is not the agent's line survives unchanged, including a line
/// that merely mentions the marker in passing: only a line that *starts* with
/// it is read as the agent's own.
pub fn read_notes(text: &str) -> Notes {
    let mut identity = Identity::default();
    let mut rest: Vec<&str> = Vec::new();
    for line in text.lines() {
        let Some(fields) = line.trim_start().strip_prefix(MARKER) else {
            rest.push(line);
            continue;
        };
        for token in fields.split_whitespace() {
            match token.split_once('=') {
                Some(("uuid", value)) => identity.uuid = value.to_string(),
                Some(("tags", value)) => {
                    identity.tags = value.split(',').map(sanitise_tag).filter(|t| !t.is_empty()).collect();
                }
                // A key this version does not know is left alone rather than
                // guessed at; it belongs to a newer agent, not to this one.
                Some(_) => {}
                None if token == "protected" => identity.protected = true,
                None => {}
            }
        }
    }
    let description = rest.join("\n").trim().to_string();
    Notes { identity, description: Some(description).filter(|d| !d.is_empty()) }
}

/// Writes a notes field back.
///
/// The agent's line comes first and the description follows, so that an
/// administrator reading the Manage VPS page sees who owns the server before
/// they see what it is for.
pub fn render_notes(notes: &Notes) -> String {
    let mut out = String::new();
    if !notes.identity.is_empty() {
        out.push_str(MARKER);
        if !notes.identity.uuid.is_empty() {
            out.push_str(" uuid=");
            out.push_str(&notes.identity.uuid);
        }
        // Sanitised here and not only when a tag arrives, because this is the
        // line that has to be readable again: a tag with a space in it would
        // silently take the rest of the line with it.
        let tags: Vec<String> = notes.identity.tags.iter().map(|t| sanitise_tag(t)).filter(|t| !t.is_empty()).collect();
        if !tags.is_empty() {
            out.push_str(" tags=");
            out.push_str(&tags.join(","));
        }
        if notes.identity.protected {
            out.push_str(" protected");
        }
    }
    if let Some(description) = notes.description.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(description);
    }
    out
}

/// Strips what would break the line a tag is written on.
///
/// Tags are stored space and comma separated, so a tag may contain neither.
pub fn sanitise_tag(tag: &str) -> String {
    tag.trim().chars().filter(|c| !c.is_whitespace() && *c != ',' && *c != '=').collect()
}

/// What kind of guest a virtualisation technology produces.
///
/// Virtualizor drives several at once — one per server — and names the one a
/// virtual server uses in its `virt` field.
pub fn kind_of(virt: &str) -> MachineKind {
    match virt.trim().to_ascii_lowercase().as_str() {
        "openvz" | "lxc" | "proxl" | "vzo" | "vzl" => MachineKind::Container,
        // Everything else Virtualizor supports is a full machine: kvm, xen,
        // xenhvm, xcp, xcphvm, proxk, vzk. An unknown one is far more likely
        // to be a new flavour of those than a new kind of container.
        _ => MachineKind::Qemu,
    }
}

/// The technology to ask a server for, when the server has not said which it
/// runs.
pub fn virt_for(kind: MachineKind) -> &'static str {
    match kind {
        MachineKind::Qemu => "kvm",
        MachineKind::Container => "lxc",
    }
}

/// The state a virtual server is in, as `act=vs&vs_status=…` reports it.
pub fn state_of(status: &Record) -> MachineState {
    match status.signed("status") {
        1 => MachineState::Running,
        0 => MachineState::Stopped,
        // Virtualizor adds states as it gains hypervisors; claiming a machine
        // is stopped because this agent does not recognise a number would be
        // worse than saying so.
        _ => MachineState::Unknown,
    }
}

/// Reads a virtual server as the model above describes one.
pub fn read(vps: &Record, notes: &Notes) -> MachineSpec {
    let kind = kind_of(&vps.text("virt"));
    MachineSpec {
        name: vps.text("hostname"),
        cpu: read_cpu(vps),
        memory: read_memory(vps),
        disks: read_disks(vps, kind),
        networks: read_networks(vps),
        boot: read_boot(vps),
        os: OsSpec {
            os_type: vps.named("distro").or_else(|| vps.named("os_distro")),
            iso: vps.named("iso"),
            template: vps.named("osid"),
        },
        // A root password is the only part of a cloud-init document
        // Virtualizor honours, and it is never read back.
        cloud_init: None,
        guest_agent: false,
        start_on_boot: true,
        protection: notes.identity.protected,
        description: notes.description.clone(),
        tags: notes.identity.tags.clone(),
    }
}

fn read_cpu(vps: &Record) -> CpuSpec {
    let cores = vps.number("cores").max(1) as u32;
    let percent = vps.decimal("cpu_percent");
    CpuSpec {
        cores,
        sockets: 1,
        model: vps.named("cpu_mode").unwrap_or_else(|| "host".into()),
        flags: Vec::new(),
        // Virtualizor caps a guest as a percentage of everything it was given;
        // the model counts the same ceiling in whole cores.
        limit: (percent > 0.0 && percent < 100.0).then_some((cores as f32) * (percent as f32) / 100.0),
        units: Some(vps.number("cpu") as u32).filter(|u| *u > 0),
        affinity: vps.named("cpupin"),
        numa: false,
    }
}

fn read_memory(vps: &Record) -> MemorySpec {
    MemorySpec {
        size: vps.number("ram").max(1),
        // Virtualizor's `burst` is how far above its allocation a container
        // may climb, not how far below it may be squeezed, so there is no
        // balloon floor to report.
        minimum: None,
        shares: None,
        hugepages: None,
        swap: Some(vps.number("swap")).filter(|s| *s > 0),
    }
}

/// The disks of a virtual server.
///
/// `act=managevps` answers with every disk and which storage it is on;
/// `act=vs` only carries the total, which is all a single-disk server has
/// anyway. Both are read, so a listing is still useful on its own.
fn read_disks(vps: &Record, kind: MachineKind) -> Vec<DiskSpec> {
    let root = if kind == MachineKind::Container { DiskBus::RootFs } else { DiskBus::VirtIo };
    let extra = if kind == MachineKind::Container { DiskBus::Mount } else { DiskBus::VirtIo };

    let disks = vps.list("disks");
    if disks.is_empty() {
        let space = vps.decimal("space");
        if space <= 0.0 {
            return Vec::new();
        }
        return vec![DiskSpec { bus: root, index: 0, size: model::from_gib(space), ..DiskSpec::default() }];
    }

    disks
        .iter()
        .enumerate()
        .map(|(position, disk)| DiskSpec {
            bus: if position == 0 { root } else { extra },
            index: position as u8,
            storage: disk.text("st_uuid"),
            size: model::from_gib(disk.decimal("size")),
            format: disk.named("format").or_else(|| disk.named("type")),
            volume: disk.named("path").or_else(|| disk.named("disk_uuid")),
            mount_path: (kind == MachineKind::Container && position > 0).then(|| disk.text("mnt_point")),
            ..DiskSpec::default()
        })
        .collect()
}

/// The interface of a virtual server.
///
/// Virtualizor gives a guest one interface and a set of addresses from its IP
/// pools, rather than a list of interfaces to configure one by one. The model
/// above describes the same thing with a single [`NicSpec`].
fn read_networks(vps: &Record) -> Vec<NicSpec> {
    let addresses = vps.strings("ips");
    let speed = vps.decimal("network_speed");
    vec![NicSpec {
        index: 0,
        model: vps.named("nic_type").unwrap_or_else(|| "virtio".into()),
        bridge: vps.named("bridge").or_else(|| vps.named("network")).unwrap_or_default(),
        mac: vps.named("mac").and_then(|m| m.parse().ok()),
        vlan: Some(vps.number("vlan") as u16).filter(|v| *v > 0),
        firewall: false,
        // Virtualizor limits an interface in kibibytes per second, and `-1`
        // is how it writes "as fast as it can go".
        rate: (speed > 0.0).then_some((speed as f32) / 1024.0),
        mtu: Some(vps.number("mtu") as u16).filter(|m| *m > 0),
        queues: None,
        ip: read_addressing(vps, &addresses),
        disconnected: false,
    }]
}

/// How the guest's addresses are configured, when Virtualizor says enough to
/// tell.
///
/// An address with no prefix beside it is reported as an address and nothing
/// more: inventing a `/24` because most networks are one would put a wrong
/// route in front of an administrator reading the Panel.
fn read_addressing(vps: &Record, addresses: &[String]) -> Option<IpConfig> {
    let gateway = vps.named("gateway").and_then(|g| g.parse().ok());
    let prefix = vps.named("netmask").and_then(|mask| mask_to_prefix(&mask));
    let v4 = addresses.iter().find_map(|a| a.parse::<std::net::Ipv4Addr>().ok())?;
    let address = ipnet::Ipv4Net::new(v4, prefix?).ok()?;
    Some(IpConfig { index: 0, v4: AddressMode::Static { address: address.into(), gateway }, v6: AddressMode::None })
}

/// A dotted netmask as the number of bits in it.
fn mask_to_prefix(mask: &str) -> Option<u8> {
    if let Ok(bits) = mask.parse::<u8>()
        && bits <= 32
        && !mask.contains('.')
    {
        return Some(bits);
    }
    let address: std::net::Ipv4Addr = mask.parse().ok()?;
    let bits = u32::from(address);
    // A netmask is a run of ones followed by a run of zeroes, and nothing
    // else; anything else is not one, whatever it was meant to be.
    (bits.leading_ones() + bits.trailing_zeros() == 32).then(|| bits.leading_ones() as u8)
}

/// The boot order, which Virtualizor stores the way QEMU takes it.
fn read_boot(vps: &Record) -> BootSpec {
    let order = vps
        .text("boot")
        .chars()
        .filter_map(|device| match device {
            'c' => Some("virtio0".to_string()),
            'd' => Some("ide2".to_string()),
            'n' => Some("net0".to_string()),
            _ => None,
        })
        .collect();
    BootSpec {
        order,
        firmware: match vps.text("bios").to_ascii_lowercase().as_str() {
            "ovmf" | "uefi" => Firmware::Uefi,
            _ => Firmware::Bios,
        },
        machine: vps.named("machine_type"),
        tpm: false,
        firmware_storage: None,
        secure_boot: false,
    }
}

/// The boot order written back as QEMU spells it.
fn boot_letters(boot: &BootSpec) -> String {
    let mut out = String::new();
    for slot in &boot.order {
        let letter = if slot.starts_with("net") {
            'n'
        } else if slot.starts_with("ide") || slot.starts_with("sata") {
            'd'
        } else {
            'c'
        };
        if !out.contains(letter) {
            out.push(letter);
        }
    }
    out
}

/// The fields of a specification Virtualizor will accept on an existing
/// virtual server, through `act=managevps`.
///
/// Only what the model actually describes: a field the Panel left at its
/// default says nothing, and sending it would overwrite whatever the server
/// was configured with by hand.
pub fn changes(spec: &MachineSpec) -> super::client::Params {
    use super::client::p;
    let mut out = super::client::Params::new();
    if !spec.name.is_empty() {
        out.push(p("hostname", &spec.name));
    }
    if spec.memory.size > 0 {
        out.push(p("ram", spec.memory.size));
    }
    if let Some(swap) = spec.memory.swap {
        out.push(p("swapram", swap));
    }
    let cores = spec.cpu.total();
    if cores > 0 {
        out.push(p("cores", cores));
        if let Some(limit) = spec.cpu.limit.filter(|l| *l > 0.0) {
            // Back from a ceiling in whole cores to the percentage of its own
            // allocation that Virtualizor caps a guest with.
            let percent = (limit / cores as f32 * 100.0).clamp(1.0, 100.0);
            out.push(p("cpu_percent", percent.round() as u32));
        }
    }
    if let Some(units) = spec.cpu.units {
        out.push(p("cpu", units));
    }
    if let Some(affinity) = spec.cpu.affinity.as_deref().filter(|a| !a.is_empty()) {
        out.push(p("cpupin", affinity));
    }
    if spec.cpu.model != CpuSpec::default().model {
        out.push(p("cpu_mode", &spec.cpu.model));
    }
    if let Some(disk) = spec.disks.first().filter(|d| d.size > 0) {
        out.push(p("space[0]", model::to_gib(disk.size)));
    }
    if let Some(iso) = spec.os.iso.as_deref() {
        out.push(p("iso", iso));
    }
    if !spec.boot.order.is_empty() {
        out.push(p("boot", boot_letters(&spec.boot)));
    }
    if let Some(rate) = spec.networks.first().and_then(|n| n.rate) {
        out.push(p("network_speed", (rate * 1024.0).round() as u64));
    }
    // The one part of a cloud-init document Virtualizor can honour.
    if let Some(password) = spec.cloud_init.as_ref().and_then(|c| c.password.as_deref()).filter(|p| !p.is_empty()) {
        out.push(p("rootpass", password));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(value: serde_json::Value) -> Record {
        Record::of(&value).expect("an object")
    }

    #[test]
    fn an_identity_round_trips_through_a_note() {
        let notes = Notes {
            identity: Identity {
                uuid: "7f1d2e1e-0000-4000-8000-000000000001".into(),
                tags: vec!["web".into(), "prod".into()],
                protected: true,
            },
            description: Some("the public web server".into()),
        };
        let text = render_notes(&notes);
        assert_eq!(
            text,
            "[photon] uuid=7f1d2e1e-0000-4000-8000-000000000001 tags=web,prod protected\nthe public web server"
        );
        assert_eq!(read_notes(&text), notes);
    }

    #[test]
    fn what_an_administrator_wrote_survives_being_adopted() {
        // A server that was there before the Panel, with a note on it.
        let existing = "billed to account 4412\ndo not reboot during business hours";
        let before = read_notes(existing);
        assert_eq!(before.identity, Identity::default(), "nobody owns it yet");
        assert_eq!(before.description.as_deref(), Some(existing));

        let after = render_notes(&Notes {
            identity: Identity { uuid: "u-1".into(), ..Identity::default() },
            description: before.description.clone(),
        });
        assert!(after.starts_with("[photon] uuid=u-1\n"));
        assert!(after.contains("billed to account 4412"), "{after}");
        assert!(after.contains("do not reboot during business hours"), "{after}");

        // And releasing it leaves exactly what was there to begin with.
        let released = render_notes(&Notes { identity: Identity::default(), description: before.description });
        assert_eq!(released, existing);
    }

    #[test]
    fn only_a_line_that_starts_with_the_marker_is_the_agents() {
        // A note that talks about the agent is a note, not an identity.
        let notes = read_notes("this one is managed by [photon] now\n[photon] uuid=u-2");
        assert_eq!(notes.identity.uuid, "u-2");
        assert_eq!(notes.description.as_deref(), Some("this one is managed by [photon] now"));
    }

    #[test]
    fn a_key_a_newer_agent_wrote_is_left_alone() {
        let notes = read_notes("[photon] uuid=u-3 pool=fast tags=a");
        assert_eq!(notes.identity.uuid, "u-3");
        assert_eq!(notes.identity.tags, ["a"]);
        assert_eq!(notes.description, None, "its line is still the agent's line");
    }

    #[test]
    fn tags_cannot_break_the_line_they_are_written_on() {
        let notes = Notes {
            identity: Identity { uuid: "u".into(), tags: vec!["two words".into(), "a,b".into()], protected: false },
            description: None,
        };
        let text = render_notes(&notes);
        assert_eq!(read_notes(&text).identity.tags, ["twowords", "ab"]);
    }

    #[test]
    fn an_empty_identity_writes_no_line_at_all() {
        assert_eq!(render_notes(&Notes::default()), "");
        assert_eq!(
            render_notes(&Notes { identity: Identity::default(), description: Some("just a note".into()) }),
            "just a note"
        );
    }

    #[test]
    fn a_container_technology_is_told_from_a_machine_one() {
        for virt in ["openvz", "lxc", "proxl", "VZO"] {
            assert_eq!(kind_of(virt), MachineKind::Container, "{virt}");
        }
        for virt in ["kvm", "xen", "xenhvm", "xcp", "proxk", "vzk", "something-new"] {
            assert_eq!(kind_of(virt), MachineKind::Qemu, "{virt}");
        }
    }

    #[test]
    fn a_state_this_agent_does_not_know_is_not_reported_as_stopped() {
        assert_eq!(state_of(&record(json!({"status": 1}))), MachineState::Running);
        assert_eq!(state_of(&record(json!({"status": "1"}))), MachineState::Running);
        assert_eq!(state_of(&record(json!({"status": 0}))), MachineState::Stopped);
        assert_eq!(state_of(&record(json!({"status": 7}))), MachineState::Unknown);
        assert_eq!(state_of(&record(json!({}))), MachineState::Stopped);
    }

    #[test]
    fn a_listing_alone_describes_a_machine() {
        // Exactly the fields `act=vs` carries, types and all.
        let vps = record(json!({
            "vpsid": "37", "virt": "kvm", "hostname": "web-01", "osid": "955", "os_name": "Debian 12",
            "space": "20", "ram": "2048", "swap": "1024", "cores": "4", "cpu": "1000", "cpu_percent": "50",
            "bandwidth": "1000", "network_speed": "0", "iso": "", "boot": "cd", "nic_type": "virtio"
        }));
        let spec = read(&vps, &Notes::default());
        assert_eq!(spec.name, "web-01");
        assert_eq!(spec.cpu.cores, 4);
        assert_eq!(spec.cpu.units, Some(1000));
        assert_eq!(spec.cpu.limit, Some(2.0), "half of four cores");
        assert_eq!(spec.memory.size, 2048);
        assert_eq!(spec.memory.swap, Some(1024));
        assert_eq!(spec.disks.len(), 1);
        assert_eq!(spec.disks[0].size, 20 << 30);
        assert_eq!(spec.disks[0].bus, DiskBus::VirtIo);
        assert_eq!(spec.os.template.as_deref(), Some("955"));
        assert_eq!(spec.os.iso, None, "an empty slot is an empty slot");
        assert_eq!(spec.boot.order, ["virtio0", "ide2"]);
        assert_eq!(spec.networks.len(), 1);
        assert_eq!(spec.networks[0].rate, None, "zero is how Virtualizor writes no limit");
    }

    #[test]
    fn a_containers_first_disk_is_its_root() {
        let vps = record(json!({
            "virt": "lxc", "hostname": "c1", "ram": "512", "disks": [
                {"size": "10", "st_uuid": "6o5q9m2fvmakvmco", "path": "/dev/vg/vm-1", "type": "raw"},
                {"size": "50", "st_uuid": "6o5q9m2fvmakvmco", "mnt_point": "/srv"}
            ]
        }));
        let spec = read(&vps, &Notes::default());
        assert_eq!(spec.disks.len(), 2);
        assert_eq!(spec.disks[0].bus, DiskBus::RootFs);
        assert_eq!(spec.disks[0].storage, "6o5q9m2fvmakvmco");
        assert_eq!(spec.disks[0].volume.as_deref(), Some("/dev/vg/vm-1"));
        assert_eq!(spec.disks[1].bus, DiskBus::Mount);
        assert_eq!(spec.disks[1].mount_path.as_deref(), Some("/srv"));
        assert_eq!(spec.disks[1].size, 50 << 30);
    }

    #[test]
    fn an_address_with_no_prefix_is_not_given_an_invented_one() {
        let bare = record(json!({"virt": "kvm", "ips": ["192.0.2.10"]}));
        assert_eq!(read_networks(&bare)[0].ip, None);

        let full = record(json!({"virt": "kvm", "ips": ["192.0.2.10"], "netmask": "255.255.255.0",
                                 "gateway": "192.0.2.1"}));
        let ip = read_networks(&full)[0].ip.clone().expect("a prefix was given");
        assert_eq!(ip.static_v4(), Some("192.0.2.10".parse().unwrap()));
        assert!(matches!(ip.v4, AddressMode::Static { gateway: Some(_), .. }));
    }

    #[test]
    fn a_netmask_is_read_in_either_spelling_and_only_if_it_is_one() {
        assert_eq!(mask_to_prefix("255.255.255.0"), Some(24));
        assert_eq!(mask_to_prefix("255.255.255.255"), Some(32));
        assert_eq!(mask_to_prefix("0.0.0.0"), Some(0));
        assert_eq!(mask_to_prefix("24"), Some(24));
        // Not a run of ones followed by a run of zeroes.
        assert_eq!(mask_to_prefix("255.0.255.0"), None);
        assert_eq!(mask_to_prefix("not a mask"), None);
        assert_eq!(mask_to_prefix("64"), None, "that one is not an IPv4 netmask");
    }

    #[test]
    fn changes_only_name_what_the_panel_asked_for() {
        // A specification with nothing but a size change must not also send a
        // host name, a password and a boot order the Panel never mentioned.
        let spec = MachineSpec { memory: MemorySpec { size: 4096, ..MemorySpec::default() }, ..MachineSpec::default() };
        let sent = changes(&spec);
        let keys: Vec<&str> = sent.iter().map(|(k, _)| k.as_str()).collect();
        assert!(keys.contains(&"ram"));
        assert!(!keys.contains(&"hostname"));
        assert!(!keys.contains(&"rootpass"));
        assert!(!keys.contains(&"iso"));
    }

    #[test]
    fn a_ceiling_in_cores_goes_back_as_the_percentage_it_came_from() {
        let spec =
            MachineSpec { cpu: CpuSpec { cores: 4, limit: Some(2.0), ..CpuSpec::default() }, ..MachineSpec::default() };
        let sent = changes(&spec);
        let percent = sent.iter().find(|(k, _)| k == "cpu_percent").map(|(_, v)| v.as_str());
        assert_eq!(percent, Some("50"));
    }

    #[test]
    fn a_boot_order_is_written_the_way_qemu_takes_it() {
        let boot = |order: &[&str]| {
            boot_letters(&BootSpec { order: order.iter().map(|s| s.to_string()).collect(), ..BootSpec::default() })
        };
        assert_eq!(boot(&["ide2", "virtio0"]), "dc");
        assert_eq!(boot(&["net0", "scsi0"]), "nc");
        // The same device twice is still one letter.
        assert_eq!(boot(&["virtio0", "virtio1"]), "c");
        assert_eq!(boot(&[]), "");
    }
}
