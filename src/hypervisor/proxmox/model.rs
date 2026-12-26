//! What the Proxmox API actually answers.
//!
//! These types mirror the API's own shape, not the agent's model; the
//! translation happens in [`super::qemu`] and [`super::lxc`]. Keeping the two
//! apart means a Proxmox release that renames a field touches one struct here
//! rather than the whole driver.
//!
//! Every field is optional and read through the forgiving deserializers of
//! [`de`]. Proxmox is loose about its own JSON — a count may arrive as `3` or
//! `"3"`, a flag as `1`, `"1"` or `true`, and fields appear and disappear
//! between releases and between storage types. A node must not become
//! unmanageable because one machine reports one field oddly.

use std::collections::BTreeMap;

use serde::Deserialize;

/// A machine's configuration, as a map.
///
/// Disks, interfaces and cloud-init addressing use numbered keys (`scsi0`,
/// `net1`, `ipconfig0`) that no fixed struct can express, so the configuration
/// stays a map and the mapping code looks the keys up by prefix. `BTreeMap`
/// rather than a hash map so that `scsi0` is always visited before `scsi1`.
pub type RawConfig = BTreeMap<String, serde_json::Value>;

/// Reads one key of a raw configuration as text.
///
/// Numbers are rendered rather than refused: `memory` comes back as `2048`,
/// `balloon` sometimes as `"2048"`, and both mean the same thing.
pub fn raw_str(cfg: &RawConfig, key: &str) -> Option<String> {
    match cfg.get(key)? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(u8::from(*b).to_string()),
        _ => None,
    }
}

/// A free text field as the Panel should see it.
///
/// Proxmox keeps descriptions with a newline of its own at the end, which the
/// Panel never wrote and would show as an empty last line.
pub fn text(value: Option<String>) -> Option<String> {
    let value = value?;
    Some(value.trim_end_matches(['\r', '\n']).to_string()).filter(|v| !v.is_empty())
}

pub fn raw_u64(cfg: &RawConfig, key: &str) -> Option<u64> {
    match cfg.get(key)? {
        serde_json::Value::Number(n) => n.as_u64().or_else(|| n.as_f64().map(|f| f as u64)),
        serde_json::Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

pub fn raw_u32(cfg: &RawConfig, key: &str) -> Option<u32> {
    raw_u64(cfg, key).map(|v| v.min(u32::MAX as u64) as u32)
}

pub fn raw_bool(cfg: &RawConfig, key: &str) -> Option<bool> {
    match cfg.get(key)? {
        serde_json::Value::Bool(b) => Some(*b),
        serde_json::Value::Number(n) => Some(n.as_u64().unwrap_or(0) != 0),
        serde_json::Value::String(s) => Some(super::propstring::parse_bool(s)),
        _ => None,
    }
}

/// Keys of a raw configuration that start with `prefix` and end in a number,
/// returned in numeric order with that number.
///
/// This is how `scsi0`, `scsi1`, `scsi10` are found without mistaking `scsihw`
/// for a disk.
pub fn indexed_keys(cfg: &RawConfig, prefix: &str) -> Vec<(u8, String)> {
    let mut out: Vec<(u8, String)> = cfg
        .keys()
        .filter_map(|k| {
            let rest = k.strip_prefix(prefix)?;
            if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            Some((rest.parse().ok()?, k.clone()))
        })
        .collect();
    out.sort_by_key(|(i, _)| *i);
    out
}

/// `GET /version`
#[derive(Debug, Clone, Deserialize)]
pub struct Version {
    pub version: String,
    #[serde(default)]
    pub release: Option<String>,
}

/// `GET /cluster/status`
#[derive(Debug, Clone, Deserialize)]
pub struct ClusterStatus {
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    #[serde(default, deserialize_with = "de::opt_bool")]
    pub online: Option<bool>,
    #[serde(default, deserialize_with = "de::opt_bool")]
    pub local: Option<bool>,
}

/// `GET /cluster/resources`
///
/// One call returns every machine of the cluster with its live usage, which is
/// why the agent polls this rather than each machine's own status endpoint.
#[derive(Debug, Clone, Deserialize)]
pub struct Resource {
    /// `/cluster/resources` names the kind; a single machine's own status
    /// does not, and the caller knows it already.
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub node: Option<String>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub vmid: Option<u64>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default, deserialize_with = "de::opt_f64")]
    pub cpu: Option<f64>,
    /// `status/current` calls the same number `cpus`, which lets one machine
    /// be read live from it rather than from the cluster view.
    #[serde(default, alias = "cpus", deserialize_with = "de::opt_f64")]
    pub maxcpu: Option<f64>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub mem: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub maxmem: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub disk: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub maxdisk: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub netin: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub netout: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub diskread: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub diskwrite: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub uptime: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_bool")]
    pub template: Option<bool>,
    #[serde(default)]
    pub tags: Option<String>,
    #[serde(default)]
    pub lock: Option<String>,
}

/// `GET /nodes/{node}/status`
#[derive(Debug, Clone, Default, Deserialize)]
pub struct NodeStatus {
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub uptime: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_f64")]
    pub cpu: Option<f64>,
    #[serde(default)]
    pub loadavg: Vec<String>,
    #[serde(default)]
    pub memory: Option<Usage>,
    #[serde(default)]
    pub swap: Option<Usage>,
    #[serde(default)]
    pub rootfs: Option<Usage>,
    #[serde(default)]
    pub cpuinfo: Option<CpuInfo>,
    #[serde(default)]
    pub kversion: Option<String>,
    #[serde(default)]
    pub pveversion: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Usage {
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub total: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub used: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CpuInfo {
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub cpus: Option<u64>,
    #[serde(default)]
    pub model: Option<String>,
}

/// `GET /nodes/{node}/storage`
#[derive(Debug, Clone, Deserialize)]
pub struct StorageEntry {
    pub storage: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub total: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub used: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub avail: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_bool")]
    pub enabled: Option<bool>,
    #[serde(default, deserialize_with = "de::opt_bool")]
    pub active: Option<bool>,
    #[serde(default, deserialize_with = "de::opt_bool")]
    pub shared: Option<bool>,
}

/// `GET /nodes/{node}/storage/{storage}/content`
#[derive(Debug, Clone, Deserialize)]
pub struct ContentEntry {
    pub volid: String,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub size: Option<u64>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub vmid: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub ctime: Option<u64>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default, deserialize_with = "de::opt_bool")]
    pub protected: Option<bool>,
    /// A Proxmox Backup Server reports `ok`, `failed` or nothing at all.
    #[serde(default)]
    pub verification: Option<Verification>,
    #[serde(default, deserialize_with = "de::opt_bool")]
    pub encrypted: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Verification {
    #[serde(default)]
    pub state: Option<String>,
}

/// `GET /nodes/{node}/network`
#[derive(Debug, Clone, Deserialize)]
pub struct NetworkEntry {
    pub iface: String,
    #[serde(default, deserialize_with = "de::opt_bool")]
    pub active: Option<bool>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub netmask: Option<String>,
    #[serde(default)]
    pub cidr: Option<String>,
    #[serde(default)]
    pub gateway: Option<String>,
    #[serde(default)]
    pub bridge_ports: Option<String>,
    #[serde(default, deserialize_with = "de::opt_bool")]
    pub bridge_vlan_aware: Option<bool>,
    #[serde(default)]
    pub comments: Option<String>,
}

/// `GET /nodes/{node}/tasks/{upid}/status`
#[derive(Debug, Clone, Deserialize)]
pub struct TaskStatus {
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    /// `running` or `stopped`.
    #[serde(default)]
    pub status: Option<String>,
    /// Only present once the task stopped. `OK` means it worked.
    #[serde(default)]
    pub exitstatus: Option<String>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub starttime: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub endtime: Option<u64>,
}

/// `GET /nodes/{node}/tasks/{upid}/log`
#[derive(Debug, Clone, Deserialize)]
pub struct TaskLogLine {
    #[serde(default)]
    pub t: Option<String>,
}

/// `GET /nodes/{node}/{kind}/{vmid}/snapshot`
#[derive(Debug, Clone, Deserialize)]
pub struct SnapshotEntry {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub snaptime: Option<u64>,
    #[serde(default, deserialize_with = "de::opt_bool")]
    pub vmstate: Option<bool>,
    #[serde(default)]
    pub parent: Option<String>,
}

/// `POST /nodes/{node}/{kind}/{vmid}/vncproxy`
#[derive(Debug, Clone, Deserialize)]
pub struct VncProxy {
    pub ticket: String,
    #[serde(deserialize_with = "de::u64_value")]
    pub port: u64,
    /// Identity the ticket was issued to, which a terminal session expects
    /// to be told before it will say anything.
    #[serde(default)]
    pub user: Option<String>,
}

/// `POST /nodes/{node}/qemu/{vmid}/spiceproxy`
#[derive(Debug, Clone, Deserialize)]
pub struct SpiceProxy {
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default, deserialize_with = "de::opt_u64")]
    pub tls_port: Option<u64>,
    #[serde(default)]
    pub host: Option<String>,
}

/// `GET /nodes/{node}/qemu/{vmid}/agent/network-get-interfaces`
#[derive(Debug, Clone, Deserialize)]
pub struct GuestInterfaces {
    #[serde(default)]
    pub result: Vec<GuestInterfaceEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GuestInterfaceEntry {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(rename = "hardware-address", default)]
    pub hardware_address: Option<String>,
    #[serde(rename = "ip-addresses", default)]
    pub ip_addresses: Vec<GuestAddress>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GuestAddress {
    #[serde(rename = "ip-address", default)]
    pub address: Option<String>,
}

/// `GET /nodes/{node}/lxc/{vmid}/interfaces`
///
/// A container needs no guest agent for this: the host can read the veth
/// pair's other end itself, and answers with the addresses in CIDR form.
#[derive(Debug, Clone, Deserialize)]
pub struct ContainerInterface {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub hwaddr: Option<String>,
    #[serde(default)]
    pub inet: Option<String>,
    #[serde(default)]
    pub inet6: Option<String>,
}

/// Deserializers that accept the several shapes Proxmox uses for one value.
///
/// Returning `None` rather than failing is deliberate: one odd field must not
/// cost the agent its whole view of a node.
pub mod de {
    use serde::{Deserialize, Deserializer};
    use serde_json::Value;

    pub fn opt_u64<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
        Ok(match Option::<Value>::deserialize(d)? {
            Some(Value::Number(n)) => n.as_u64().or_else(|| n.as_f64().map(|f| f.max(0.0) as u64)),
            Some(Value::String(s)) => s.trim().parse().ok(),
            Some(Value::Bool(b)) => Some(u64::from(b)),
            _ => None,
        })
    }

    pub fn opt_f64<'de, D: Deserializer<'de>>(d: D) -> Result<Option<f64>, D::Error> {
        Ok(match Option::<Value>::deserialize(d)? {
            Some(Value::Number(n)) => n.as_f64(),
            Some(Value::String(s)) => s.trim().parse().ok(),
            _ => None,
        })
    }

    pub fn opt_bool<'de, D: Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
        Ok(match Option::<Value>::deserialize(d)? {
            Some(Value::Bool(b)) => Some(b),
            Some(Value::Number(n)) => Some(n.as_f64().unwrap_or(0.0) != 0.0),
            Some(Value::String(s)) => Some(super::super::propstring::parse_bool(&s)),
            _ => None,
        })
    }

    /// For a field that must be there, such as the port of a console session.
    pub fn u64_value<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        opt_u64(d)?.ok_or_else(|| serde::de::Error::custom("expected a number"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(json: &str) -> RawConfig {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn indexed_keys_find_devices_and_nothing_else() {
        let c = cfg(r#"{"scsi0":"a","scsi1":"b","scsi10":"c","scsihw":"virtio-scsi-pci","scsi":"x"}"#);
        let keys: Vec<String> = indexed_keys(&c, "scsi").into_iter().map(|(_, k)| k).collect();
        assert_eq!(keys, vec!["scsi0", "scsi1", "scsi10"]);
    }

    #[test]
    fn indexed_keys_come_back_in_numeric_order() {
        let c = cfg(r#"{"net10":"a","net2":"b","net0":"c"}"#);
        let idx: Vec<u8> = indexed_keys(&c, "net").into_iter().map(|(i, _)| i).collect();
        assert_eq!(idx, vec![0, 2, 10]);
    }

    #[test]
    fn values_are_read_whichever_json_type_they_arrive_as() {
        let c = cfg(r#"{"memory":2048,"balloon":"1024","onboot":1,"protection":true,"agent":"1"}"#);
        assert_eq!(raw_u64(&c, "memory"), Some(2048));
        assert_eq!(raw_u64(&c, "balloon"), Some(1024));
        assert_eq!(raw_bool(&c, "onboot"), Some(true));
        assert_eq!(raw_bool(&c, "protection"), Some(true));
        assert_eq!(raw_bool(&c, "agent"), Some(true));
        assert_eq!(raw_str(&c, "memory").as_deref(), Some("2048"));
        assert_eq!(raw_u64(&c, "absent"), None);
    }

    #[test]
    fn a_resource_with_odd_types_still_decodes() {
        let r: Resource = serde_json::from_str(
            r#"{"type":"qemu","vmid":"101","node":"pve","status":"running","cpu":"0.25",
                "maxmem":2147483648,"template":0,"uptime":3600}"#,
        )
        .unwrap();
        assert_eq!(r.vmid, Some(101));
        assert_eq!(r.cpu, Some(0.25));
        assert_eq!(r.template, Some(false));
        assert_eq!(r.uptime, Some(3600));
    }

    #[test]
    fn a_resource_missing_every_optional_field_still_decodes() {
        let r: Resource = serde_json::from_str(r#"{"type":"lxc"}"#).unwrap();
        assert_eq!(r.kind, "lxc");
        assert!(r.vmid.is_none() && r.cpu.is_none() && r.tags.is_none());
    }

    #[test]
    fn a_value_of_the_wrong_shape_is_dropped_rather_than_fatal() {
        // `cpu` as an object is nonsense, but it must not cost us the machine.
        let r: Resource = serde_json::from_str(r#"{"type":"qemu","vmid":101,"cpu":{"oops":1}}"#).unwrap();
        assert_eq!(r.vmid, Some(101));
        assert_eq!(r.cpu, None);
    }
}
