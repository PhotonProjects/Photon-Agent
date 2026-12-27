//! Address pools and the built-in DHCP server (`network`).
//!
//! The agent never touches the host's own networking: it does not create
//! bridges, write `/etc/network/interfaces` or add routes. It only hands out
//! addresses it was told it owns, on bridges that already exist. A broken pool
//! therefore costs a machine its address, never the node its connectivity.

use std::net::IpAddr;

use anyhow::{Result, bail};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfiguration {
    pub dhcp: DhcpConfiguration,
    /// Address pools this node owns. Pools are matched to a machine by the
    /// bridge its interface is attached to.
    pub pools: Vec<AddressPool>,
}

/// What the DHCP server does with a client it has no allocation for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientPolicy {
    /// Only answer machines the Panel allocated an address to. A stray device
    /// plugged into the bridge gets nothing, which is what a hosting node
    /// wants.
    #[default]
    Allocated,
    /// Also lend an address from the pool's ranges to unknown clients.
    Dynamic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DhcpConfiguration {
    pub enabled: bool,
    /// Bridges to listen on. Empty means every bridge named by a pool.
    pub interfaces: Vec<String>,
    /// UDP port to bind. Only worth changing when something else already
    /// serves DHCP on this host and the two are kept apart on purpose.
    pub port: u16,
    /// Lease duration in seconds, unless the pool overrides it.
    pub lease_time: u32,
    /// Answers DHCPNAK when a client asks to renew an address this agent does
    /// not recognise, instead of staying silent. Correct when this agent is
    /// the only DHCP server on the bridge, harmful otherwise.
    pub authoritative: bool,
    pub policy: ClientPolicy,
    /// When not empty, only these clients are answered. Entries are MAC
    /// addresses or machine identifiers.
    pub allowlist: Vec<String>,
    /// Clients that are never answered, checked before the allowlist.
    pub denylist: Vec<String>,
    /// Lease database, relative to `system.root_directory` unless absolute.
    pub lease_file: String,
}

impl Default for DhcpConfiguration {
    fn default() -> Self {
        Self {
            enabled: false,
            interfaces: Vec::new(),
            port: 67,
            lease_time: 3_600,
            authoritative: true,
            policy: ClientPolicy::Allocated,
            allowlist: Vec::new(),
            denylist: Vec::new(),
            lease_file: "leases.json".into(),
        }
    }
}

/// A block of addresses the node may hand out on one bridge.
///
/// Unlike the rest of the configuration this struct has no blanket default:
/// a pool without a name, a bridge and a subnet means nothing, and silently
/// defaulting those would hand out addresses on `0.0.0.0/0`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressPool {
    pub name: String,
    /// Bridge the pool serves, as the hypervisor names it (`vmbr0`).
    pub bridge: String,
    pub subnet: IpNet,
    #[serde(default)]
    pub gateway: Option<IpAddr>,
    /// Sub-ranges that may actually be allocated. Empty means the whole subnet
    /// minus its network, broadcast, gateway and reserved addresses.
    #[serde(default)]
    pub ranges: Vec<AddressRange>,
    /// Addresses inside the subnet that are in use by something else.
    #[serde(default)]
    pub reserved: Vec<IpAddr>,
    #[serde(default)]
    pub dns: Vec<IpAddr>,
    #[serde(default)]
    pub domain: String,
    /// Overrides `network.dhcp.lease_time` for this pool.
    #[serde(default)]
    pub lease_time: Option<u32>,
    /// VLAN tag set on interfaces attached to this pool.
    #[serde(default)]
    pub vlan: Option<u16>,
    /// Interface MTU handed to clients. Left out of the lease when unset,
    /// which leaves the guest on its own default of 1500.
    #[serde(default)]
    pub mtu: Option<u16>,
}

/// An inclusive range of addresses inside a pool's subnet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressRange {
    pub from: IpAddr,
    pub to: IpAddr,
}

impl AddressRange {
    /// Whether `ip` falls inside the range. Addresses of the other family
    /// never do, rather than comparing as if `IpAddr`'s ordering meant
    /// something across families.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.from, self.to, ip) {
            (IpAddr::V4(a), IpAddr::V4(b), IpAddr::V4(v)) => a <= v && v <= b,
            (IpAddr::V6(a), IpAddr::V6(b), IpAddr::V6(v)) => a <= v && v <= b,
            _ => false,
        }
    }

    /// Number of addresses in the range, saturating on ranges larger than a
    /// `u64`, which only an IPv6 range can be.
    pub fn len(&self) -> u64 {
        match (self.from, self.to) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(b).saturating_sub(u32::from(a)) as u64) + 1,
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                (u128::from(b).saturating_sub(u128::from(a))).saturating_add(1).min(u64::MAX as u128) as u64
            }
            _ => 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl AddressPool {
    /// Whether the address belongs to this pool's subnet.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.subnet.contains(&ip)
    }

    /// Lease duration for this pool, in seconds.
    pub fn lease_time(&self, dhcp: &DhcpConfiguration) -> u32 {
        self.lease_time.unwrap_or(dhcp.lease_time)
    }

    /// Addresses that must never be handed out: the network and broadcast
    /// addresses of an IPv4 subnet, the gateway, and anything listed as
    /// reserved.
    pub fn excluded(&self) -> Vec<IpAddr> {
        let mut out = self.reserved.clone();
        if let Some(gw) = self.gateway {
            out.push(gw);
        }
        if let IpNet::V4(net) = self.subnet {
            out.push(IpAddr::V4(net.network()));
            out.push(IpAddr::V4(net.broadcast()));
        }
        out.sort();
        out.dedup();
        out
    }
}

impl NetworkConfiguration {
    /// Pools attached to a bridge, most specific first is not a concept here:
    /// a bridge may legitimately carry several subnets.
    pub fn pools_for(&self, bridge: &str) -> impl Iterator<Item = &AddressPool> {
        self.pools.iter().filter(move |p| p.bridge == bridge)
    }

    pub fn pool(&self, name: &str) -> Option<&AddressPool> {
        self.pools.iter().find(|p| p.name == name)
    }

    /// Bridges the DHCP server listens on: the configured list, or every
    /// bridge a pool names.
    pub fn dhcp_interfaces(&self) -> Vec<String> {
        if !self.dhcp.interfaces.is_empty() {
            return self.dhcp.interfaces.clone();
        }
        let mut out: Vec<String> = self.pools.iter().map(|p| p.bridge.clone()).collect();
        out.sort();
        out.dedup();
        out
    }

    pub fn validate(&self) -> Result<()> {
        if self.dhcp.port == 0 {
            bail!("network.dhcp.port must not be 0");
        }
        if self.dhcp.lease_time < 60 {
            bail!("network.dhcp.lease_time must be at least 60 seconds");
        }
        if self.dhcp.enabled && self.pools.is_empty() {
            bail!("network.dhcp.enabled is set but no address pool is configured");
        }
        let mut seen: Vec<&str> = Vec::with_capacity(self.pools.len());
        for p in &self.pools {
            if p.name.trim().is_empty() {
                bail!("every entry of network.pools needs a name");
            }
            if seen.contains(&p.name.as_str()) {
                bail!("two address pools are named {}", p.name);
            }
            seen.push(&p.name);
            if p.bridge.trim().is_empty() {
                bail!("the address pool {} does not name a bridge", p.name);
            }
            if let Some(t) = p.lease_time
                && t < 60
            {
                bail!("the address pool {} sets a lease time below 60 seconds", p.name);
            }
            if let Some(gw) = p.gateway
                && !p.subnet.contains(&gw)
            {
                bail!("the gateway of the address pool {} is outside {}", p.name, p.subnet);
            }
            for r in &p.ranges {
                if r.is_empty() {
                    bail!("a range of the address pool {} is empty or mixes IPv4 and IPv6", p.name);
                }
                if !p.subnet.contains(&r.from) || !p.subnet.contains(&r.to) {
                    bail!("the range {} - {} of the address pool {} is outside {}", r.from, r.to, p.name, p.subnet);
                }
            }
            for ip in &p.reserved {
                if !p.subnet.contains(ip) {
                    bail!("the reserved address {ip} of the address pool {} is outside {}", p.name, p.subnet);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> AddressPool {
        AddressPool {
            name: "public".into(),
            bridge: "vmbr0".into(),
            subnet: "192.0.2.0/24".parse().unwrap(),
            gateway: Some("192.0.2.1".parse().unwrap()),
            ranges: vec![AddressRange { from: "192.0.2.10".parse().unwrap(), to: "192.0.2.200".parse().unwrap() }],
            reserved: vec![],
            dns: vec!["192.0.2.1".parse().unwrap()],
            domain: String::new(),
            lease_time: None,
            vlan: None,
            mtu: None,
        }
    }

    #[test]
    fn defaults_validate() {
        NetworkConfiguration::default().validate().unwrap();
    }

    #[test]
    fn ranges_must_sit_inside_the_subnet() {
        let mut n = NetworkConfiguration { pools: vec![pool()], ..Default::default() };
        n.validate().unwrap();
        n.pools[0].ranges[0].to = "198.51.100.5".parse().unwrap();
        assert!(n.validate().is_err());
    }

    #[test]
    fn gateways_must_sit_inside_the_subnet() {
        let mut n = NetworkConfiguration { pools: vec![pool()], ..Default::default() };
        n.pools[0].gateway = Some("10.0.0.1".parse().unwrap());
        assert!(n.validate().is_err());
    }

    #[test]
    fn pool_names_are_unique() {
        let n = NetworkConfiguration { pools: vec![pool(), pool()], ..Default::default() };
        assert!(n.validate().is_err());
    }

    #[test]
    fn dhcp_needs_a_pool() {
        let n = NetworkConfiguration {
            dhcp: DhcpConfiguration { enabled: true, ..Default::default() },
            ..Default::default()
        };
        assert!(n.validate().is_err());
    }

    #[test]
    fn ranges_do_not_compare_across_families() {
        let r = AddressRange { from: "192.0.2.10".parse().unwrap(), to: "192.0.2.20".parse().unwrap() };
        assert!(r.contains("192.0.2.15".parse().unwrap()));
        assert!(!r.contains("192.0.2.21".parse().unwrap()));
        assert!(!r.contains("::1".parse().unwrap()));
        assert_eq!(r.len(), 11);
    }

    #[test]
    fn excluded_covers_network_broadcast_and_gateway() {
        let p = pool();
        let ex = p.excluded();
        assert!(ex.contains(&"192.0.2.0".parse().unwrap()));
        assert!(ex.contains(&"192.0.2.255".parse().unwrap()));
        assert!(ex.contains(&"192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn dhcp_interfaces_fall_back_to_the_pools() {
        let n = NetworkConfiguration { pools: vec![pool()], ..Default::default() };
        assert_eq!(n.dhcp_interfaces(), vec!["vmbr0".to_string()]);
    }
}
