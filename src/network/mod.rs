//! Addresses: who owns which, and handing them to guests that ask.
//!
//! The agent does not configure the node's networking. Bridges, routes and
//! VLANs are the operator's, set up before the agent is installed. What the
//! agent owns is the bookkeeping of the addresses inside the pools it was
//! given, and — when it is turned on — a DHCP server that tells guests about
//! them.
//!
//! Why serve DHCP at all rather than push addresses through cloud-init: a
//! container or an image that was never prepared for cloud-init still boots
//! with a working address, and an address can be moved without touching the
//! guest. Machines that do use cloud-init get a static configuration instead
//! and never talk to this server; both read the same pools, so they cannot
//! disagree about who holds what.

pub mod dhcp;
pub mod ipam;
pub mod packet;

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result};
use serde::Serialize;

use crate::config::{AddressPool, NetworkConfiguration};
use crate::hypervisor::types::MacAddress;

pub use ipam::{Binding, Ipam};

/// The address bookkeeping of this node, and the DHCP server over it.
pub struct Network {
    config: NetworkConfiguration,
    ipam: Arc<Mutex<Ipam>>,
}

/// What the Panel shows for one pool.
#[derive(Debug, Clone, Serialize)]
pub struct PoolUsage {
    pub name: String,
    pub bridge: String,
    pub subnet: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway: Option<IpAddr>,
    pub dns: Vec<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
    /// Addresses the pool may hand out.
    pub total: u64,
    /// Addresses currently held, leased or reserved.
    pub used: u64,
}

impl Network {
    /// Opens the bookkeeping, reading back the bindings from the last run.
    pub fn new(config: &NetworkConfiguration, root: &Path) -> Result<Self> {
        let path = lease_path(root, &config.dhcp.lease_file);
        let ipam = Ipam::load(&path).with_context(|| format!("unable to open {}", path.display()))?;
        tracing::debug!(path = %path.display(), bindings = ipam.all().len(), "loaded the address bindings");
        Ok(Self { config: config.clone(), ipam: Arc::new(Mutex::new(ipam)) })
    }

    pub fn config(&self) -> &NetworkConfiguration {
        &self.config
    }

    pub fn pools(&self) -> &[AddressPool] {
        &self.config.pools
    }

    /// Starts the DHCP server when it is turned on.
    ///
    /// Returns nothing when it is off, which is the default: a node that
    /// already runs a DHCP server must not suddenly gain a second one.
    pub fn spawn_dhcp(&self) -> Option<tokio::task::JoinHandle<()>> {
        if !self.config.dhcp.enabled {
            tracing::debug!("the DHCP server is turned off");
            return None;
        }
        let server = Arc::new(dhcp::Server::new(self.config.clone(), Arc::clone(&self.ipam)));
        Some(tokio::spawn(async move {
            if let Err(e) = server.run().await {
                tracing::error!(error = %format!("{e:#}"), "the DHCP server stopped");
            }
        }))
    }

    pub fn bindings(&self) -> Vec<Binding> {
        self.lock().all().to_vec()
    }

    pub fn bindings_for(&self, machine: &str) -> Vec<Binding> {
        self.lock().for_machine(machine).into_iter().cloned().collect()
    }

    pub fn binding_of(&self, mac: MacAddress) -> Option<Binding> {
        self.lock().get(mac).cloned()
    }

    /// Reserves an address for a machine, by pool name.
    pub fn allocate(
        &self,
        pool: &str,
        mac: MacAddress,
        machine: Option<&str>,
        address: Option<IpAddr>,
    ) -> Result<Binding> {
        let pool = self.config.pool(pool).with_context(|| format!("there is no address pool named {pool}"))?;
        self.reserve(pool, mac, machine, address)
    }

    /// Reserves an address on whichever pool serves a bridge.
    ///
    /// A bridge may carry several pools; `address` says which one when it
    /// matters, otherwise the first with room wins.
    pub fn allocate_on_bridge(
        &self,
        bridge: &str,
        mac: MacAddress,
        machine: Option<&str>,
        address: Option<IpAddr>,
    ) -> Result<Binding> {
        let pools: Vec<&AddressPool> = self.config.pools_for(bridge).collect();
        anyhow::ensure!(!pools.is_empty(), "no address pool is attached to the bridge {bridge}");
        if let Some(wanted) = address {
            let pool = pools
                .iter()
                .find(|p| p.contains(wanted))
                .with_context(|| format!("{wanted} is outside every address pool of the bridge {bridge}"))?;
            return self.reserve(pool, mac, machine, Some(wanted));
        }
        let mut last = None;
        for pool in pools {
            match self.reserve(pool, mac, machine, None) {
                Ok(binding) => return Ok(binding),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("no address pool of the bridge {bridge} has a free address")))
    }

    fn reserve(
        &self,
        pool: &AddressPool,
        mac: MacAddress,
        machine: Option<&str>,
        address: Option<IpAddr>,
    ) -> Result<Binding> {
        let mut ipam = self.lock();
        let binding = ipam.reserve(pool, mac, machine, address, now())?;
        ipam.save()?;
        tracing::info!(
            %mac,
            address = %binding.address,
            pool = %pool.name,
            machine = machine.unwrap_or("-"),
            "reserved an address"
        );
        Ok(binding)
    }

    /// Gives one client's address back to its pool.
    pub fn release(&self, mac: MacAddress) -> Result<Option<Binding>> {
        let mut ipam = self.lock();
        let binding = ipam.release(mac);
        if binding.is_some() {
            ipam.save()?;
        }
        Ok(binding)
    }

    /// Gives back every address a machine held, for when it is deleted.
    pub fn release_machine(&self, machine: &str) -> Result<usize> {
        let mut ipam = self.lock();
        let freed = ipam.release_machine(machine);
        if freed > 0 {
            ipam.save()?;
            tracing::info!(machine, freed, "released the addresses of a machine");
        }
        Ok(freed)
    }

    pub fn usage(&self) -> Vec<PoolUsage> {
        let ipam = self.lock();
        self.config
            .pools
            .iter()
            .map(|p| {
                let (total, used) = ipam.usage(p);
                PoolUsage {
                    name: p.name.clone(),
                    bridge: p.bridge.clone(),
                    subnet: p.subnet.to_string(),
                    gateway: p.gateway,
                    dns: p.dns.clone(),
                    vlan: p.vlan,
                    total,
                    used,
                }
            })
            .collect()
    }

    /// Recovers a lock a panicking task poisoned rather than spreading the
    /// panic: losing the bindings would cost every machine its address.
    fn lock(&self) -> MutexGuard<'_, Ipam> {
        self.ipam.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Where the bindings live: next to the agent's other state unless the
/// configuration names an absolute path.
fn lease_path(root: &Path, file: &str) -> PathBuf {
    let path = Path::new(file);
    if path.is_absolute() { path.to_path_buf() } else { root.join(path) }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AddressRange, DhcpConfiguration};

    fn pool(name: &str, subnet: &str, from: &str, to: &str) -> AddressPool {
        AddressPool {
            name: name.into(),
            bridge: "vmbr0".into(),
            subnet: subnet.parse().unwrap(),
            gateway: None,
            ranges: vec![AddressRange { from: from.parse().unwrap(), to: to.parse().unwrap() }],
            reserved: vec![],
            dns: vec![],
            domain: String::new(),
            lease_time: None,
            vlan: None,
        }
    }

    fn network(dir: &Path, pools: Vec<AddressPool>) -> Network {
        let config = NetworkConfiguration { dhcp: DhcpConfiguration::default(), pools };
        Network::new(&config, dir).unwrap()
    }

    fn mac(last: u8) -> MacAddress {
        MacAddress([0xBC, 0x24, 0x11, 0, 0, last])
    }

    #[test]
    fn an_absolute_lease_file_is_left_where_it_is() {
        let root = Path::new("/var/lib/photon-agent");
        assert_eq!(lease_path(root, "leases.json"), root.join("leases.json"));
        let absolute = if cfg!(windows) { "C:/leases.json" } else { "/srv/leases.json" };
        assert_eq!(lease_path(root, absolute), PathBuf::from(absolute));
    }

    #[test]
    fn allocating_on_a_bridge_moves_to_the_next_pool_when_the_first_is_full() {
        let dir = tempfile::tempdir().unwrap();
        let net = network(
            dir.path(),
            vec![
                pool("first", "192.0.2.0/24", "192.0.2.10", "192.0.2.10"),
                pool("second", "198.51.100.0/24", "198.51.100.10", "198.51.100.11"),
            ],
        );

        let a = net.allocate_on_bridge("vmbr0", mac(1), Some("m1"), None).unwrap();
        assert_eq!(a.pool, "first");
        let b = net.allocate_on_bridge("vmbr0", mac(2), Some("m2"), None).unwrap();
        assert_eq!(b.pool, "second", "the first pool only had one address");
    }

    #[test]
    fn an_explicit_address_picks_the_pool_that_holds_it() {
        let dir = tempfile::tempdir().unwrap();
        let net = network(
            dir.path(),
            vec![
                pool("first", "192.0.2.0/24", "192.0.2.10", "192.0.2.20"),
                pool("second", "198.51.100.0/24", "198.51.100.10", "198.51.100.20"),
            ],
        );
        let b = net
            .allocate_on_bridge("vmbr0", mac(1), Some("m1"), Some("198.51.100.15".parse().unwrap()))
            .unwrap();
        assert_eq!(b.pool, "second");
        assert_eq!(b.address.to_string(), "198.51.100.15");
    }

    #[test]
    fn an_unknown_bridge_or_pool_is_an_error_rather_than_a_random_address() {
        let dir = tempfile::tempdir().unwrap();
        let net = network(dir.path(), vec![pool("first", "192.0.2.0/24", "192.0.2.10", "192.0.2.20")]);
        assert!(net.allocate_on_bridge("vmbr9", mac(1), None, None).is_err());
        assert!(net.allocate("nowhere", mac(1), None, None).is_err());
    }

    #[test]
    fn bindings_are_written_as_they_are_made_and_read_back_on_the_next_run() {
        let dir = tempfile::tempdir().unwrap();
        let pools = vec![pool("first", "192.0.2.0/24", "192.0.2.10", "192.0.2.20")];
        let net = network(dir.path(), pools.clone());
        net.allocate("first", mac(1), Some("m1"), None).unwrap();
        net.allocate("first", mac(2), Some("m1"), None).unwrap();
        assert_eq!(net.bindings_for("m1").len(), 2);

        // A restart of the agent must find the same addresses.
        let again = network(dir.path(), pools);
        assert_eq!(again.bindings().len(), 2);
        assert_eq!(again.usage()[0].used, 2);
        assert_eq!(again.usage()[0].total, 11);

        assert_eq!(again.release_machine("m1").unwrap(), 2);
        assert!(again.bindings().is_empty());
    }

    #[test]
    fn releasing_a_client_that_holds_nothing_is_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let net = network(dir.path(), vec![pool("first", "192.0.2.0/24", "192.0.2.10", "192.0.2.20")]);
        assert!(net.release(mac(7)).unwrap().is_none());
    }

    #[test]
    fn the_dhcp_server_stays_off_unless_it_is_turned_on() {
        let dir = tempfile::tempdir().unwrap();
        let net = network(dir.path(), vec![pool("first", "192.0.2.0/24", "192.0.2.10", "192.0.2.20")]);
        assert!(net.spawn_dhcp().is_none());
    }
}
