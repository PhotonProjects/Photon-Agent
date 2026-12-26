//! Address bookkeeping: which machine holds which address, on which pool.
//!
//! There are two kinds of binding and the difference matters.
//!
//! - A **reservation** is made by the Panel when a machine is given an
//!   address. It has no expiry, it survives the machine being stopped, and it
//!   is what makes a machine's address stable for as long as the Panel says
//!   it owns it.
//! - A **lease** is handed to a client that asked over DHCP without the Panel
//!   having reserved anything. It expires, and the address returns to the
//!   pool.
//!
//! Both live in one file so that an address can never be reserved for one
//! machine and leased to another at the same time.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::config::AddressPool;
use crate::hypervisor::types::MacAddress;

/// Largest number of addresses scanned looking for a free one.
///
/// A pool that is a `/16` is perfectly reasonable, a pool large enough to
/// exhaust this is not something to walk linearly.
const SCAN_LIMIT: u64 = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BindingKind {
    /// Held for a machine until the Panel releases it.
    Reserved,
    /// Lent to a client until it expires.
    Dynamic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Binding {
    pub mac: MacAddress,
    pub address: IpAddr,
    pub pool: String,
    /// Machine the Panel tied this address to, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    /// Name the client gave for itself over DHCP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    pub kind: BindingKind,
    /// Unix seconds.
    pub created: i64,
    /// Unix seconds. Always set on a lease, never on a reservation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
}

impl Binding {
    pub fn is_expired(&self, now: i64) -> bool {
        matches!(self.expires, Some(at) if at <= now)
    }

    pub fn ipv4(&self) -> Option<Ipv4Addr> {
        match self.address {
            IpAddr::V4(a) => Some(a),
            IpAddr::V6(_) => None,
        }
    }
}

/// Why an address could not be handed out.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum IpamError {
    #[error("the address pool {0} has no free address left")]
    PoolExhausted(String),
    #[error("{address} is already held by {holder}")]
    AlreadyHeld { address: IpAddr, holder: String },
    #[error("{address} is outside the address pool {pool}")]
    OutsidePool { address: IpAddr, pool: String },
    #[error("{address} is reserved and is never handed out")]
    Excluded { address: IpAddr },
}

/// The bindings this node holds.
#[derive(Debug, Default)]
pub struct Ipam {
    path: PathBuf,
    bindings: Vec<Binding>,
}

#[derive(Serialize, Deserialize, Default)]
struct File {
    #[serde(default)]
    bindings: Vec<Binding>,
}

impl Ipam {
    /// Reads the store, starting empty when the file is not there yet.
    ///
    /// A file that exists but cannot be parsed is an error: losing every
    /// binding silently would hand a machine's address to another one.
    pub fn load(path: &Path) -> Result<Self> {
        let bindings = match std::fs::read_to_string(path) {
            Ok(raw) => {
                serde_json::from_str::<File>(&raw)
                    .with_context(|| format!("unable to parse the lease file {}", path.display()))?
                    .bindings
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e).with_context(|| format!("unable to read the lease file {}", path.display())),
        };
        Ok(Self { path: path.to_path_buf(), bindings })
    }

    /// Writes the store atomically, so a crash cannot leave a half written
    /// file in place of the bindings.
    pub fn save(&self) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("unable to create the directory {}", dir.display()))?;
        }
        let body = serde_json::to_vec_pretty(&File { bindings: self.bindings.clone() })
            .context("unable to serialise the bindings")?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, &body).with_context(|| format!("unable to write {}", tmp.display()))?;
        std::fs::rename(&tmp, &self.path)
            .with_context(|| format!("unable to move {} into place", tmp.display()))?;
        Ok(())
    }

    pub fn all(&self) -> &[Binding] {
        &self.bindings
    }

    pub fn get(&self, mac: MacAddress) -> Option<&Binding> {
        self.bindings.iter().find(|b| b.mac == mac)
    }

    pub fn for_machine(&self, machine: &str) -> Vec<&Binding> {
        self.bindings.iter().filter(|b| b.machine.as_deref() == Some(machine)).collect()
    }

    pub fn holder_of(&self, address: IpAddr) -> Option<&Binding> {
        self.bindings.iter().find(|b| b.address == address)
    }

    /// Drops leases that have run out. Reservations are untouched.
    ///
    /// Returns how many were dropped, so the caller knows whether to save.
    pub fn expire(&mut self, now: i64) -> usize {
        let before = self.bindings.len();
        self.bindings.retain(|b| !b.is_expired(now));
        before - self.bindings.len()
    }

    /// Removes whatever this client holds.
    pub fn release(&mut self, mac: MacAddress) -> Option<Binding> {
        let i = self.bindings.iter().position(|b| b.mac == mac)?;
        Some(self.bindings.remove(i))
    }

    /// Removes every binding of a machine, for when it is deleted.
    pub fn release_machine(&mut self, machine: &str) -> usize {
        let before = self.bindings.len();
        self.bindings.retain(|b| b.machine.as_deref() != Some(machine));
        before - self.bindings.len()
    }

    /// Reserves an address for a machine.
    ///
    /// `address` picks one; `None` takes the first free address of the pool.
    /// Reserving again for the same client replaces the previous binding
    /// rather than failing, so the Panel can move a machine's address without
    /// a release first.
    pub fn reserve(
        &mut self,
        pool: &AddressPool,
        mac: MacAddress,
        machine: Option<&str>,
        address: Option<IpAddr>,
        now: i64,
    ) -> std::result::Result<Binding, IpamError> {
        let address = match address {
            Some(a) => {
                if !pool.contains(a) {
                    return Err(IpamError::OutsidePool { address: a, pool: pool.name.clone() });
                }
                if pool.excluded().contains(&a) {
                    return Err(IpamError::Excluded { address: a });
                }
                if let Some(held) = self.bindings.iter().find(|b| b.address == a && b.mac != mac) {
                    return Err(IpamError::AlreadyHeld {
                        address: a,
                        holder: held.machine.clone().unwrap_or_else(|| held.mac.to_string()),
                    });
                }
                a
            }
            None => self.free_address(pool, Some(mac)).ok_or_else(|| IpamError::PoolExhausted(pool.name.clone()))?,
        };

        let binding = Binding {
            mac,
            address,
            pool: pool.name.clone(),
            machine: machine.map(str::to_string),
            hostname: self.get(mac).and_then(|b| b.hostname.clone()),
            kind: BindingKind::Reserved,
            created: now,
            expires: None,
        };
        self.put(binding.clone());
        Ok(binding)
    }

    /// Returns the binding to answer a DHCP client with, creating or renewing
    /// a lease as needed.
    ///
    /// A reservation is returned as it is: its address never changes and it
    /// never expires, whatever the client asks for. `lease_time` only applies
    /// to a lease this call creates or renews.
    pub fn lease(
        &mut self,
        pool: &AddressPool,
        mac: MacAddress,
        hostname: Option<&str>,
        lease_time: u32,
        now: i64,
    ) -> Option<Binding> {
        if let Some(existing) = self.bindings.iter_mut().find(|b| b.mac == mac) {
            if let Some(h) = hostname {
                existing.hostname = Some(h.to_string());
            }
            if existing.kind == BindingKind::Dynamic {
                existing.expires = Some(now + i64::from(lease_time));
            }
            return Some(existing.clone());
        }
        let address = self.free_address(pool, Some(mac))?;
        let binding = Binding {
            mac,
            address,
            pool: pool.name.clone(),
            machine: None,
            hostname: hostname.map(str::to_string),
            kind: BindingKind::Dynamic,
            created: now,
            expires: Some(now + i64::from(lease_time)),
        };
        self.put(binding.clone());
        Some(binding)
    }

    /// Inserts a binding, replacing whatever that client held.
    fn put(&mut self, binding: Binding) {
        self.bindings.retain(|b| b.mac != binding.mac);
        self.bindings.push(binding);
    }

    /// First address of the pool that nobody holds.
    ///
    /// `ignore` is the client being served, so that re-reserving its own
    /// address does not count as a conflict. Only IPv4 is walked: a DHCPv4
    /// pool is the only thing addresses are handed out from, and an IPv6
    /// range is far too large to scan.
    pub fn free_address(&self, pool: &AddressPool, ignore: Option<MacAddress>) -> Option<IpAddr> {
        let taken: HashSet<Ipv4Addr> = self
            .bindings
            .iter()
            .filter(|b| ignore != Some(b.mac))
            .filter_map(|b| b.ipv4())
            .collect();
        let excluded: HashSet<Ipv4Addr> =
            pool.excluded().into_iter().filter_map(|a| match a {
                IpAddr::V4(v) => Some(v),
                IpAddr::V6(_) => None,
            })
            .collect();

        let mut scanned = 0u64;
        for (from, to) in usable_ranges(pool) {
            let (start, end) = (u32::from(from), u32::from(to));
            for raw in start..=end {
                scanned += 1;
                if scanned > SCAN_LIMIT {
                    tracing::warn!(pool = %pool.name, "gave up looking for a free address after {SCAN_LIMIT} tries");
                    return None;
                }
                let candidate = Ipv4Addr::from(raw);
                if !taken.contains(&candidate) && !excluded.contains(&candidate) {
                    return Some(IpAddr::V4(candidate));
                }
            }
        }
        None
    }

    /// How many addresses a pool can hand out and how many are in use, for the
    /// Panel's capacity display.
    ///
    /// Only excluded addresses that fall inside the usable ranges are
    /// subtracted: a gateway outside every range was never counted in.
    pub fn usage(&self, pool: &AddressPool) -> (u64, u64) {
        let ranges = usable_ranges(pool);
        let total: u64 = ranges.iter().map(|(f, t)| u64::from(u32::from(*t) - u32::from(*f)) + 1).sum();
        let excluded = pool
            .excluded()
            .into_iter()
            .filter_map(|a| match a {
                IpAddr::V4(v) => Some(v),
                IpAddr::V6(_) => None,
            })
            .filter(|v| ranges.iter().any(|(f, t)| f <= v && v <= t))
            .count() as u64;
        let used = self.bindings.iter().filter(|b| b.pool == pool.name).count() as u64;
        (total.saturating_sub(excluded), used)
    }
}

/// The IPv4 ranges a pool may allocate from.
///
/// An explicit list of ranges wins. Otherwise the whole subnet is usable,
/// minus its network and broadcast addresses, which [`AddressPool::excluded`]
/// also covers but which are skipped here so a `/24` does not start by
/// offering `.0`.
fn usable_ranges(pool: &AddressPool) -> Vec<(Ipv4Addr, Ipv4Addr)> {
    if !pool.ranges.is_empty() {
        return pool
            .ranges
            .iter()
            .filter_map(|r| match (r.from, r.to) {
                (IpAddr::V4(f), IpAddr::V4(t)) if f <= t => Some((f, t)),
                _ => None,
            })
            .collect();
    }
    match pool.subnet {
        ipnet::IpNet::V4(net) => {
            let (first, last) = (u32::from(net.network()), u32::from(net.broadcast()));
            // A /31 or /32 has no room once the two are removed.
            if last.saturating_sub(first) < 2 {
                return Vec::new();
            }
            vec![(Ipv4Addr::from(first + 1), Ipv4Addr::from(last - 1))]
        }
        ipnet::IpNet::V6(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AddressRange;

    fn pool() -> AddressPool {
        AddressPool {
            name: "public".into(),
            bridge: "vmbr0".into(),
            subnet: "192.0.2.0/24".parse().unwrap(),
            gateway: Some("192.0.2.1".parse().unwrap()),
            ranges: vec![AddressRange { from: "192.0.2.10".parse().unwrap(), to: "192.0.2.12".parse().unwrap() }],
            reserved: vec!["192.0.2.11".parse().unwrap()],
            dns: vec![],
            domain: String::new(),
            lease_time: None,
            vlan: None,
        }
    }

    fn mac(last: u8) -> MacAddress {
        MacAddress([0xBC, 0x24, 0x11, 0, 0, last])
    }

    fn ipam() -> Ipam {
        Ipam { path: PathBuf::from("leases.json"), bindings: Vec::new() }
    }

    #[test]
    fn allocates_the_first_address_that_is_free_and_allowed() {
        let mut i = ipam();
        let p = pool();
        // .10 is first, .11 is reserved, .12 is next.
        let a = i.reserve(&p, mac(1), Some("m1"), None, 0).unwrap();
        assert_eq!(a.address.to_string(), "192.0.2.10");
        let b = i.reserve(&p, mac(2), Some("m2"), None, 0).unwrap();
        assert_eq!(b.address.to_string(), "192.0.2.12");
    }

    #[test]
    fn reports_an_exhausted_pool_rather_than_handing_out_a_duplicate() {
        let mut i = ipam();
        let p = pool();
        i.reserve(&p, mac(1), None, None, 0).unwrap();
        i.reserve(&p, mac(2), None, None, 0).unwrap();
        assert_eq!(i.reserve(&p, mac(3), None, None, 0).unwrap_err(), IpamError::PoolExhausted("public".into()));
    }

    #[test]
    fn refuses_an_address_another_client_holds() {
        let mut i = ipam();
        let p = pool();
        i.reserve(&p, mac(1), Some("m1"), Some("192.0.2.10".parse().unwrap()), 0).unwrap();
        let err = i.reserve(&p, mac(2), Some("m2"), Some("192.0.2.10".parse().unwrap()), 0).unwrap_err();
        assert_eq!(err, IpamError::AlreadyHeld { address: "192.0.2.10".parse().unwrap(), holder: "m1".into() });
    }

    #[test]
    fn re_reserving_for_the_same_client_is_not_a_conflict() {
        let mut i = ipam();
        let p = pool();
        let first = i.reserve(&p, mac(1), Some("m1"), Some("192.0.2.10".parse().unwrap()), 0).unwrap();
        let again = i.reserve(&p, mac(1), Some("m1"), Some("192.0.2.10".parse().unwrap()), 0).unwrap();
        assert_eq!(first.address, again.address);
        assert_eq!(i.all().len(), 1, "a client holds one address, not two");
    }

    #[test]
    fn refuses_addresses_outside_the_pool_or_never_handed_out() {
        let mut i = ipam();
        let p = pool();
        assert!(matches!(
            i.reserve(&p, mac(1), None, Some("10.0.0.5".parse().unwrap()), 0),
            Err(IpamError::OutsidePool { .. })
        ));
        // The gateway is excluded even though it is inside the subnet.
        assert!(matches!(
            i.reserve(&p, mac(1), None, Some("192.0.2.1".parse().unwrap()), 0),
            Err(IpamError::Excluded { .. })
        ));
    }

    #[test]
    fn a_lease_expires_and_a_reservation_does_not() {
        let mut i = ipam();
        let p = pool();
        i.reserve(&p, mac(1), Some("m1"), None, 1_000).unwrap();
        i.lease(&p, mac(2), Some("guest"), 60, 1_000).unwrap();
        assert_eq!(i.all().len(), 2);

        assert_eq!(i.expire(1_030), 0, "nothing has run out yet");
        assert_eq!(i.expire(1_061), 1);
        assert_eq!(i.all().len(), 1);
        assert_eq!(i.all()[0].kind, BindingKind::Reserved);
    }

    #[test]
    fn a_dhcp_client_with_a_reservation_gets_it_and_keeps_it_forever() {
        let mut i = ipam();
        let p = pool();
        let reserved = i.reserve(&p, mac(1), Some("m1"), Some("192.0.2.12".parse().unwrap()), 0).unwrap();
        let answered = i.lease(&p, mac(1), Some("web"), 60, 1_000).unwrap();
        assert_eq!(answered.address, reserved.address);
        assert_eq!(answered.kind, BindingKind::Reserved);
        assert_eq!(answered.expires, None, "a reservation must not start expiring");
        assert_eq!(answered.hostname.as_deref(), Some("web"));
    }

    #[test]
    fn renewing_a_lease_pushes_its_expiry_out() {
        let mut i = ipam();
        let p = pool();
        let first = i.lease(&p, mac(1), None, 60, 1_000).unwrap();
        assert_eq!(first.expires, Some(1_060));
        let renewed = i.lease(&p, mac(1), None, 60, 1_030).unwrap();
        assert_eq!(renewed.address, first.address, "a renewal keeps the address");
        assert_eq!(renewed.expires, Some(1_090));
        assert_eq!(i.all().len(), 1);
    }

    #[test]
    fn releasing_a_machine_frees_everything_it_held() {
        let mut i = ipam();
        // Wide enough that the third client still finds an address.
        let p = AddressPool {
            ranges: vec![AddressRange { from: "192.0.2.10".parse().unwrap(), to: "192.0.2.20".parse().unwrap() }],
            ..pool()
        };
        i.reserve(&p, mac(1), Some("m1"), None, 0).unwrap();
        i.reserve(&p, mac(2), Some("m1"), None, 0).unwrap();
        i.lease(&p, mac(3), None, 60, 0).unwrap();
        assert_eq!(i.release_machine("m1"), 2);
        assert_eq!(i.all().len(), 1, "the lease of another client is untouched");
    }

    #[test]
    fn a_pool_with_no_ranges_uses_its_whole_subnet() {
        let p = AddressPool { ranges: vec![], reserved: vec![], gateway: None, ..pool() };
        let ranges = usable_ranges(&p);
        assert_eq!(ranges, vec![("192.0.2.1".parse().unwrap(), "192.0.2.254".parse().unwrap())]);
        let mut i = ipam();
        assert_eq!(i.reserve(&p, mac(1), None, None, 0).unwrap().address.to_string(), "192.0.2.1");
    }

    #[test]
    fn a_subnet_with_no_room_offers_nothing() {
        let p = AddressPool { subnet: "192.0.2.0/31".parse().unwrap(), ranges: vec![], ..pool() };
        assert!(usable_ranges(&p).is_empty());
        assert_eq!(ipam().free_address(&p, None), None);
    }

    #[test]
    fn usage_counts_what_the_panel_should_show() {
        let mut i = ipam();
        let p = pool();
        // Three addresses in the range, one of them reserved out. The gateway
        // is excluded too but sits outside the range, so it does not count
        // twice.
        assert_eq!(i.usage(&p), (2, 0));
        i.reserve(&p, mac(1), None, None, 0).unwrap();
        assert_eq!(i.usage(&p).1, 1);
    }

    #[test]
    fn bindings_survive_a_save_and_a_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("leases.json");
        let mut written = Ipam::load(&path).unwrap();
        let p = pool();
        written.reserve(&p, mac(1), Some("m1"), None, 1_700_000_000).unwrap();
        written.lease(&p, mac(2), Some("guest"), 60, 1_700_000_000);
        written.save().unwrap();

        let read = Ipam::load(&path).unwrap();
        assert_eq!(read.all().len(), 2);
        let b = read.get(mac(1)).unwrap();
        assert_eq!(b.machine.as_deref(), Some("m1"));
        assert_eq!(b.kind, BindingKind::Reserved);
        assert_eq!(read.get(mac(2)).unwrap().expires, Some(1_700_000_060));
    }

    #[test]
    fn a_missing_file_starts_empty_but_a_corrupt_one_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("none.json");
        assert!(Ipam::load(&missing).unwrap().all().is_empty());

        let broken = dir.path().join("broken.json");
        std::fs::write(&broken, "{ not json").unwrap();
        assert!(Ipam::load(&broken).is_err(), "losing every binding silently would duplicate addresses");
    }
}
