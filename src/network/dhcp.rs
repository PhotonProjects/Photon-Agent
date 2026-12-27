//! The built-in DHCPv4 server.
//!
//! The decision — what to answer a client, with which address and which
//! options — is [`Handler`], which touches no socket and is tested on its
//! own. [`Server`] is only the part that cannot be tested without a bridge:
//! binding one socket per interface and moving bytes.
//!
//! The server is deliberately narrow. It serves the bridges its pools name,
//! it only answers clients the Panel allocated an address to unless told
//! otherwise, and it never tries to be the DHCP server of the whole segment.
//! A node that already runs one keeps running it; this one stays off.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Result, bail};
use ipnet::IpNet;
use tokio::net::UdpSocket;

use crate::config::{AddressPool, ClientPolicy, DhcpConfiguration, NetworkConfiguration};
use crate::hypervisor::types::MacAddress;
use crate::network::ipam::{Binding, BindingKind, Ipam};
use crate::network::packet::{Message, MessageKind, Reply, mask_of, option};

/// The port a client listens on. Fixed by the protocol, unlike the server's.
const CLIENT_PORT: u16 = 68;
/// Largest packet accepted. A DHCP message is far smaller; anything above
/// this is not one.
const BUFFER: usize = 1500;
/// How often leases that nobody renewed are swept out.
const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// Where a reply has to go.
///
/// A client that has no address yet cannot be reached by unicast, because
/// answering it would need an ARP entry for an address it does not hold yet.
/// Rather than inject one through a raw socket, those replies are broadcast,
/// which every client accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// Back through the relay agent that forwarded the request.
    Relay(Ipv4Addr),
    /// Straight to a client that already holds a working address.
    Unicast(Ipv4Addr),
    /// To the segment.
    Broadcast,
}

impl Target {
    /// The address to send to. A relay listens on the server port, a client
    /// always on 68.
    pub fn socket_addr(self, server_port: u16) -> SocketAddrV4 {
        match self {
            Target::Relay(a) => SocketAddrV4::new(a, server_port),
            Target::Unicast(a) => SocketAddrV4::new(a, CLIENT_PORT),
            Target::Broadcast => SocketAddrV4::new(Ipv4Addr::BROADCAST, CLIENT_PORT),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Response {
    pub target: Target,
    pub kind: MessageKind,
    /// The address handed out, for the log line.
    pub address: Option<Ipv4Addr>,
    pub packet: Vec<u8>,
}

/// What handling a message came to.
#[derive(Debug, Default)]
pub struct Outcome {
    pub response: Option<Response>,
    /// Whether the bindings changed and have to be written back.
    pub changed: bool,
}

/// Answers clients on one bridge.
pub struct Handler<'a> {
    pub dhcp: &'a DhcpConfiguration,
    /// Pools attached to this bridge.
    pub pools: Vec<&'a AddressPool>,
    /// The agent's own address on this bridge, which is also the DHCP server
    /// identifier clients will quote back.
    pub server: Ipv4Addr,
}

impl<'a> Handler<'a> {
    pub fn new(network: &'a NetworkConfiguration, bridge: &str, server: Ipv4Addr) -> Self {
        Self { dhcp: &network.dhcp, pools: network.pools_for(bridge).collect(), server }
    }

    /// Decides what to do with one message.
    pub fn respond(&self, ipam: &mut Ipam, msg: &Message, now: i64) -> Outcome {
        let mut changed = ipam.expire(now) > 0;

        let existing = ipam.get(msg.mac).cloned();
        if !self.allowed(msg.mac, existing.as_ref().and_then(|b| b.machine.as_deref())) {
            tracing::debug!(mac = %msg.mac, kind = msg.kind.as_str(), "ignoring a DHCP client that is not allowed");
            return Outcome { response: None, changed };
        }

        let response = match msg.kind {
            MessageKind::Discover => self.discover(ipam, msg, existing.as_ref(), now, &mut changed),
            MessageKind::Request => self.request(ipam, msg, existing.as_ref(), now, &mut changed),
            MessageKind::Release => {
                self.release(ipam, msg, existing.as_ref(), &mut changed);
                None
            }
            MessageKind::Decline => {
                self.decline(ipam, msg, existing.as_ref(), &mut changed);
                None
            }
            MessageKind::Inform => self.inform(msg, existing.as_ref()),
            // Replies from a server. Another one answering on this bridge is
            // worth knowing about, but not worth answering.
            MessageKind::Offer | MessageKind::Ack | MessageKind::Nak => None,
        };
        Outcome { response, changed }
    }

    /// A client looking for a server.
    fn discover(
        &self,
        ipam: &mut Ipam,
        msg: &Message,
        existing: Option<&Binding>,
        now: i64,
        changed: &mut bool,
    ) -> Option<Response> {
        if existing.is_none() && self.dhcp.policy != ClientPolicy::Dynamic {
            tracing::debug!(mac = %msg.mac, "no address is allocated to this client and the pool does not lend any");
            return None;
        }
        let pool = self.pool_for(msg, existing)?;
        // The offer is written down straight away rather than kept in a
        // separate table of pending offers: two clients discovering at once
        // must not be offered the same address, and a lease that is never
        // taken up expires on its own.
        let binding = ipam.lease(pool, msg.mac, msg.hostname.as_deref(), pool.lease_time(self.dhcp), now)?;
        *changed = true;
        Some(self.offer(msg, pool, &binding, MessageKind::Offer))
    }

    /// A client taking an address, renewing it, or asking for the one it had
    /// before a reboot.
    fn request(
        &self,
        ipam: &mut Ipam,
        msg: &Message,
        existing: Option<&Binding>,
        now: i64,
        changed: &mut bool,
    ) -> Option<Response> {
        // The client is answering someone else's offer.
        if let Some(chosen) = msg.server_id
            && chosen != self.server
        {
            tracing::debug!(mac = %msg.mac, %chosen, "the client picked another DHCP server");
            return None;
        }

        let wanted = msg.requested_address.filter(|a| !a.is_unspecified()).unwrap_or(msg.client_address);
        let Some(binding) = existing else {
            return self.nak(msg, "this agent has no address allocated to you");
        };
        let held = binding.ipv4()?;
        if !wanted.is_unspecified() && wanted != held {
            // The client insists on an address that is not the one it holds.
            // Saying so is the whole point of a NAK: it restarts the client
            // instead of leaving it with an address nothing routes.
            return self.nak(msg, "that address is not the one allocated to you");
        }

        let pool = self.pool_for(msg, Some(binding))?;
        let binding = ipam.lease(pool, msg.mac, msg.hostname.as_deref(), pool.lease_time(self.dhcp), now)?;
        *changed = true;
        Some(self.offer(msg, pool, &binding, MessageKind::Ack))
    }

    /// A client giving its address back.
    ///
    /// Only a lease is dropped. A reservation belongs to the Panel, not to
    /// the guest: a machine that releases its address on shutdown must find
    /// the same one when it boots again.
    fn release(&self, ipam: &mut Ipam, msg: &Message, existing: Option<&Binding>, changed: &mut bool) {
        let Some(binding) = existing else { return };
        if binding.kind == BindingKind::Reserved {
            tracing::debug!(mac = %msg.mac, address = %binding.address, "keeping a reserved address a client released");
            return;
        }
        tracing::info!(mac = %msg.mac, address = %binding.address, "a client released its address");
        ipam.release(msg.mac);
        *changed = true;
    }

    /// A client reporting that the address is already used by someone else.
    fn decline(&self, ipam: &mut Ipam, msg: &Message, existing: Option<&Binding>, changed: &mut bool) {
        let Some(binding) = existing else { return };
        if binding.kind == BindingKind::Reserved {
            // Handing it out again would only repeat the conflict, but the
            // Panel owns this address and only it can move the machine.
            tracing::error!(
                mac = %msg.mac,
                address = %binding.address,
                machine = binding.machine.as_deref().unwrap_or("-"),
                "a reserved address is already in use on the bridge"
            );
            return;
        }
        tracing::warn!(mac = %msg.mac, address = %binding.address, "a client declined a leased address");
        ipam.release(msg.mac);
        *changed = true;
    }

    /// A client that configured its address by hand and only wants options.
    fn inform(&self, msg: &Message, existing: Option<&Binding>) -> Option<Response> {
        if msg.client_address.is_unspecified() {
            return None;
        }
        let pool = self.pool_for(msg, existing)?;
        let mut reply = Reply::new(msg, MessageKind::Ack, self.server);
        // No address and no lease time: the client did not ask for one and
        // RFC 2131 forbids sending either in reply to a DHCPINFORM.
        self.options(&mut reply, msg, pool, None);
        Some(Response {
            target: Target::Unicast(msg.client_address),
            kind: MessageKind::Ack,
            address: None,
            packet: reply.finish(),
        })
    }

    /// Builds an OFFER or an ACK for a binding.
    fn offer(&self, msg: &Message, pool: &AddressPool, binding: &Binding, kind: MessageKind) -> Response {
        let address = binding.ipv4().unwrap_or(Ipv4Addr::UNSPECIFIED);
        let mut reply = Reply::new(msg, kind, self.server);
        reply.your_address(address);
        if let Some(name) = &binding.hostname
            && msg.wants(option::HOSTNAME)
        {
            reply.option_str(option::HOSTNAME, name);
        }
        self.options(&mut reply, msg, pool, Some(pool.lease_time(self.dhcp)));
        Response { target: self.target(msg), kind, address: Some(address), packet: reply.finish() }
    }

    fn nak(&self, msg: &Message, reason: &str) -> Option<Response> {
        if !self.dhcp.authoritative {
            // Another server on the bridge may well know this client. Saying
            // no on its behalf would break it.
            tracing::debug!(mac = %msg.mac, reason, "staying quiet instead of refusing a DHCP request");
            return None;
        }
        let mut reply = Reply::new(msg, MessageKind::Nak, self.server);
        reply.option_str(option::MESSAGE, reason);
        // A NAK goes to the segment: the client's address is precisely what
        // is being refused, so it cannot be used to reach it.
        let target = match msg.relay.is_unspecified() {
            true => Target::Broadcast,
            false => Target::Relay(msg.relay),
        };
        Some(Response { target, kind: MessageKind::Nak, address: None, packet: reply.finish() })
    }

    /// The options every reply carries, as far as the client asked for them.
    fn options(&self, reply: &mut Reply, msg: &Message, pool: &AddressPool, lease: Option<u32>) {
        if let IpNet::V4(net) = pool.subnet {
            // The mask is not optional: a client without one cannot use the
            // address at all.
            reply.option_address(option::SUBNET_MASK, mask_of(net.prefix_len()));
            if msg.wants(option::BROADCAST) {
                reply.option_address(option::BROADCAST, net.broadcast());
            }
        }
        if msg.wants(option::ROUTER)
            && let Some(std::net::IpAddr::V4(gateway)) = pool.gateway
        {
            reply.option_address(option::ROUTER, gateway);
        }
        if msg.wants(option::DNS) {
            let servers: Vec<Ipv4Addr> = pool
                .dns
                .iter()
                .filter_map(|a| match a {
                    std::net::IpAddr::V4(v) => Some(*v),
                    std::net::IpAddr::V6(_) => None,
                })
                .collect();
            reply.option_addresses(option::DNS, &servers);
        }
        if msg.wants(option::DOMAIN_NAME) && !pool.domain.is_empty() {
            reply.option_str(option::DOMAIN_NAME, &pool.domain);
        }
        // A bridge carrying VXLAN or a tunnel has less room than the 1500
        // bytes a guest assumes, and the guest has no other way to learn it.
        if msg.wants(option::MTU)
            && let Some(mtu) = pool.mtu
        {
            reply.option_u16(option::MTU, mtu);
        }
        if let Some(seconds) = lease {
            reply.option_u32(option::LEASE_TIME, seconds);
            // T1 and T2, the moments a client starts renewing and then
            // looking for any server at all (RFC 2131, section 4.4.5).
            reply.option_u32(option::RENEWAL_TIME, seconds / 2);
            reply.option_u32(option::REBINDING_TIME, (u64::from(seconds) * 7 / 8) as u32);
        }
    }

    /// Where the reply to a request goes.
    fn target(&self, msg: &Message) -> Target {
        if !msg.relay.is_unspecified() {
            return Target::Relay(msg.relay);
        }
        if !msg.broadcast && !msg.client_address.is_unspecified() {
            return Target::Unicast(msg.client_address);
        }
        Target::Broadcast
    }

    /// The pool an answer should come from.
    ///
    /// A relayed request is placed by the relay's own address, which is the
    /// gateway of the subnet the client sits on. Otherwise the client is on
    /// this bridge, and the pool it already belongs to wins over everything
    /// else so that an address never moves underneath a running machine.
    fn pool_for(&self, msg: &Message, binding: Option<&Binding>) -> Option<&'a AddressPool> {
        if !msg.relay.is_unspecified() {
            let relay = std::net::IpAddr::V4(msg.relay);
            return self.pools.iter().copied().find(|p| p.contains(relay));
        }
        if let Some(b) = binding {
            if let Some(p) = self.pools.iter().copied().find(|p| p.name == b.pool) {
                return Some(p);
            }
            if let Some(p) = self.pools.iter().copied().find(|p| p.contains(b.address)) {
                return Some(p);
            }
        }
        let server = std::net::IpAddr::V4(self.server);
        self.pools.iter().copied().find(|p| p.contains(server)).or_else(|| self.pools.first().copied())
    }

    /// Whether this client may be answered at all.
    fn allowed(&self, mac: MacAddress, machine: Option<&str>) -> bool {
        if listed(&self.dhcp.denylist, mac, machine) {
            return false;
        }
        self.dhcp.allowlist.is_empty() || listed(&self.dhcp.allowlist, mac, machine)
    }
}

/// Whether a client matches a list entry.
///
/// Entries are written as a MAC address or as a machine identifier, in
/// whatever punctuation the Panel or a human used. Both sides are reduced to
/// their letters and digits, which makes `BC:24:11:00:00:01`,
/// `bc-24-11-00-00-01` and `bc24110000 01` the same entry, and cannot confuse
/// a MAC with a machine identifier since one is twelve characters and the
/// other thirty-two.
fn listed(list: &[String], mac: MacAddress, machine: Option<&str>) -> bool {
    let mac = squash(&mac.to_string());
    let machine = machine.map(squash);
    list.iter().any(|entry| {
        let entry = squash(entry);
        !entry.is_empty() && (entry == mac || Some(&entry) == machine.as_ref())
    })
}

fn squash(value: &str) -> String {
    value.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect()
}

/// The DHCP service: one socket per bridge, and the bindings they share.
pub struct Server {
    network: NetworkConfiguration,
    ipam: Arc<Mutex<Ipam>>,
}

impl Server {
    pub fn new(network: NetworkConfiguration, ipam: Arc<Mutex<Ipam>>) -> Self {
        Self { network, ipam }
    }

    /// Serves until the task is dropped.
    ///
    /// An interface that cannot be served is logged and skipped rather than
    /// taken as fatal: one misconfigured bridge must not cost the machines on
    /// the others their addresses.
    pub async fn run(self: Arc<Self>) -> Result<()> {
        let port = self.network.dhcp.port;
        let mut tasks = Vec::new();
        for bridge in self.network.dhcp_interfaces() {
            let Some(address) = sys::interface_address(&bridge) else {
                tracing::warn!(%bridge, "skipping a bridge with no IPv4 address of its own");
                continue;
            };
            let socket = match sys::bind(&bridge, port) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(%bridge, error = %e, "unable to serve DHCP on this bridge");
                    continue;
                }
            };
            tracing::info!(%bridge, server = %address, port, "serving DHCP");
            tasks.push(tokio::spawn(Arc::clone(&self).serve(bridge, address, socket)));
        }
        if tasks.is_empty() {
            bail!("the DHCP server was enabled but no bridge could be served");
        }
        tasks.push(tokio::spawn(Arc::clone(&self).sweep()));
        for task in tasks {
            let _ = task.await;
        }
        Ok(())
    }

    /// Drops leases nobody renewed, so an idle pool does not stay full of
    /// clients that left.
    async fn sweep(self: Arc<Self>) {
        loop {
            tokio::time::sleep(SWEEP_INTERVAL).await;
            let mut ipam = self.bindings();
            let dropped = ipam.expire(now());
            if dropped > 0 {
                tracing::info!(dropped, "expired DHCP leases");
                if let Err(e) = ipam.save() {
                    tracing::error!(error = %e, "unable to write the lease file");
                }
            }
        }
    }

    async fn serve(self: Arc<Self>, bridge: String, address: Ipv4Addr, socket: UdpSocket) {
        let port = self.network.dhcp.port;
        let mut buffer = vec![0u8; BUFFER];
        loop {
            let read = match socket.recv_from(&mut buffer).await {
                Ok((n, _)) => n,
                Err(e) => {
                    // A socket that keeps failing would spin; a transient
                    // error must not kill the bridge either.
                    tracing::warn!(%bridge, error = %e, "DHCP receive failed");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Some(message) = Message::parse(&buffer[..read]) else {
                continue;
            };

            let outcome = {
                let handler = Handler::new(&self.network, &bridge, address);
                let mut ipam = self.bindings();
                let outcome = handler.respond(&mut ipam, &message, now());
                if outcome.changed
                    && let Err(e) = ipam.save()
                {
                    tracing::error!(error = %e, "unable to write the lease file");
                }
                outcome
            };

            let Some(response) = outcome.response else { continue };
            tracing::debug!(
                %bridge,
                mac = %message.mac,
                asked = message.kind.as_str(),
                answered = response.kind.as_str(),
                address = response.address.map(|a| a.to_string()).unwrap_or_default(),
                "answered a DHCP client"
            );
            let destination = response.target.socket_addr(port);
            if let Err(e) = socket.send_to(&response.packet, destination).await {
                tracing::warn!(%bridge, %destination, error = %e, "unable to send a DHCP reply");
            }
        }
    }

    /// The bindings, recovering a lock a panicking task poisoned: a poisoned
    /// lock would otherwise take DHCP down for good.
    fn bindings(&self) -> MutexGuard<'_, Ipam> {
        self.ipam.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Socket setup, which has no portable form.
///
/// One socket per bridge, each bound to the wildcard address on the server
/// port and pinned to its interface, so a reply always leaves by the bridge
/// the request came in on and the pools of one bridge never answer another.
#[cfg(target_os = "linux")]
mod sys {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::os::fd::{AsRawFd, OwnedFd};

    use anyhow::{Context, Result};
    use tokio::net::UdpSocket;

    pub fn bind(interface: &str, port: u16) -> Result<UdpSocket> {
        use rustix::net::{AddressFamily, SocketFlags, SocketType, socket_with, sockopt};

        let socket =
            socket_with(AddressFamily::INET, SocketType::DGRAM, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK, None)
                .context("unable to create the DHCP socket")?;
        sockopt::set_socket_reuseaddr(&socket, true)?;
        // Every bridge binds the same port; the kernel tells them apart by
        // the interface each one is pinned to.
        sockopt::set_socket_reuseport(&socket, true)?;
        // Needed to answer a client that has no address yet.
        sockopt::set_socket_broadcast(&socket, true)?;
        bind_to_device(&socket, interface)?;
        rustix::net::bind(&socket, &SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))
            .with_context(|| format!("unable to bind UDP port {port}"))?;

        UdpSocket::from_std(std::net::UdpSocket::from(socket)).context("unable to register the DHCP socket")
    }

    /// `SO_BINDTODEVICE`, which rustix does not wrap.
    fn bind_to_device(socket: &OwnedFd, interface: &str) -> Result<()> {
        let name = interface.as_bytes();
        anyhow::ensure!(name.len() < libc::IFNAMSIZ, "the interface name {interface} is too long");
        // SAFETY: the pointer and the length describe `name`, which lives
        // until the call returns, and the option is a plain byte string.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),
                name.len() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("unable to bind the DHCP socket to {interface}"));
        }
        Ok(())
    }

    /// The node's own IPv4 address on an interface, which is the DHCP server
    /// identifier clients quote back.
    pub fn interface_address(interface: &str) -> Option<Ipv4Addr> {
        let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: the call fills `list` with a list it allocated, freed below.
        if unsafe { libc::getifaddrs(&mut list) } != 0 {
            return None;
        }
        let mut found = None;
        let mut entry = list;
        while !entry.is_null() {
            // SAFETY: the list is well formed for as long as it is not freed.
            let current = unsafe { &*entry };
            entry = current.ifa_next;
            if current.ifa_name.is_null() || current.ifa_addr.is_null() {
                continue;
            }
            // SAFETY: a non-null `ifa_name` is a C string owned by the list.
            let name = unsafe { std::ffi::CStr::from_ptr(current.ifa_name) };
            if name.to_bytes() != interface.as_bytes() {
                continue;
            }
            // SAFETY: `ifa_addr` points at a `sockaddr` whose family tells
            // which larger struct it really is.
            let family = unsafe { (*current.ifa_addr).sa_family };
            if i32::from(family) != libc::AF_INET {
                continue;
            }
            // SAFETY: the family says this is a `sockaddr_in`.
            let address = unsafe { &*current.ifa_addr.cast::<libc::sockaddr_in>() };
            found = Some(Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)));
            break;
        }
        // SAFETY: `list` came from `getifaddrs` and is freed exactly once.
        unsafe { libc::freeifaddrs(list) };
        found
    }
}

/// The agent only ever runs on a hypervisor node, which is Linux. These exist
/// so the rest of the crate — and its tests — still build anywhere else.
#[cfg(not(target_os = "linux"))]
mod sys {
    use std::net::Ipv4Addr;

    use anyhow::{Result, bail};
    use tokio::net::UdpSocket;

    pub fn bind(_interface: &str, _port: u16) -> Result<UdpSocket> {
        bail!("the DHCP server is only supported on Linux");
    }

    pub fn interface_address(_interface: &str) -> Option<Ipv4Addr> {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::config::AddressRange;

    const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    fn pool() -> AddressPool {
        AddressPool {
            name: "public".into(),
            bridge: "vmbr0".into(),
            subnet: "192.0.2.0/24".parse().unwrap(),
            gateway: Some(IpAddr::V4(SERVER)),
            ranges: vec![AddressRange { from: "192.0.2.10".parse().unwrap(), to: "192.0.2.11".parse().unwrap() }],
            reserved: vec![],
            dns: vec!["192.0.2.53".parse().unwrap()],
            domain: "photon.test".into(),
            lease_time: Some(600),
            vlan: None,
            mtu: None,
        }
    }

    fn network(dhcp: DhcpConfiguration) -> NetworkConfiguration {
        NetworkConfiguration { dhcp, pools: vec![pool()] }
    }

    fn ipam() -> Ipam {
        Ipam::default()
    }

    fn mac(last: u8) -> MacAddress {
        MacAddress([0xBC, 0x24, 0x11, 0, 0, last])
    }

    /// A client message, built the way a client would send it.
    fn message(kind: MessageKind, mac: MacAddress) -> Message {
        let mut buf = vec![0u8; 240];
        buf[0] = 1; // BOOTREQUEST
        buf[1] = 1; // Ethernet
        buf[2] = 6; // six byte addresses
        buf[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        buf[28..34].copy_from_slice(&mac.octets());
        buf[236..240].copy_from_slice(&[99, 130, 83, 99]);
        buf.extend_from_slice(&[53, 1, kind.as_u8()]);
        buf.push(255);
        Message::parse(&buf).expect("the test built a valid packet")
    }

    /// Reads one option back out of a reply.
    fn option_of(packet: &[u8], code: u8) -> Option<Vec<u8>> {
        let mut data = &packet[240..];
        while let Some((&c, rest)) = data.split_first() {
            if c == 255 {
                return None;
            }
            if c == 0 {
                data = rest;
                continue;
            }
            let (&len, rest) = rest.split_first()?;
            let len = len as usize;
            if c == code {
                return Some(rest[..len].to_vec());
            }
            data = &rest[len..];
        }
        None
    }

    fn yiaddr(packet: &[u8]) -> Ipv4Addr {
        Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19])
    }

    #[test]
    fn an_unknown_client_gets_nothing_unless_the_pool_lends() {
        let net = network(DhcpConfiguration { policy: ClientPolicy::Allocated, ..Default::default() });
        let handler = Handler::new(&net, "vmbr0", SERVER);
        let mut store = ipam();
        let out = handler.respond(&mut store, &message(MessageKind::Discover, mac(1)), 0);
        assert!(out.response.is_none(), "the default policy only serves machines the Panel allocated");

        let net = network(DhcpConfiguration { policy: ClientPolicy::Dynamic, ..Default::default() });
        let handler = Handler::new(&net, "vmbr0", SERVER);
        let out = handler.respond(&mut store, &message(MessageKind::Discover, mac(1)), 0);
        let reply = out.response.expect("a lending pool answers an unknown client");
        assert_eq!(reply.kind, MessageKind::Offer);
        assert!(out.changed);
    }

    #[test]
    fn a_machine_the_panel_allocated_is_offered_its_own_address() {
        let net = network(DhcpConfiguration::default());
        let mut store = ipam();
        store.reserve(&net.pools[0], mac(1), Some("m1"), Some("192.0.2.11".parse().unwrap()), 0).unwrap();

        let handler = Handler::new(&net, "vmbr0", SERVER);
        let out = handler.respond(&mut store, &message(MessageKind::Discover, mac(1)), 0);
        let reply = out.response.unwrap();
        assert_eq!(reply.kind, MessageKind::Offer);
        assert_eq!(reply.address, Some("192.0.2.11".parse().unwrap()));
        assert_eq!(yiaddr(&reply.packet), "192.0.2.11".parse::<Ipv4Addr>().unwrap());
    }

    #[test]
    fn an_offer_carries_the_mask_gateway_dns_domain_and_lease() {
        let net = network(DhcpConfiguration::default());
        let mut store = ipam();
        store.reserve(&net.pools[0], mac(1), Some("m1"), None, 0).unwrap();
        let handler = Handler::new(&net, "vmbr0", SERVER);
        let packet = handler.respond(&mut store, &message(MessageKind::Discover, mac(1)), 0).response.unwrap().packet;

        assert_eq!(option_of(&packet, option::MESSAGE_TYPE), Some(vec![2]));
        assert_eq!(option_of(&packet, option::SERVER_ID), Some(SERVER.octets().to_vec()));
        assert_eq!(option_of(&packet, option::SUBNET_MASK), Some(vec![255, 255, 255, 0]));
        assert_eq!(option_of(&packet, option::ROUTER), Some(vec![192, 0, 2, 1]));
        assert_eq!(option_of(&packet, option::DNS), Some(vec![192, 0, 2, 53]));
        assert_eq!(option_of(&packet, option::DOMAIN_NAME), Some(b"photon.test".to_vec()));
        assert_eq!(option_of(&packet, option::LEASE_TIME), Some(600u32.to_be_bytes().to_vec()));
        assert_eq!(option_of(&packet, option::RENEWAL_TIME), Some(300u32.to_be_bytes().to_vec()));
        assert_eq!(option_of(&packet, option::REBINDING_TIME), Some(525u32.to_be_bytes().to_vec()));
        assert!(packet.len() >= 300, "a reply is padded to what every client accepts");
    }

    #[test]
    fn a_request_for_the_right_address_is_acknowledged() {
        let net = network(DhcpConfiguration::default());
        let mut store = ipam();
        let held = store.reserve(&net.pools[0], mac(1), Some("m1"), None, 0).unwrap();
        let handler = Handler::new(&net, "vmbr0", SERVER);

        let mut msg = message(MessageKind::Request, mac(1));
        msg.requested_address = held.ipv4();
        let reply = handler.respond(&mut store, &msg, 0).response.unwrap();
        assert_eq!(reply.kind, MessageKind::Ack);
        assert_eq!(reply.address, held.ipv4());
    }

    #[test]
    fn a_request_for_another_address_is_refused() {
        let net = network(DhcpConfiguration::default());
        let mut store = ipam();
        store.reserve(&net.pools[0], mac(1), Some("m1"), Some("192.0.2.10".parse().unwrap()), 0).unwrap();
        let handler = Handler::new(&net, "vmbr0", SERVER);

        let mut msg = message(MessageKind::Request, mac(1));
        msg.requested_address = Some("192.0.2.99".parse().unwrap());
        let reply = handler.respond(&mut store, &msg, 0).response.unwrap();
        assert_eq!(reply.kind, MessageKind::Nak);
        assert_eq!(reply.target, Target::Broadcast);
        assert_eq!(yiaddr(&reply.packet), Ipv4Addr::UNSPECIFIED, "a refusal hands out no address");
    }

    #[test]
    fn a_server_that_is_not_authoritative_stays_quiet_instead_of_refusing() {
        let net = network(DhcpConfiguration { authoritative: false, ..Default::default() });
        let handler = Handler::new(&net, "vmbr0", SERVER);
        let mut store = ipam();
        let out = handler.respond(&mut store, &message(MessageKind::Request, mac(1)), 0);
        assert!(out.response.is_none());
    }

    #[test]
    fn a_request_meant_for_another_server_is_left_alone() {
        let net = network(DhcpConfiguration::default());
        let mut store = ipam();
        store.reserve(&net.pools[0], mac(1), Some("m1"), None, 0).unwrap();
        let handler = Handler::new(&net, "vmbr0", SERVER);

        let mut msg = message(MessageKind::Request, mac(1));
        msg.server_id = Some("192.0.2.200".parse().unwrap());
        assert!(handler.respond(&mut store, &msg, 0).response.is_none());
    }

    #[test]
    fn releasing_frees_a_lease_and_keeps_a_reservation() {
        let net = network(DhcpConfiguration { policy: ClientPolicy::Dynamic, ..Default::default() });
        let handler = Handler::new(&net, "vmbr0", SERVER);
        let mut store = ipam();
        store.reserve(&net.pools[0], mac(1), Some("m1"), Some("192.0.2.10".parse().unwrap()), 0).unwrap();
        store.lease(&net.pools[0], mac(2), None, 600, 0).unwrap();

        handler.respond(&mut store, &message(MessageKind::Release, mac(1)), 0);
        assert!(store.get(mac(1)).is_some(), "the Panel owns a reservation, not the guest");

        let out = handler.respond(&mut store, &message(MessageKind::Release, mac(2)), 0);
        assert!(out.changed);
        assert!(store.get(mac(2)).is_none());
    }

    #[test]
    fn a_denied_client_is_never_answered() {
        let net = network(DhcpConfiguration {
            policy: ClientPolicy::Dynamic,
            denylist: vec!["bc-24-11-00-00-01".into()],
            ..Default::default()
        });
        let handler = Handler::new(&net, "vmbr0", SERVER);
        let mut store = ipam();
        assert!(handler.respond(&mut store, &message(MessageKind::Discover, mac(1)), 0).response.is_none());
        assert!(handler.respond(&mut store, &message(MessageKind::Discover, mac(2)), 0).response.is_some());
    }

    #[test]
    fn an_allowlist_keeps_everything_else_out() {
        let net = network(DhcpConfiguration {
            policy: ClientPolicy::Dynamic,
            allowlist: vec!["BC:24:11:00:00:02".into()],
            ..Default::default()
        });
        let handler = Handler::new(&net, "vmbr0", SERVER);
        let mut store = ipam();
        assert!(handler.respond(&mut store, &message(MessageKind::Discover, mac(1)), 0).response.is_none());
        assert!(handler.respond(&mut store, &message(MessageKind::Discover, mac(2)), 0).response.is_some());
    }

    #[test]
    fn a_list_matches_a_machine_as_well_as_a_mac() {
        let uuid = "7f1d9a4e-0b2c-4e5a-9d3f-1c2b3a4d5e6f";
        let net = network(DhcpConfiguration { denylist: vec![uuid.into()], ..Default::default() });
        let handler = Handler::new(&net, "vmbr0", SERVER);
        let mut store = ipam();
        store.reserve(&net.pools[0], mac(1), Some(uuid), None, 0).unwrap();
        assert!(handler.respond(&mut store, &message(MessageKind::Discover, mac(1)), 0).response.is_none());
    }

    #[test]
    fn a_relayed_request_is_answered_through_the_relay() {
        let net = network(DhcpConfiguration { policy: ClientPolicy::Dynamic, ..Default::default() });
        let handler = Handler::new(&net, "vmbr0", SERVER);
        let mut store = ipam();
        let mut msg = message(MessageKind::Discover, mac(1));
        msg.relay = "192.0.2.254".parse().unwrap();
        let reply = handler.respond(&mut store, &msg, 0).response.unwrap();
        assert_eq!(reply.target, Target::Relay("192.0.2.254".parse().unwrap()));
        assert_eq!(reply.target.socket_addr(67).port(), 67, "a relay listens on the server port");
    }

    #[test]
    fn a_renewing_client_is_answered_by_unicast() {
        let net = network(DhcpConfiguration::default());
        let mut store = ipam();
        let held = store.reserve(&net.pools[0], mac(1), Some("m1"), None, 0).unwrap();
        let handler = Handler::new(&net, "vmbr0", SERVER);

        let mut msg = message(MessageKind::Request, mac(1));
        msg.client_address = held.ipv4().unwrap();
        let reply = handler.respond(&mut store, &msg, 0).response.unwrap();
        assert_eq!(reply.target, Target::Unicast(held.ipv4().unwrap()));
        assert_eq!(reply.target.socket_addr(67).port(), 68, "a client always listens on 68");
    }

    #[test]
    fn a_client_that_cannot_take_a_unicast_is_broadcast_to() {
        let net = network(DhcpConfiguration::default());
        let mut store = ipam();
        let held = store.reserve(&net.pools[0], mac(1), Some("m1"), None, 0).unwrap();
        let handler = Handler::new(&net, "vmbr0", SERVER);

        let mut msg = message(MessageKind::Request, mac(1));
        msg.client_address = held.ipv4().unwrap();
        msg.broadcast = true;
        let reply = handler.respond(&mut store, &msg, 0).response.unwrap();
        assert_eq!(reply.target, Target::Broadcast);
    }

    #[test]
    fn an_inform_answers_with_options_but_no_address() {
        let net = network(DhcpConfiguration::default());
        let handler = Handler::new(&net, "vmbr0", SERVER);
        let mut store = ipam();
        let mut msg = message(MessageKind::Inform, mac(1));
        msg.client_address = "192.0.2.77".parse().unwrap();
        let reply = handler.respond(&mut store, &msg, 0).response.unwrap();
        assert_eq!(reply.kind, MessageKind::Ack);
        assert_eq!(yiaddr(&reply.packet), Ipv4Addr::UNSPECIFIED);
        assert_eq!(option_of(&reply.packet, option::LEASE_TIME), None, "RFC 2131 forbids a lease time here");
        assert_eq!(option_of(&reply.packet, option::DOMAIN_NAME), Some(b"photon.test".to_vec()));
    }

    #[test]
    fn a_client_only_gets_the_options_it_asked_for() {
        let net = network(DhcpConfiguration::default());
        let mut store = ipam();
        store.reserve(&net.pools[0], mac(1), Some("m1"), None, 0).unwrap();
        let handler = Handler::new(&net, "vmbr0", SERVER);

        let mut msg = message(MessageKind::Discover, mac(1));
        msg.parameter_list = vec![option::SUBNET_MASK, option::ROUTER];
        let packet = handler.respond(&mut store, &msg, 0).response.unwrap().packet;
        assert!(option_of(&packet, option::ROUTER).is_some());
        assert_eq!(option_of(&packet, option::DNS), None);
        assert_eq!(option_of(&packet, option::DOMAIN_NAME), None);
        // The mask and the lease are sent whether or not they were asked for:
        // a client cannot use the address without them.
        assert!(option_of(&packet, option::SUBNET_MASK).is_some());
        assert!(option_of(&packet, option::LEASE_TIME).is_some());
    }

    #[test]
    fn a_pool_with_an_mtu_hands_it_to_a_client_that_asks() {
        let mut net = network(DhcpConfiguration::default());
        net.pools[0].mtu = Some(1450);
        let mut store = ipam();
        store.reserve(&net.pools[0], mac(1), Some("m1"), None, 0).unwrap();
        let handler = Handler::new(&net, "vmbr0", SERVER);

        let mut msg = message(MessageKind::Discover, mac(1));
        msg.parameter_list = vec![option::MTU];
        let packet = handler.respond(&mut store, &msg, 0).response.unwrap().packet;
        assert_eq!(option_of(&packet, option::MTU), Some(1450u16.to_be_bytes().to_vec()));

        // A pool that does not set one leaves the client on its own default.
        net.pools[0].mtu = None;
        let handler = Handler::new(&net, "vmbr0", SERVER);
        let packet = handler.respond(&mut store, &msg, 0).response.unwrap().packet;
        assert_eq!(option_of(&packet, option::MTU), None);
    }

    #[test]
    fn a_lease_that_ran_out_is_swept_while_answering() {
        let net = network(DhcpConfiguration { policy: ClientPolicy::Dynamic, ..Default::default() });
        let handler = Handler::new(&net, "vmbr0", SERVER);
        let mut store = ipam();
        store.lease(&net.pools[0], mac(9), None, 600, 0).unwrap();
        let out = handler.respond(&mut store, &message(MessageKind::Discover, mac(1)), 10_000);
        assert!(out.changed);
        assert!(store.get(mac(9)).is_none(), "the old lease went back to the pool");
    }

    #[test]
    fn a_server_reply_from_another_server_is_not_answered() {
        let net = network(DhcpConfiguration { policy: ClientPolicy::Dynamic, ..Default::default() });
        let handler = Handler::new(&net, "vmbr0", SERVER);
        let mut store = ipam();
        for kind in [MessageKind::Offer, MessageKind::Ack, MessageKind::Nak] {
            assert!(handler.respond(&mut store, &message(kind, mac(1)), 0).response.is_none());
        }
    }
}
