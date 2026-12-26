//! DHCPv4 on the wire (RFC 2131 and RFC 2132).
//!
//! Written out rather than taken from a crate: the agent needs a handful of
//! options, the format has not changed since 1997, and parsing untrusted
//! packets from a bridge full of other people's virtual machines is exactly
//! the code worth owning and testing.
//!
//! Every length is checked against what is actually there. A truncated or
//! malformed packet returns `None` and is dropped, never a panic: anything on
//! that bridge can send whatever it likes to port 67.

use std::net::Ipv4Addr;

use crate::hypervisor::types::MacAddress;

/// Smallest packet that still has the fixed header and the magic cookie.
const MIN_LEN: usize = 240;
/// `99.130.83.99`, what tells a BOOTP packet apart from a DHCP one.
const MAGIC: [u8; 4] = [99, 130, 83, 99];
/// Clients must accept at least this much (RFC 2131, section 2).
const MIN_REPLY_LEN: usize = 300;

/// Offsets of the fixed header, named rather than spelled as numbers at the
/// point of use.
mod offset {
    pub const OP: usize = 0;
    pub const HTYPE: usize = 1;
    pub const HLEN: usize = 2;
    pub const XID: usize = 4;
    pub const SECS: usize = 8;
    pub const FLAGS: usize = 10;
    pub const CIADDR: usize = 12;
    pub const YIADDR: usize = 16;
    pub const SIADDR: usize = 20;
    pub const GIADDR: usize = 24;
    pub const CHADDR: usize = 28;
    pub const COOKIE: usize = 236;
    pub const OPTIONS: usize = 240;
}

/// Option codes this agent reads or writes.
pub mod option {
    pub const SUBNET_MASK: u8 = 1;
    pub const ROUTER: u8 = 3;
    pub const DNS: u8 = 6;
    pub const HOSTNAME: u8 = 12;
    pub const DOMAIN_NAME: u8 = 15;
    pub const MTU: u8 = 26;
    pub const BROADCAST: u8 = 28;
    pub const REQUESTED_IP: u8 = 50;
    pub const LEASE_TIME: u8 = 51;
    pub const MESSAGE_TYPE: u8 = 53;
    pub const SERVER_ID: u8 = 54;
    pub const PARAMETER_LIST: u8 = 55;
    pub const MESSAGE: u8 = 56;
    pub const RENEWAL_TIME: u8 = 58;
    pub const REBINDING_TIME: u8 = 59;
    pub const CLIENT_ID: u8 = 61;
    pub const DOMAIN_SEARCH: u8 = 119;
    pub const END: u8 = 255;
    pub const PAD: u8 = 0;
}

/// The kinds of message a client and a server exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    Discover,
    Offer,
    Request,
    Decline,
    Ack,
    Nak,
    Release,
    Inform,
}

impl MessageKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => MessageKind::Discover,
            2 => MessageKind::Offer,
            3 => MessageKind::Request,
            4 => MessageKind::Decline,
            5 => MessageKind::Ack,
            6 => MessageKind::Nak,
            7 => MessageKind::Release,
            8 => MessageKind::Inform,
            _ => return None,
        })
    }

    pub fn as_u8(self) -> u8 {
        match self {
            MessageKind::Discover => 1,
            MessageKind::Offer => 2,
            MessageKind::Request => 3,
            MessageKind::Decline => 4,
            MessageKind::Ack => 5,
            MessageKind::Nak => 6,
            MessageKind::Release => 7,
            MessageKind::Inform => 8,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            MessageKind::Discover => "DISCOVER",
            MessageKind::Offer => "OFFER",
            MessageKind::Request => "REQUEST",
            MessageKind::Decline => "DECLINE",
            MessageKind::Ack => "ACK",
            MessageKind::Nak => "NAK",
            MessageKind::Release => "RELEASE",
            MessageKind::Inform => "INFORM",
        }
    }
}

/// A message received from a client.
#[derive(Debug, Clone)]
pub struct Message {
    pub kind: MessageKind,
    pub xid: u32,
    /// Set when the client insists on a broadcast reply because it cannot yet
    /// receive a unicast one.
    pub broadcast: bool,
    /// Address the client already holds, during a renewal.
    pub client_address: Ipv4Addr,
    /// Relay agent that forwarded the packet, zero when there is none.
    pub relay: Ipv4Addr,
    pub mac: MacAddress,
    /// Option 50, the address the client is asking for.
    pub requested_address: Option<Ipv4Addr>,
    /// Option 54, which server the client is answering.
    pub server_id: Option<Ipv4Addr>,
    pub hostname: Option<String>,
    /// Option 55, the options the client wants back.
    pub parameter_list: Vec<u8>,
    /// Option 61, which identifies a client that does not use its MAC.
    pub client_id: Option<Vec<u8>>,
}

impl Message {
    /// Parses a packet, returning `None` for anything that is not a DHCP
    /// message this agent can act on.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < MIN_LEN || buf[offset::COOKIE..offset::COOKIE + 4] != MAGIC {
            return None;
        }
        // Only a request from a client, over Ethernet, is of interest.
        if buf[offset::OP] != 1 || buf[offset::HTYPE] != 1 || buf[offset::HLEN] != 6 {
            return None;
        }
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&buf[offset::CHADDR..offset::CHADDR + 6]);

        let options = parse_options(&buf[offset::OPTIONS..]);
        let get = |code: u8| options.iter().find(|(c, _)| *c == code).map(|(_, v)| v.as_slice());
        let kind = MessageKind::from_u8(*get(option::MESSAGE_TYPE)?.first()?)?;

        Some(Message {
            kind,
            xid: u32::from_be_bytes(buf[offset::XID..offset::XID + 4].try_into().ok()?),
            broadcast: u16::from_be_bytes(buf[offset::FLAGS..offset::FLAGS + 2].try_into().ok()?) & 0x8000 != 0,
            client_address: ipv4(&buf[offset::CIADDR..]),
            relay: ipv4(&buf[offset::GIADDR..]),
            mac: MacAddress(mac),
            requested_address: get(option::REQUESTED_IP).and_then(|v| (v.len() == 4).then(|| ipv4(v))),
            server_id: get(option::SERVER_ID).and_then(|v| (v.len() == 4).then(|| ipv4(v))),
            hostname: get(option::HOSTNAME).and_then(|v| {
                let s = String::from_utf8_lossy(v).trim_end_matches('\0').trim().to_string();
                // A host name a guest chose ends up in logs and possibly in
                // DNS; keep it to what a host name may actually contain.
                let ok = !s.is_empty()
                    && s.len() <= 253
                    && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
                ok.then_some(s)
            }),
            parameter_list: get(option::PARAMETER_LIST).map(<[u8]>::to_vec).unwrap_or_default(),
            client_id: get(option::CLIENT_ID).map(<[u8]>::to_vec),
        })
    }

    /// Whether the client wants this option back. A client that asks for
    /// nothing gets the essentials anyway.
    pub fn wants(&self, code: u8) -> bool {
        self.parameter_list.is_empty() || self.parameter_list.contains(&code)
    }
}

/// A reply being assembled.
pub struct Reply {
    buf: Vec<u8>,
}

impl Reply {
    /// Starts a reply to `request`, echoing the fields a client matches on.
    pub fn new(request: &Message, kind: MessageKind, server_id: Ipv4Addr) -> Self {
        let mut buf = vec![0u8; offset::OPTIONS];
        buf[offset::OP] = 2; // BOOTREPLY
        buf[offset::HTYPE] = 1;
        buf[offset::HLEN] = 6;
        buf[offset::XID..offset::XID + 4].copy_from_slice(&request.xid.to_be_bytes());
        buf[offset::SECS..offset::SECS + 2].copy_from_slice(&[0, 0]);
        // The broadcast flag is echoed, never decided here: only the client
        // knows whether its stack can take a unicast reply yet.
        let flags: u16 = if request.broadcast { 0x8000 } else { 0 };
        buf[offset::FLAGS..offset::FLAGS + 2].copy_from_slice(&flags.to_be_bytes());
        // A refusal carries no client address (RFC 2131, table 3): the whole
        // point is that the client must stop using the one it has.
        if kind != MessageKind::Nak {
            buf[offset::CIADDR..offset::CIADDR + 4].copy_from_slice(&request.client_address.octets());
        }
        buf[offset::SIADDR..offset::SIADDR + 4].copy_from_slice(&[0, 0, 0, 0]);
        buf[offset::GIADDR..offset::GIADDR + 4].copy_from_slice(&request.relay.octets());
        buf[offset::CHADDR..offset::CHADDR + 6].copy_from_slice(&request.mac.octets());
        buf[offset::COOKIE..offset::COOKIE + 4].copy_from_slice(&MAGIC);

        let mut reply = Self { buf };
        reply.option(option::MESSAGE_TYPE, &[kind.as_u8()]);
        reply.option(option::SERVER_ID, &server_id.octets());
        reply
    }

    /// Sets the address being offered or confirmed.
    pub fn your_address(&mut self, address: Ipv4Addr) -> &mut Self {
        self.buf[offset::YIADDR..offset::YIADDR + 4].copy_from_slice(&address.octets());
        self
    }

    /// Appends one option. Values longer than 255 bytes are refused rather
    /// than truncated into something a client would misread.
    pub fn option(&mut self, code: u8, value: &[u8]) -> &mut Self {
        if value.len() > u8::MAX as usize {
            tracing::warn!(code, length = value.len(), "dropping an oversized DHCP option");
            return self;
        }
        self.buf.push(code);
        self.buf.push(value.len() as u8);
        self.buf.extend_from_slice(value);
        self
    }

    pub fn option_u32(&mut self, code: u8, value: u32) -> &mut Self {
        self.option(code, &value.to_be_bytes())
    }

    pub fn option_u16(&mut self, code: u8, value: u16) -> &mut Self {
        self.option(code, &value.to_be_bytes())
    }

    pub fn option_address(&mut self, code: u8, address: Ipv4Addr) -> &mut Self {
        self.option(code, &address.octets())
    }

    /// Appends a list of addresses, as the DNS and router options take.
    /// Nothing is written for an empty list, which is not the same as an
    /// option whose value is empty.
    pub fn option_addresses(&mut self, code: u8, addresses: &[Ipv4Addr]) -> &mut Self {
        if addresses.is_empty() {
            return self;
        }
        let mut value = Vec::with_capacity(addresses.len() * 4);
        for a in addresses {
            value.extend_from_slice(&a.octets());
        }
        self.option(code, &value)
    }

    pub fn option_str(&mut self, code: u8, value: &str) -> &mut Self {
        self.option(code, value.as_bytes())
    }

    /// Terminates the options and returns the packet, padded to the smallest
    /// size every client is required to accept.
    pub fn finish(mut self) -> Vec<u8> {
        self.buf.push(option::END);
        if self.buf.len() < MIN_REPLY_LEN {
            self.buf.resize(MIN_REPLY_LEN, option::PAD);
        }
        self.buf
    }
}

/// Walks the option field.
///
/// Stops at `END`, at a length that runs past the buffer, or at the end of
/// the data, so a malformed packet costs one dropped message rather than a
/// panic. Options appearing twice keep their first value, as a client would
/// read them.
fn parse_options(mut data: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out: Vec<(u8, Vec<u8>)> = Vec::new();
    while let Some((&code, rest)) = data.split_first() {
        match code {
            option::END => break,
            // Padding carries no length byte.
            option::PAD => {
                data = rest;
                continue;
            }
            _ => {}
        }
        let Some((&len, rest)) = rest.split_first() else { break };
        let len = len as usize;
        if rest.len() < len {
            break;
        }
        if !out.iter().any(|(c, _)| *c == code) {
            out.push((code, rest[..len].to_vec()));
        }
        data = &rest[len..];
    }
    out
}

/// Reads the first four bytes as an address, zero when there are not four.
fn ipv4(bytes: &[u8]) -> Ipv4Addr {
    match bytes.get(..4) {
        Some(b) => Ipv4Addr::new(b[0], b[1], b[2], b[3]),
        None => Ipv4Addr::UNSPECIFIED,
    }
}

/// The netmask of a prefix length, for the subnet mask option.
pub fn mask_of(prefix: u8) -> Ipv4Addr {
    let bits: u32 = if prefix >= 32 { u32::MAX } else { !(u32::MAX >> prefix) };
    Ipv4Addr::from(bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a client packet for the tests.
    fn request(kind: MessageKind, extra: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut buf = vec![0u8; offset::OPTIONS];
        buf[offset::OP] = 1;
        buf[offset::HTYPE] = 1;
        buf[offset::HLEN] = 6;
        buf[offset::XID..offset::XID + 4].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        buf[offset::CHADDR..offset::CHADDR + 6].copy_from_slice(&[0xBC, 0x24, 0x11, 0x01, 0x02, 0x03]);
        buf[offset::COOKIE..offset::COOKIE + 4].copy_from_slice(&MAGIC);
        buf.push(option::MESSAGE_TYPE);
        buf.push(1);
        buf.push(kind.as_u8());
        for (code, value) in extra {
            buf.push(*code);
            buf.push(value.len() as u8);
            buf.extend_from_slice(value);
        }
        buf.push(option::END);
        buf
    }

    #[test]
    fn parses_a_discover() {
        let m = Message::parse(&request(MessageKind::Discover, &[])).expect("a valid discover parses");
        assert_eq!(m.kind, MessageKind::Discover);
        assert_eq!(m.xid, 0x1234_5678);
        assert_eq!(m.mac.to_string(), "BC:24:11:01:02:03");
        assert!(!m.broadcast);
        assert_eq!(m.client_address, Ipv4Addr::UNSPECIFIED);
    }

    #[test]
    fn reads_the_options_a_request_carries() {
        let packet = request(MessageKind::Request, &[
            (option::REQUESTED_IP, vec![192, 0, 2, 10]),
            (option::SERVER_ID, vec![192, 0, 2, 1]),
            (option::HOSTNAME, b"web-01".to_vec()),
            (option::PARAMETER_LIST, vec![option::SUBNET_MASK, option::ROUTER, option::DNS]),
        ]);
        let m = Message::parse(&packet).unwrap();
        assert_eq!(m.requested_address, Some(Ipv4Addr::new(192, 0, 2, 10)));
        assert_eq!(m.server_id, Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(m.hostname.as_deref(), Some("web-01"));
        assert!(m.wants(option::ROUTER));
        assert!(!m.wants(option::DOMAIN_NAME));
    }

    #[test]
    fn a_client_that_asks_for_nothing_still_gets_the_essentials() {
        let m = Message::parse(&request(MessageKind::Discover, &[])).unwrap();
        assert!(m.parameter_list.is_empty());
        assert!(m.wants(option::ROUTER) && m.wants(option::DNS));
    }

    #[test]
    fn refuses_anything_that_is_not_a_client_dhcp_packet() {
        // Too short.
        assert!(Message::parse(&[0u8; 100]).is_none());
        // Right length, no magic cookie: plain BOOTP.
        let mut bootp = vec![0u8; MIN_LEN];
        bootp[offset::OP] = 1;
        bootp[offset::HTYPE] = 1;
        bootp[offset::HLEN] = 6;
        assert!(Message::parse(&bootp).is_none());
        // A reply, not a request.
        let mut reply = request(MessageKind::Offer, &[]);
        reply[offset::OP] = 2;
        assert!(Message::parse(&reply).is_none());
        // No message type option at all.
        let mut bare = vec![0u8; offset::OPTIONS];
        bare[offset::OP] = 1;
        bare[offset::HTYPE] = 1;
        bare[offset::HLEN] = 6;
        bare[offset::COOKIE..offset::COOKIE + 4].copy_from_slice(&MAGIC);
        bare.push(option::END);
        assert!(Message::parse(&bare).is_none());
    }

    #[test]
    fn a_lying_option_length_does_not_read_past_the_packet() {
        let mut packet = request(MessageKind::Discover, &[]);
        packet.pop(); // drop END
        packet.push(option::HOSTNAME);
        packet.push(200); // claims 200 bytes that are not there
        packet.extend_from_slice(b"short");
        // Parsing stops at the bad option; the message is still readable.
        let m = Message::parse(&packet).expect("the fixed header is still valid");
        assert_eq!(m.hostname, None);
    }

    #[test]
    fn padding_between_options_is_skipped() {
        let mut packet = request(MessageKind::Discover, &[]);
        packet.pop();
        packet.push(option::PAD);
        packet.push(option::PAD);
        packet.push(option::HOSTNAME);
        packet.push(3);
        packet.extend_from_slice(b"abc");
        packet.push(option::END);
        assert_eq!(Message::parse(&packet).unwrap().hostname.as_deref(), Some("abc"));
    }

    #[test]
    fn a_hostname_a_guest_made_up_is_not_taken_at_face_value() {
        let bad = request(MessageKind::Discover, &[(option::HOSTNAME, b"web 01; rm -rf /".to_vec())]);
        assert_eq!(Message::parse(&bad).unwrap().hostname, None);
        let nul = request(MessageKind::Discover, &[(option::HOSTNAME, b"web-01\0".to_vec())]);
        assert_eq!(Message::parse(&nul).unwrap().hostname.as_deref(), Some("web-01"));
    }

    #[test]
    fn an_option_repeated_keeps_its_first_value() {
        let packet = request(MessageKind::Discover, &[
            (option::HOSTNAME, b"first".to_vec()),
            (option::HOSTNAME, b"second".to_vec()),
        ]);
        assert_eq!(Message::parse(&packet).unwrap().hostname.as_deref(), Some("first"));
    }

    #[test]
    fn builds_an_offer_a_client_can_read_back() {
        let m = Message::parse(&request(MessageKind::Discover, &[])).unwrap();
        let mut reply = Reply::new(&m, MessageKind::Offer, Ipv4Addr::new(192, 0, 2, 1));
        reply.your_address(Ipv4Addr::new(192, 0, 2, 10));
        reply.option_address(option::SUBNET_MASK, mask_of(24));
        reply.option_addresses(option::DNS, &[Ipv4Addr::new(9, 9, 9, 9)]);
        reply.option_u32(option::LEASE_TIME, 3600);
        let packet = reply.finish();

        assert!(packet.len() >= MIN_REPLY_LEN, "a short reply is dropped by some clients");
        assert_eq!(packet[offset::OP], 2);
        assert_eq!(&packet[offset::XID..offset::XID + 4], &0x1234_5678u32.to_be_bytes());
        assert_eq!(&packet[offset::YIADDR..offset::YIADDR + 4], &[192, 0, 2, 10]);
        assert_eq!(&packet[offset::CHADDR..offset::CHADDR + 6], &[0xBC, 0x24, 0x11, 0x01, 0x02, 0x03]);

        let options = parse_options(&packet[offset::OPTIONS..]);
        let get = |c: u8| options.iter().find(|(code, _)| *code == c).map(|(_, v)| v.clone());
        assert_eq!(get(option::MESSAGE_TYPE), Some(vec![2]));
        assert_eq!(get(option::SERVER_ID), Some(vec![192, 0, 2, 1]));
        assert_eq!(get(option::SUBNET_MASK), Some(vec![255, 255, 255, 0]));
        assert_eq!(get(option::DNS), Some(vec![9, 9, 9, 9]));
        assert_eq!(get(option::LEASE_TIME), Some(3600u32.to_be_bytes().to_vec()));
    }

    #[test]
    fn the_broadcast_flag_is_echoed_rather_than_decided() {
        let mut packet = request(MessageKind::Discover, &[]);
        packet[offset::FLAGS] = 0x80;
        let m = Message::parse(&packet).unwrap();
        assert!(m.broadcast);
        let reply = Reply::new(&m, MessageKind::Offer, Ipv4Addr::new(192, 0, 2, 1)).finish();
        assert_eq!(reply[offset::FLAGS], 0x80);
    }

    #[test]
    fn a_relayed_request_keeps_its_relay_address() {
        let mut packet = request(MessageKind::Discover, &[]);
        packet[offset::GIADDR..offset::GIADDR + 4].copy_from_slice(&[10, 0, 0, 1]);
        let m = Message::parse(&packet).unwrap();
        assert_eq!(m.relay, Ipv4Addr::new(10, 0, 0, 1));
        let reply = Reply::new(&m, MessageKind::Offer, Ipv4Addr::new(192, 0, 2, 1)).finish();
        assert_eq!(&reply[offset::GIADDR..offset::GIADDR + 4], &[10, 0, 0, 1]);
    }

    #[test]
    fn an_empty_address_list_writes_no_option_at_all() {
        let m = Message::parse(&request(MessageKind::Discover, &[])).unwrap();
        let mut reply = Reply::new(&m, MessageKind::Offer, Ipv4Addr::new(192, 0, 2, 1));
        reply.option_addresses(option::DNS, &[]);
        let options = parse_options(&reply.finish()[offset::OPTIONS..]);
        assert!(!options.iter().any(|(c, _)| *c == option::DNS));
    }

    #[test]
    fn masks_are_built_from_prefix_lengths() {
        assert_eq!(mask_of(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(mask_of(16), Ipv4Addr::new(255, 255, 0, 0));
        assert_eq!(mask_of(30), Ipv4Addr::new(255, 255, 255, 252));
        assert_eq!(mask_of(32), Ipv4Addr::new(255, 255, 255, 255));
        assert_eq!(mask_of(0), Ipv4Addr::UNSPECIFIED);
    }
}
