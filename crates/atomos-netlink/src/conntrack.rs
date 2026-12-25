// SPDX-License-Identifier: Apache-2.0

//! The connection tracker's family (`ctnetlink`, the interface
//! `conntrack(8)` uses): the requests -- a dump of its IPv4 entries, the
//! deletion of one -- and each entry of its answer, read once for every
//! program that asks the tracker (decision 0312): `atomos-feeds`, which
//! forgets the connections to what a set newly holds, and the Network
//! Manager, which learns a line's quiet time from what its connections
//! carried (roadmap M21.33).
//!
//! - [`Asked`]: a request, netfilter's header for IPv4 and its attributes.
//! - [`Reply`]: a message of the tracker's answer, an entry of IPv4 read
//!   ([`Tracked`]) or any other.
//! - [`read`]: one datagram of a dump's answer, its entries added to what
//!   was read.
//!
//! **The messages are atomos's**, their attributes walked by
//! `netlink-packet-core`'s iterator: no maintained crate reads them but one
//! whose dependencies the workspace does not carry, and an entry is named
//! back for its deletion by the bytes the kernel wrote ([`Tracked::named`]),
//! which only a reader that keeps them does (decision 0312, point 5).
//!
//! **An entry is read as the kernel writes it** (`ctnetlink_fill_info` and
//! `ctnetlink_dump_*` in `net/netfilter/nf_conntrack_netlink.c`, the
//! attributes of `include/uapi/linux/netfilter/nfnetlink_conntrack.h`):
//! every number in network byte order -- the kernel writes them with
//! `nla_put_be32` and `nla_put_be64`, which set no `NLA_F_NET_BYTEORDER`,
//! so the flag is no part of how one is read -- but the protocol and a TCP
//! connection's state, a byte each. An attribute's flags (`NLA_F_NESTED`,
//! `NLA_F_NET_BYTEORDER`) are no part of its type, and an attribute of a
//! type not read -- a padding the kernel adds before a 64-bit value on a
//! machine that needs one aligned among them -- is passed over.
//!
//! **One rule for what is not as the kernel writes it.** A value of the
//! wrong length -- an address that is not four bytes, a count that is not
//! eight -- is no value: what it says is read as not said (`None`, a status
//! of nought), as the kernel never writes one so. An attribute whose length
//! says more than is left of what holds it -- the entry, a tuple, a nest of
//! counters -- or a nest that holds no attributes refuses the dump whole
//! ([`crate::Error::Undecodable`]): an entry passed over would read as a
//! connection not there.
//!
//! [`read`] is pure, and fuzzed (`read_conntrack_dump`, §7); the socket and
//! its waiting are the caller's.

use std::net::Ipv4Addr;

use netlink_packet_core::{
    DecodeError, NetlinkDeserializable, NetlinkHeader, NetlinkSerializable, NlaBuffer, NlasIterator,
};

use crate::{Answer, Error, Heard};

/// The tracker's messages: `NFNL_SUBSYS_CTNETLINK` with `IPCTNL_MSG_CT_NEW`
/// -- an entry of a dump -- `IPCTNL_MSG_CT_GET` and `IPCTNL_MSG_CT_DELETE`.
const ENTRY: u16 = 1 << 8;
const GET: u16 = (1 << 8) | 1;
const DELETE: u16 = (1 << 8) | 2;
/// `AF_INET`, the family of every entry asked for.
const INET: u8 = 2;
/// The attributes of an entry read (`enum ctattr_type`): `CTA_TUPLE_ORIG`,
/// `CTA_STATUS`, `CTA_PROTOINFO`, `CTA_COUNTERS_ORIG`,
/// `CTA_COUNTERS_REPLY`, `CTA_ID`, `CTA_ZONE` and `CTA_TIMESTAMP`.
const ORIGINAL: u16 = 1;
const STATUS: u16 = 3;
const PROTOCOL_INFORMATION: u16 = 4;
const COUNTERS_ORIGINAL: u16 = 9;
const COUNTERS_REPLY: u16 = 10;
const ID: u16 = 12;
const ZONE: u16 = 18;
const TIMESTAMP: u16 = 20;
/// Of a tuple (`enum ctattr_tuple`): `CTA_TUPLE_IP` and `CTA_TUPLE_PROTO`.
const ADDRESSES: u16 = 1;
const PROTOCOL: u16 = 2;
/// Of its addresses (`enum ctattr_ip`): `CTA_IP_V4_SRC` and
/// `CTA_IP_V4_DST`.
const SOURCE: u16 = 1;
const DESTINATION: u16 = 2;
/// Of its protocol (`enum ctattr_l4proto`): `CTA_PROTO_NUM`.
const PROTOCOL_NUMBER: u16 = 1;
/// Of the protocol's information (`enum ctattr_protoinfo` and `enum
/// ctattr_protoinfo_tcp`): `CTA_PROTOINFO_TCP`, and its
/// `CTA_PROTOINFO_TCP_STATE`.
const TCP: u16 = 1;
const TCP_STATE: u16 = 1;
/// Of a direction's counters (`enum ctattr_counters`):
/// `CTA_COUNTERS_PACKETS` and `CTA_COUNTERS_BYTES`, 64 bits each.
const PACKETS: u16 = 1;
const BYTES: u16 = 2;
/// Of the timestamps (`enum ctattr_tstamp`): `CTA_TIMESTAMP_START`.
const START: u16 = 1;
/// The length of netfilter's header (`nfgenmsg`), after netlink's.
const NETFILTER: usize = 4;

/// `IPS_SEEN_REPLY` of an entry's [`Tracked::status`]: the tracker has seen
/// a packet of the reply direction.
pub const SEEN_REPLY: u32 = 1 << 1;
/// `IPS_ASSURED`: the connection is established both ways and is the last
/// the tracker drops when its table is full.
pub const ASSURED: u32 = 1 << 2;
/// `IPS_SRC_NAT`: the connection's source is translated -- the machine
/// masquerades it.
pub const SOURCE_NAT: u32 = 1 << 4;
/// `IPS_DST_NAT`: the connection's destination is translated -- a port
/// forwarded.
pub const DESTINATION_NAT: u32 = 1 << 5;
/// `TCP_CONNTRACK_ESTABLISHED`, the [`Tracked::tcp_state`] of a TCP
/// connection whose handshake completed (`enum tcp_conntrack`).
pub const ESTABLISHED: u8 = 3;

/// An entry of the tracker's, as its dump gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tracked {
    /// The sender of its original direction.
    pub source: Ipv4Addr,
    /// The receiver of its original direction.
    pub destination: Ipv4Addr,
    /// The protocol of its original direction, IANA's number (`CTA_PROTO_NUM`
    /// in the original tuple's `CTA_TUPLE_PROTO`): 6 for TCP, 17 for UDP.
    pub protocol: Option<u8>,
    /// The kernel's number for it (`CTA_ID`), read as `conntrack(8)` shows
    /// it: a hash of the entry the kernel keeps, the same for as long as
    /// the entry lives and nothing to compute with.
    pub id: Option<u32>,
    /// Its status (`CTA_STATUS`), the kernel's `IPS_*` bits -- [`SEEN_REPLY`],
    /// [`ASSURED`], [`SOURCE_NAT`], [`DESTINATION_NAT`] among them --; nought
    /// where the entry says none.
    pub status: u32,
    /// A TCP connection's state (`CTA_PROTOINFO_TCP_STATE` in
    /// `CTA_PROTOINFO_TCP` of `CTA_PROTOINFO`), the kernel's
    /// `TCP_CONNTRACK_*` -- [`ESTABLISHED`] among them; none for another
    /// protocol.
    pub tcp_state: Option<u8>,
    /// What it carried each way (`CTA_COUNTERS_ORIG`, `CTA_COUNTERS_REPLY`):
    /// the kernel counts only with `net.netfilter.nf_conntrack_acct = 1`
    /// set when the entry was made, and says none otherwise.
    pub counters: Option<Counters>,
    /// When the kernel confirmed it, in nanoseconds since the Unix epoch on
    /// the wall clock (`CTA_TIMESTAMP_START` in `CTA_TIMESTAMP`: the
    /// kernel's `ktime_get_real_ns`, taken as the entry enters its table) --
    /// so a step of the wall clock moves it, as it moves the clock it is
    /// compared with. The kernel stamps only with
    /// `net.netfilter.nf_conntrack_timestamp = 1` set when the entry was
    /// made, and says none otherwise.
    pub started: Option<u64>,
    /// The attributes that name it, as the dump gave them: its original
    /// tuple, and its zone where it has one.
    pub named: Vec<u8>,
}

/// What an entry carried each way: both directions' counts, or none where
/// the entry does not say both whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counters {
    /// Of its original direction, from its sender.
    pub original: Counted,
    /// Of its reply direction, to its sender.
    pub reply: Counted,
}

/// What one direction of an entry carried since it was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counted {
    /// Its packets (`CTA_COUNTERS_PACKETS`).
    pub packets: u64,
    /// Its bytes, of the IP packets whole (`CTA_COUNTERS_BYTES`).
    pub bytes: u64,
}

/// A request to the tracker: its message type, netfilter's header for
/// IPv4, and its attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    kind: u16,
    attributes: Vec<u8>,
}

impl Asked {
    /// The dump of every IPv4 entry.
    #[must_use]
    pub fn dump() -> Self {
        Self {
            kind: GET,
            attributes: Vec::new(),
        }
    }

    /// The deletion of `entry`, named by the attributes the dump gave it.
    #[must_use]
    pub fn deletion(entry: &Tracked) -> Self {
        Self {
            kind: DELETE,
            attributes: entry.named.clone(),
        }
    }
}

impl NetlinkSerializable for Asked {
    fn message_type(&self) -> u16 {
        self.kind
    }

    fn buffer_len(&self) -> usize {
        NETFILTER + self.attributes.len()
    }

    fn serialize(&self, buffer: &mut [u8]) {
        // nfgenmsg: the family, NFNETLINK_V0, and no resource.
        buffer[..NETFILTER].copy_from_slice(&[INET, 0, 0, 0]);
        buffer[NETFILTER..].copy_from_slice(&self.attributes);
    }
}

/// A message of the tracker's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// An entry of a dump of IPv4, where it says both ends of its original
    /// direction.
    Entry(Option<Tracked>),
    /// Any other message of the tracker's: an entry of another family, or
    /// of another kind.
    Other,
}

impl NetlinkDeserializable for Reply {
    type Error = DecodeError;

    /// The message whose type `header` says: netfilter's header, then its
    /// attributes, read by the module's one rule -- one that says it is
    /// longer than what is left is no message of the tracker's.
    fn deserialize(header: &NetlinkHeader, payload: &[u8]) -> Result<Self, DecodeError> {
        let (netfilter, attributes) = payload
            .split_at_checked(NETFILTER)
            .ok_or_else(|| DecodeError::from("a netfilter message without its header"))?;
        if header.message_type != ENTRY || netfilter[0] != INET {
            return Ok(Self::Other);
        }
        entry(attributes).map(Self::Entry)
    }
}

/// The entries of one datagram of the tracker's dump, `datagram`, as its
/// `answer` reads them, added to `found`: each IPv4 entry with both ends of
/// its original direction. Whether the dump is done.
///
/// # Errors
///
/// What the kernel answered instead of its entries ([`Error`]): a refusal,
/// or an answer that cannot be read.
pub fn read(answer: &mut Answer, datagram: &[u8], found: &mut Vec<Tracked>) -> Result<bool, Error> {
    let heard = answer.read(datagram, |reply| {
        if let Reply::Entry(Some(entry)) = reply {
            found.push(entry);
        }
    })?;
    Ok(heard != Heard::Continues)
}

/// An entry's attributes, `attributes`, read: none where its original tuple
/// holds no IPv4 sender and receiver.
fn entry(attributes: &[u8]) -> Result<Option<Tracked>, DecodeError> {
    let mut named = Vec::new();
    let mut tuple = Tuple::default();
    let (mut id, mut status, mut tcp_state, mut started) = (None, 0, None, None);
    let (mut original, mut reply) = (None, None);
    for attribute in attributes_of(attributes)? {
        match attribute.kind {
            ORIGINAL => {
                tuple = tuple_of(attribute.value)?;
                named.extend_from_slice(attribute.whole);
            }
            ZONE => named.extend_from_slice(attribute.whole),
            STATUS => status = fixed(attribute.value).map_or(0, u32::from_be_bytes),
            ID => id = fixed(attribute.value).map(u32::from_be_bytes),
            PROTOCOL_INFORMATION => tcp_state = tcp_state_of(attribute.value)?,
            COUNTERS_ORIGINAL => original = counted_of(attribute.value)?,
            COUNTERS_REPLY => reply = counted_of(attribute.value)?,
            TIMESTAMP => started = started_of(attribute.value)?,
            _ => {}
        }
    }
    Ok(tuple
        .source
        .zip(tuple.destination)
        .map(|(source, destination)| Tracked {
            source,
            destination,
            protocol: tuple.protocol,
            id,
            status,
            tcp_state,
            counters: original
                .zip(reply)
                .map(|(original, reply)| Counters { original, reply }),
            started,
            named,
        }))
}

/// What a tuple says of its direction.
#[derive(Default)]
struct Tuple {
    source: Option<Ipv4Addr>,
    destination: Option<Ipv4Addr>,
    protocol: Option<u8>,
}

/// The sender, receiver and protocol a tuple's attributes, `tuple`, name.
fn tuple_of(tuple: &[u8]) -> Result<Tuple, DecodeError> {
    let mut read = Tuple::default();
    for attribute in attributes_of(tuple)? {
        match attribute.kind {
            ADDRESSES => {
                (read.source, read.destination) = (None, None);
                for address in attributes_of(attribute.value)? {
                    let value = fixed::<4>(address.value).map(Ipv4Addr::from);
                    match address.kind {
                        SOURCE => read.source = value,
                        DESTINATION => read.destination = value,
                        _ => {}
                    }
                }
            }
            PROTOCOL => {
                read.protocol = None;
                for protocol in attributes_of(attribute.value)? {
                    if protocol.kind == PROTOCOL_NUMBER {
                        read.protocol = fixed(protocol.value).map(u8::from_be_bytes);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(read)
}

/// A TCP connection's state, from the protocol's information, `nest`.
fn tcp_state_of(nest: &[u8]) -> Result<Option<u8>, DecodeError> {
    let mut state = None;
    for protocol in attributes_of(nest)? {
        if protocol.kind == TCP {
            state = None;
            for attribute in attributes_of(protocol.value)? {
                if attribute.kind == TCP_STATE {
                    state = fixed(attribute.value).map(u8::from_be_bytes);
                }
            }
        }
    }
    Ok(state)
}

/// One direction's counts, from its nest, `nest`: none unless it says both.
fn counted_of(nest: &[u8]) -> Result<Option<Counted>, DecodeError> {
    let (mut packets, mut bytes) = (None, None);
    for attribute in attributes_of(nest)? {
        let value = fixed(attribute.value).map(u64::from_be_bytes);
        match attribute.kind {
            PACKETS => packets = value,
            BYTES => bytes = value,
            _ => {}
        }
    }
    Ok(packets
        .zip(bytes)
        .map(|(packets, bytes)| Counted { packets, bytes }))
}

/// When the entry started, from its timestamps' nest, `nest`.
fn started_of(nest: &[u8]) -> Result<Option<u64>, DecodeError> {
    let mut started = None;
    for attribute in attributes_of(nest)? {
        if attribute.kind == START {
            started = fixed(attribute.value).map(u64::from_be_bytes);
        }
    }
    Ok(started)
}

/// A value of exactly `N` bytes, or none: the one rule of a value's length.
fn fixed<const N: usize>(value: &[u8]) -> Option<[u8; N]> {
    <[u8; N]>::try_from(value).ok()
}

/// An attribute of a message of the tracker's, as the kernel wrote it.
struct Attribute<'a> {
    /// Its type, without its flags (`NLA_F_NESTED`, `NLA_F_NET_BYTEORDER`).
    kind: u16,
    /// The attribute whole, padded as the kernel padded it.
    whole: &'a [u8],
    /// Its value.
    value: &'a [u8],
}

/// Each attribute of `attributes`, in order.
fn attributes_of(attributes: &[u8]) -> Result<Vec<Attribute<'_>>, DecodeError> {
    NlasIterator::new(attributes)
        .map(|attribute| attribute.map(parts))
        .collect()
}

/// An attribute's type, its bytes whole and padded, and its value.
fn parts(attribute: NlaBuffer<&[u8]>) -> Attribute<'_> {
    let kind = attribute.kind();
    let length = usize::from(attribute.length());
    // From the attribute's start to the end of the attributes: its own
    // bytes are its length, padded to four where the bytes go on.
    let rest = attribute.into_inner();
    let whole = &rest[..length.next_multiple_of(4).min(rest.len())];
    Attribute {
        kind,
        whole,
        value: &whole[4..length],
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use netlink_packet_core::{NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST};
    use proptest::prelude::{any, proptest};

    use super::{
        ASSURED, Asked, COUNTERS_REPLY, Counted, Counters, DELETE, DESTINATION_NAT, ENTRY,
        ESTABLISHED, GET, SEEN_REPLY, SOURCE_NAT, TIMESTAMP, Tracked, read,
    };
    use crate::{Answer, Requests};

    /// `NLMSG_ERROR` and `NLMSG_DONE`.
    const FAILED: u16 = 2;
    const DONE: u16 = 3;
    /// `NLA_F_NESTED`, as the kernel flags a nest.
    const NESTED: u16 = 0x8000;

    /// An attribute of `kind` holding `value`, padded.
    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&u16::try_from(4 + value.len()).expect("small").to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    /// A netlink message of `kind` holding `body`, answering request 1.
    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&u32::try_from(16 + body.len()).expect("small").to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&1u32.to_ne_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(body);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    /// The answer to a socket's first request, the one `message` answers.
    fn answer() -> Answer {
        Requests::default()
            .framed(Asked::dump(), NLM_F_DUMP)
            .answer()
    }

    /// An original tuple from `source` to `destination` over UDP from port
    /// 5353 to 53, flagged nested as the kernel flags it.
    fn tuple(source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
        let addresses = [attribute(1, &source), attribute(2, &destination)].concat();
        let protocol = [
            attribute(1, &[17]),
            attribute(2, &5353u16.to_be_bytes()),
            attribute(3, &53u16.to_be_bytes()),
        ]
        .concat();
        attribute(
            NESTED | 1,
            &[
                attribute(NESTED | 1, &addresses),
                attribute(NESTED | 2, &protocol),
            ]
            .concat(),
        )
    }

    /// An entry of a dump: family `family`, its original tuple from `source`
    /// to `destination` ([`tuple`]), an empty reply tuple and a zone.
    fn entry(family: u8, source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
        let mut body = vec![family, 0, 0, 0];
        body.extend(tuple(source, destination));
        body.extend(attribute(NESTED | 2, &[]));
        body.extend(attribute(0x4000 | 0x12, &7u16.to_be_bytes()));
        message(ENTRY, &body)
    }

    /// An IPv4 entry of the UDP tuple of [`tuple`] and `rest`, its further
    /// attributes.
    fn with(rest: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![2, 0, 0, 0];
        body.extend(tuple([192, 0, 2, 10], [1, 10, 16, 5]));
        body.extend(rest.concat());
        message(ENTRY, &body)
    }

    /// A direction's counters as the kernel writes them, a 64-bit value
    /// each, each of `packets` and `bytes` its exact bytes.
    fn counters(kind: u16, packets: &[u8], bytes: &[u8]) -> Vec<u8> {
        attribute(
            NESTED | kind,
            &[attribute(1, packets), attribute(2, bytes)].concat(),
        )
    }

    /// The protocol's information of a TCP connection in `state`, with the
    /// window scales and flags the kernel writes beside.
    fn tcp(state: &[u8]) -> Vec<u8> {
        let tcp = [
            attribute(1, state),
            attribute(2, &[7]),
            attribute(3, &[7]),
            attribute(4, &[0, 0]),
            attribute(5, &[0, 0]),
        ]
        .concat();
        attribute(NESTED | 4, &attribute(NESTED | 1, &tcp))
    }

    fn done() -> Vec<u8> {
        message(DONE, &[0; 4])
    }

    /// The kernel's answer `error` to request 1: nought acknowledges it.
    fn failed(error: i32) -> Vec<u8> {
        let mut body = (-error).to_ne_bytes().to_vec();
        // The request it answers, its header at least.
        body.extend_from_slice(&[0; 16]);
        message(FAILED, &body)
    }

    fn entries(messages: &[u8]) -> (Result<bool, crate::Error>, Vec<Tracked>) {
        let mut found = Vec::new();
        let outcome = read(&mut answer(), messages, &mut found);
        (outcome, found)
    }

    /// The one entry `messages` read as.
    fn one(messages: &[u8]) -> Tracked {
        let (outcome, mut found) = entries(messages);
        assert!(!outcome.expect("read"), "no end yet");
        assert_eq!(found.len(), 1, "one entry");
        found.remove(0)
    }

    /// `entry` as the kernel writes it: every attribute it says, in the
    /// kernel's order, its stop beside its start.
    fn written(entry: &Tracked) -> Vec<u8> {
        let mut original = attribute(
            NESTED | 1,
            &[
                attribute(1, &entry.source.octets()),
                attribute(2, &entry.destination.octets()),
            ]
            .concat(),
        );
        if let Some(protocol) = entry.protocol {
            original.extend(attribute(NESTED | 2, &attribute(1, &[protocol])));
        }
        let original = attribute(NESTED | 1, &original);
        let mut body = vec![2, 0, 0, 0];
        body.extend(&original);
        body.extend(attribute(3, &entry.status.to_be_bytes()));
        if let Some(id) = entry.id {
            body.extend(attribute(12, &id.to_be_bytes()));
        }
        if let Some(state) = entry.tcp_state {
            body.extend(tcp(&[state]));
        }
        if let Some(Counters { original, reply }) = entry.counters {
            for (kind, counted) in [(9, original), (10, reply)] {
                body.extend(counters(
                    kind,
                    &counted.packets.to_be_bytes(),
                    &counted.bytes.to_be_bytes(),
                ));
            }
        }
        if let Some(started) = entry.started {
            body.extend(attribute(
                NESTED | TIMESTAMP,
                &[
                    attribute(1, &started.to_be_bytes()),
                    attribute(2, &started.saturating_add(1).to_be_bytes()),
                ]
                .concat(),
            ));
        }
        message(ENTRY, &body)
    }

    /// Verifies: REQ-NETLINK-7, REQ-NETLINK-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_dump_is_read_for_both_ends_of_each_entry_and_its_name() {
        let messages = [
            entry(2, [192, 0, 2, 10], [1, 10, 16, 5]),
            entry(10, [0; 4], [0; 4]),
            message(0x0101, &[2, 0, 0, 0]),
            entry(2, [198, 51, 100, 7], [192, 0, 2, 10]),
        ]
        .concat();
        let (outcome, found) = entries(&messages);
        assert!(!outcome.expect("read"), "no end yet");
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].source, Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(found[0].destination, Ipv4Addr::new(1, 10, 16, 5));
        assert_eq!(found[1].source, Ipv4Addr::new(198, 51, 100, 7));
        // Named by its original tuple and its zone, as the dump gave them:
        // the reply's tuple is no part of it.
        let whole = entry(2, [192, 0, 2, 10], [1, 10, 16, 5]);
        let tuple_length = usize::from(u16::from_ne_bytes([whole[20], whole[21]]));
        let zone = &whole[whole.len() - 8..];
        assert_eq!(
            found[0].named,
            [&whole[20..20 + tuple_length], zone].concat()
        );
        assert!(entries(&[messages, done()].concat()).0.expect("read"));
    }

    /// Verifies: REQ-NETLINK-7. Technique: partition. Oracle: specification.
    #[test]
    fn an_entry_without_both_ends_is_no_entry() {
        let addresses = attribute(1, &[192, 0, 2, 10]);
        let mut body = vec![2, 0, 0, 0];
        body.extend(attribute(NESTED | 1, &attribute(NESTED | 1, &addresses)));
        // A tuple with no addresses, an address of the wrong length, and an
        // entry with no tuple at all.
        let mut odd = vec![2, 0, 0, 0];
        odd.extend(attribute(
            NESTED | 1,
            &attribute(NESTED | 2, &attribute(1, &[17])),
        ));
        let mut short = vec![2, 0, 0, 0];
        short.extend(attribute(
            NESTED | 1,
            &attribute(
                NESTED | 1,
                &[attribute(1, &[1, 2, 3]), attribute(2, &[1, 2, 3, 4])].concat(),
            ),
        ));
        for body in [body, odd, short, vec![2, 0, 0, 0]] {
            let (outcome, found) = entries(&message(ENTRY, &body));
            assert!(!outcome.expect("read"));
            assert_eq!(found, Vec::new(), "{body:?}");
        }
    }

    /// Verifies: REQ-NETLINK-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_message_that_is_no_entry_of_the_tracker_s_refuses_the_dump() {
        // Netfilter's header cut short, an attribute -- of the entry, of
        // its tuple, of its addresses -- that says it is longer than what
        // is left, and a tuple's protocol whose nest holds no attribute:
        // the dump is read whole or not at all.
        let mut long = vec![2, 0, 0, 0];
        long.extend_from_slice(&64u16.to_ne_bytes());
        long.extend_from_slice(&1u16.to_ne_bytes());
        let mut tuple = vec![2, 0, 0, 0];
        tuple.extend(attribute(NESTED | 1, &[64, 0, 1, 0]));
        let mut addresses = vec![2, 0, 0, 0];
        addresses.extend(attribute(NESTED | 1, &attribute(1, &[64, 0, 1, 0])));
        let mut protocol = vec![2, 0, 0, 0];
        protocol.extend(attribute(NESTED | 1, &attribute(2, &[17])));
        for body in [vec![2], long, tuple, addresses, protocol] {
            assert!(
                matches!(
                    entries(&message(ENTRY, &body)).0,
                    Err(crate::Error::Undecodable)
                ),
                "{body:?}"
            );
        }
        let mut cut = entry(2, [192, 0, 2, 10], [1, 10, 16, 5]);
        cut.truncate(30);
        assert!(matches!(entries(&cut).0, Err(crate::Error::Undecodable)));
    }

    /// Verifies: REQ-NETLINK-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_dump_the_kernel_refused_or_ended_with_an_errno_is_said_with_it() {
        // EPERM, as the tracker refuses a socket without CAP_NET_ADMIN.
        let (outcome, _) = entries(&failed(1));
        assert_eq!(outcome.expect_err("refused").errno(), Some(1));
        // ENOMEM at the dump's end, after an entry: the entries read are
        // no whole list of what the tracker holds.
        let ended = [
            entry(2, [192, 0, 2, 10], [1, 10, 16, 5]),
            message(DONE, &(-12i32).to_ne_bytes()),
        ]
        .concat();
        let (outcome, _) = entries(&ended);
        assert_eq!(outcome.expect_err("ended early").errno(), Some(12));
    }

    /// Verifies: REQ-NETLINK-1, REQ-NETLINK-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_request_is_netfilter_s_header_for_ipv4_and_its_attributes() {
        let entry = Tracked {
            source: Ipv4Addr::new(192, 0, 2, 10),
            destination: Ipv4Addr::new(1, 10, 16, 5),
            protocol: None,
            id: None,
            status: 0,
            tcp_state: None,
            counters: None,
            started: None,
            named: vec![9, 9, 9, 9],
        };
        let mut requests = Requests::default();
        let dump = requests.framed(Asked::dump(), NLM_F_DUMP);
        let asked = requests.framed(Asked::deletion(&entry), NLM_F_ACK);
        assert_eq!(asked.bytes().len(), 24);
        assert_eq!(
            u16::from_ne_bytes([asked.bytes()[4], asked.bytes()[5]]),
            DELETE
        );
        assert_eq!(
            u16::from_ne_bytes([asked.bytes()[6], asked.bytes()[7]]),
            NLM_F_REQUEST | NLM_F_ACK
        );
        assert_eq!(&asked.bytes()[16..], &[2, 0, 0, 0, 9, 9, 9, 9]);
        assert_eq!(u16::from_ne_bytes([dump.bytes()[4], dump.bytes()[5]]), GET);
        assert_eq!(&dump.bytes()[16..], &[2, 0, 0, 0]);
        assert_eq!(GET, 0x0101);
    }

    /// Verifies: REQ-NETLINK-7. Technique: partition. Oracle: specification.
    #[test]
    fn an_attribute_of_another_kind_among_the_addresses_is_read_past() {
        let addresses = [
            attribute(1, &[192, 0, 2, 10]),
            attribute(9, &[0; 4]),
            attribute(2, &[1, 10, 16, 5]),
        ]
        .concat();
        let mut body = vec![2, 0, 0, 0];
        // The tuple's zone (CTA_TUPLE_ZONE, 3) beside its addresses: no part
        // of what is read.
        let tuple = [
            attribute(NESTED | 1, &addresses),
            attribute(3, &7u16.to_be_bytes()),
        ]
        .concat();
        body.extend(attribute(NESTED | 1, &tuple));
        let found = one(&message(ENTRY, &body));
        assert_eq!(found.destination, Ipv4Addr::new(1, 10, 16, 5));
        assert_eq!(found.protocol, None);
    }

    /// Verifies: REQ-NETLINK-29. Technique: partition. Oracle: specification.
    /// Partitions: each attribute present, absent, and of the wrong length;
    /// the status's bits named as `nf_conntrack_common.h` numbers them.
    #[test]
    fn an_entry_s_number_status_and_protocol_are_read_as_the_kernel_writes_them() {
        // An entry of the tuple alone: its protocol, UDP, but nothing else.
        let bare = one(&with(&[]));
        assert_eq!(bare.protocol, Some(17));
        assert_eq!((bare.id, bare.status), (None, 0));
        assert_eq!(
            (bare.tcp_state, bare.counters, bare.started),
            (None, None, None)
        );
        // Present: in network byte order, as `nla_put_be32` writes them.
        let said = one(&with(&[
            attribute(3, &(SEEN_REPLY | ASSURED | 8 | SOURCE_NAT).to_be_bytes()),
            attribute(12, &0x0102_0304u32.to_be_bytes()),
        ]));
        assert_eq!(said.status, 0b1_1110);
        assert_eq!(said.id, Some(0x0102_0304));
        assert_eq!(said.status & DESTINATION_NAT, 0);
        // Of the wrong length: not said.
        let odd = one(&with(&[attribute(3, &[0, 0, 6]), attribute(12, &[1; 8])]));
        assert_eq!((odd.id, odd.status), (None, 0));
        // A protocol number of two bytes is none, and a tuple's protocol
        // without one says none.
        let mut body = vec![2, 0, 0, 0];
        body.extend(attribute(
            NESTED | 1,
            &[
                attribute(
                    NESTED | 1,
                    &[attribute(1, &[192, 0, 2, 10]), attribute(2, &[1, 1, 1, 1])].concat(),
                ),
                attribute(NESTED | 2, &attribute(1, &[0, 6])),
            ]
            .concat(),
        ));
        assert_eq!(one(&message(ENTRY, &body)).protocol, None);
        // The bits as the kernel's header numbers them.
        assert_eq!(
            [SEEN_REPLY, ASSURED, SOURCE_NAT, DESTINATION_NAT],
            [2, 4, 16, 32]
        );
        assert_eq!(ESTABLISHED, 3);
    }

    /// Verifies: REQ-NETLINK-29. Technique: partition. Oracle: specification.
    #[test]
    fn a_tcp_connection_s_state_is_read_from_its_protocol_s_information() {
        let established = one(&with(&[tcp(&[ESTABLISHED])]));
        assert_eq!(established.tcp_state, Some(ESTABLISHED));
        // TIME_WAIT, the state a closed connection lingers in.
        assert_eq!(one(&with(&[tcp(&[7])])).tcp_state, Some(7));
        // Of the wrong length, and the information of another protocol
        // (`CTA_PROTOINFO_SCTP`, 3): none.
        assert_eq!(one(&with(&[tcp(&[3, 0])])).tcp_state, None);
        let sctp = attribute(NESTED | 4, &attribute(NESTED | 3, &attribute(1, &[3])));
        assert_eq!(one(&with(&[sctp])).tcp_state, None);
        // Information whose nest says more than it holds refuses the dump.
        let cut = attribute(NESTED | 4, &attribute(NESTED | 1, &[64, 0, 1, 0]));
        assert!(matches!(
            entries(&with(&[cut])).0,
            Err(crate::Error::Undecodable)
        ));
    }

    /// Verifies: REQ-NETLINK-29. Technique: boundary. Oracle: specification.
    /// Boundaries: nought and the most a 64-bit counter holds; a value of
    /// seven and of nine bytes beside the eight it is.
    #[test]
    fn an_entry_s_counters_are_read_both_ways_or_not_at_all() {
        let most = u64::MAX.to_be_bytes();
        let counted = one(&with(&[
            counters(9, &0u64.to_be_bytes(), &most),
            counters(10, &3u64.to_be_bytes(), &1500u64.to_be_bytes()),
        ]));
        assert_eq!(
            counted.counters,
            Some(Counters {
                original: Counted {
                    packets: 0,
                    bytes: u64::MAX
                },
                reply: Counted {
                    packets: 3,
                    bytes: 1500
                },
            })
        );
        // One direction alone, a count of seven or nine bytes, a count
        // missing in a direction: none.
        let reply = counters(10, &[0; 8], &[0; 8]);
        for original in [
            Vec::new(),
            counters(9, &[0; 7], &[0; 8]),
            counters(9, &[0; 8], &[0; 9]),
            attribute(NESTED | 9, &attribute(1, &[0; 8])),
        ] {
            assert_eq!(one(&with(&[original, reply.clone()])).counters, None);
        }
        // A padding the kernel puts before a 64-bit value is passed over.
        let padded = attribute(
            NESTED | 9,
            &[
                attribute(5, &[]),
                attribute(1, &[0, 0, 0, 0, 0, 0, 0, 9]),
                attribute(5, &[]),
                attribute(2, &[0, 0, 0, 0, 0, 0, 1, 0]),
            ]
            .concat(),
        );
        let read = one(&with(&[padded, reply]));
        assert_eq!(
            read.counters.map(|counters| counters.original),
            Some(Counted {
                packets: 9,
                bytes: 256
            })
        );
        let cut = attribute(NESTED | COUNTERS_REPLY, &[12, 0, 1, 0, 0, 0]);
        assert!(matches!(
            entries(&with(&[cut])).0,
            Err(crate::Error::Undecodable)
        ));
    }

    /// Verifies: REQ-NETLINK-29. Technique: partition. Oracle: specification.
    #[test]
    fn an_entry_s_start_is_read_from_its_timestamps() {
        // 2026-12-25 00:00:00 UTC in nanoseconds, and its stop beside.
        let start = 1_798_156_800_000_000_000u64;
        let stamped = attribute(
            NESTED | TIMESTAMP,
            &[
                attribute(1, &start.to_be_bytes()),
                attribute(2, &(start + 1).to_be_bytes()),
            ]
            .concat(),
        );
        assert_eq!(one(&with(&[stamped])).started, Some(start));
        // A stop alone, and a start of the wrong length: none.
        let stopped = attribute(NESTED | TIMESTAMP, &attribute(2, &start.to_be_bytes()));
        assert_eq!(one(&with(&[stopped])).started, None);
        let short = attribute(NESTED | TIMESTAMP, &attribute(1, &[1, 2, 3, 4]));
        assert_eq!(one(&with(&[short])).started, None);
        let cut = attribute(NESTED | TIMESTAMP, &[16, 0, 1, 0]);
        assert!(matches!(
            entries(&with(&[cut])).0,
            Err(crate::Error::Undecodable)
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NETLINK-4. Technique: property. Oracle: invariant.
        #[test]
        fn a_dump_of_any_bytes_is_read_or_refused_without_a_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            let mut found = Vec::new();
            let _ = read(&mut answer(), &bytes, &mut found);
        }

        /// Verifies: REQ-NETLINK-7. Technique: property. Oracle: relation.
        /// Property: an entry read names itself as the dump gave it -- its
        /// deletion carries those bytes after its headers, whatever they
        /// are.
        #[test]
        fn an_entry_s_deletion_carries_the_bytes_that_named_it(
            source in any::<[u8; 4]>(),
            destination in any::<[u8; 4]>(),
        ) {
            let (outcome, found) = entries(&entry(2, source, destination));
            proptest::prop_assert!(!outcome.expect("read"));
            let asked = Requests::default().framed(Asked::deletion(&found[0]), NLM_F_ACK);
            proptest::prop_assert_eq!(&asked.bytes()[20..], found[0].named.as_slice());
            proptest::prop_assert_eq!(found[0].source, Ipv4Addr::from(source));
            proptest::prop_assert_eq!(found[0].destination, Ipv4Addr::from(destination));
        }

        /// Verifies: REQ-NETLINK-29, REQ-NETLINK-7. Technique: property. Oracle: relation.
        /// Property: an entry written as the kernel writes it, of any
        /// values, reads back as those values, named by its original tuple.
        #[test]
        fn an_entry_of_any_values_reads_back_as_them(
            source in any::<[u8; 4]>(),
            destination in any::<[u8; 4]>(),
            protocol in any::<Option<u8>>(),
            id in any::<Option<u32>>(),
            status in any::<u32>(),
            tcp_state in any::<Option<u8>>(),
            counts in any::<Option<[u64; 4]>>(),
            started in any::<Option<u64>>(),
        ) {
            let mut entry = Tracked {
                source: Ipv4Addr::from(source),
                destination: Ipv4Addr::from(destination),
                protocol,
                id,
                status,
                tcp_state,
                counters: counts.map(|[packets, bytes, back, carried]| Counters {
                    original: Counted { packets, bytes },
                    reply: Counted { packets: back, bytes: carried },
                }),
                started,
                named: Vec::new(),
            };
            let message = written(&entry);
            let tuple_length = usize::from(u16::from_ne_bytes([message[20], message[21]]));
            entry.named = message[20..20 + tuple_length].to_vec();
            let (outcome, found) = entries(&message);
            proptest::prop_assert!(!outcome.expect("read"));
            proptest::prop_assert_eq!(found, vec![entry]);
        }
    }
}
