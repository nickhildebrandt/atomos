// SPDX-License-Identifier: Apache-2.0

//! The connections the kernel tracks, forgotten where one end is in a set
//! of the firewall's (decision 0092): a connection the machine forwards or
//! answers is let through by `ct state established,related accept` before
//! any set is asked, so a list that newly names one of its ends would stop
//! nothing it already carries -- and with flow offload (F23) not even the
//! ruleset sees its packets. Once `nft` committed the sets, the connections
//! whose original sender or receiver a set of a feed's holds are deleted
//! from the tracker: the next packet of each is a new conversation, which
//! the sets stop.
//!
//! The tracker is asked over a netfilter netlink socket (`ctnetlink`, the
//! interface `conntrack(8)` uses): a dump of its IPv4 entries, each read
//! for the sender and receiver of its original direction, and a delete of
//! each entry chosen, naming it by its original tuple as the dump gave it
//! -- the kernel's own bytes back, so that every protocol's tuple is named
//! exactly, whatever its fields. No program is started: the unit's one
//! capability, `CAP_NET_ADMIN`, is what the tracker asks of both.
//!
//! Each request is framed, and its answer read, by atomos-netlink, the one
//! reading of netlink (decision 0312): an answer of the request's own
//! sequence, read whole or refused, a dump asked again where the kernel
//! changed its table while it was read. The tracker's own messages are
//! atomos's ([`Asked`], [`Reply`]): no maintained crate reads them but one
//! whose dependencies the workspace does not carry, and an entry is named
//! back by the bytes the kernel wrote, which only a reader that keeps them
//! does (decision 0312). Their attributes are walked by
//! `netlink-packet-core`'s iterator.
//!
//! An entry is deleted only where a set holds one of its ends: those a list
//! held before could not have been made, as the sets stopped them, so this
//! is the same as deleting those of the networks newly added -- without
//! remembering what was loaded before, which a reload of the ruleset would
//! leave wrong.
//!
//! [`read`] is pure, and fuzzed (§7).

use std::net::Ipv4Addr;

use atomos_netlink::{Answer, Heard, Requests};
use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_syscall::net::{RecvFlags, Waiting};
use netlink_packet_core::{
    DecodeError, NLM_F_ACK, NLM_F_DUMP, NetlinkDeserializable, NetlinkHeader, NetlinkSerializable,
    NlaBuffer, NlasIterator,
};

use crate::networks::{self, Network};

/// The tracker's messages: `NFNL_SUBSYS_CTNETLINK` with `IPCTNL_MSG_CT_NEW`
/// -- an entry of a dump -- `IPCTNL_MSG_CT_GET` and `IPCTNL_MSG_CT_DELETE`.
const ENTRY: u16 = 1 << 8;
const GET: u16 = (1 << 8) | 1;
const DELETE: u16 = (1 << 8) | 2;
/// `AF_INET`, the family of every entry asked for.
const INET: u8 = 2;
/// The attributes read: `CTA_TUPLE_ORIG` and `CTA_ZONE` of an entry,
/// `CTA_TUPLE_IP` of a tuple, `CTA_IP_V4_SRC` and `CTA_IP_V4_DST` of its
/// addresses.
const ORIGINAL: u16 = 1;
const ZONE: u16 = 18;
const ADDRESSES: u16 = 1;
const SOURCE: u16 = 1;
const DESTINATION: u16 = 2;
/// The length of netfilter's header (`nfgenmsg`), after netlink's.
const NETFILTER: usize = 4;
/// `ENOENT`: an entry gone before it was deleted.
const GONE: i32 = 2;
/// The most one read of a dump holds: the kernel's dump never fills more
/// than 32 KiB for one read.
const READ: usize = 64 * 1024;

/// An entry of the tracker's, as its dump gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tracked {
    /// The sender of its original direction.
    pub source: Ipv4Addr,
    /// The receiver of its original direction.
    pub destination: Ipv4Addr,
    /// The attributes that name it, as the dump gave them: its original
    /// tuple, and its zone where it has one.
    pub named: Vec<u8>,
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
    /// An entry of a dump of IPv4: both ends of its original direction,
    /// where it says them.
    Entry(Option<Tracked>),
    /// Any other message of the tracker's: an entry of another family, or
    /// of another kind.
    Other,
}

impl NetlinkDeserializable for Reply {
    type Error = DecodeError;

    /// The message whose type `header` says: netfilter's header, then its
    /// attributes, each within the message -- one that says it is shorter
    /// than an attribute's header or longer than what is left is no
    /// message of the tracker's.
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
/// What the kernel answered instead of its entries
/// ([`atomos_netlink::Error`]): a refusal, or an answer that cannot be
/// read.
pub fn read(
    answer: &mut Answer,
    datagram: &[u8],
    found: &mut Vec<Tracked>,
) -> Result<bool, atomos_netlink::Error> {
    let heard = answer.read(datagram, |reply| {
        if let Reply::Entry(Some(entry)) = reply {
            found.push(entry);
        }
    })?;
    Ok(heard != Heard::Continues)
}

/// An entry's attributes, `attributes`, read for its original tuple: none
/// where it holds no IPv4 sender and receiver.
fn entry(attributes: &[u8]) -> Result<Option<Tracked>, DecodeError> {
    let mut named = Vec::new();
    let mut ends = None;
    for attribute in attributes_of(attributes)? {
        match attribute.kind {
            ORIGINAL => {
                ends = addresses_of(attribute.value)?;
                named.extend_from_slice(attribute.whole);
            }
            ZONE => named.extend_from_slice(attribute.whole),
            _ => {}
        }
    }
    Ok(ends.map(|(source, destination)| Tracked {
        source,
        destination,
        named,
    }))
}

/// The sender and receiver a tuple's attributes, `tuple`, name.
fn addresses_of(tuple: &[u8]) -> Result<Option<(Ipv4Addr, Ipv4Addr)>, DecodeError> {
    let Some(addresses) = attributes_of(tuple)?
        .into_iter()
        .find(|attribute| attribute.kind == ADDRESSES)
    else {
        return Ok(None);
    };
    let (mut source, mut destination) = (None, None);
    for attribute in attributes_of(addresses.value)? {
        let address = <[u8; 4]>::try_from(attribute.value)
            .ok()
            .map(Ipv4Addr::from);
        match attribute.kind {
            SOURCE => source = address,
            DESTINATION => destination = address,
            _ => {}
        }
    }
    Ok(source.zip(destination))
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

/// The entries of `tracked` whose sender or receiver `cover` -- disjoint
/// networks in order -- holds.
#[must_use]
pub fn chosen<'a>(tracked: &'a [Tracked], cover: &[Network]) -> Vec<&'a Tracked> {
    tracked
        .iter()
        .filter(|entry| {
            networks::holding(cover, entry.source) || networks::holding(cover, entry.destination)
        })
        .collect()
}

/// Forget every connection the kernel tracks whose original sender or
/// receiver `cover` holds: how many were deleted. Nothing is asked where
/// `cover` is empty.
///
/// # Errors
///
/// What the kernel or the socket said: a dump refused, or a delete refused
/// for another reason than that the entry was gone.
#[expect(
    clippy::disallowed_methods,
    reason = "tells the kernel's conntrack family over netlink which tracked connections to forget (ci/raw-datagram-senders.tsv)"
)]
pub fn forget(cover: &[Network]) -> Result<usize, std::io::Error> {
    if cover.is_empty() {
        return Ok(0);
    }
    let socket = atomos_syscall::net::netlink::socket(
        atomos_syscall::net::netlink::NETFILTER,
        Waiting::Blocks,
    )?;
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0))?;
    let kernel = SocketAddrNetlink::new(0, 0);
    let mut requests = Requests::default();
    let mut buffer = vec![0u8; READ];
    let tracked = atomos_netlink::redumped(|| {
        let request = requests.framed(Asked::dump(), NLM_F_DUMP);
        atomos_syscall::net::sendto(&socket, request.bytes(), &kernel)?;
        let mut answer = request.answer();
        let mut tracked = Vec::new();
        loop {
            let received = received(&socket, &mut buffer)?;
            if read(&mut answer, &buffer[..received], &mut tracked)
                .map_err(std::io::Error::other)?
            {
                return Ok::<_, std::io::Error>((tracked, answer));
            }
        }
    })?;
    let mut forgotten = 0;
    for entry in chosen(&tracked, cover) {
        let request = requests.framed(Asked::deletion(entry), NLM_F_ACK);
        atomos_syscall::net::sendto(&socket, request.bytes(), &kernel)?;
        forgotten += answered(&socket, &mut buffer, request.answer())?;
    }
    Ok(forgotten)
}

/// How many entries the kernel's `answer` to one deletion says it deleted,
/// read from `socket` into `buffer` datagram by datagram until it ends.
fn answered(
    socket: &std::os::fd::OwnedFd,
    buffer: &mut [u8],
    mut answer: Answer,
) -> Result<usize, std::io::Error> {
    loop {
        let received = received(socket, buffer)?;
        if let Some(count) = deleted(&mut answer, &buffer[..received])? {
            return Ok(count);
        }
    }
}

/// The kernel's answer to a deletion that is no acknowledgement: the end
/// of a dump, which no deletion is answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the kernel answered the deletion of a tracked connection with the end of a dump")]
pub struct Unacknowledged;

/// What one datagram of the kernel's answer to a deletion counts: one
/// entry forgotten, none where it was gone already, or nothing yet.
///
/// # Errors
///
/// The deletion refused for another reason, an answer that cannot be
/// read, or one that is no acknowledgement ([`Unacknowledged`]).
fn deleted(answer: &mut Answer, datagram: &[u8]) -> Result<Option<usize>, std::io::Error> {
    match answer.read(datagram, |_: Reply| {}) {
        Ok(Heard::Acknowledged) => Ok(Some(1)),
        Ok(Heard::Continues) => Ok(None),
        Ok(Heard::Dumped) => Err(std::io::Error::other(Unacknowledged)),
        Err(error) if error.errno() == Some(GONE) => Ok(Some(0)),
        Err(error) => Err(std::io::Error::other(error)),
    }
}

/// One read of `socket` into `buffer`, made again where a signal broke it
/// off: how many bytes.
fn received(socket: &std::os::fd::OwnedFd, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
    retried(|| {
        atomos_syscall::net::recv(socket, &mut *buffer, RecvFlags::empty())
            .map(|(received, _)| received)
    })
}

/// `call`, made again for as long as a signal breaks it off.
fn retried<T>(
    mut call: impl FnMut() -> Result<T, atomos_syscall_process::Errno>,
) -> Result<T, std::io::Error> {
    loop {
        match call() {
            Err(atomos_syscall_process::Errno::INTR) => {}
            done => return done.map_err(Into::into),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_netlink::{Answer, Requests};
    use atomos_syscall::net::RecvFlags;
    use netlink_packet_core::{NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST};
    use proptest::prelude::{any, proptest};

    use super::{
        Asked, DELETE, ENTRY, GET, GONE, READ, Tracked, Unacknowledged, answered, chosen, deleted,
        forget, read, retried,
    };
    use crate::networks::{Network, cover};

    /// `NLMSG_ERROR` and `NLMSG_DONE`.
    const FAILED: u16 = 2;
    const DONE: u16 = 3;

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

    /// An entry of a dump: family `family`, its original tuple from `source`
    /// to `destination` over UDP from port 5353 to 53, flagged nested as the
    /// kernel flags it, and a zone.
    fn entry(family: u8, source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
        let addresses = [attribute(1, &source), attribute(2, &destination)].concat();
        let protocol = [
            attribute(1, &[17]),
            attribute(2, &5353u16.to_be_bytes()),
            attribute(3, &53u16.to_be_bytes()),
        ]
        .concat();
        let tuple = [
            attribute(0x8000 | 1, &addresses),
            attribute(0x8000 | 2, &protocol),
        ]
        .concat();
        let reply = attribute(0x8000 | 2, &[]);
        let mut body = vec![family, 0, 0, 0];
        body.extend(attribute(0x8000 | 1, &tuple));
        body.extend(reply);
        body.extend(attribute(0x4000 | 0x12, &7u16.to_be_bytes()));
        message(ENTRY, &body)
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

    fn entries(messages: &[u8]) -> (Result<bool, atomos_netlink::Error>, Vec<Tracked>) {
        let mut found = Vec::new();
        let outcome = read(&mut answer(), messages, &mut found);
        (outcome, found)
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
        body.extend(attribute(0x8000 | 1, &attribute(0x8000 | 1, &addresses)));
        // A tuple with no addresses, an address of the wrong length, and an
        // entry with no tuple at all.
        let mut odd = vec![2, 0, 0, 0];
        odd.extend(attribute(0x8000 | 1, &attribute(2, &[17])));
        let mut short = vec![2, 0, 0, 0];
        short.extend(attribute(
            0x8000 | 1,
            &attribute(
                0x8000 | 1,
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
        // Netfilter's header cut short, and an attribute -- of the entry,
        // of its tuple, of its addresses -- that says it is longer than
        // what is left: the dump is read whole or not at all.
        let mut long = vec![2, 0, 0, 0];
        long.extend_from_slice(&64u16.to_ne_bytes());
        long.extend_from_slice(&1u16.to_ne_bytes());
        let mut tuple = vec![2, 0, 0, 0];
        tuple.extend(attribute(0x8000 | 1, &[64, 0, 1, 0]));
        let mut addresses = vec![2, 0, 0, 0];
        addresses.extend(attribute(0x8000 | 1, &attribute(1, &[64, 0, 1, 0])));
        for body in [vec![2], long, tuple, addresses] {
            assert!(
                matches!(
                    entries(&message(ENTRY, &body)).0,
                    Err(atomos_netlink::Error::Undecodable)
                ),
                "{body:?}"
            );
        }
        let mut cut = entry(2, [192, 0, 2, 10], [1, 10, 16, 5]);
        cut.truncate(30);
        assert!(matches!(
            entries(&cut).0,
            Err(atomos_netlink::Error::Undecodable)
        ));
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

    /// Verifies: REQ-FIREWALL-103. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_entry_is_chosen_where_a_set_holds_either_end() {
        let tracked = |source: [u8; 4], destination: [u8; 4]| Tracked {
            source: Ipv4Addr::from(source),
            destination: Ipv4Addr::from(destination),
            named: Vec::new(),
        };
        let all = [
            tracked([192, 168, 1, 5], [1, 10, 16, 5]),
            tracked([1, 10, 31, 255], [203, 0, 113, 1]),
            tracked([192, 168, 1, 5], [8, 8, 8, 8]),
        ];
        let sets = cover([(Ipv4Addr::new(1, 10, 16, 0), Ipv4Addr::new(1, 10, 31, 255))]);
        assert_eq!(chosen(&all, &sets), [&all[0], &all[1]]);
        assert_eq!(chosen(&all, &[]), Vec::<&Tracked>::new());
        let _: &[Network] = &sets;
    }

    /// Verifies: REQ-FIREWALL-103. Technique: boundary. Oracle: specification.
    #[test]
    fn nothing_is_asked_of_the_kernel_for_no_networks() {
        assert_eq!(forget(&[]).expect("nothing asked"), 0);
    }

    /// Verifies: REQ-NETLINK-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_deletion_counts_one_or_none_where_the_entry_was_gone() {
        assert_eq!(
            deleted(&mut answer(), &failed(0)).expect("acknowledged"),
            Some(1)
        );
        assert_eq!(
            deleted(&mut answer(), &failed(GONE)).expect("gone already"),
            Some(0)
        );
        assert_eq!(
            deleted(&mut answer(), &[]).expect("nothing yet"),
            None,
            "no answer yet"
        );
        // Refused otherwise, or answered with no acknowledgement.
        let refused = deleted(&mut answer(), &failed(1)).expect_err("EPERM");
        assert_eq!(
            refused.to_string(),
            atomos_netlink::Error::refused(1).to_string()
        );
        let ended = deleted(&mut answer(), &done()).expect_err("no acknowledgement");
        assert_eq!(
            ended
                .into_inner()
                .and_then(|error| error.downcast::<Unacknowledged>().ok())
                .map(|unacknowledged| *unacknowledged),
            Some(Unacknowledged)
        );
        assert_eq!(
            Unacknowledged.to_string(),
            "the kernel answered the deletion of a tracked connection with the end of a dump"
        );
    }

    /// Verifies: REQ-NETLINK-2, REQ-NETLINK-3. Technique: scenario. Oracle: specification.
    /// A deletion's answer is read datagram by datagram until it ends: a
    /// refusal of another request, left on the socket, is passed over --
    /// read as this one's, it would refuse the deletion -- and the
    /// acknowledgement after it counts the entry forgotten, with nothing
    /// left unread. The socket never waits: a read past the two datagrams
    /// fails at once.
    #[test]
    fn a_deletion_s_answer_is_read_past_a_datagram_of_another_request() {
        let (ours, kernel) = std::os::unix::net::UnixDatagram::pair().expect("a pair");
        ours.set_nonblocking(true).expect("never waiting");
        let mut foreign = failed(1);
        foreign[8..12].copy_from_slice(&9u32.to_ne_bytes());
        kernel.send(&foreign).expect("sent");
        kernel.send(&failed(0)).expect("sent");
        let mut buffer = vec![0u8; READ];
        let socket = std::os::fd::OwnedFd::from(ours);
        assert_eq!(
            answered(&socket, &mut buffer, answer()).expect("acknowledged"),
            1
        );
        assert_eq!(
            atomos_syscall::net::recv(&socket, &mut buffer, RecvFlags::DONTWAIT).map(|_| ()),
            Err(atomos_syscall_process::Errno::AGAIN),
            "both datagrams read"
        );
    }

    #[test]
    fn a_call_a_signal_broke_off_is_made_again() {
        let mut calls = 0;
        let answer = retried(|| {
            calls += 1;
            if calls < 3 {
                Err(atomos_syscall_process::Errno::INTR)
            } else {
                Ok(calls)
            }
        });
        assert_eq!(answer.expect("made again"), 3);
        let refused =
            retried(|| Err::<(), _>(atomos_syscall_process::Errno::NOBUFS)).expect_err("refused");
        assert_eq!(
            refused.raw_os_error(),
            Some(atomos_syscall_process::Errno::NOBUFS.raw_os_error())
        );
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
        body.extend(attribute(0x8000 | 1, &attribute(0x8000 | 1, &addresses)));
        let (outcome, found) = entries(&message(ENTRY, &body));
        assert!(!outcome.expect("read"));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].destination, Ipv4Addr::new(1, 10, 16, 5));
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
            let _ = deleted(&mut answer(), &bytes);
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
    }
}
