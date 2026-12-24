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
//! An entry is deleted only where a set holds one of its ends: those a list
//! held before could not have been made, as the sets stopped them, so this
//! is the same as deleting those of the networks newly added -- without
//! remembering what was loaded before, which a reload of the ruleset would
//! leave wrong.
//!
//! [`read`] is pure, and fuzzed (§7).

use std::net::Ipv4Addr;

use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_syscall::net::{RecvFlags, Waiting};

use crate::networks::{self, Network};

/// `NLMSG_ERROR` and `NLMSG_DONE`: a request's failure or acknowledgement,
/// and the end of a dump.
const FAILED: u16 = 2;
const DONE: u16 = 3;
/// `NLM_F_REQUEST`, `NLM_F_ACK` and `NLM_F_DUMP`.
const REQUEST: u16 = 0x0001;
const ACKNOWLEDGED: u16 = 0x0004;
const DUMP: u16 = 0x0300;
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
/// The bits of an attribute's type that are flags (`NLA_F_NESTED`,
/// `NLA_F_NET_BYTEORDER`), not its type.
const FLAGS: u16 = 0xc000;
/// The length of a netlink message's header, and of netfilter's after it.
const HEADER: usize = 16;
const NETFILTER: usize = 4;
/// `ENOENT`: an entry gone before it was deleted.
const GONE: i32 = 2;
/// `MAX_ERRNO` (`include/linux/err.h`): the highest error number the
/// kernel has, so that the error of an `NLMSG_ERROR` -- `0` or an error
/// number negated (`include/uapi/linux/netlink.h`) -- is in
/// `-MAX_ERRNO..=0`.
const MAX_ERRNO: i32 = 4095;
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

/// Why a read of the tracker's answer is not one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// A message shorter than it says it is.
    #[error("a netlink message cut short")]
    Cut,
    /// The kernel refused the request, with this error number.
    #[error("the kernel refused to list its connections: error {0}")]
    Refused(i32),
    /// An error message whose error is neither `0` nor an error number
    /// negated: no answer the kernel gives.
    #[error("a netlink error message carrying {0}, which is no error number")]
    Unnumbered(i32),
}

/// The entries of one read of the tracker's dump, `messages`, added to
/// `found`: each IPv4 entry with both ends of its original direction.
/// Whether the dump is done.
///
/// # Errors
///
/// [`Unread`]: a message cut short, the kernel's refusal, or an error
/// message that names no error number.
pub fn read(messages: &[u8], found: &mut Vec<Tracked>) -> Result<bool, Unread> {
    let mut at = 0;
    while at + HEADER <= messages.len() {
        let length = usize::try_from(u32::from_ne_bytes(four(&messages[at..]))).unwrap_or(0);
        let kind = u16::from_ne_bytes([messages[at + 4], messages[at + 5]]);
        if length < HEADER || length > messages.len() - at {
            return Err(Unread::Cut);
        }
        let message = &messages[at + HEADER..at + length];
        match kind {
            DONE => return Ok(true),
            FAILED => {
                let error = (message.len() >= 4)
                    .then(|| i32::from_ne_bytes(four(message)))
                    .ok_or(Unread::Cut)?;
                if !(-MAX_ERRNO..=0).contains(&error) {
                    return Err(Unread::Unnumbered(error));
                }
                return Err(Unread::Refused(-error));
            }
            ENTRY if message.len() >= NETFILTER && message[0] == INET => {
                found.extend(entry(&message[NETFILTER..]));
            }
            _ => {}
        }
        at += length.next_multiple_of(4);
    }
    Ok(false)
}

/// An entry's attributes, `attributes`, read for its original tuple: none
/// where it holds no IPv4 sender and receiver.
fn entry(attributes: &[u8]) -> Option<Tracked> {
    let mut named = Vec::new();
    let mut ends = None;
    for (kind, whole, value) in attributes_of(attributes) {
        match kind {
            ORIGINAL => {
                ends = addresses_of(value);
                named.extend_from_slice(whole);
            }
            ZONE => named.extend_from_slice(whole),
            _ => {}
        }
    }
    let (source, destination) = ends?;
    Some(Tracked {
        source,
        destination,
        named,
    })
}

/// The sender and receiver a tuple's attributes, `tuple`, name.
fn addresses_of(tuple: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let (_, _, addresses) = attributes_of(tuple).find(|(kind, ..)| *kind == ADDRESSES)?;
    let (mut source, mut destination) = (None, None);
    for (kind, _, value) in attributes_of(addresses) {
        let address = (value.len() == 4).then(|| Ipv4Addr::from(four(value)));
        match kind {
            SOURCE => source = address,
            DESTINATION => destination = address,
            _ => {}
        }
    }
    Some((source?, destination?))
}

/// Each attribute of `attributes`, in order: its type without its flags,
/// the attribute whole, padded as the kernel padded it, and its value.
/// One that says it is longer than what is left ends them.
fn attributes_of(mut attributes: &[u8]) -> impl Iterator<Item = (u16, &[u8], &[u8])> {
    std::iter::from_fn(move || {
        if attributes.len() < 4 {
            return None;
        }
        let length = usize::from(u16::from_ne_bytes([attributes[0], attributes[1]]));
        let kind = u16::from_ne_bytes([attributes[2], attributes[3]]) & !FLAGS;
        if length < 4 || length > attributes.len() {
            return None;
        }
        let padded = length.next_multiple_of(4).min(attributes.len());
        let (whole, rest) = attributes.split_at(padded);
        attributes = rest;
        Some((kind, whole, &whole[4..length]))
    })
}

/// The first four bytes of `bytes`, which holds at least four.
fn four(bytes: &[u8]) -> [u8; 4] {
    [bytes[0], bytes[1], bytes[2], bytes[3]]
}

/// A request to the tracker: a netlink header of `kind` and `flags`,
/// netfilter's for IPv4, and `attributes`.
#[must_use]
pub fn request(kind: u16, flags: u16, attributes: &[u8]) -> Vec<u8> {
    let length = HEADER + NETFILTER + attributes.len();
    let mut out = Vec::with_capacity(length);
    out.extend_from_slice(&u32::try_from(length).unwrap_or(u32::MAX).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    // The sequence and the port: the kernel answers whichever is asked.
    out.extend_from_slice(&[0; 8]);
    // nfgenmsg: the family, NFNETLINK_V0, and no resource.
    out.extend_from_slice(&[INET, 0, 0, 0]);
    out.extend_from_slice(attributes);
    out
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
pub fn forget(cover: &[Network]) -> std::io::Result<usize> {
    if cover.is_empty() {
        return Ok(0);
    }
    let socket = atomos_syscall::net::netlink::socket(
        atomos_syscall::net::netlink::NETFILTER,
        Waiting::Blocks,
    )?;
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0))?;
    let kernel = SocketAddrNetlink::new(0, 0);
    let mut buffer = vec![0u8; READ];
    atomos_syscall::net::sendto(&socket, &request(GET, REQUEST | DUMP, &[]), &kernel)?;
    let mut tracked = Vec::new();
    loop {
        let received = received(&socket, &mut buffer)?;
        if read(&buffer[..received], &mut tracked).map_err(std::io::Error::other)? {
            break;
        }
    }
    let mut forgotten = 0;
    for entry in chosen(&tracked, cover) {
        atomos_syscall::net::sendto(
            &socket,
            &request(DELETE, REQUEST | ACKNOWLEDGED, &entry.named),
            &kernel,
        )?;
        let received = received(&socket, &mut buffer)?;
        forgotten += deleted(&buffer[..received])?;
    }
    Ok(forgotten)
}

/// What the kernel's answer to one deletion, `answer`, counts: one entry
/// forgotten, or none where it was gone already.
///
/// # Errors
///
/// The deletion refused for another reason, or no acknowledgement at all.
fn deleted(answer: &[u8]) -> std::io::Result<usize> {
    match acknowledged(answer) {
        Ok(()) => Ok(1),
        Err(Unread::Refused(GONE)) => Ok(0),
        Err(error) => Err(std::io::Error::other(error)),
    }
}

/// One read of `socket` into `buffer`, made again where a signal broke it
/// off: how many bytes.
fn received(socket: &std::os::fd::OwnedFd, buffer: &mut [u8]) -> std::io::Result<usize> {
    retried(|| {
        atomos_syscall::net::recv(socket, &mut *buffer, RecvFlags::empty())
            .map(|(received, _)| received)
    })
}

/// `call`, made again for as long as a signal breaks it off.
fn retried<T>(
    mut call: impl FnMut() -> Result<T, atomos_syscall_process::Errno>,
) -> std::io::Result<T> {
    loop {
        match call() {
            Err(atomos_syscall_process::Errno::INTR) => {}
            done => return done.map_err(Into::into),
        }
    }
}

/// Whether the kernel's answer to a request, `messages`, acknowledges it.
///
/// # Errors
///
/// [`Unread::Refused`] with the error it names; [`Unread::Unnumbered`]
/// where it names none; [`Unread::Cut`] where it is no acknowledgement at
/// all.
pub fn acknowledged(messages: &[u8]) -> Result<(), Unread> {
    match read(messages, &mut Vec::new()) {
        Err(Unread::Refused(0)) => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(Unread::Cut),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use proptest::prelude::{any, proptest};

    use super::{
        DELETE, ENTRY, FAILED, GET, GONE, MAX_ERRNO, REQUEST, Tracked, Unread, acknowledged,
        chosen, deleted, forget, read, request, retried,
    };
    use crate::networks::{Network, cover};

    /// An attribute of `kind` holding `value`, padded.
    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&u16::try_from(4 + value.len()).expect("small").to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    /// A netlink message of `kind` holding `body`.
    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&u32::try_from(16 + body.len()).expect("small").to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&[0; 10]);
        out.extend_from_slice(body);
        out.resize(out.len().next_multiple_of(4), 0);
        out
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
        message(3, &[0; 4])
    }

    fn failed(error: i32) -> Vec<u8> {
        message(FAILED, &(-error).to_ne_bytes())
    }

    #[test]
    fn a_dump_is_read_for_both_ends_of_each_entry_and_its_name() {
        let messages = [
            entry(2, [192, 0, 2, 10], [1, 10, 16, 5]),
            entry(10, [0; 4], [0; 4]),
            message(0x0101, &[2, 0, 0, 0]),
            entry(2, [198, 51, 100, 7], [192, 0, 2, 10]),
        ]
        .concat();
        let mut found = Vec::new();
        assert_eq!(read(&messages, &mut found), Ok(false));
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
        assert_eq!(
            read(&[messages, done()].concat(), &mut Vec::new()),
            Ok(true)
        );
    }

    #[test]
    fn an_entry_without_both_ends_or_cut_short_is_no_entry() {
        let addresses = attribute(1, &[192, 0, 2, 10]);
        let mut body = vec![2, 0, 0, 0];
        body.extend(attribute(0x8000 | 1, &attribute(0x8000 | 1, &addresses)));
        let mut found = Vec::new();
        assert_eq!(read(&message(ENTRY, &body), &mut found), Ok(false));
        // A tuple with no addresses, an address of the wrong length, and an
        // entry with no tuple at all.
        let mut odd = vec![2, 0, 0, 0];
        odd.extend(attribute(0x8000 | 1, &attribute(2, &[17])));
        assert_eq!(read(&message(ENTRY, &odd), &mut found), Ok(false));
        let mut short = vec![2, 0, 0, 0];
        short.extend(attribute(
            0x8000 | 1,
            &attribute(
                0x8000 | 1,
                &[attribute(1, &[1, 2, 3]), attribute(2, &[1, 2, 3, 4])].concat(),
            ),
        ));
        assert_eq!(read(&message(ENTRY, &short), &mut found), Ok(false));
        assert_eq!(read(&message(ENTRY, &[2, 0, 0, 0]), &mut found), Ok(false));
        assert_eq!(read(&message(ENTRY, &[2]), &mut found), Ok(false));
        // An attribute that says it is longer than what is left ends them.
        let mut long = vec![2, 0, 0, 0];
        long.extend_from_slice(&64u16.to_ne_bytes());
        long.extend_from_slice(&1u16.to_ne_bytes());
        assert_eq!(read(&message(ENTRY, &long), &mut found), Ok(false));
        assert_eq!(found, Vec::new());
        let mut cut = entry(2, [192, 0, 2, 10], [1, 10, 16, 5]);
        cut.truncate(30);
        assert_eq!(read(&cut, &mut found), Err(Unread::Cut));
        let mut liar = done();
        liar[0..4].copy_from_slice(&8u32.to_ne_bytes());
        assert_eq!(read(&liar, &mut found), Err(Unread::Cut));
        assert_eq!(read(&message(FAILED, &[1]), &mut found), Err(Unread::Cut));
        assert_eq!(read(&[0; 8], &mut found), Ok(false));
        // An error that is no error number negated: `i32::MIN`, which has
        // no negation (found by the fuzz target `read_conntrack_dump`), one
        // past the highest error number, and any above nought.
        for unnumbered in [i32::MIN, -MAX_ERRNO - 1, 1, i32::MAX] {
            assert_eq!(
                read(&message(FAILED, &unnumbered.to_ne_bytes()), &mut found),
                Err(Unread::Unnumbered(unnumbered))
            );
        }
        assert_eq!(
            read(&failed(MAX_ERRNO), &mut found),
            Err(Unread::Refused(MAX_ERRNO))
        );
        assert_eq!(found, Vec::new());
    }

    #[test]
    fn the_kernel_s_answer_to_a_request_is_its_acknowledgement_or_refusal() {
        assert_eq!(acknowledged(&failed(0)), Ok(()));
        assert_eq!(acknowledged(&failed(2)), Err(Unread::Refused(2)));
        assert_eq!(acknowledged(&done()), Err(Unread::Cut));
        assert_eq!(acknowledged(&[]), Err(Unread::Cut));
        assert_eq!(
            Unread::Refused(1).to_string(),
            "the kernel refused to list its connections: error 1"
        );
        assert_eq!(Unread::Cut.to_string(), "a netlink message cut short");
        assert_eq!(acknowledged(&failed(-1)), Err(Unread::Unnumbered(1)));
        assert_eq!(
            Unread::Unnumbered(1).to_string(),
            "a netlink error message carrying 1, which is no error number"
        );
    }

    #[test]
    fn a_request_says_its_length_kind_and_flags_then_the_family() {
        let asked = request(DELETE, REQUEST, &[9, 9, 9, 9]);
        assert_eq!(asked.len(), 24);
        assert_eq!(
            u32::from_ne_bytes([asked[0], asked[1], asked[2], asked[3]]),
            24
        );
        assert_eq!(u16::from_ne_bytes([asked[4], asked[5]]), 0x0102);
        assert_eq!(u16::from_ne_bytes([asked[6], asked[7]]), 1);
        assert_eq!(&asked[16..], &[2, 0, 0, 0, 9, 9, 9, 9]);
        assert_eq!(GET, 0x0101);
    }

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

    #[test]
    fn nothing_is_asked_of_the_kernel_for_no_networks() {
        assert_eq!(forget(&[]).expect("nothing asked"), 0);
    }

    #[test]
    fn a_deletion_counts_one_or_none_where_the_entry_was_gone() {
        assert_eq!(deleted(&failed(0)).expect("acknowledged"), 1);
        assert_eq!(deleted(&failed(GONE)).expect("gone already"), 0);
        // Refused otherwise, or answered with no acknowledgement.
        assert!(deleted(&failed(1)).is_err());
        assert!(deleted(&done()).is_err());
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
        let mut found = Vec::new();
        assert_eq!(read(&message(ENTRY, &body), &mut found), Ok(false));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].destination, Ipv4Addr::new(1, 10, 16, 5));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_dump_of_any_bytes_is_read_or_refused_without_a_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            let mut found = Vec::new();
            let _ = read(&bytes, &mut found);
            let _ = acknowledged(&bytes);
        }
    }
}
