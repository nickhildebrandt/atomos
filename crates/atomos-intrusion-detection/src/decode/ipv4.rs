// SPDX-License-Identifier: Apache-2.0

//! IPv4's header (RFC 791): its lengths held to the packet, its checksum
//! (RFC 1071) said where it does not add up, its options read and their
//! anomalies said, its fragment's fields.

use std::net::{IpAddr, Ipv4Addr};

use super::{Family, Fragment, Ip, internet_checksum, u16_at};
use crate::event::{DecodeEvent, Events};

/// The fixed header's length.
const FIXED: usize = 20;
/// IP's protocol numbers that carry another IP packet: IPv4 in IPv4
/// (RFC 2003) and IPv6 in IPv4 (RFC 4213).
pub(super) const TUNNELS: [u8; 2] = [4, 41];

/// Option types (IANA's "IP Option Numbers"): the end of the list and
/// no operation, which have no length; the rest have one.
const END: u8 = 0;
const NO_OPERATION: u8 = 1;
const RECORD_ROUTE: u8 = 7;
const TIMESTAMP: u8 = 68;
const LOOSE_SOURCE_ROUTE: u8 = 131;
const STRICT_SOURCE_ROUTE: u8 = 137;
/// Every other assigned type that has a length: security (130, 133,
/// 134), stream identifier (136), extended security, MTU probe and reply
/// (11, 12), traceroute (82), router alert (148), quick-start (25),
/// selective directed broadcast (149), dynamic packet state (151),
/// upstream multicast packet (152), experiments (30, 94, 158, 222).
const ASSIGNED: [u8; 17] = [
    11, 12, 25, 30, 82, 94, 130, 133, 134, 136, 145, 148, 149, 151, 152, 158, 222,
];

/// The IPv4 packet `bytes`; `None` where its header cannot be read.
pub(super) fn read<'a>(bytes: &'a [u8], events: &mut Events) -> Option<Ip<'a>> {
    let Some(fixed) = bytes.first_chunk::<FIXED>() else {
        events.insert(DecodeEvent::Ipv4TooSmall);
        return None;
    };
    if fixed[0] >> 4 != 4 {
        events.insert(DecodeEvent::Ipv4WrongVersion);
        return None;
    }
    let header_length = usize::from(fixed[0] & 0x0f) * 4;
    if header_length < FIXED {
        events.insert(DecodeEvent::Ipv4HeaderTooSmall);
        return None;
    }
    let total = usize::from(u16::from_be_bytes([fixed[2], fixed[3]]));
    if total < header_length {
        events.insert(DecodeEvent::Ipv4LengthSmallerThanHeader);
        return None;
    }
    let Some(packet) = bytes.get(..total) else {
        events.insert(DecodeEvent::Ipv4Truncated);
        return None;
    };
    let (header, payload) = packet.split_at(header_length);
    if internet_checksum(header) != 0 {
        events.insert(DecodeEvent::Ipv4ChecksumInvalid);
    }
    options(&header[FIXED..], events);
    let flags = u16_at(header, 6).unwrap_or_default();
    let offset = (flags & 0x1fff) * 8;
    let more = flags & 0x2000 != 0;
    let protocol = fixed[9];
    let fragment = (more || offset != 0).then(|| Fragment {
        identification: u32::from(u16::from_be_bytes([fixed[4], fixed[5]])),
        offset,
        more,
        protocol,
        protocol_at: 9,
    });
    let address = |at: usize| {
        IpAddr::V4(Ipv4Addr::new(
            fixed[at],
            fixed[at + 1],
            fixed[at + 2],
            fixed[at + 3],
        ))
    };
    Some(Ip {
        family: Family::V4,
        source: address(12),
        destination: address(16),
        protocol,
        hop_limit: fixed[8],
        header,
        payload,
        fragment,
    })
}

/// The options `options` read, their anomalies added to `events`: a
/// length past the list or below two ends the reading; a type twice, a
/// type not assigned, a route's or timestamp's malformed fields and a
/// source route are said.
fn options(options: &[u8], events: &mut Events) {
    let mut seen = [false; 256];
    let mut at = 0;
    while let Some(&kind) = options.get(at) {
        match kind {
            END => return,
            NO_OPERATION => {
                at += 1;
                continue;
            }
            _ => {}
        }
        let length = options.get(at + 1).map_or(0, |length| usize::from(*length));
        let Some(option) = options.get(at..at + length).filter(|_| length >= 2) else {
            events.insert(DecodeEvent::Ipv4OptionInvalidLength);
            return;
        };
        let first = &mut seen[usize::from(kind)];
        if *first {
            events.insert(DecodeEvent::Ipv4OptionDuplicate);
        }
        *first = true;
        let pointer = option.get(2).copied().unwrap_or_default();
        let well_formed = match kind {
            RECORD_ROUTE | LOOSE_SOURCE_ROUTE | STRICT_SOURCE_ROUTE => {
                length >= 3 && (length - 3) % 4 == 0 && pointer >= 4
            }
            TIMESTAMP => length >= 4 && pointer >= 5,
            _ if ASSIGNED.contains(&kind) => true,
            _ => {
                events.insert(DecodeEvent::Ipv4OptionUnknown);
                true
            }
        };
        if !well_formed {
            events.insert(DecodeEvent::Ipv4OptionMalformed);
        }
        if kind == LOOSE_SOURCE_ROUTE || kind == STRICT_SOURCE_ROUTE {
            events.insert(DecodeEvent::Ipv4OptionSourceRoute);
        }
        at += length;
    }
}
