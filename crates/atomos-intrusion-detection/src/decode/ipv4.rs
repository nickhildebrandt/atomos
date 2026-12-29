// SPDX-License-Identifier: Apache-2.0

//! IPv4's header (RFC 791), read by `atomos-packet`: its lengths held to
//! the packet, its checksum (RFC 1071) said where it does not add up, its
//! options' anomalies said, its fragment's fields.

use std::net::IpAddr;

use atomos_packet::checksum::Sum;
use atomos_packet::ipv4::{self, Error};

use super::{Family, Fragment, Ip};
use crate::event::{DecodeEvent, Events};

/// IP's protocol numbers that carry another IP packet: IPv4 in IPv4
/// (RFC 2003) and IPv6 in IPv4 (RFC 4213).
pub(super) const TUNNELS: [u8; 2] = [4, 41];

/// Option types (IANA's "IP Option Numbers") whose fields are judged.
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

/// The IPv4 packet `bytes`; `None` where its header cannot be read or the
/// bytes hold less than its total length -- the reader's refusal or its
/// finding said as Suricata says it, a packet shorter than the fixed
/// header first whatever its first byte says.
pub(super) fn read<'a>(bytes: &'a [u8], events: &mut Events) -> Option<Ip<'a>> {
    let read = ipv4::read(bytes).map_err(|refused| match refused {
        _ if bytes.len() < ipv4::LEAST_HEADER => DecodeEvent::Ipv4TooSmall,
        Error::Version(_) => DecodeEvent::Ipv4WrongVersion,
        Error::HeaderLength(_) => DecodeEvent::Ipv4HeaderTooSmall,
        Error::TotalLength { .. } => DecodeEvent::Ipv4LengthSmallerThanHeader,
        Error::Short(_) => DecodeEvent::Ipv4Truncated,
    });
    let packet = match read {
        Ok(packet) if packet.whole() => packet,
        Ok(_) => {
            events.insert(DecodeEvent::Ipv4Truncated);
            return None;
        }
        Err(event) => {
            events.insert(event);
            return None;
        }
    };
    let header_bytes = &bytes[..packet.header.length()];
    if !Sum::of(header_bytes).holds() {
        events.insert(DecodeEvent::Ipv4ChecksumInvalid);
    }
    options(packet.options, events);
    let fields = packet.header;
    let fragment = fields.is_fragment().then(|| Fragment {
        identification: u32::from(fields.identification),
        offset: fields.offset() * 8,
        more: fields.more_fragments(),
        protocol: fields.protocol,
        protocol_at: 9,
    });
    Some(Ip {
        family: Family::V4,
        source: IpAddr::V4(fields.source),
        destination: IpAddr::V4(fields.destination),
        protocol: fields.protocol,
        hop_limit: fields.time_to_live,
        header: header_bytes,
        payload: packet.payload,
        fragment,
    })
}

/// The anomalies of `options`, a header's list as `atomos-packet` reads
/// it, added to `events`: a list that stops at a length past it or below
/// two; a type twice, a type not assigned, a route's or timestamp's
/// malformed fields and a source route.
fn options(options: &[u8], events: &mut Events) {
    let mut seen = [false; 256];
    let mut read = ipv4::options(options);
    for (kind, value) in read.by_ref() {
        if kind == atomos_packet::options::NO_OPERATION {
            continue;
        }
        let first = &mut seen[usize::from(kind)];
        if *first {
            events.insert(DecodeEvent::Ipv4OptionDuplicate);
        }
        *first = true;
        // The bytes past the type and the length: a route's or timestamp's
        // pointer first.
        let length = value.len() + 2;
        let pointer = value.first().copied().unwrap_or_default();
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
    }
    if read.malformed() {
        events.insert(DecodeEvent::Ipv4OptionInvalidLength);
    }
}
