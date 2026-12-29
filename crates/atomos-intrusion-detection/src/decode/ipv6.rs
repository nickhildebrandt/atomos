// SPDX-License-Identifier: Apache-2.0

//! IPv6's header and its extension headers (RFC 8200), read by
//! `atomos-packet`: the payload's length held to the packet, the chain
//! followed to the transport -- hop by hop, routing, destination options,
//! authentication (RFC 4302) -- with its order and repetitions held to RFC
//! 8200 section 4.1, a routing header of type 0 said (RFC 5095), and a
//! fragment header ending the packet's reading where more than one
//! fragment makes its datagram.

use std::net::IpAddr;

use atomos_packet::ipv6::{
    self, AUTHENTICATION, DESTINATION_OPTIONS, FRAGMENT, HOP_BY_HOP, ROUTING,
};

use super::{Family, Fragment, Ip};
use crate::event::{DecodeEvent, Events};

/// The most extension headers a packet is read through: RFC 8200 section
/// 4.1's recommended order holds seven kinds, one of them twice.
const MOST_EXTENSIONS: usize = 8;

/// IPv6's "no next header" (RFC 8200 section 4.7).
pub(super) const NO_NEXT_HEADER: u8 = ipv6::NO_NEXT_HEADER;

/// The event of each kind of extension header given too often, in the
/// order the reader counts them: hop by hop, routing, fragment,
/// destination options, authentication.
const DUPLICATES: [DecodeEvent; 5] = [
    DecodeEvent::Ipv6DuplicateHopByHop,
    DecodeEvent::Ipv6DuplicateRouting,
    DecodeEvent::Ipv6DuplicateFragment,
    DecodeEvent::Ipv6DuplicateDestination,
    DecodeEvent::Ipv6DuplicateAuthentication,
];

/// The IPv6 packet `bytes`; `None` where its fixed header cannot be read
/// or the bytes hold less than its payload length -- the reader's refusal
/// or its finding said as Suricata says it, a packet shorter than the
/// fixed header first whatever its first byte says.
pub(super) fn read<'a>(bytes: &'a [u8], events: &mut Events) -> Option<Ip<'a>> {
    let packet = match ipv6::read(bytes) {
        Ok(packet) if packet.whole() => packet,
        Ok(_) => {
            events.insert(DecodeEvent::Ipv6Truncated);
            return None;
        }
        Err(_) if bytes.len() < ipv6::HEADER => {
            events.insert(DecodeEvent::Ipv6TooSmall);
            return None;
        }
        Err(_) => {
            events.insert(DecodeEvent::Ipv6WrongVersion);
            return None;
        }
    };
    let fields = packet.header;
    let whole = &bytes[..ipv6::HEADER + packet.payload.len()];
    let mut ip = Ip {
        family: Family::V6,
        source: IpAddr::V6(fields.source),
        destination: IpAddr::V6(fields.destination),
        protocol: fields.next_header,
        hop_limit: fields.hop_limit,
        header: &whole[..ipv6::HEADER],
        payload: packet.payload,
        fragment: None,
    };
    let mut at = ipv6::HEADER;
    let mut names_at = 6;
    let mut counts = [0_u8; 5];
    for index in 0..=MOST_EXTENSIONS {
        let next = ip.protocol;
        let kind = match next {
            HOP_BY_HOP => 0,
            ROUTING => 1,
            FRAGMENT => 2,
            DESTINATION_OPTIONS => 3,
            AUTHENTICATION => 4,
            _ => break,
        };
        if index == MOST_EXTENSIONS {
            events.insert(DecodeEvent::Ipv6ExtensionChainTooLong);
            ip.payload = &whole[at..];
            ip.protocol = NO_NEXT_HEADER;
            return Some(ip);
        }
        if next == HOP_BY_HOP && index > 0 {
            events.insert(DecodeEvent::Ipv6HopByHopNotFirst);
        }
        // `kind` is one of the five the match above numbers, each with its
        // count and its event.
        counts[kind] += 1;
        let allowed = if next == DESTINATION_OPTIONS { 2 } else { 1 };
        if counts[kind] > allowed {
            events.insert(DUPLICATES[kind]);
        }
        let Ok(extension) = ipv6::extension(next, &whole[at..]) else {
            events.insert(DecodeEvent::Ipv6ExtensionHeaderTruncated);
            ip.payload = &whole[at..];
            ip.protocol = NO_NEXT_HEADER;
            return Some(ip);
        };
        let length = extension.length();
        if next == HOP_BY_HOP || next == DESTINATION_OPTIONS {
            let mut read = ipv6::options(extension.body);
            read.by_ref().for_each(drop);
            if read.malformed() {
                events.insert(DecodeEvent::Ipv6OptionMalformed);
            }
        } else if extension.routing_type() == Some(0) {
            events.insert(DecodeEvent::Ipv6RoutingType0);
        } else if let Some(header) = extension.fragment() {
            if header.offset != 0 || header.more {
                ip.fragment = Some(Fragment {
                    identification: header.identification,
                    offset: header.offset * 8,
                    more: header.more,
                    protocol: extension.next_header,
                    protocol_at: u16::try_from(names_at).unwrap_or(u16::MAX),
                });
                ip.header = &whole[..at];
                ip.payload = &whole[at + length..];
                ip.protocol = extension.next_header;
                return Some(ip);
            }
            events.insert(DecodeEvent::Ipv6AtomicFragment);
        }
        ip.protocol = extension.next_header;
        names_at = at;
        at += length;
    }
    ip.header = &whole[..at];
    ip.payload = &whole[at..];
    Some(ip)
}

/// Which transport a first fragment's data `bytes` carries and where its
/// header begins, the data's first header being `next`: the extension
/// headers past the fragment header followed, as RFC 7112 asks a first
/// fragment to hold them all; `None` where one is cut. Past
/// [`MOST_EXTENSIONS`] the header reached is taken as the transport.
pub(crate) fn transport_at(mut next: u8, bytes: &[u8]) -> Option<(u8, usize)> {
    let mut at = 0;
    for _ in 0..MOST_EXTENSIONS {
        if !ipv6::is_extension(next) {
            break;
        }
        let extension = ipv6::extension(next, &bytes[at..]).ok()?;
        next = extension.next_header;
        at += extension.length();
    }
    Some((next, at))
}
