// SPDX-License-Identifier: Apache-2.0

//! IPv6's header and its extension headers (RFC 8200): the payload's
//! length held to the packet, the chain followed to the transport -- hop
//! by hop, routing, destination options, authentication (RFC 4302) -- with
//! its order and repetitions held to RFC 8200 section 4.1, a routing header
//! of type 0 said (RFC 5095), and a fragment header ending the packet's
//! reading where more than one fragment makes its datagram.

use std::net::{IpAddr, Ipv6Addr};

use super::{Family, Fragment, Ip, u16_at, u32_at};
use crate::event::{DecodeEvent, Events};

/// The fixed header's length.
const FIXED: usize = 40;
/// The most extension headers a packet is read through: RFC 8200 section
/// 4.1's recommended order holds seven kinds, one of them twice.
const MOST_EXTENSIONS: usize = 8;

/// Next-header numbers (IANA's "Assigned Internet Protocol Numbers").
const HOP_BY_HOP: u8 = 0;
const ROUTING: u8 = 43;
const FRAGMENT: u8 = 44;
const AUTHENTICATION: u8 = 51;
/// IPv6's "no next header" (RFC 8200 section 4.7).
pub(super) const NO_NEXT_HEADER: u8 = 59;
const DESTINATION: u8 = 60;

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

/// The IPv6 packet `bytes`; `None` where its fixed header cannot be read.
pub(super) fn read<'a>(bytes: &'a [u8], events: &mut Events) -> Option<Ip<'a>> {
    let Some(fixed) = bytes.first_chunk::<FIXED>() else {
        events.insert(DecodeEvent::Ipv6TooSmall);
        return None;
    };
    if fixed[0] >> 4 != 6 {
        events.insert(DecodeEvent::Ipv6WrongVersion);
        return None;
    }
    let length = FIXED + usize::from(u16::from_be_bytes([fixed[4], fixed[5]]));
    let Some(packet) = bytes.get(..length) else {
        events.insert(DecodeEvent::Ipv6Truncated);
        return None;
    };
    let address = |at: usize| {
        let mut octets = [0_u8; 16];
        octets.copy_from_slice(&fixed[at..at + 16]);
        IpAddr::V6(Ipv6Addr::from(octets))
    };
    let mut ip = Ip {
        family: Family::V6,
        source: address(8),
        destination: address(24),
        protocol: fixed[6],
        hop_limit: fixed[7],
        header: &packet[..FIXED],
        payload: &packet[FIXED..],
        fragment: None,
    };
    let mut at = FIXED;
    let mut names_at = 6;
    let mut counts = [0_u8; 5];
    for index in 0..=MOST_EXTENSIONS {
        let next = ip.protocol;
        let kind = match next {
            HOP_BY_HOP => 0,
            ROUTING => 1,
            FRAGMENT => 2,
            DESTINATION => 3,
            AUTHENTICATION => 4,
            _ => break,
        };
        if index == MOST_EXTENSIONS {
            events.insert(DecodeEvent::Ipv6ExtensionChainTooLong);
            ip.payload = &packet[at..];
            ip.protocol = NO_NEXT_HEADER;
            return Some(ip);
        }
        if next == HOP_BY_HOP && index > 0 {
            events.insert(DecodeEvent::Ipv6HopByHopNotFirst);
        }
        // `kind` is one of the five the match above numbers, each with its
        // count and its event.
        counts[kind] += 1;
        let allowed = if next == DESTINATION { 2 } else { 1 };
        if counts[kind] > allowed {
            events.insert(DUPLICATES[kind]);
        }
        let size = size(next, packet.get(at + 1).copied());
        let Some(extension) = packet.get(at..at + size).filter(|_| size > 0) else {
            events.insert(DecodeEvent::Ipv6ExtensionHeaderTruncated);
            ip.payload = &packet[at..];
            ip.protocol = NO_NEXT_HEADER;
            return Some(ip);
        };
        match next {
            HOP_BY_HOP | DESTINATION => options(&extension[2..], events),
            ROUTING if extension.get(2) == Some(&0) => {
                events.insert(DecodeEvent::Ipv6RoutingType0);
            }
            FRAGMENT => {
                let field = u16_at(extension, 2).unwrap_or_default();
                let offset = field & 0xfff8;
                let more = field & 1 != 0;
                if offset != 0 || more {
                    ip.fragment = Some(Fragment {
                        identification: u32_at(extension, 4).unwrap_or_default(),
                        offset,
                        more,
                        protocol: extension[0],
                        protocol_at: u16::try_from(names_at).unwrap_or(u16::MAX),
                    });
                    ip.header = &packet[..at];
                    ip.payload = &packet[at + size..];
                    ip.protocol = extension[0];
                    return Some(ip);
                }
                events.insert(DecodeEvent::Ipv6AtomicFragment);
            }
            _ => {}
        }
        ip.protocol = extension[0];
        names_at = at;
        at += size;
    }
    ip.header = &packet[..at];
    ip.payload = &packet[at..];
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
        if !matches!(
            next,
            HOP_BY_HOP | ROUTING | FRAGMENT | DESTINATION | AUTHENTICATION
        ) {
            break;
        }
        let size = size(next, bytes.get(at + 1).copied());
        next = *bytes.get(at..at + size).filter(|_| size > 0)?.first()?;
        at += size;
    }
    Some((next, at))
}

/// The bytes of the extension header `next` whose length field is
/// `length`: a fragment header's eight, an authentication header's in
/// four-byte words past its first two (RFC 4302), the others' in eight-byte
/// words past their first; nought where the field is not there.
fn size(next: u8, length: Option<u8>) -> usize {
    let Some(length) = length.map(usize::from) else {
        return 0;
    };
    match next {
        FRAGMENT => 8,
        AUTHENTICATION => (length + 2) * 4,
        _ => (length + 1) * 8,
    }
}

/// The options of a hop-by-hop or destination options header, past its
/// first two bytes: each one byte of padding, or a type, a length and that
/// many bytes, the last within the header; one that runs past it is said.
fn options(options: &[u8], events: &mut Events) {
    let mut at = 0;
    while let Some(&kind) = options.get(at) {
        if kind == 0 {
            at += 1;
            continue;
        }
        let Some(&length) = options.get(at + 1) else {
            events.insert(DecodeEvent::Ipv6OptionMalformed);
            return;
        };
        at += 2 + usize::from(length);
        if at > options.len() {
            events.insert(DecodeEvent::Ipv6OptionMalformed);
            return;
        }
    }
}
