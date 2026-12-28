// SPDX-License-Identifier: Apache-2.0

//! The transports: TCP with its options -- the maximum segment size, the
//! window scale and timestamps (RFC 7323), selective acknowledgements
//! (RFC 2018) --, UDP, ICMP and ICMP for IPv6, each held to its lengths.

use super::Transport;
use super::{Ip, ipv4::TUNNELS, ipv6::NO_NEXT_HEADER, u16_at, u32_at};
use crate::event::{DecodeEvent, Events};

/// IP's protocol numbers.
const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;

/// A TCP header's flags: the low twelve bits of its thirteenth and
/// fourteenth bytes -- `NS`, `CWR`, `ECE`, `URG`, `ACK`, `PSH`, `RST`,
/// `SYN` and `FIN` among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TcpFlags(pub u16);

impl TcpFlags {
    /// `FIN`: the sender has no more to send.
    pub const FIN: u16 = 0x001;
    /// `SYN`: the sequence numbers are synchronised.
    pub const SYN: u16 = 0x002;
    /// `RST`: the connection is reset.
    pub const RST: u16 = 0x004;
    /// `PSH`: push the data to the application.
    pub const PSH: u16 = 0x008;
    /// `ACK`: the acknowledgement number is significant.
    pub const ACK: u16 = 0x010;
    /// `URG`: the urgent pointer is significant.
    pub const URG: u16 = 0x020;

    /// Whether every bit of `flags` is set.
    #[must_use]
    pub const fn has(self, flags: u16) -> bool {
        self.0 & flags == flags
    }
}

/// A TCP timestamp option (RFC 7323 section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timestamp {
    /// The sender's clock (`TSval`).
    pub value: u32,
    /// The clock echoed (`TSecr`).
    pub echo: u32,
}

/// The selective acknowledgements of a segment (RFC 2018): at most four
/// blocks, each its left and right edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SelectiveAcknowledgments {
    blocks: [(u32, u32); 4],
    count: u8,
}

impl SelectiveAcknowledgments {
    /// The blocks, in the segment's order.
    #[must_use]
    pub fn blocks(&self) -> &[(u32, u32)] {
        &self.blocks[..usize::from(self.count)]
    }
}

/// The options of a TCP header that the stream and the rules read; a
/// kind given twice keeps its first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TcpOptions {
    /// The maximum segment size (kind 2).
    pub maximum_segment_size: Option<u16>,
    /// The window scale's shift, as sent (kind 3): a target reads one
    /// above 14 as 14.
    pub window_scale: Option<u8>,
    /// Whether selective acknowledgements are permitted (kind 4).
    pub selective_acknowledgment_permitted: bool,
    /// The selective acknowledgements (kind 5).
    pub selective_acknowledgments: SelectiveAcknowledgments,
    /// The timestamps (kind 8).
    pub timestamp: Option<Timestamp>,
}

/// A TCP segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tcp<'a> {
    /// Its source port.
    pub source_port: u16,
    /// Its destination port.
    pub destination_port: u16,
    /// Its sequence number.
    pub sequence: u32,
    /// Its acknowledgement number.
    pub acknowledgment: u32,
    /// Its flags.
    pub flags: TcpFlags,
    /// Its window, unscaled.
    pub window: u16,
    /// Its urgent pointer.
    pub urgent: u16,
    /// Its options.
    pub options: TcpOptions,
    /// Its data.
    pub payload: &'a [u8],
}

/// A UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Udp<'a> {
    /// Its source port.
    pub source_port: u16,
    /// Its destination port.
    pub destination_port: u16,
    /// Its data, as far as its length and the packet's both hold it.
    pub payload: &'a [u8],
}

/// An ICMP or ICMP for IPv6 message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Icmp<'a> {
    /// Its type.
    pub kind: u8,
    /// Its code.
    pub code: u8,
    /// The four bytes after its checksum: an echo's identifier and
    /// sequence number, a message's next-hop MTU, or unused.
    pub rest: [u8; 4],
    /// What follows: an echo's data, or the start of the packet an error
    /// is about.
    pub payload: &'a [u8],
}

/// The transport of `ip`, which is no fragment.
pub(super) fn read<'a>(ip: &Ip<'a>, events: &mut Events) -> Transport<'a> {
    let bytes = ip.payload;
    match ip.protocol {
        TCP => tcp(bytes, events).map_or(Transport::None, Transport::Tcp),
        UDP => udp(bytes, events).map_or(Transport::None, Transport::Udp),
        ICMP => icmp(bytes, DecodeEvent::Icmpv4TooSmall, events)
            .map_or(Transport::None, Transport::Icmp),
        ICMPV6 => icmp(bytes, DecodeEvent::Icmpv6TooSmall, events)
            .map_or(Transport::None, Transport::Icmp),
        NO_NEXT_HEADER if ip.family == super::Family::V6 => Transport::None,
        protocol => {
            if TUNNELS.contains(&protocol) {
                events.insert(DecodeEvent::TunnelNotFollowed);
            }
            Transport::Other(bytes)
        }
    }
}

/// The TCP segment `bytes`; `None` where its header cannot be read.
fn tcp<'a>(bytes: &'a [u8], events: &mut Events) -> Option<Tcp<'a>> {
    let Some(fixed) = bytes.first_chunk::<20>() else {
        events.insert(DecodeEvent::TcpTooSmall);
        return None;
    };
    let length = usize::from(fixed[12] >> 4) * 4;
    if length < 20 {
        events.insert(DecodeEvent::TcpHeaderTooSmall);
        return None;
    }
    let Some(header) = bytes.get(..length) else {
        events.insert(DecodeEvent::TcpHeaderTooLarge);
        return None;
    };
    Some(Tcp {
        source_port: u16::from_be_bytes([fixed[0], fixed[1]]),
        destination_port: u16::from_be_bytes([fixed[2], fixed[3]]),
        sequence: u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]),
        acknowledgment: u32::from_be_bytes([fixed[8], fixed[9], fixed[10], fixed[11]]),
        flags: TcpFlags(u16::from_be_bytes([fixed[12], fixed[13]]) & 0x0fff),
        window: u16::from_be_bytes([fixed[14], fixed[15]]),
        urgent: u16::from_be_bytes([fixed[18], fixed[19]]),
        options: tcp_options(&header[20..], events),
        payload: &bytes[length..],
    })
}

/// Option kinds of TCP (IANA's "TCP Option Kind Numbers").
const END: u8 = 0;
const NO_OPERATION: u8 = 1;
const MAXIMUM_SEGMENT_SIZE: u8 = 2;
const WINDOW_SCALE: u8 = 3;
const SACK_PERMITTED: u8 = 4;
const SACK: u8 = 5;
const TIMESTAMPS: u8 = 8;
/// The largest window scale (RFC 7323 section 2.3).
const LARGEST_SCALE: u8 = 14;

/// The options `options` read: a length below two or past the list ends
/// the reading; a known kind of the wrong length is not taken; a kind
/// given twice keeps its first.
fn tcp_options(options: &[u8], events: &mut Events) -> TcpOptions {
    let mut read = TcpOptions::default();
    let mut seen = [false; 256];
    let mut at = 0;
    while let Some(&kind) = options.get(at) {
        match kind {
            END => break,
            NO_OPERATION => {
                at += 1;
                continue;
            }
            _ => {}
        }
        let length = options.get(at + 1).map_or(0, |length| usize::from(*length));
        let Some(option) = options.get(at..at + length).filter(|_| length >= 2) else {
            events.insert(DecodeEvent::TcpOptionInvalidLength);
            break;
        };
        at += length;
        let data = &option[2..];
        let first = !seen[usize::from(kind)];
        seen[usize::from(kind)] = true;
        if !first && kind != SACK {
            events.insert(DecodeEvent::TcpOptionDuplicate);
            continue;
        }
        let fits = match kind {
            MAXIMUM_SEGMENT_SIZE => u16_at(option, 2)
                .filter(|_| length == 4)
                .map(|size| read.maximum_segment_size = Some(size)),
            WINDOW_SCALE => data.first().filter(|_| length == 3).map(|&shift| {
                if shift > LARGEST_SCALE {
                    events.insert(DecodeEvent::TcpWindowScaleTooLarge);
                }
                read.window_scale = Some(shift);
            }),
            SACK_PERMITTED => (length == 2).then(|| read.selective_acknowledgment_permitted = true),
            SACK => sack(data, &mut read.selective_acknowledgments, events),
            TIMESTAMPS => u32_at(option, 2)
                .zip(u32_at(option, 6))
                .filter(|_| length == 10)
                .map(|(value, echo)| read.timestamp = Some(Timestamp { value, echo })),
            _ => Some(()),
        };
        if fits.is_none() {
            events.insert(DecodeEvent::TcpOptionInvalidLength);
        }
    }
    read
}

/// A SACK option's blocks `data` added to `blocks`: eight bytes each, at
/// most four in all; `None` where the option is of another length.
fn sack(data: &[u8], blocks: &mut SelectiveAcknowledgments, events: &mut Events) -> Option<()> {
    if data.is_empty() || data.len() % 8 != 0 {
        return None;
    }
    if blocks.count > 0 {
        events.insert(DecodeEvent::TcpOptionDuplicate);
        return Some(());
    }
    // An option holds 38 bytes past its kind and length at the most: four
    // blocks, as many as there are slots.
    for (slot, block) in blocks.blocks.iter_mut().zip(data.as_chunks::<8>().0) {
        *slot = (
            u32_at(block, 0).unwrap_or_default(),
            u32_at(block, 4).unwrap_or_default(),
        );
        blocks.count += 1;
    }
    Some(())
}

/// The UDP datagram `bytes`; `None` where its header cannot be read.
fn udp<'a>(bytes: &'a [u8], events: &mut Events) -> Option<Udp<'a>> {
    let Some(fixed) = bytes.first_chunk::<8>() else {
        events.insert(DecodeEvent::UdpTooSmall);
        return None;
    };
    let length = usize::from(u16::from_be_bytes([fixed[4], fixed[5]]));
    let payload = if length < 8 {
        events.insert(DecodeEvent::UdpLengthInvalid);
        &bytes[8..]
    } else if let Some(payload) = bytes.get(8..length) {
        payload
    } else {
        events.insert(DecodeEvent::UdpTruncated);
        &bytes[8..]
    };
    Some(Udp {
        source_port: u16::from_be_bytes([fixed[0], fixed[1]]),
        destination_port: u16::from_be_bytes([fixed[2], fixed[3]]),
        payload,
    })
}

/// The ICMP or ICMP for IPv6 message `bytes`; `None` where its header cannot be
/// read, said as `too_small`.
fn icmp<'a>(bytes: &'a [u8], too_small: DecodeEvent, events: &mut Events) -> Option<Icmp<'a>> {
    let Some(fixed) = bytes.first_chunk::<8>() else {
        events.insert(too_small);
        return None;
    };
    Some(Icmp {
        kind: fixed[0],
        code: fixed[1],
        rest: [fixed[4], fixed[5], fixed[6], fixed[7]],
        payload: &bytes[8..],
    })
}
