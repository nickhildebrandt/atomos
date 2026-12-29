// SPDX-License-Identifier: Apache-2.0

//! The transports, read by `atomos-packet`: TCP with its options -- the
//! maximum segment size, the window scale and timestamps (RFC 7323),
//! selective acknowledgements (RFC 2018) --, UDP, ICMP and ICMP for IPv6,
//! each held to its lengths.

use atomos_packet::protocol::{ICMP, ICMPV6, TCP, UDP};
use atomos_packet::{icmp, tcp, udp};

use super::Transport;
use super::{Ip, ipv4::TUNNELS, ipv6::NO_NEXT_HEADER};
use crate::event::{DecodeEvent, Events};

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

/// The TCP segment `bytes`; `None` where its header cannot be read -- the
/// reader's refusal said as Suricata says it, a segment shorter than the
/// fixed header first whatever its data offset says.
fn tcp<'a>(bytes: &'a [u8], events: &mut Events) -> Option<Tcp<'a>> {
    let segment = match tcp::read(bytes) {
        Ok(segment) => segment,
        Err(_) if bytes.len() < tcp::LEAST_HEADER => {
            events.insert(DecodeEvent::TcpTooSmall);
            return None;
        }
        Err(tcp::Error::HeaderLength(_)) => {
            events.insert(DecodeEvent::TcpHeaderTooSmall);
            return None;
        }
        Err(tcp::Error::Short(_)) => {
            events.insert(DecodeEvent::TcpHeaderTooLarge);
            return None;
        }
    };
    let header = segment.header;
    Some(Tcp {
        source_port: header.source_port,
        destination_port: header.destination_port,
        sequence: header.sequence,
        acknowledgment: header.acknowledgement,
        // The twelve bits past the data offset: the reserved bits, `NS`
        // among them, and the eight flags.
        flags: TcpFlags(u16::from_be_bytes([header.reserved, header.flags])),
        window: header.window,
        urgent: header.urgent,
        options: tcp_options(segment.options, events),
        payload: segment.data,
    })
}

/// Option kinds of TCP (IANA's "TCP Option Kind Numbers") the stream and
/// the rules read, beside `atomos-packet`'s.
const SACK: u8 = 5;
/// The largest window scale (RFC 7323 section 2.3).
const LARGEST_SCALE: u8 = 14;

/// The options `options` read by `atomos-packet`: a list that stops at a
/// length below two or past it is said; a known kind of the wrong length
/// is not taken; a kind given twice keeps its first.
fn tcp_options(options: &[u8], events: &mut Events) -> TcpOptions {
    let mut read = TcpOptions::default();
    let mut seen = [false; 256];
    let mut list = tcp::options(options);
    for (kind, data) in list.by_ref() {
        if kind == tcp::NO_OPERATION {
            continue;
        }
        let first = !seen[usize::from(kind)];
        seen[usize::from(kind)] = true;
        if !first && kind != SACK {
            events.insert(DecodeEvent::TcpOptionDuplicate);
            continue;
        }
        let fits = match (kind, data) {
            (tcp::MAXIMUM_SEGMENT_SIZE, &[high, low]) => {
                read.maximum_segment_size = Some(u16::from_be_bytes([high, low]));
                true
            }
            (tcp::WINDOW_SCALE, &[shift]) => {
                if shift > LARGEST_SCALE {
                    events.insert(DecodeEvent::TcpWindowScaleTooLarge);
                }
                read.window_scale = Some(shift);
                true
            }
            (tcp::SELECTIVE_ACKNOWLEDGEMENTS, &[]) => {
                read.selective_acknowledgment_permitted = true;
                true
            }
            (SACK, _) => sack(data, &mut read.selective_acknowledgments, events),
            (tcp::TIMESTAMPS, &[v0, v1, v2, v3, e0, e1, e2, e3]) => {
                read.timestamp = Some(Timestamp {
                    value: u32::from_be_bytes([v0, v1, v2, v3]),
                    echo: u32::from_be_bytes([e0, e1, e2, e3]),
                });
                true
            }
            (
                tcp::MAXIMUM_SEGMENT_SIZE
                | tcp::WINDOW_SCALE
                | tcp::SELECTIVE_ACKNOWLEDGEMENTS
                | tcp::TIMESTAMPS,
                _,
            ) => false,
            _ => true,
        };
        if !fits {
            events.insert(DecodeEvent::TcpOptionInvalidLength);
        }
    }
    if list.malformed() {
        events.insert(DecodeEvent::TcpOptionInvalidLength);
    }
    read
}

/// A SACK option's blocks `data` added to `blocks`: eight bytes each, at
/// most four in all; `false` where the option is of another length.
fn sack(data: &[u8], blocks: &mut SelectiveAcknowledgments, events: &mut Events) -> bool {
    let (edges, rest) = data.as_chunks::<8>();
    if edges.is_empty() || !rest.is_empty() {
        return false;
    }
    if blocks.count > 0 {
        events.insert(DecodeEvent::TcpOptionDuplicate);
        return true;
    }
    // An option holds 38 bytes past its kind and length at the most: four
    // blocks, as many as there are slots.
    for (slot, &[l0, l1, l2, l3, r0, r1, r2, r3]) in blocks.blocks.iter_mut().zip(edges) {
        *slot = (
            u32::from_be_bytes([l0, l1, l2, l3]),
            u32::from_be_bytes([r0, r1, r2, r3]),
        );
        blocks.count += 1;
    }
    true
}

/// The UDP datagram `bytes`; `None` where its header cannot be read. A
/// length below the header's, or past the packet, is said as Suricata says
/// it, and the datagram read to the packet's end: the reader hands the
/// header of the first with its refusal.
fn udp<'a>(bytes: &'a [u8], events: &mut Events) -> Option<Udp<'a>> {
    let (header, payload) = match udp::read(bytes) {
        Ok(datagram) if datagram.whole() => (datagram.header, datagram.data),
        Ok(datagram) => {
            events.insert(DecodeEvent::UdpTruncated);
            (datagram.header, datagram.data)
        }
        Err(udp::Error::Length(header)) => {
            events.insert(DecodeEvent::UdpLengthInvalid);
            (header, &bytes[udp::HEADER..])
        }
        Err(udp::Error::Short(_)) => {
            events.insert(DecodeEvent::UdpTooSmall);
            return None;
        }
    };
    Some(Udp {
        source_port: header.source_port,
        destination_port: header.destination_port,
        payload,
    })
}

/// The ICMP or ICMP for IPv6 message `bytes`; `None` where its header cannot be
/// read, said as `too_small`.
fn icmp<'a>(bytes: &'a [u8], too_small: DecodeEvent, events: &mut Events) -> Option<Icmp<'a>> {
    let Ok(message) = icmp::read(bytes) else {
        events.insert(too_small);
        return None;
    };
    Some(Icmp {
        kind: message.header.kind,
        code: message.header.code,
        rest: message.header.rest,
        payload: message.body,
    })
}
