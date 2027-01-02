// SPDX-License-Identifier: Apache-2.0

//! A TCP segment inside its IPv4 packet, made and read, as the
//! prober sends one on a raw socket and sees one on a packet socket: the
//! SYN that opens a
//! handshake -- from a source of the prober's choosing, which is what a raw
//! socket is for -- and whatever the machine answers it with
//! (docs/boot/testd.md: `synproxied`, `unspoofed`, `bogon-refused`). What is
//! read arrives on a network's wire, from anybody, and the reading ends in a
//! segment or in a refusal. Fuzzed as `read_tcp_segment` (§7).
//!
//! Both headers are RFC 791's and RFC 9293's, and both checksums RFC
//! 1071's, read and written by `atomos-packet`, the one reader and writer of
//! a packet's headers (decision 0440); what the prober sends and what it
//! takes for an answer is this module's. A SYN carries the options Linux's
//! own client offers, in its order -- or the maximum segment size alone, as
//! the least client RFC 1122 allows offers it -- and of an answer's options
//! the window scale alone is read (RFC 7323): the SYN proxy announces one
//! of its own, which a listening socket's has to equal. What a client sends
//! once answered, an acknowledgement with a byte or none, is made too.

use std::net::{Ipv4Addr, SocketAddrV4};

use atomos_packet::checksum::ipv4_pseudo_header;
use atomos_packet::{ipv4, protocol, tcp};

/// The length of a SYN as [`syn`] makes it: an IPv4 header of 20 bytes, and
/// a TCP header of 40, the 20 of its options among them.
pub const SYN_LENGTH: usize = 60;

/// The length of a SYN as [`syn_offering_mss`] makes it: an IPv4 header of
/// 20 bytes, and a TCP header of 24, the 4 of its one option among them.
pub const MSS_SYN_LENGTH: usize = 44;

/// The maximum segment size a SYN offers: Ethernet's 1500 bytes less the
/// IPv4 header and the TCP header, as a client on Ethernet offers it.
pub const MSS: u16 = 1460;

/// The window a SYN offers: Linux's own client's on Ethernet, 44 segments
/// of [`MSS`].
pub const WINDOW: u16 = 64_240;

/// The window scale a SYN offers (RFC 7323): Linux's own client's, whose
/// receive buffer of at most 6 MiB is 2^7 times the largest window a header
/// can say.
pub const SCALE: u8 = 7;

/// The timestamp a SYN sends (RFC 7323), any but 0: a SYN without one is
/// answered by the kernel's SYN proxy with neither a window scale nor
/// selective acknowledgements, which it can keep for the connection only
/// in the timestamp it echoes.
const TIMESTAMP: u32 = 1;

/// The options a SYN of [`syn`] offers, Linux's own client's in its order:
/// the maximum segment size [`MSS`] (four bytes long), selective
/// acknowledgements permitted (two bytes long), the timestamp [`TIMESTAMP`]
/// echoing none (ten bytes long), a no-operation that aligns what follows,
/// and the window scale [`SCALE`] (three bytes long).
const LINUX_OPTIONS: [u8; 20] = {
    let [mss_high, mss_low] = MSS.to_be_bytes();
    let [t0, t1, t2, t3] = TIMESTAMP.to_be_bytes();
    [
        tcp::MAXIMUM_SEGMENT_SIZE,
        4,
        mss_high,
        mss_low,
        tcp::SELECTIVE_ACKNOWLEDGEMENTS,
        2,
        tcp::TIMESTAMPS,
        10,
        t0,
        t1,
        t2,
        t3,
        0,
        0,
        0,
        0,
        tcp::NO_OPERATION,
        tcp::WINDOW_SCALE,
        3,
        SCALE,
    ]
};

/// The one option a SYN of [`syn_offering_mss`] offers: the maximum segment
/// size [`MSS`], four bytes long.
const MSS_OPTION: [u8; 4] = {
    let [high, low] = MSS.to_be_bytes();
    [tcp::MAXIMUM_SEGMENT_SIZE, 4, high, low]
};

/// The flag a segment is a SYN by, and a SYN-ACK by with [`ACK`].
pub const SYN: u8 = tcp::SYN;

/// The flag a segment is a reset by.
pub const RST: u8 = tcp::RST;

/// The flag that asks the receiver to hand what a segment carries on at
/// once, as a sender sets it on the last segment of what it wrote.
pub const PSH: u8 = tcp::PSH;

/// The flag a segment acknowledges by.
pub const ACK: u8 = tcp::ACK;

/// Why what was read is no whole TCP segment inside an IPv4 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Fewer bytes than the headers it says it has.
    #[error("{length} bytes, fewer than the headers they say they hold")]
    Truncated {
        /// How many there were.
        length: usize,
    },
    /// A header shorter than its protocol's least, 20 bytes.
    #[error("a header of {length} bytes, shorter than 20")]
    ShortHeader {
        /// How long it says it is.
        length: usize,
    },
    /// Not IPv4.
    #[error("an IP packet of version {version}, not 4")]
    NotIpv4 {
        /// The version it says.
        version: u8,
    },
    /// Another protocol than TCP.
    #[error("an IPv4 packet of protocol {protocol}, not TCP's 6")]
    NotTcp {
        /// The protocol it says.
        protocol: u8,
    },
    /// A fragment of a packet, which holds no whole segment.
    #[error("a fragment of an IPv4 packet, which holds no whole segment")]
    Fragment,
}

/// A TCP segment as it arrived: from whom, to whom, its sequence and
/// acknowledgement numbers, its flags, the window it offers and the scale it
/// announces for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    /// Its sender: the packet's source and the segment's port.
    pub source: SocketAddrV4,
    /// Whom it is for: the packet's destination and the segment's port.
    pub destination: SocketAddrV4,
    /// Its sequence number: of its first byte, or of the SYN it is.
    pub sequence: u32,
    /// Its acknowledgement number: the next sequence number its sender
    /// expects, where it acknowledges.
    pub acknowledgment: u32,
    /// Its flags, [`SYN`], [`RST`] and [`ACK`] among them.
    pub flags: u8,
    /// The window it offers.
    pub window: u16,
    /// The window scale its options announce (RFC 7323), if they announce
    /// one and can be read as far as it.
    pub scale: Option<u8>,
}

impl Segment {
    /// Whether it is the second step of a handshake: a SYN that
    /// acknowledges.
    #[must_use]
    pub fn is_syn_ack(&self) -> bool {
        self.flags & (SYN | ACK | RST) == SYN | ACK
    }

    /// Whether it is a reset: a port that refuses.
    #[must_use]
    pub fn is_reset(&self) -> bool {
        self.flags & RST != 0
    }

    /// Whether it acknowledges every byte before `end`, a sequence number of
    /// the other way: [`ACK`] among its flags, and its acknowledgement
    /// number at or past `end` in the sequence numbers' own order, modulo
    /// 2^32 (RFC 9293 section 3.4) -- a reset's too, whose acknowledgement
    /// a stack never takes (section 3.10.7.4), but which says what its
    /// sender had received.
    #[must_use]
    pub fn acknowledges(&self, end: u32) -> bool {
        self.flags & ACK != 0 && self.acknowledgment.wrapping_sub(end).cast_signed() >= 0
    }
}

impl std::fmt::Display for Segment {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            source,
            destination,
            flags,
            window,
            scale,
            ..
        } = self;
        let scaled = scale.map(|scale| format!(", scale {scale}"));
        let scaled = scaled.as_deref().unwrap_or_default();
        if self.is_syn_ack() {
            write!(
                out,
                "a SYN-ACK from {source} to {destination}, window {window}{scaled}"
            )
        } else if self.is_reset() {
            write!(out, "a reset from {source} to {destination}{scaled}")
        } else {
            write!(
                out,
                "a segment of flags {flags:#04x} from {source} to {destination}, window \
                 {window}{scaled}"
            )
        }
    }
}

/// The IPv4 header of an atomic datagram (RFC 6864) of `payload_length`
/// bytes of `protocol` from `from` to `to`, as [`ipv4::Header::new`] makes
/// the one a stack sends: what the daemon heads every IPv4 packet it makes
/// with.
///
/// # Panics
///
/// Where no IPv4 packet carries `payload_length` bytes: each payload the
/// daemon makes is a TCP header or a DHCP client's message, which one always
/// carries, so that a longer one is a mistake of its own making.
#[must_use]
pub fn atomic(from: Ipv4Addr, to: Ipv4Addr, protocol: u8, payload_length: usize) -> ipv4::Header {
    ipv4::Header::new(from, to, protocol, payload_length).unwrap_or_else(|oversized| {
        panic!(
            "{}: the daemon's payloads all fit",
            atomos_error::said(&oversized)
        )
    })
}

/// A SYN from `source` to `destination` that begins at `sequence`, inside
/// its IPv4 packet: what a client opens a handshake with -- the window
/// [`WINDOW`], and not to be fragmented -- with the options Linux's own
/// client offers, in its order: the maximum segment size [`MSS`], selective
/// acknowledgements permitted, a timestamp, a no-operation that aligns what
/// follows, and the window scale [`SCALE`]. Both checksums are made, as a
/// raw socket sends it whole.
#[must_use]
pub fn syn(source: SocketAddrV4, destination: SocketAddrV4, sequence: u32) -> [u8; SYN_LENGTH] {
    made(
        (source, destination),
        (sequence, 0),
        SYN,
        (&LINUX_OPTIONS, &[]),
    )
}

/// A SYN from `source` to `destination` that begins at `sequence`, as
/// [`syn`] makes one, offering the maximum segment size [`MSS`] alone: no
/// timestamp, so the SYN proxy keeps nothing in one that a later segment
/// would have to echo, and neither a window scale nor selective
/// acknowledgements -- the least a client offers (RFC 1122, 4.2.2.6).
#[must_use]
pub fn syn_offering_mss(
    source: SocketAddrV4,
    destination: SocketAddrV4,
    sequence: u32,
) -> [u8; MSS_SYN_LENGTH] {
    made(
        (source, destination),
        (sequence, 0),
        SYN,
        (&MSS_OPTION, &[]),
    )
}

/// An acknowledgement of `acknowledgment` from `source` to `destination`
/// at `sequence`, inside its IPv4 packet, without options: carrying `byte`
/// and pushed, as a client sends the first byte it wrote -- or carrying
/// nothing, as a client probes a window of none (RFC 9293, 3.8.6.1) or
/// acknowledges. Its window is [`WINDOW`]; both checksums are made.
#[must_use]
pub fn acknowledgment(
    (source, destination): (SocketAddrV4, SocketAddrV4),
    (sequence, acknowledgment): (u32, u32),
    byte: Option<u8>,
) -> Vec<u8> {
    let ends = (source, destination);
    let numbers = (sequence, acknowledgment);
    match byte {
        Some(byte) => made::<41>(ends, numbers, ACK | PSH, (&[], &[byte])).to_vec(),
        None => made::<40>(ends, numbers, ACK, (&[], &[])).to_vec(),
    }
}

/// A TCP segment from `source` to `destination` inside its IPv4 packet,
/// `LENGTH` bytes long: at `sequence`, acknowledging `acknowledgment`, of
/// `flags`, offering [`WINDOW`], with `options` -- whole words of them --
/// and carrying `data`, which fill what the two headers leave of `LENGTH`.
/// Its IPv4 header [`atomic`]'s; both checksums made, as a raw socket sends
/// it whole.
fn made<const LENGTH: usize>(
    (source, destination): (SocketAddrV4, SocketAddrV4),
    (sequence, acknowledgment): (u32, u32),
    flags: u8,
    (options, data): (&[u8], &[u8]),
) -> [u8; LENGTH] {
    const { assert!(LENGTH >= ipv4::LEAST_HEADER + tcp::LEAST_HEADER && LENGTH <= 0xffff) };
    let (from, to) = (*source.ip(), *destination.ip());
    // The segment's length, which the assertion holds to two bytes.
    let [.., high, low] = (LENGTH - ipv4::LEAST_HEADER).to_be_bytes();
    let length = u16::from_be_bytes([high, low]);
    // The header's length in words, its options' among them.
    let [.., words] = ((tcp::LEAST_HEADER + options.len()) / 4).to_be_bytes();
    // RFC 9293, 3.1: over a pseudo-header of the two addresses, the
    // protocol and the segment's length, then the segment.
    let segment = tcp::Header {
        source_port: source.port(),
        destination_port: destination.port(),
        sequence,
        acknowledgement: acknowledgment,
        header_words: words,
        reserved: 0,
        flags,
        window: WINDOW,
        checksum: 0,
        urgent: 0,
    }
    .sealed(
        ipv4_pseudo_header(from, to, protocol::TCP, length),
        options,
        data,
    );
    let header = atomic(from, to, protocol::TCP, usize::from(length));
    // A fixed array, not the headers' writers' vectors: a flood sends one
    // a SYN.
    let mut packet = [0_u8; LENGTH];
    let all = header
        .bytes()
        .into_iter()
        .chain(segment.bytes())
        .chain(options.iter().copied())
        .chain(data.iter().copied());
    for (place, byte) in packet.iter_mut().zip(all) {
        *place = byte;
    }
    packet
}

/// The TCP segment inside an IPv4 packet as a packet socket hands it over:
/// its addresses and ports, its flags, its window and the window scale its
/// options announce. Nothing after the headers is read, and neither
/// checksum is checked -- a card may leave that to the kernel -- and what
/// follows the packet's own length, the padding of a short Ethernet frame,
/// is not the packet's. Options that cannot be read are no refusal: the
/// segment is read without a scale.
///
/// # Errors
///
/// [`Error`]: no whole TCP segment inside an IPv4 packet -- fewer bytes than
/// its headers say, a header shorter than its protocol's least, another
/// version or protocol, or a fragment.
pub fn read(packet: &[u8]) -> Result<Segment, Error> {
    let truncated = Error::Truncated {
        length: packet.len(),
    };
    let ip = ipv4::read(packet).map_err(|refused| match refused {
        ipv4::Error::Version(version) => Error::NotIpv4 { version },
        ipv4::Error::HeaderLength(length) => Error::ShortHeader { length },
        ipv4::Error::Short(_) | ipv4::Error::TotalLength { .. } => truncated,
    })?;
    let header = ip.header;
    if header.protocol != protocol::TCP {
        return Err(Error::NotTcp {
            protocol: header.protocol,
        });
    }
    // More fragments, or an offset: a part of a packet.
    if header.is_fragment() {
        return Err(Error::Fragment);
    }
    if !ip.whole() {
        return Err(truncated);
    }
    let segment = tcp::read(ip.payload).map_err(|refused| match refused {
        tcp::Error::HeaderLength(length) => Error::ShortHeader { length },
        tcp::Error::Short(_) => truncated,
    })?;
    let tcp = segment.header;
    Ok(Segment {
        source: SocketAddrV4::new(header.source, tcp.source_port),
        destination: SocketAddrV4::new(header.destination, tcp.destination_port),
        sequence: tcp.sequence,
        acknowledgment: tcp.acknowledgement,
        flags: tcp.flags,
        window: tcp.window,
        scale: tcp::window_scale(segment.options),
    })
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use atomos_packet::checksum::Sum;
    use atomos_packet::ipv4;
    use atomos_packet::tcp::window_scale;

    use super::{
        ACK, Error, MSS_SYN_LENGTH, PSH, RST, SYN, Segment, acknowledgment, atomic, read, syn,
        syn_offering_mss,
    };

    /// The client's and the server's ends of a handshake.
    fn ends() -> (SocketAddrV4, SocketAddrV4) {
        (
            SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 1), 30_123),
            SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 10), 443),
        )
    }

    /// A SYN-ACK of `window` from the server to the client, as the kernel
    /// would answer [`ends`]'s SYN: an IPv4 header and a TCP header of 32
    /// bytes, its options, and its length said by the IPv4 header.
    fn answered(flags: u8, window: u16) -> Vec<u8> {
        let (client, server) = ends();
        let mut packet = vec![0_u8; 52];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&52_u16.to_be_bytes());
        packet[6] = 0x40;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&server.ip().octets());
        packet[16..20].copy_from_slice(&client.ip().octets());
        packet[20..22].copy_from_slice(&server.port().to_be_bytes());
        packet[22..24].copy_from_slice(&client.port().to_be_bytes());
        packet[32] = 8 << 4;
        packet[33] = flags;
        packet[34..36].copy_from_slice(&window.to_be_bytes());
        packet
    }

    #[test]
    fn a_syn_is_made_with_linux_s_options_in_linux_s_order_and_both_checksums() {
        let (client, server) = ends();
        let made = syn(client, server, 0x0102_0304);
        // Version 4 of five words, 60 bytes long, not to be fragmented, 64
        // hops, TCP, from the client to the server.
        assert_eq!(
            made[..20],
            [
                0x45, 0, 0, 60, 0, 0, 0x40, 0, 64, 6, made[10], made[11], 198, 18, 0, 1, 198, 18,
                0, 10
            ]
        );
        // From its port to the server's, at the sequence asked, ten words of
        // header, a SYN alone, the window of Linux's client, no urgent
        // pointer; then Linux's options as its client sends them: an MSS of
        // 1460, selective acknowledgements permitted, a timestamp of 1 that
        // echoes none, a no-operation and a window scale of 7.
        assert_eq!(
            made[20..],
            [
                0x75, 0xab, 1, 0xbb, 1, 2, 3, 4, 0, 0, 0, 0, 0xa0, SYN, 0xfa, 0xf0, made[36],
                made[37], 0, 0, 2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7
            ]
        );
        // Both checksums hold: summed again with themselves, they come to
        // nothing -- the IPv4 header's alone, the segment's with the
        // pseudo-header of RFC 9293.
        both_checksums_hold(&made, 40);
        assert_ne!(u16::from_be_bytes([made[10], made[11]]), 0);
        // And it reads back as the SYN it is, its scale among it.
        assert_eq!(
            read(&made),
            Ok(Segment {
                source: client,
                destination: server,
                sequence: 0x0102_0304,
                acknowledgment: 0,
                flags: SYN,
                window: 64_240,
                scale: Some(7),
            })
        );
    }

    /// That both of `made`'s checksums hold, its segment `length` bytes
    /// long from [`ends`]'s client to its server: summed again with
    /// themselves, they come to nothing -- the IPv4 header's alone, the
    /// segment's with the pseudo-header of RFC 9293.
    fn both_checksums_hold(made: &[u8], length: u8) {
        assert!(Sum::of(&made[..20]).holds());
        let pseudo = [198, 18, 0, 1, 198, 18, 0, 10, 0, 6, 0, length];
        assert!(Sum::of(&pseudo).then(&made[20..]).holds());
    }

    #[test]
    fn a_syn_offering_the_mss_alone_is_made_with_that_option_and_both_checksums() {
        let (client, server) = ends();
        let made = syn_offering_mss(client, server, 0x0102_0304);
        assert_eq!(made.len(), MSS_SYN_LENGTH);
        // 44 bytes long; then six words of TCP header, a SYN alone, Linux's
        // window, and the one option: an MSS of 1460.
        assert_eq!(made[2..4], [0, 44]);
        assert_eq!(
            made[20..],
            [
                0x75, 0xab, 1, 0xbb, 1, 2, 3, 4, 0, 0, 0, 0, 0x60, SYN, 0xfa, 0xf0, made[36],
                made[37], 0, 0, 2, 4, 0x05, 0xb4
            ]
        );
        both_checksums_hold(&made, 24);
        // No timestamp and no scale: nothing for the proxy to keep in one.
        assert_eq!(
            read(&made),
            Ok(Segment {
                source: client,
                destination: server,
                sequence: 0x0102_0304,
                acknowledgment: 0,
                flags: SYN,
                window: 64_240,
                scale: None,
            })
        );
    }

    #[test]
    fn an_acknowledgement_carries_its_byte_pushed_or_nothing() {
        let (client, server) = ends();
        let numbers = (0x0102_0305, 0xa0b0_c0d1);
        // The first byte a client wrote: 41 bytes, five words of header,
        // acknowledging and pushed, and the byte after it.
        let spoken = acknowledgment((client, server), numbers, Some(0x16));
        let pushed = ACK | PSH;
        assert_eq!(spoken.len(), 41);
        assert_eq!(spoken[2..4], [0, 41]);
        assert_eq!(
            spoken[20..],
            [
                0x75, 0xab, 1, 0xbb, 1, 2, 3, 5, 0xa0, 0xb0, 0xc0, 0xd1, 0x50, pushed, 0xfa, 0xf0,
                spoken[36], spoken[37], 0, 0, 0x16
            ]
        );
        both_checksums_hold(&spoken, 21);
        assert_eq!(
            read(&spoken),
            Ok(Segment {
                source: client,
                destination: server,
                sequence: 0x0102_0305,
                acknowledgment: 0xa0b0_c0d1,
                flags: ACK | PSH,
                window: 64_240,
                scale: None,
            })
        );
        // A probe of a window of none, or a bare acknowledgement: 40 bytes,
        // nothing carried, nothing pushed.
        let probe = acknowledgment((client, server), numbers, None);
        assert_eq!(probe.len(), 40);
        assert_eq!(probe[2..4], [0, 40]);
        assert_eq!(probe[32..34], [0x50, ACK]);
        both_checksums_hold(&probe, 20);
        assert_eq!(
            read(&probe).map(|segment| (segment.flags, segment.acknowledgment)),
            Ok((ACK, 0xa0b0_c0d1))
        );
    }

    #[test]
    #[should_panic(
        expected = "a payload of 65516 bytes, where an IPv4 packet carries 65515 at most: the \
                    daemon's payloads all fit"
    )]
    fn a_payload_no_ipv4_packet_carries_is_a_mistake_the_daemon_stops_at() {
        let (client, server) = ends();
        let _ = atomic(*client.ip(), *server.ip(), 6, ipv4::LARGEST_PAYLOAD + 1);
    }

    #[test]
    fn an_answer_is_read_as_its_ends_its_flags_and_its_window() {
        let (client, server) = ends();
        let read_back = read(&answered(SYN | ACK, 0)).expect("a SYN-ACK");
        assert_eq!(
            read_back,
            Segment {
                source: server,
                destination: client,
                sequence: 0,
                acknowledgment: 0,
                flags: SYN | ACK,
                window: 0,
                scale: None,
            }
        );
        assert!(read_back.is_syn_ack() && !read_back.is_reset());
        assert_eq!(
            read_back.to_string(),
            "a SYN-ACK from 198.18.0.10:443 to 198.18.0.1:30123, window 0"
        );
        let listening = read(&answered(SYN | ACK, 64_240)).expect("a SYN-ACK");
        assert_eq!(listening.window, 64_240);
        let refused = read(&answered(RST | ACK, 0)).expect("a reset");
        assert!(refused.is_reset() && !refused.is_syn_ack());
        assert_eq!(
            refused.to_string(),
            "a reset from 198.18.0.10:443 to 198.18.0.1:30123"
        );
        let acknowledged = read(&answered(ACK, 512)).expect("an acknowledgement");
        assert!(!acknowledged.is_syn_ack() && !acknowledged.is_reset());
        assert_eq!(
            acknowledged.to_string(),
            "a segment of flags 0x10 from 198.18.0.10:443 to 198.18.0.1:30123, window 512"
        );
        // Bytes after the packet's length -- a short Ethernet frame's
        // padding, which a packet socket hands over -- are not the segment's.
        let mut longer = answered(SYN | ACK, 0);
        longer.extend_from_slice(&[0xff; 8]);
        assert_eq!(read(&longer), Ok(read_back));
    }

    /// Verifies: what a segment acknowledges, a reset's included. Technique:
    /// boundary values of the acknowledgement number against the end asked,
    /// across the wrap of the sequence numbers, with and without the flag.
    /// Oracle: RFC 9293 section 3.4 (sequence numbers compared modulo
    /// 2^32), section 3.1 (the acknowledgement meant only with `ACK`).
    #[test]
    fn a_segment_acknowledges_what_its_number_reaches_past_in_sequence_order() {
        let acknowledging = |flags: u8, acknowledgment: u32| {
            let mut packet = answered(flags, 0);
            packet[28..32].copy_from_slice(&acknowledgment.to_be_bytes());
            read(&packet).expect("a segment")
        };
        for (acknowledgment, end, reached) in [
            (0x0102_0315, 0x0102_0315, true),
            (0x0102_0316, 0x0102_0315, true),
            (0x0102_0314, 0x0102_0315, false),
            // Across the wrap: 5 is 16 past 0xffff_fff5.
            (5, 0xffff_fff5, true),
            (0xffff_fff4, 0xffff_fff5, false),
            (0xffff_fff5, 5, false),
        ] {
            for flags in [ACK, RST | ACK] {
                assert_eq!(
                    acknowledging(flags, acknowledgment).acknowledges(end),
                    reached,
                    "{acknowledgment:#x} of {end:#x}, flags {flags:#x}"
                );
            }
            assert!(!acknowledging(RST, acknowledgment).acknowledges(end));
        }
    }

    #[test]
    fn what_is_no_whole_tcp_segment_in_an_ipv4_packet_is_refused_and_said() {
        let whole = answered(SYN | ACK, 0);
        let altered = |at: usize, value: u8| {
            let mut packet = whole.clone();
            packet[at] = value;
            packet
        };
        for (packet, refused, said) in [
            (
                Vec::new(),
                Error::Truncated { length: 0 },
                "0 bytes, fewer than the headers they say they hold",
            ),
            (
                altered(0, 0x65),
                Error::NotIpv4 { version: 6 },
                "an IP packet of version 6, not 4",
            ),
            (
                altered(0, 0x44),
                Error::ShortHeader { length: 16 },
                "a header of 16 bytes, shorter than 20",
            ),
            (
                whole[..19].to_vec(),
                Error::Truncated { length: 19 },
                "19 bytes, fewer than the headers they say they hold",
            ),
            (
                altered(9, 17),
                Error::NotTcp { protocol: 17 },
                "an IPv4 packet of protocol 17, not TCP's 6",
            ),
            (
                altered(6, 0x60),
                Error::Fragment,
                "a fragment of an IPv4 packet, which holds no whole segment",
            ),
            (
                altered(7, 0x01),
                Error::Fragment,
                "a fragment of an IPv4 packet, which holds no whole segment",
            ),
            (
                whole[..40].to_vec(),
                Error::Truncated { length: 40 },
                "40 bytes, fewer than the headers they say they hold",
            ),
            (
                [&whole[..2], &[0, 30], &whole[4..]].concat(),
                Error::Truncated { length: 52 },
                "52 bytes, fewer than the headers they say they hold",
            ),
            (
                altered(32, 4 << 4),
                Error::ShortHeader { length: 16 },
                "a header of 16 bytes, shorter than 20",
            ),
            (
                altered(32, 15 << 4),
                Error::Truncated { length: 52 },
                "52 bytes, fewer than the headers they say they hold",
            ),
        ] {
            assert_eq!(read(&packet), Err(refused), "{packet:?}");
            assert_eq!(refused.to_string(), said);
        }
    }

    /// [`answered`]'s SYN-ACK of window 0 with `options` in its twelve
    /// bytes of them, the rest zero.
    fn optioned(options: &[u8]) -> Vec<u8> {
        let mut packet = answered(SYN | ACK, 0);
        packet[40..40 + options.len()].copy_from_slice(options);
        packet
    }

    #[test]
    fn a_window_scale_is_read_where_the_options_announce_one() {
        let scaled = read(&optioned(&[2, 4, 0x05, 0xb4, 1, 3, 3, 7])).expect("a SYN-ACK");
        assert_eq!(scaled.scale, Some(7));
        assert_eq!(
            scaled.to_string(),
            "a SYN-ACK from 198.18.0.10:443 to 198.18.0.1:30123, window 0, scale 7"
        );
        for (options, scale) in [
            // The scale first, and after no-operations that align it.
            (&[3, 3, 14][..], Some(14)),
            (&[1, 1, 1, 3, 3, 9][..], Some(9)),
            // A kind 3 of another length is no scale, and is passed over.
            (&[3, 4, 7, 0, 3, 3, 9][..], Some(9)),
            // The end of the list, before the scale.
            (&[0, 3, 3, 7][..], None),
            // Only no-operations, as far as the header goes.
            (&[1; 12][..], None),
            // No scale among them.
            (&[2, 4, 0x05, 0xb4, 4, 2][..], None),
        ] {
            assert_eq!(
                read(&optioned(options)).map(|segment| segment.scale),
                Ok(scale),
                "{options:?}"
            );
        }
        // No options at all: a header of five words.
        let mut bare = answered(SYN | ACK, 0);
        bare[32] = 5 << 4;
        assert_eq!(read(&bare).map(|segment| segment.scale), Ok(None));
        // The scale of a reset, and of any other segment, is said too.
        let mut reset = optioned(&[3, 3, 7]);
        reset[33] = RST | ACK;
        assert_eq!(
            read(&reset).map(|segment| segment.to_string()),
            Ok("a reset from 198.18.0.10:443 to 198.18.0.1:30123, scale 7".to_owned())
        );
    }

    #[test]
    fn options_that_cannot_be_read_as_far_as_a_scale_give_none_and_no_refusal() {
        for options in [
            // A length of 0 or 1, which no option but kinds 0 and 1 has.
            &[2, 0, 3, 3, 7][..],
            &[2, 1, 3, 3, 7][..],
            // A length that runs past the header.
            &[2, 4, 0x05, 0xb4, 8, 10, 0, 0, 0, 1, 3, 3][..],
            // A kind whose length byte would be past the header.
            &[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2][..],
        ] {
            assert_eq!(window_scale(options), None, "{options:?}");
            assert_eq!(
                read(&optioned(options)).map(|segment| segment.scale),
                Ok(None),
                "{options:?}"
            );
        }
        // The list is the header's: a scale beyond it is not read.
        assert_eq!(window_scale(&[3, 3]), None);
        assert_eq!(window_scale(&[]), None);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever arrives on the wire is read or refused, and what is
        /// read is a segment its packet holds whole.
        #[test]
        fn any_packet_is_read_or_refused(
            packet in proptest::collection::vec(proptest::num::u8::ANY, 0..80),
            ipv4 in proptest::bool::ANY,
        ) {
            let packet = if ipv4 {
                [[0x45_u8, 0, 0, 60, 0, 0, 0, 0, 64, 6].as_slice(), &packet].concat()
            } else {
                packet
            };
            if let Ok(segment) = read(&packet) {
                proptest::prop_assert_eq!(packet[0] >> 4, 4);
                proptest::prop_assert!(segment.flags == packet[usize::from(packet[0] & 0x0f) * 4 + 13]);
            }
        }
    }
}
