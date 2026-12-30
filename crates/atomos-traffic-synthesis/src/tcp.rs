// SPDX-License-Identifier: Apache-2.0

//! A TCP connection as its two ends write it (RFC 9293): the three-way
//! handshake with the options a stack announces -- the maximum segment
//! size, the window scale (RFC 7323), selective acknowledgements permitted
//! (RFC 2018) --, data cut into segments no longer than the size the
//! receiver announced, each side's sequence numbers from an initial number
//! drawn from the case's seed, every segment acknowledging what the other
//! side sent, and the teardown by FIN from both ends.
//!
//! Beside the connection's own course, [`Connection::write`] writes any
//! one segment as it is given -- a sequence number out of the window, the
//! same bytes sent twice and different, a checksum that does not hold --
//! without moving the connection on: the evasions' shapes
//! ([`crate::evasion`]) are written so.

use atomos_packet::{protocol, tcp};
use atomos_syscall_process::random::Seeded;

use crate::capture::Capture;
use crate::flow::{Endpoints, Side};

/// The window each side announces, unscaled.
pub const WINDOW: u16 = 64_240;

/// The window scale each side announces: a shift of seven.
pub const WINDOW_SCALE: u8 = 7;

/// The options of a SYN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Options {
    /// The largest segment the sender takes, where it says one.
    pub maximum_segment: Option<u16>,
    /// The shift its window is scaled by, where it says one.
    pub window_scale: Option<u8>,
    /// Whether it takes selective acknowledgements.
    pub selective_acknowledgements: bool,
}

impl Options {
    /// The options a stack announces for a segment size of
    /// `maximum_segment`: it, the window scale [`WINDOW_SCALE`] and
    /// selective acknowledgements.
    #[must_use]
    pub const fn announced(maximum_segment: u16) -> Self {
        Self {
            maximum_segment: Some(maximum_segment),
            window_scale: Some(WINDOW_SCALE),
            selective_acknowledgements: true,
        }
    }

    /// The options as the wire has them, padded with no-operations to a
    /// whole word of four bytes (RFC 9293 section 3.1).
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        if let Some(size) = self.maximum_segment {
            bytes.extend([tcp::MAXIMUM_SEGMENT_SIZE, 4]);
            bytes.extend(size.to_be_bytes());
        }
        if self.selective_acknowledgements {
            bytes.extend([
                tcp::NO_OPERATION,
                tcp::NO_OPERATION,
                tcp::SELECTIVE_ACKNOWLEDGEMENTS,
                2,
            ]);
        }
        if let Some(shift) = self.window_scale {
            bytes.extend([tcp::NO_OPERATION, tcp::WINDOW_SCALE, 3, shift]);
        }
        while bytes.len() % 4 != 0 {
            bytes.push(tcp::NO_OPERATION);
        }
        bytes
    }
}

/// Whether a segment's checksum holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Checksum {
    /// Sealed: it holds.
    Sealed,
    /// Sealed and then changed, so that a receiver drops the segment (an
    /// insertion: Ptacek and Newsham, 1998, section 3.3).
    Broken,
}

/// One segment as it is to be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment<'a> {
    /// Who sends it.
    pub from: Side,
    /// Its sequence number.
    pub sequence: u32,
    /// Its acknowledgement number; none where it carries no ACK.
    pub acknowledgement: Option<u32>,
    /// Its flags but ACK, which [`Segment::acknowledgement`] says.
    pub flags: u8,
    /// The window it announces.
    pub window: u16,
    /// Its urgent pointer, where URG is among its flags.
    pub urgent: u16,
    /// Its options, a whole number of words.
    pub options: &'a [u8],
    /// Its data.
    pub data: &'a [u8],
    /// Whether its checksum holds.
    pub checksum: Checksum,
}

/// URG, the urgent pointer's flag (RFC 9293 section 3.1).
pub const URGENT: u8 = 0x20;

/// A connection between a flow's two ends, being written into its capture.
#[derive(Debug, Clone)]
pub struct Connection {
    endpoints: Endpoints,
    capture: Capture,
    initial: [u32; 2],
    next: [u32; 2],
    maximum_segment: usize,
}

impl Connection {
    /// A connection of `endpoints` whose initial sequence numbers are drawn
    /// from `stream`, of which nothing is written yet: its handshake is
    /// [`Connection::handshake`]'s, or a case's own.
    #[must_use]
    pub fn new(endpoints: Endpoints, stream: &mut Seeded) -> Self {
        // The low 32 bits of each draw.
        let client = u32::try_from(stream.draw() & 0xffff_ffff).unwrap_or(0);
        let server = u32::try_from(stream.draw() & 0xffff_ffff).unwrap_or(0);
        let maximum_segment = match endpoints.addresses {
            crate::flow::Addresses::V4 { .. } => 1_460,
            crate::flow::Addresses::V6 { .. } => 1_440,
        };
        Self {
            endpoints,
            capture: Capture::new(),
            initial: [client, server],
            next: [client, server],
            maximum_segment,
        }
    }

    /// A connection opened: [`Connection::new`] and its handshake.
    #[must_use]
    pub fn open(endpoints: Endpoints, stream: &mut Seeded) -> Self {
        let mut connection = Self::new(endpoints, stream);
        connection.handshake();
        connection
    }

    /// The flow's ends.
    #[must_use]
    pub fn endpoints(&self) -> &Endpoints {
        &self.endpoints
    }

    /// The initial sequence number of `side`.
    #[must_use]
    pub const fn initial(&self, side: Side) -> u32 {
        self.initial[side.index()]
    }

    /// The sequence number `side` sends next.
    #[must_use]
    pub const fn next(&self, side: Side) -> u32 {
        self.next[side.index()]
    }

    /// The sequence number `side` sends next set to `sequence`: where a
    /// case's own segments moved it.
    pub const fn set_next(&mut self, side: Side, sequence: u32) {
        self.next[side.index()] = sequence;
    }

    /// The largest segment's data either side sends: what the other
    /// announced.
    #[must_use]
    pub const fn maximum_segment(&self) -> usize {
        self.maximum_segment
    }

    /// The capture, to wait in.
    pub fn capture_mut(&mut self) -> &mut Capture {
        &mut self.capture
    }

    /// The capture written.
    #[must_use]
    pub fn into_capture(self) -> Capture {
        self.capture
    }

    /// The three-way handshake (RFC 9293 section 3.5): the client's SYN,
    /// the server's SYN and ACK, the client's ACK, each SYN with the
    /// options a stack announces ([`Options::announced`]).
    pub fn handshake(&mut self) {
        let options = Options::announced(u16::try_from(self.maximum_segment).unwrap_or(0)).bytes();
        let client = self.next(Side::Client);
        self.write(&Segment {
            from: Side::Client,
            sequence: client,
            acknowledgement: None,
            flags: tcp::SYN,
            window: WINDOW,
            urgent: 0,
            options: &options,
            data: &[],
            checksum: Checksum::Sealed,
        });
        let server = self.next(Side::Server);
        self.write(&Segment {
            from: Side::Server,
            sequence: server,
            acknowledgement: Some(client.wrapping_add(1)),
            flags: tcp::SYN,
            window: WINDOW,
            urgent: 0,
            options: &options,
            data: &[],
            checksum: Checksum::Sealed,
        });
        self.next = [client.wrapping_add(1), server.wrapping_add(1)];
        self.acknowledge(Side::Client);
    }

    /// A segment `segment` says, written as it is: the connection's
    /// sequence numbers do not move.
    pub fn write(&mut self, segment: &Segment<'_>) {
        let (source_port, destination_port) = self.endpoints.ports(segment.from);
        let ack = if segment.acknowledgement.is_some() {
            tcp::ACK
        } else {
            0
        };
        let options = segment.options;
        let header_words = u8::try_from((tcp::LEAST_HEADER + options.len()) / 4).unwrap_or(15);
        let header = tcp::Header {
            source_port,
            destination_port,
            sequence: segment.sequence,
            acknowledgement: segment.acknowledgement.unwrap_or(0),
            header_words,
            reserved: 0,
            flags: segment.flags | ack,
            window: segment.window,
            checksum: 0,
            urgent: segment.urgent,
        };
        let length = tcp::LEAST_HEADER + options.len() + segment.data.len();
        let pseudo = self
            .endpoints
            .pseudo_header(segment.from, protocol::TCP, length);
        let mut header = header.sealed(pseudo, options, segment.data);
        if segment.checksum == Checksum::Broken {
            header.checksum = !header.checksum;
            // The complement of a sum of all ones would be all ones again
            // once a receiver folds it: never written, a nought instead.
            if header.checksum == 0xffff {
                header.checksum = 0x1234;
            }
        }
        let transport = header.write(options, segment.data);
        let frame = self
            .endpoints
            .frame(segment.from, protocol::TCP, &transport);
        self.capture.push(frame);
    }

    /// `data` that `from` sends, cut into segments of at most the largest
    /// the other side takes, each with PSH and ACK; then the other side's
    /// acknowledgement of it all.
    pub fn send(&mut self, from: Side, data: &[u8]) {
        let sizes = vec![self.maximum_segment; data.len().div_ceil(self.maximum_segment.max(1))];
        self.send_in(from, data, &sizes);
    }

    /// `data` that `from` sends cut where `sizes` say -- a segment of each
    /// size, and one of what is left after them; no segment of nought --
    /// each with PSH and ACK; then the other side's acknowledgement of it
    /// all. An empty `data` sends nothing.
    pub fn send_in(&mut self, from: Side, data: &[u8], sizes: &[usize]) {
        for piece in crate::cut(data, sizes) {
            if !piece.is_empty() {
                self.data(from, piece);
            }
        }
        if !data.is_empty() {
            self.acknowledge(from.other());
        }
    }

    /// One segment of `data` that `from` sends next, with PSH and ACK.
    pub fn data(&mut self, from: Side, data: &[u8]) {
        let sequence = self.next(from);
        self.write(&Segment {
            from,
            sequence,
            acknowledgement: Some(self.next(from.other())),
            flags: tcp::PSH,
            window: WINDOW,
            urgent: 0,
            options: &[],
            data,
            checksum: Checksum::Sealed,
        });
        let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
        self.next[from.index()] = sequence.wrapping_add(length);
    }

    /// An ACK from `by` of everything the other side sent.
    pub fn acknowledge(&mut self, by: Side) {
        self.write(&Segment {
            from: by,
            sequence: self.next(by),
            acknowledgement: Some(self.next(by.other())),
            flags: 0,
            window: WINDOW,
            urgent: 0,
            options: &[],
            data: &[],
            checksum: Checksum::Sealed,
        });
    }

    /// The teardown (RFC 9293 section 3.6): the client's FIN, the server's
    /// FIN acknowledging it, the client's ACK of the server's.
    pub fn close(&mut self) {
        for from in [Side::Client, Side::Server] {
            let sequence = self.next(from);
            self.write(&Segment {
                from,
                sequence,
                acknowledgement: Some(self.next(from.other())),
                flags: tcp::FIN,
                window: WINDOW,
                urgent: 0,
                options: &[],
                data: &[],
                checksum: Checksum::Sealed,
            });
            self.next[from.index()] = sequence.wrapping_add(1);
        }
        self.acknowledge(Side::Client);
    }
}

#[cfg(test)]
mod tests {
    //! A connection's segments, read back by `atomos-packet`.

    use std::net::Ipv4Addr;

    use atomos_packet::frame::{self, Network, Transport};
    use atomos_packet::tcp;
    use atomos_syscall_process::random::Seeded;

    use super::{Checksum, Connection, Options, Segment, WINDOW, WINDOW_SCALE};
    use crate::flow::{Addresses, Endpoints, Side};

    fn endpoints() -> Endpoints {
        Endpoints::new(
            Addresses::V4 {
                client: Ipv4Addr::new(192, 0, 2, 10),
                server: Ipv4Addr::new(198, 51, 100, 20),
            },
            40_000,
            80,
        )
    }

    /// Each frame's TCP header and data, with whether its checksum holds.
    fn segments(connection: Connection) -> Vec<(tcp::Header, Vec<u8>, Vec<u8>, bool)> {
        let ends = connection.endpoints().clone();
        connection
            .into_capture()
            .frames()
            .iter()
            .map(|frame| {
                let walked = frame::walk(&frame.bytes).expect("a frame");
                let Network::Ipv4(packet, Transport::Tcp(segment)) = walked.network else {
                    panic!("no TCP: {walked:?}");
                };
                let from = if segment.header.source_port == ends.client_port {
                    Side::Client
                } else {
                    Side::Server
                };
                let holds = segment.checksum_holds(ends.pseudo_header(
                    from,
                    atomos_packet::protocol::TCP,
                    packet.payload.len(),
                ));
                (
                    segment.header,
                    segment.options.to_vec(),
                    segment.data.to_vec(),
                    holds,
                )
            })
            .collect()
    }

    /// Verifies: REQ-IDS-34. Technique: example. Oracle: specification
    /// (RFC 9293 section 3.5's handshake and 3.6's teardown: each SYN and
    /// FIN takes a sequence number, each ACK names the next byte awaited;
    /// RFC 7323 section 2.2 and RFC 2018 section 2's options).
    #[test]
    fn a_connection_is_opened_carries_data_and_is_closed() {
        let mut stream = Seeded::new(7);
        let mut connection = Connection::open(endpoints(), &mut stream);
        let (client, server) = (
            connection.initial(Side::Client),
            connection.initial(Side::Server),
        );
        connection.send(Side::Client, b"GET / HTTP/1.1\r\n\r\n");
        connection.close();
        let read = segments(connection);
        let flags: Vec<u8> = read.iter().map(|(header, ..)| header.flags).collect();
        let (syn, ack, psh, fin) = (tcp::SYN, tcp::ACK, tcp::PSH, tcp::FIN);
        assert_eq!(
            flags,
            [
                syn,
                syn | ack,
                ack,
                psh | ack,
                ack,
                fin | ack,
                fin | ack,
                ack
            ]
        );
        assert!(read.iter().all(|(.., holds)| *holds));
        // The SYN's options: the segment size, SACK permitted, the scale.
        let options: Vec<(u8, Vec<u8>)> = tcp::options(&read[0].1)
            .map(|(kind, data)| (kind, data.to_vec()))
            .filter(|(kind, _)| *kind != tcp::NO_OPERATION)
            .collect();
        assert_eq!(
            options,
            [
                (tcp::MAXIMUM_SEGMENT_SIZE, 1460u16.to_be_bytes().to_vec()),
                (tcp::SELECTIVE_ACKNOWLEDGEMENTS, Vec::new()),
                (tcp::WINDOW_SCALE, vec![WINDOW_SCALE])
            ]
        );
        assert_eq!(tcp::window_scale(&read[1].1), Some(WINDOW_SCALE));
        // Sequence and acknowledgement numbers through the connection.
        let numbers: Vec<(u32, u32)> = read
            .iter()
            .map(|(header, ..)| (header.sequence, header.acknowledgement))
            .collect();
        let (c, s) = (
            |n: u32| client.wrapping_add(n),
            |n: u32| server.wrapping_add(n),
        );
        assert_eq!(
            numbers,
            [
                (c(0), 0),
                (s(0), c(1)),
                (c(1), s(1)),
                (c(1), s(1)),
                (s(1), c(19)),
                (c(19), s(1)),
                (s(1), c(20)),
                (c(20), s(2)),
            ]
        );
        assert_eq!(read[3].2, b"GET / HTTP/1.1\r\n\r\n");
        assert!(read.iter().all(|(header, ..)| header.window == WINDOW));
    }

    /// Verifies: REQ-IDS-34. Technique: boundary. Oracle: specification
    /// (RFC 9293 section 3.7.1: no segment's data longer than the size the
    /// receiver announced; RFC 8200: IPv6's header twenty bytes longer).
    #[test]
    fn data_is_cut_at_the_announced_segment_size_or_where_asked() {
        let mut stream = Seeded::new(1);
        let mut connection = Connection::open(endpoints(), &mut stream);
        assert_eq!(connection.maximum_segment(), 1_460);
        connection.send(Side::Server, &vec![b'x'; 3_000]);
        connection.send_in(Side::Client, b"abcdef", &[1, 2]);
        connection.send_in(Side::Client, b"", &[1]);
        let read = segments(connection);
        let lengths: Vec<usize> = read
            .iter()
            .skip(3)
            .map(|(_, _, data, _)| data.len())
            .collect();
        assert_eq!(lengths, [1_460, 1_460, 80, 0, 1, 2, 3, 0]);
        let mut v6 = endpoints();
        v6.addresses = Addresses::V6 {
            client: "2001:db8::10".parse().expect("an address"),
            server: "2001:db8::20".parse().expect("an address"),
        };
        assert_eq!(
            Connection::new(v6, &mut Seeded::new(1)).maximum_segment(),
            1_440
        );
    }

    /// Verifies: REQ-IDS-33. Technique: example. Oracle: invariant (a
    /// connection's numbers come from its seed alone).
    #[test]
    fn the_same_seed_draws_the_same_initial_numbers() {
        let first = Connection::new(endpoints(), &mut Seeded::new(42));
        let again = Connection::new(endpoints(), &mut Seeded::new(42));
        let other = Connection::new(endpoints(), &mut Seeded::new(43));
        assert_eq!(first.initial(Side::Client), again.initial(Side::Client));
        assert_eq!(first.initial(Side::Server), again.initial(Side::Server));
        assert_ne!(first.initial(Side::Client), other.initial(Side::Client));
    }

    /// Verifies: REQ-IDS-34. Technique: partition. Oracle: specification
    /// (RFC 9293 section 3.1: the checksum over the pseudo-header, the
    /// urgent pointer beside URG; a broken checksum is one that does not
    /// hold).
    #[test]
    fn a_segment_is_written_as_given_and_moves_nothing() {
        let mut stream = Seeded::new(3);
        let mut connection = Connection::new(endpoints(), &mut stream);
        let before = connection.next(Side::Client);
        let options = Options {
            maximum_segment: None,
            window_scale: Some(15),
            selective_acknowledgements: false,
        }
        .bytes();
        assert_eq!(options, [tcp::NO_OPERATION, tcp::WINDOW_SCALE, 3, 15]);
        for checksum in [Checksum::Sealed, Checksum::Broken] {
            connection.write(&Segment {
                from: Side::Client,
                sequence: 77,
                acknowledgement: Some(5),
                flags: tcp::PSH | super::URGENT,
                window: 9,
                urgent: 2,
                options: &options,
                data: b"xy",
                checksum,
            });
        }
        connection.set_next(Side::Server, 12);
        assert_eq!(connection.next(Side::Server), 12);
        assert_eq!(connection.next(Side::Client), before);
        let read = segments(connection);
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].0.sequence, 77);
        assert_eq!(read[0].0.urgent, 2);
        assert_eq!(read[0].0.flags, tcp::PSH | super::URGENT | tcp::ACK);
        assert_eq!(tcp::window_scale(&read[0].1), Some(15));
        assert!(read[0].3, "sealed");
        assert!(!read[1].3, "broken");
    }
}
