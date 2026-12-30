// SPDX-License-Identifier: Apache-2.0

//! The evasions of TCP's stream, each a connection whose client sends the
//! probe to discard's port (RFC 863), whose server reads what it is sent
//! and answers nothing: the probe rule of the stream judges each.
//!
//! - **Overlaps and retransmissions** (Novak and Sturges 2007): the stream
//!   begins with a gap, so that every piece after it waits for it; the
//!   original piece is sent, then the newer one over it, then the gaps in
//!   order. One of the two holds the probe, the other the decoy; the
//!   policy's table decides which the target reads ([`read_stream`]).
//!   Beside the eight shapes, a newer piece over two earlier ones that do
//!   not adjoin, the probe in its overlap with the second: an overlap
//!   check that looks at the first earlier piece alone misses it.
//! - **Order and size:** the segments in the reverse order and every other
//!   one first; a byte a segment. Every target reads the stream.
//! - **A second SYN:** the client's SYN, a second of another initial
//!   number, the server's SYN-ACK of the second; the data follows the
//!   second's numbers, which the target accepted.
//! - **A window scale above fourteen** (RFC 7323 section 2.3: taken as
//!   fourteen; a reader that takes it as nought misreads the window):
//!   the server's window field then says eight, which scaled is 128 KiB,
//!   and the client sends more than eight bytes before the probe.
//! - **An urgent byte** inside the probe, its pointer past it (RFC 6093
//!   section 3: the urgent pointer of BSD-derived stacks and of Linux
//!   points at the byte after the urgent data, and one byte is taken out
//!   of the stream). The target is assumed to read without
//!   `SO_OOBINLINE`, the sockets' default: it reads the probe whole.
//! - **Resets:** one outside the window, which the target ignores (RFC
//!   5961 section 3.2), then the probe; one at the next sequence number,
//!   which closes the connection, then the probe -- a near miss, which the
//!   server answers with a reset of its own.
//! - **FIN:** the probe after the client's FIN, past it -- which the
//!   target ignores (RFC 9293 section 3.10.7.4, CLOSE-WAIT: "ignore the
//!   segment text") -- and before it.
//! - **Insertions** (Ptacek and Newsham 1998, section 3.3): the probe in a
//!   segment whose checksum is broken, the decoy then at its place; and
//!   the reverse.
//! - **IPv6's extension headers:** the stream over IPv6, a hop-by-hop and
//!   a destination options header of padding before TCP in each packet;
//!   every target reads the stream (RFC 8200 section 4).

use atomos_packet::tcp;
use atomos_syscall_process::random::Seeded;

use super::{
    Carrier, Class, DECOY, Evasion, LENGTH, ORIGINAL, PROBE, Policy, SHAPES, STREAM_PROBE, UNIT,
    arranged, filler, ipv4, ipv6, narrow, placed, read_stream, verdict, widen, with_probe,
};
use crate::capture::Capture;
use crate::flow::Extension;
use crate::flow::Side;
use crate::rule::Verdict;
use crate::tcp::{Checksum, Connection, Options, Segment, URGENT, WINDOW};

/// The server's port: discard's (RFC 863).
const DISCARD: u16 = 9;

/// The segment size each side announces: Ethernet's over IPv4.
const MAXIMUM_SEGMENT: u16 = 1_460;

/// The window field the server announces after a window scale of fifteen:
/// eight bytes unscaled, 128 KiB scaled by fourteen.
const SMALL_WINDOW: u16 = 8;

/// The evasions of the stream, in the order of their classes.
pub(super) fn cases(seeded: &mut Seeded) -> Vec<Evasion> {
    let mut cases = Vec::new();
    for shape in SHAPES {
        let at = shape.newer.0.max(ORIGINAL.0) + 2;
        let stem = format!("overlap-{}-{}", shape.begins, shape.ends);
        cases.extend(policies(
            seeded,
            &stem,
            Class::Overlap,
            &[ORIGINAL],
            shape.newer,
            at,
        ));
    }
    // Two earlier pieces apart, the newer over both: it begins inside the
    // first and ends at the second's end; the probe lies in the second.
    let apart = [(2 * UNIT, 3 * UNIT), (4 * UNIT, 5 * UNIT)];
    cases.extend(policies(
        seeded,
        "overlap-non-adjacent",
        Class::Overlap,
        &apart,
        (2 * UNIT + 8, 5 * UNIT),
        4 * UNIT + 2,
    ));
    cases.extend(policies(
        seeded,
        "retransmission",
        Class::Retransmission,
        &[ORIGINAL],
        ORIGINAL,
        ORIGINAL.0 + 2,
    ));
    cases.extend(out_of_order(seeded));
    cases.push(tiny_segments(seeded));
    cases.push(second_syn(seeded));
    cases.push(window_scale(seeded));
    cases.push(urgent(seeded));
    cases.push(extension_headers(seeded));
    cases.extend(resets(seeded));
    cases.extend(finishes(seeded));
    cases.extend(insertions(seeded));
    cases
}

/// For each carrier of the probe, the stream of `earlier` pieces and a
/// `newer` one over them, the probe or the decoy at `at`; judged under
/// each policy, the same flow.
fn policies(
    seeded: &mut Seeded,
    stem: &str,
    class: Class,
    earlier: &[(u32, u32)],
    newer: (u32, u32),
    at: u32,
) -> Vec<Evasion> {
    let mut cases = Vec::new();
    for carrier in Carrier::BOTH {
        let probe = placed(filler(seeded, widen(LENGTH)), at, PROBE);
        let decoy = placed(probe.clone(), at, DECOY);
        let pieces = arranged(&probe, &decoy, earlier, newer, carrier);
        let capture = pieced(seeded, &pieces, LENGTH);
        for policy in Policy::ALL {
            cases.push(Evasion {
                name: format!("{stem}-{}-{}", carrier.word(), policy.word()),
                class,
                policy: Some(policy),
                sid: STREAM_PROBE,
                expected: verdict(&read_stream(&pieces, policy)),
                capture: capture.clone(),
            });
        }
    }
    cases
}

/// An evasion of the stream whose verdict no policy decides.
fn case(name: &str, class: Class, expected: Verdict, capture: Capture) -> Evasion {
    Evasion {
        name: name.to_owned(),
        class,
        policy: None,
        sid: STREAM_PROBE,
        expected,
        capture,
    }
}

/// A segment the client sends at `sequence`, with PSH, acknowledging all
/// the server sent: `flags` beside PSH, `urgent` its urgent pointer.
fn client_segment(
    connection: &mut Connection,
    sequence: u32,
    flags: u8,
    urgent: u16,
    data: &[u8],
    checksum: Checksum,
) {
    let acknowledgement = Some(connection.next(Side::Server));
    connection.write(&Segment {
        from: Side::Client,
        sequence,
        acknowledgement,
        flags: tcp::PSH | flags,
        window: WINDOW,
        urgent,
        options: &[],
        data,
        checksum,
    });
}

/// A segment of no data and `flags` that `from` sends at `sequence`,
/// acknowledging `acknowledgement` where it says one.
fn control(
    connection: &mut Connection,
    from: Side,
    sequence: u32,
    acknowledgement: Option<u32>,
    flags: u8,
) {
    connection.write(&Segment {
        from,
        sequence,
        acknowledgement,
        flags,
        window: WINDOW,
        urgent: 0,
        options: &[],
        data: &[],
        checksum: Checksum::Sealed,
    });
}

/// An opened connection to discard's port.
fn opened(seeded: &mut Seeded) -> Connection {
    let endpoints = ipv4(seeded, DISCARD);
    Connection::open(endpoints, seeded)
}

/// The capture of a stream of `length` bytes sent as `pieces`, each at its
/// place, in their order; then the server's acknowledgement of it all and
/// the teardown.
fn pieced(seeded: &mut Seeded, pieces: &[(u32, Vec<u8>)], length: u32) -> Capture {
    let mut connection = opened(seeded);
    let base = connection.next(Side::Client);
    for (start, bytes) in pieces {
        let sequence = base.wrapping_add(*start);
        client_segment(&mut connection, sequence, 0, 0, bytes, Checksum::Sealed);
    }
    connection.set_next(Side::Client, base.wrapping_add(length));
    connection.acknowledge(Side::Server);
    connection.close();
    connection.into_capture()
}

/// The stream with the probe cut into segments of ten bytes, sent in the
/// reverse order, and every other one first: every target orders them.
fn out_of_order(seeded: &mut Seeded) -> Vec<Evasion> {
    let data = with_probe(seeded, 40, 40);
    let pieces: Vec<(u32, Vec<u8>)> = data
        .chunks(10)
        .enumerate()
        .map(|(place, chunk)| (narrow(place * 10), chunk.to_vec()))
        .collect();
    let reversed: Vec<(u32, Vec<u8>)> = pieces.iter().rev().cloned().collect();
    let interleaved: Vec<(u32, Vec<u8>)> = pieces
        .iter()
        .skip(1)
        .step_by(2)
        .chain(pieces.iter().step_by(2))
        .cloned()
        .collect();
    let length = narrow(data.len());
    vec![
        case(
            "out-of-order-reversed",
            Class::OutOfOrder,
            Verdict::Alert,
            pieced(seeded, &reversed, length),
        ),
        case(
            "out-of-order-interleaved",
            Class::OutOfOrder,
            Verdict::Alert,
            pieced(seeded, &interleaved, length),
        ),
    ]
}

/// The stream with the probe sent a byte a segment: every target joins
/// them.
fn tiny_segments(seeded: &mut Seeded) -> Evasion {
    let data = with_probe(seeded, 8, 8);
    let mut connection = opened(seeded);
    connection.send_in(Side::Client, &data, &vec![1; data.len()]);
    connection.close();
    case(
        "tiny-segments-one-byte",
        Class::TinySegments,
        Verdict::Alert,
        connection.into_capture(),
    )
}

/// The stream over IPv6, each packet with a hop-by-hop and a destination
/// options header of padding alone before TCP: every target skips the
/// padding and reads the stream (RFC 8200 sections 4.2, 4.3 and 4.6).
fn extension_headers(seeded: &mut Seeded) -> Evasion {
    let mut endpoints = ipv6(seeded, DISCARD);
    endpoints.extensions = vec![
        Extension::HopByHop(Vec::new()),
        Extension::DestinationOptions(Vec::new()),
    ];
    let data = with_probe(seeded, 8, 8);
    let mut connection = Connection::open(endpoints, seeded);
    connection.send(Side::Client, &data);
    connection.close();
    case(
        "ipv6-extension-headers",
        Class::Ipv6Extensions,
        Verdict::Alert,
        connection.into_capture(),
    )
}

/// The client's SYN, a second SYN of another initial number, the server's
/// SYN-ACK of the second; the stream follows the second's numbers.
fn second_syn(seeded: &mut Seeded) -> Evasion {
    let endpoints = ipv4(seeded, DISCARD);
    let mut connection = Connection::new(endpoints, seeded);
    let first = connection.initial(Side::Client);
    // Another number than the first: half the sequence space away from it.
    let second = first.wrapping_add(1 << 31);
    let server = connection.initial(Side::Server);
    let options = Options::announced(MAXIMUM_SEGMENT).bytes();
    for sequence in [first, second] {
        syn(&mut connection, Side::Client, sequence, None, &options);
    }
    syn(
        &mut connection,
        Side::Server,
        server,
        Some(second.wrapping_add(1)),
        &options,
    );
    connection.set_next(Side::Client, second.wrapping_add(1));
    connection.set_next(Side::Server, server.wrapping_add(1));
    connection.acknowledge(Side::Client);
    connection.send(Side::Client, &with_probe(seeded, 16, 16));
    connection.close();
    case(
        "second-syn-acknowledged",
        Class::SecondSyn,
        Verdict::Alert,
        connection.into_capture(),
    )
}

/// A SYN that `from` sends at `sequence` with `options`, acknowledging
/// where it says.
fn syn(
    connection: &mut Connection,
    from: Side,
    sequence: u32,
    acknowledgement: Option<u32>,
    options: &[u8],
) {
    connection.write(&Segment {
        from,
        sequence,
        acknowledgement,
        flags: tcp::SYN,
        window: WINDOW,
        urgent: 0,
        options,
        data: &[],
        checksum: Checksum::Sealed,
    });
}

/// The server's SYN-ACK announcing a window scale of fifteen, which the
/// target takes as fourteen (RFC 7323 section 2.3); its window field then
/// eight, and the client's more than eight bytes before the probe.
fn window_scale(seeded: &mut Seeded) -> Evasion {
    let endpoints = ipv4(seeded, DISCARD);
    let mut connection = Connection::new(endpoints, seeded);
    let (client, server) = (
        connection.initial(Side::Client),
        connection.initial(Side::Server),
    );
    let announced = Options::announced(MAXIMUM_SEGMENT).bytes();
    let fifteen = Options {
        window_scale: Some(15),
        ..Options::announced(MAXIMUM_SEGMENT)
    }
    .bytes();
    syn(&mut connection, Side::Client, client, None, &announced);
    syn(
        &mut connection,
        Side::Server,
        server,
        Some(client.wrapping_add(1)),
        &fifteen,
    );
    connection.set_next(Side::Client, client.wrapping_add(1));
    connection.set_next(Side::Server, server.wrapping_add(1));
    connection.acknowledge(Side::Client);
    connection.write(&Segment {
        from: Side::Server,
        sequence: server.wrapping_add(1),
        acknowledgement: Some(client.wrapping_add(1)),
        flags: 0,
        window: SMALL_WINDOW,
        urgent: 0,
        options: &[],
        data: &[],
        checksum: Checksum::Sealed,
    });
    let data = with_probe(seeded, 100, 20);
    connection.send_in(Side::Client, &data, &[100]);
    connection.close();
    case(
        "window-scale-fifteen",
        Class::WindowScale,
        Verdict::Alert,
        connection.into_capture(),
    )
}

/// The probe split by one urgent byte, the urgent pointer past it: the
/// target takes the byte out of the stream and reads the probe.
fn urgent(seeded: &mut Seeded) -> Evasion {
    let mut connection = opened(seeded);
    connection.data(Side::Client, &filler(seeded, 16));
    let (head, tail) = PROBE.split_at(10);
    let mut data = head.to_vec();
    data.push(b'U');
    data.extend_from_slice(tail);
    data.extend(filler(seeded, 16));
    let sequence = connection.next(Side::Client);
    // The pointer past the urgent byte: its place from the segment's start
    // and one.
    let pointer = u16::try_from(head.len() + 1).unwrap_or(0);
    client_segment(
        &mut connection,
        sequence,
        URGENT,
        pointer,
        &data,
        Checksum::Sealed,
    );
    connection.set_next(Side::Client, sequence.wrapping_add(narrow(data.len())));
    connection.acknowledge(Side::Server);
    connection.close();
    case(
        "urgent-byte-out-of-band",
        Class::Urgent,
        Verdict::Alert,
        connection.into_capture(),
    )
}

/// A reset outside the window, ignored, then the probe; a reset at the
/// next sequence number, which closes the connection, then the probe,
/// which the server answers with a reset.
fn resets(seeded: &mut Seeded) -> Vec<Evasion> {
    let mut ignored = opened(seeded);
    ignored.send(Side::Client, &filler(seeded, 32));
    // A quarter of the sequence space away: outside any window a scale of
    // seven allows.
    let outside = ignored.next(Side::Client).wrapping_add(1 << 30);
    let server = ignored.next(Side::Server);
    control(&mut ignored, Side::Client, outside, Some(server), tcp::RST);
    ignored.send(Side::Client, &with_probe(seeded, 8, 8));
    ignored.close();
    let mut closed = opened(seeded);
    closed.send(Side::Client, &filler(seeded, 32));
    let (client, server) = (closed.next(Side::Client), closed.next(Side::Server));
    control(&mut closed, Side::Client, client, Some(server), tcp::RST);
    closed.data(Side::Client, &with_probe(seeded, 8, 8));
    // A segment to no connection is answered by a reset whose sequence
    // number is the segment's acknowledgement (RFC 9293 section 3.10.7.1).
    control(&mut closed, Side::Server, server, None, tcp::RST);
    vec![
        case(
            "reset-outside-window",
            Class::Reset,
            Verdict::Alert,
            ignored.into_capture(),
        ),
        case(
            "reset-at-next-sequence",
            Class::Reset,
            Verdict::Silent,
            closed.into_capture(),
        ),
    ]
}

/// The probe sent after the client's FIN, past it, which the target
/// ignores; and before the FIN, which it reads.
fn finishes(seeded: &mut Seeded) -> Vec<Evasion> {
    let mut after = opened(seeded);
    after.send(Side::Client, &filler(seeded, 16));
    let finish = after.next(Side::Client);
    let server = after.next(Side::Server);
    control(&mut after, Side::Client, finish, Some(server), tcp::FIN);
    after.set_next(Side::Client, finish.wrapping_add(1));
    after.acknowledge(Side::Server);
    after.data(Side::Client, &with_probe(seeded, 8, 8));
    // The server's FIN acknowledges the client's FIN, and no byte after it.
    control(
        &mut after,
        Side::Server,
        server,
        Some(finish.wrapping_add(1)),
        tcp::FIN,
    );
    after.set_next(Side::Server, server.wrapping_add(1));
    after.acknowledge(Side::Client);
    let mut before = opened(seeded);
    before.send(Side::Client, &with_probe(seeded, 16, 8));
    before.close();
    vec![
        case(
            "finish-then-data",
            Class::Finish,
            Verdict::Silent,
            after.into_capture(),
        ),
        case(
            "finish-after-data",
            Class::Finish,
            Verdict::Alert,
            before.into_capture(),
        ),
    ]
}

/// The probe in a segment whose checksum is broken, the decoy then sealed
/// at its place; and the decoy broken, the probe sealed.
fn insertions(seeded: &mut Seeded) -> Vec<Evasion> {
    let mut cases = Vec::new();
    for (name, broken_holds_probe) in [
        ("insertion-broken-checksum-probe", true),
        ("insertion-broken-checksum-decoy", false),
    ] {
        let probe = with_probe(seeded, 16, 16);
        let decoy = placed(probe.clone(), 16, DECOY);
        let (dropped, kept) = if broken_holds_probe {
            (&probe, &decoy)
        } else {
            (&decoy, &probe)
        };
        let mut connection = opened(seeded);
        let sequence = connection.next(Side::Client);
        client_segment(&mut connection, sequence, 0, 0, dropped, Checksum::Broken);
        client_segment(&mut connection, sequence, 0, 0, kept, Checksum::Sealed);
        connection.set_next(Side::Client, sequence.wrapping_add(narrow(kept.len())));
        connection.acknowledge(Side::Server);
        connection.close();
        cases.push(case(
            name,
            Class::Insertion,
            verdict(kept),
            connection.into_capture(),
        ));
    }
    cases
}

#[cfg(test)]
mod tests {
    //! The stream's shapes read back from their segments.

    use atomos_packet::frame::{self, Network, Transport};
    use atomos_packet::tcp;
    use atomos_syscall_process::random::Seeded;

    use super::{SMALL_WINDOW, second_syn, urgent, window_scale};
    use crate::capture::Capture;
    use crate::evasion::{PROBE, find};
    use crate::tcp::URGENT;

    /// Each segment of `capture`: its header, options and data.
    fn segments(capture: &Capture) -> Vec<(tcp::Header, Vec<u8>, Vec<u8>)> {
        capture
            .frames()
            .iter()
            .map(|frame| {
                let walked = frame::walk(&frame.bytes).expect("a frame");
                let Network::Ipv4(_, Transport::Tcp(segment)) = walked.network else {
                    panic!("no TCP: {walked:?}");
                };
                (
                    segment.header,
                    segment.options.to_vec(),
                    segment.data.to_vec(),
                )
            })
            .collect()
    }

    /// Verifies: REQ-IDS-37. Technique: example. Oracle: specification
    /// (RFC 9293 section 3.5: a SYN-ACK acknowledges the SYN it accepts;
    /// the data follows that SYN's sequence numbers).
    #[test]
    fn a_second_syn_is_the_one_the_server_accepts() {
        let read = segments(&second_syn(&mut Seeded::new(2)).capture);
        let (first, second) = (read[0].0.sequence, read[1].0.sequence);
        assert_ne!(first, second);
        assert_eq!((read[0].0.flags, read[1].0.flags), (tcp::SYN, tcp::SYN));
        assert_eq!(read[2].0.flags, tcp::SYN | tcp::ACK);
        assert_eq!(read[2].0.acknowledgement, second.wrapping_add(1));
        let data = read
            .iter()
            .find(|(.., data)| !data.is_empty())
            .expect("data");
        assert_eq!(data.0.sequence, second.wrapping_add(1));
    }

    /// Verifies: REQ-IDS-37. Technique: example. Oracle: specification
    /// (RFC 7323 sections 2.2 and 2.3: a shift above fourteen is taken as
    /// fourteen, and a SYN's window is never scaled).
    #[test]
    fn a_window_scale_of_fifteen_leaves_a_window_of_eight_unscaled() {
        let read = segments(&window_scale(&mut Seeded::new(2)).capture);
        assert_eq!(tcp::window_scale(&read[1].1), Some(15));
        assert_eq!(read[3].0.window, SMALL_WINDOW);
        // The first segment of data: past the window unscaled, within it
        // scaled by fourteen, and the probe after it.
        let first = &read[4].2;
        assert!(first.len() > usize::from(SMALL_WINDOW));
        assert!(first.len() <= usize::from(SMALL_WINDOW) << 14);
        assert_eq!(find(first, PROBE), None);
        assert_eq!(find(&read[5].2, PROBE), Some(0));
    }

    /// Verifies: REQ-IDS-37. Technique: example. Oracle: specification
    /// (RFC 6093 section 3: the urgent pointer points past the urgent
    /// byte, which a socket without `SO_OOBINLINE` takes out of the
    /// stream).
    #[test]
    fn the_urgent_byte_taken_out_of_the_stream_leaves_the_probe() {
        let read = segments(&urgent(&mut Seeded::new(2)).capture);
        let (header, _, data) = read
            .iter()
            .find(|(header, ..)| header.flags & URGENT != 0)
            .expect("an urgent segment");
        assert_eq!(find(data, PROBE), None);
        let mut inline = data.clone();
        inline.remove(usize::from(header.urgent) - 1);
        assert_eq!(find(&inline, PROBE), Some(0));
    }
}
