// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The tests of the fuzz targets' linked pair: connected by a whole
//! handshake, a peer's stream data held within the bounds the link's
//! profile sets and read in order or as it comes, time passing to the idle
//! timeout, the queue of retirements held to its bound -- the retirements
//! acknowledged raising it by none, those found lost by as many -- and the
//! codes a peer's frames may close an end with.

use bytes::Bytes;

use super::{Held, Linked, Role, held, named, stream_frame};
use crate::coding::{Codec, WriteCoded};
use crate::{Duration, Lost, Side, StreamId, TransportErrorCode, link};

/// The code written as the variable-length integer `value`.
fn code(value: u64) -> TransportErrorCode {
    let mut bytes = Vec::new();
    bytes.write_var(value);
    TransportErrorCode::decode(&mut Bytes::from(bytes)).expect("a whole integer")
}

/// Verifies: REQ-QUIC-8, REQ-QUIC-4. Technique: scenario. Oracle: specification.
///
/// The pair is connected -- the starting end answered with a Retry, then
/// accepted -- neither end lost, and each holds nothing of its peer
/// beyond its bounds: no receiving half yet -- the starting end opened its
/// one stream and received nothing on it, the answering end learns of it
/// from its first frame -- and room for the one stream.
#[test]
fn a_linked_pair_completes_its_handshake_and_holds_within_its_bounds() {
    let linked = Linked::connected(0).expect("the pair connects");
    for role in [Role::Answering, Role::Starting] {
        assert!(linked.lost(role).is_none(), "{role:?} lost");
        let held = linked.held(role);
        assert!(held.within(), "{role:?}: {held:?}");
        assert_eq!((held.halves, held.halves_bound), (0, 1), "{role:?}");
        assert_eq!(held.retirements, 0);
    }
    for end in &linked.ends {
        let (_, connection) = end.connection.as_ref().expect("a connection");
        let holds = held(connection);
        assert!(holds.within(), "{holds:?}");
        assert_eq!(holds.halves_bound, 1);
    }
}

/// Verifies: REQ-QUIC-4. Technique: scenario. Oracle: specification.
///
/// Stream data sent with a gap before it is held within the bound; read in
/// order, nothing is handed out until the gap is filled, read as it comes,
/// the data past the gap is; either way the stream sent whole and ended is
/// read to its end, and its half freed, so that a read of it again reads
/// nothing.
#[test]
fn stream_data_after_a_gap_is_held_within_the_bound_and_read_in_order_or_as_it_comes() {
    for unordered in [false, true] {
        let mut linked = Linked::connected(1).expect("the pair connects");
        if unordered {
            linked.read_unordered(Role::Answering);
        }
        linked.deliver(
            Role::Answering,
            &stream_frame(StreamId(0), 1, &[7; 100], true),
        );
        let gapped = linked.held(Role::Answering);
        assert!(gapped.bytes > 0, "{gapped:?}");
        assert!(gapped.within(), "{gapped:?}");

        let before = if unordered { 100 } else { 0 };
        assert_eq!(linked.read(Role::Answering), before, "{unordered}");
        linked.deliver(Role::Answering, &stream_frame(StreamId(0), 0, &[7], false));
        assert_eq!(linked.read(Role::Answering), 101 - before, "{unordered}");
        assert_eq!(linked.read(Role::Answering), 0, "{unordered}");
        let read = linked.held(Role::Answering);
        assert!(read.within(), "{read:?}");
        assert!(
            read.bytes < gapped.bytes,
            "{unordered}: {read:?} after {gapped:?}"
        );
        assert!(linked.lost(Role::Answering).is_none());
    }
}

/// Verifies: REQ-QUIC-5. Technique: state-transition. Oracle: specification.
///
/// Left alone past the idle timeout, twice the profile's, both ends lose
/// their connection to it.
#[test]
fn a_pair_left_alone_past_its_idle_timeout_loses_its_connection_at_both_ends() {
    let idle = link::profile(Side::Server)
        .max_idle_timeout
        .expect("the profile's idle timeout");
    let mut linked = Linked::connected(2).expect("the pair connects");
    linked.wait(Duration::from_millis(idle.into_inner()) * 2);
    for role in [Role::Answering, Role::Starting] {
        assert!(
            matches!(linked.lost(role), Some(Lost::TimedOut)),
            "{role:?}: {:?}",
            linked.lost(role)
        );
    }
}

/// A `NEW_CONNECTION_ID` frame of sequence number `sequence` retiring
/// every ID below `retire_prior_to`, its ID 8 bytes of the sequence
/// number's low byte.
fn new_connection_id(sequence: u64, retire_prior_to: u64) -> Vec<u8> {
    let mut frame = Vec::new();
    for field in [0x18, sequence, retire_prior_to, 8] {
        frame.write_var(field);
    }
    frame.extend_from_slice(&[sequence.to_le_bytes()[0]; 8]);
    frame.extend_from_slice(&[0x5a; 16]);
    frame
}

/// `count` `NEW_CONNECTION_ID` frames from sequence number `first` on,
/// five apart, each retiring every ID below its own: each retires the five
/// IDs the one before it left.
fn retiring(first: u64, count: u64) -> Vec<u8> {
    (0..count)
        .flat_map(|step| {
            let sequence = first + 5 * step;
            new_connection_id(sequence, sequence)
        })
        .collect()
}

/// An ACK frame acknowledging `numbers` alone, each run of consecutive
/// numbers one range, of no delay.
fn acknowledgement(numbers: &[u64]) -> Vec<u8> {
    let mut numbers = numbers.to_vec();
    numbers.sort_unstable();
    numbers.dedup();
    numbers.reverse();
    // Each range's largest and smallest, the largest range first.
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for number in numbers {
        match ranges.last_mut() {
            Some((_, smallest)) if *smallest == number + 1 => *smallest = number,
            _ => ranges.push((number, number)),
        }
    }
    let (largest, smallest) = ranges[0];
    let mut frame = Vec::new();
    for field in [
        0x02,
        largest,
        0,
        ranges.len() as u64 - 1,
        largest - smallest,
    ] {
        frame.write_var(field);
    }
    for pair in ranges.windows(2) {
        let ((_, above), (largest, smallest)) = (pair[0], pair[1]);
        frame.write_var(above - largest - 2);
        frame.write_var(largest - smallest);
    }
    frame
}

/// The numbers of the packets the connection of `role` sent that carry
/// retirements still in flight.
fn retiring_packets(linked: &Linked, role: Role) -> Vec<u64> {
    let (_, connection) = linked.ends[role.index()]
        .connection
        .as_ref()
        .expect("a connection");
    let mut numbers: Vec<u64> = connection
        .retirements_in_flight()
        .into_iter()
        .map(|(number, _)| number)
        .collect();
    numbers.dedup();
    numbers
}

/// Verifies: REQ-QUIC-7. Technique: boundary. Oracle: specification.
/// Regression: RUSTSEC-2026-0339.
///
/// One packet of ten `NEW_CONNECTION_ID` frames, each retiring the five IDs
/// before it, leaves 50 retirements queued, the queue's bound, as the packet
/// left the queue; a packet of twelve more closes the end with
/// `CONNECTION_ID_LIMIT_ERROR` at its eleventh, which the queue had no room
/// for, the queue never past its bound.
#[test]
fn connection_ids_retired_up_to_the_bound_are_queued_and_past_it_refused() {
    let mut linked = Linked::connected(4).expect("the pair connects");
    linked.deliver(Role::Starting, &retiring(1_000, 10));
    let held = linked.held(Role::Starting);
    assert_eq!(held.retirements, 50, "{held:?}");
    assert!(held.within(), "{held:?}");
    assert!(linked.lost(Role::Starting).is_none());

    linked.deliver(Role::Starting, &retiring(2_000, 12));
    let held = linked.held(Role::Starting);
    assert!(held.within(), "{held:?}");
    assert!(
        matches!(
            linked.lost(Role::Starting),
            Some(Lost::TransportError(error))
                if error.code == TransportErrorCode::CONNECTION_ID_LIMIT_ERROR
        ),
        "{:?}",
        linked.lost(Role::Starting)
    );
}

/// Verifies: REQ-QUIC-7. Technique: boundary. Oracle: specification.
/// Regression: RUSTSEC-2026-0339.
///
/// The fifty retirements of a first packet of ten `NEW_CONNECTION_ID`
/// frames go in flight -- to IDs of no live connection, so that none comes
/// back acknowledged by itself. A packet that acknowledges every packet the
/// end sent, nothing found lost, then carries nine of the first ten frames
/// again -- each retiring once more the one ID it brought, in flight until
/// the acknowledgement -- and twelve frames more, leaves the queue's room
/// as it was: the bound is the queue's own and a queue's length, 55, raised
/// neither by the fifty acknowledged nor by the nine queued again; the end
/// is closed with `CONNECTION_ID_LIMIT_ERROR` at the ninth of the twelve,
/// 49 queued.
#[test]
fn retirements_acknowledged_raise_no_bound_of_the_queue() {
    let mut linked = Linked::connected(5).expect("the pair connects");
    linked.deliver(Role::Starting, &retiring(1_000, 10));
    assert!(
        !retiring_packets(&linked, Role::Starting).is_empty(),
        "the retirements went in flight"
    );
    let (_, connection) = linked.ends[Role::Starting.index()]
        .connection
        .as_ref()
        .expect("a connection");

    let mut frames = acknowledgement(&connection.tracked());
    frames.extend(retiring(1_000, 9));
    frames.extend(retiring(2_000, 12));
    linked.deliver(Role::Starting, &frames);
    let held = linked.held(Role::Starting);
    assert_eq!(
        (held.retirements, held.retirements_bound),
        (49, 55),
        "{held:?}"
    );
    assert_eq!(retiring_packets(&linked, Role::Starting), Vec::<u64>::new());
    assert!(
        matches!(
            linked.lost(Role::Starting),
            Some(Lost::TransportError(error))
                if error.code == TransportErrorCode::CONNECTION_ID_LIMIT_ERROR
        ),
        "{:?}",
        linked.lost(Role::Starting)
    );
}

/// Verifies: REQ-QUIC-7. Technique: fault-injection. Oracle: specification.
/// Regression: RUSTSEC-2026-0339.
///
/// The fifty retirements of a first packet go in flight; the end sends
/// three packets more, acknowledging PINGs, then the ten retirements of two
/// frames more in a packet of its own. A packet of ten frames more -- fifty
/// queued, the queue's bound -- then an acknowledgement of that last
/// retiring packet alone, which finds the first lost, puts the fifty back in
/// the queue past the product's bound, which counts no retirements in
/// flight, and the ten acknowledged not: 100 queued, within the bound of 55
/// and the fifty found lost -- not the sixty that left flight --, the end
/// not closed.
#[test]
fn retirements_found_lost_come_back_within_the_bound_they_raise() {
    let mut linked = Linked::connected(6).expect("the pair connects");
    linked.deliver(Role::Starting, &retiring(1_000, 10));
    let packets = retiring_packets(&linked, Role::Starting);
    let first = packets
        .last()
        .copied()
        .expect("the retirements went in flight");
    let last_sent = |linked: &Linked| {
        linked.ends[Role::Starting.index()]
            .connection
            .as_ref()
            .and_then(|(_, connection)| connection.tracked().last().copied())
            .expect("a packet sent")
    };
    for _ in 0..16 {
        if last_sent(&linked) >= first + 3 {
            break;
        }
        linked.deliver(Role::Starting, &[0x01]);
    }
    let last = last_sent(&linked);
    assert!(last >= first + 3, "{last} after {first}");
    linked.deliver(Role::Starting, &retiring(2_000, 2));
    let packets = retiring_packets(&linked, Role::Starting);
    let second = packets
        .last()
        .copied()
        .expect("the retirements went in flight");
    assert_eq!(packets.len(), 2, "{packets:?}");
    assert!(second > last, "{second} after {last}");

    let mut frames = retiring(3_000, 10);
    frames.extend(acknowledgement(&[second]));
    linked.deliver(Role::Starting, &frames);
    let held = linked.held(Role::Starting);
    assert_eq!(
        (held.retirements, held.retirements_bound),
        (100, 105),
        "{held:?}"
    );
    assert!(held.within(), "{held:?}");
    assert!(
        linked.lost(Role::Starting).is_none(),
        "{:?}",
        linked.lost(Role::Starting)
    );
}

/// Verifies: REQ-QUIC-11, REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// A datagram handed on as it came, its bytes no packet of the live
/// connection's, changes nothing at either end: neither is lost, nor holds
/// more.
#[test]
fn a_datagram_of_no_live_packet_changes_nothing() {
    let mut linked = Linked::connected(3).expect("the pair connects");
    let before = linked.held(Role::Answering);
    for datagram in [&[0x40_u8; 40][..], &[0xc0; 1_200], &[]] {
        linked.receive(Role::Answering, datagram);
    }
    assert!(linked.lost(Role::Answering).is_none());
    assert!(linked.lost(Role::Starting).is_none());
    assert_eq!(linked.held(Role::Answering), before);
}

/// Verifies: REQ-QUIC-1. Technique: fault-injection. Oracle: specification.
///
/// An end whose connection is gone -- which no input makes, so taken away
/// here -- seals nothing, reads nothing and holds nothing, and what its
/// peer sends it finds no connection there to take it: the pair runs on,
/// the peer not lost.
#[test]
fn an_end_whose_connection_is_gone_seals_reads_and_holds_nothing() {
    let mut linked = Linked::connected(7).expect("the pair connects");
    let taken = linked.ends[Role::Answering.index()].connection.take();
    assert!(taken.is_some(), "the answering end had its connection");
    linked.deliver(Role::Answering, &[0x01]);
    linked.deliver(Role::Starting, &[0x01]);
    assert_eq!(linked.read(Role::Answering), 0);
    assert_eq!(linked.held(Role::Answering), Held::default());
    assert!(
        linked.lost(Role::Starting).is_none(),
        "{:?}",
        linked.lost(Role::Starting)
    );
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// A peer's frames may make an end close with each code RFC 9000 section
/// 20.1 lists and with a handshake's alert, never with `INTERNAL_ERROR` or
/// a code no one defined.
#[test]
fn only_the_codes_rfc_9000_lists_but_internal_error_are_named() {
    for value in (0..=0x10).chain([0x100, 0x128, 0x1ff]) {
        assert_eq!(named(code(value)), value != 0x1, "{value:#x}");
    }
    for value in [0x11, 0xff, 0x200, 0x3fff] {
        assert!(!named(code(value)), "{value:#x}");
    }
}
