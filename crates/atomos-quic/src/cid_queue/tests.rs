// SPDX-License-Identifier: Apache-2.0
//
// After quinn-proto 0.11.19's tests of src/cid_queue.rs, under the MIT
// licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Changed for atomos as decision 0382 records: every test
// names what it verifies.

//! The tests of the window of the peer's connection IDs: IDs handed out in
//! order, gaps retired as the window moves past them, its ring wrapping,
//! and the IDs it refuses.

use crate::cid_queue::{CidQueue, Unqueued};
use crate::frame::NewConnectionId;
use crate::{ConnectionId, RESET_TOKEN_SIZE, ResetToken};

/// The window's length as a sequence-number distance.
const LEN: u64 = CidQueue::LEN as u64;

/// A `NEW_CONNECTION_ID` frame of `sequence` that retires every ID below
/// `retire_prior_to`.
fn cid(sequence: u64, retire_prior_to: u64) -> NewConnectionId {
    NewConnectionId {
        sequence,
        id: ConnectionId::new(&[0xAB; 8]),
        reset_token: ResetToken::from([0xCD; RESET_TOKEN_SIZE]),
        retire_prior_to,
    }
}

/// The ID of the handshake.
fn initial_cid() -> ConnectionId {
    ConnectionId::new(&[0xFF; 8])
}

/// Verifies: REQ-QUIC-7. Technique: state-transition. Oracle: specification.
#[test]
fn a_queue_filled_in_order_hands_out_each_id_and_retires_one_at_a_time() {
    let mut queue = CidQueue::new(initial_cid());
    assert!(queue.next().is_none());
    assert!(queue.next().is_none());

    for sequence in 1..LEN {
        queue.insert(cid(sequence, 0)).expect("within the window");
    }
    for sequence in 1..LEN {
        let (_, retired) = queue.next().expect("a further ID is held");
        assert_eq!(queue.active_seq(), sequence);
        assert_eq!(retired.end - retired.start, 1);
    }
    assert!(queue.next().is_none());
}

/// Verifies: REQ-QUIC-7. Technique: state-transition. Oracle: specification.
#[test]
fn a_queue_with_gaps_retires_the_skipped_sequence_numbers_when_advancing() {
    let mut queue = CidQueue::new(initial_cid());
    let even = (1..LEN).filter(|sequence| sequence % 2 == 0);
    for sequence in even.clone() {
        queue.insert(cid(sequence, 0)).expect("within the window");
    }
    for sequence in even {
        let (_, retired) = queue.next().expect("a further ID is held");
        assert_eq!(queue.active_seq(), sequence);
        assert_eq!(retired, (sequence.saturating_sub(2))..sequence);
    }
    assert!(queue.next().is_none());
}

/// Verifies: REQ-QUIC-7. Technique: boundary. Oracle: specification.
#[test]
fn the_queue_keeps_its_order_when_its_ring_buffer_wraps() {
    let mut queue = CidQueue::new(initial_cid());

    for sequence in 1..LEN {
        queue.insert(cid(sequence, 0)).expect("within the window");
    }
    for _ in 1..(LEN - 1) {
        queue.next().expect("a further ID is held");
    }
    for sequence in LEN..(LEN + 3) {
        queue.insert(cid(sequence, 0)).expect("within the window");
    }
    for sequence in (LEN - 1)..(LEN + 3) {
        queue.next().expect("a further ID is held");
        assert_eq!(queue.active_seq(), sequence);
    }
    assert!(queue.next().is_none());
}

/// Verifies: REQ-QUIC-7. Technique: state-transition. Oracle: specification.
#[test]
fn retire_prior_to_advances_the_active_id_and_retires_the_ones_before_it() {
    let mut queue = CidQueue::new(initial_cid());

    for sequence in 1..LEN {
        queue.insert(cid(sequence, 0)).expect("within the window");
    }
    assert_eq!(queue.active_seq(), 0);

    let (retired, _) = queue
        .insert(cid(4, 2))
        .expect("within the window")
        .expect("IDs are retired");
    assert_eq!(retired, 0..2);
    assert_eq!(queue.active_seq(), 2);
    assert_eq!(queue.insert(cid(4, 2)), Ok(None));

    for sequence in 2..(LEN - 1) {
        queue.next().expect("a further ID is held");
        assert_eq!(queue.active_seq(), sequence + 1);
        assert_eq!(queue.insert(cid(sequence + 1, sequence + 1)), Ok(None));
    }

    assert!(queue.next().is_none());
}

/// Verifies: REQ-QUIC-7. Technique: partition. Oracle: specification.
///
/// Retiring ID 0 while ID 1 is unknown retires ID 1 too, as the window
/// moves on to ID 2.
#[test]
fn retiring_past_an_unknown_sequence_number_moves_to_the_next_known_id() {
    let mut queue = CidQueue::new(initial_cid());
    queue.insert(cid(2, 0)).expect("within the window");
    let (retired, _) = queue
        .insert(cid(3, 1))
        .expect("within the window")
        .expect("IDs are retired");
    assert_eq!(retired, 0..2);
    assert_eq!(queue.active_seq(), 2);
}

/// Verifies: REQ-QUIC-7. Technique: boundary. Oracle: specification.
#[test]
fn retiring_far_ahead_reports_at_most_the_queue_length_as_retired() {
    let mut queue = CidQueue::new(initial_cid());
    queue.insert(cid(2, 0)).expect("within the window");
    let (retired, _) = queue
        .insert(cid(1_000_000, 1_000_000))
        .expect("within the window")
        .expect("IDs are retired");
    assert_eq!(retired, 0..LEN);
    assert_eq!(queue.active_seq(), 1_000_000);
}

/// Verifies: REQ-QUIC-7. Technique: boundary. Oracle: specification.
#[test]
fn an_id_beyond_the_queue_length_is_refused_as_exceeding_the_limit() {
    let mut queue = CidQueue::new(initial_cid());
    assert_eq!(queue.insert(cid(LEN - 1, 0)), Ok(None));
    assert_eq!(queue.insert(cid(LEN, 0)), Err(Unqueued::ExceedsLimit));
}

/// Verifies: REQ-QUIC-7. Technique: partition. Oracle: specification.
#[test]
fn inserting_the_same_id_twice_is_harmless() {
    let mut queue = CidQueue::new(initial_cid());
    assert_eq!(queue.insert(cid(0, 0)), Ok(None));
    assert_eq!(queue.insert(cid(0, 0)), Ok(None));
}

/// Verifies: REQ-QUIC-7. Technique: partition. Oracle: specification.
///
/// The active ID taken in again changes nothing; one retired is refused.
#[test]
fn reinserting_a_retired_id_is_refused() {
    let mut queue = CidQueue::new(initial_cid());
    assert_eq!(
        queue.insert(cid(0, 0)),
        Ok(None),
        "reinserting the active ID succeeds"
    );
    assert!(queue.next().is_none(), "the active ID is not queued again");
    queue.insert(cid(1, 0)).expect("within the window");
    queue.next().expect("a further ID is held");
    assert_eq!(
        queue.insert(cid(0, 0)),
        Err(Unqueued::Retired),
        "the previous active ID is retired already"
    );
}

/// Verifies: REQ-QUIC-7. Technique: boundary. Oracle: specification.
#[test]
fn advancing_frees_exactly_one_slot_for_the_next_id() {
    let mut queue = CidQueue::new(initial_cid());
    for sequence in 1..LEN {
        queue.insert(cid(sequence, 0)).expect("within the window");
    }
    queue.next().expect("a further ID is held");
    queue.insert(cid(LEN, 0)).expect("within the window");
    assert_eq!(queue.insert(cid(LEN + 1, 0)), Err(Unqueued::ExceedsLimit));
}

/// Verifies: REQ-QUIC-7. Technique: partition. Oracle: specification.
#[test]
fn a_new_queue_has_its_initial_id_active_at_sequence_zero() {
    let mut queue = CidQueue::new(initial_cid());
    assert!(queue.next().is_none());
    assert_eq!(queue.active(), initial_cid());
    assert_eq!(queue.active_seq(), 0);
}

/// Verifies: REQ-QUIC-7. Technique: state-transition. Oracle: specification.
#[test]
fn the_active_id_is_the_one_each_move_of_the_window_lands_on() {
    let numbered = |sequence: u64, retire_prior_to: u64| NewConnectionId {
        id: ConnectionId::new(&[u8::try_from(sequence).expect("a small sequence number"); 8]),
        ..cid(sequence, retire_prior_to)
    };
    let mut queue = CidQueue::new(initial_cid());
    let replaced = ConnectionId::new(&[0x11; 8]);
    queue.update_initial_cid(replaced);
    assert_eq!(queue.active(), replaced);

    queue.insert(numbered(1, 0)).expect("within the window");
    queue.insert(numbered(2, 0)).expect("within the window");
    assert_eq!(
        queue.active(),
        replaced,
        "an ID held after the active one does not move it"
    );
    queue.next().expect("a further ID is held");
    assert_eq!(queue.active(), numbered(1, 0).id);

    queue.insert(numbered(3, 3)).expect("within the window");
    assert_eq!(
        queue.active(),
        numbered(3, 3).id,
        "retiring past ID 2 lands on ID 3"
    );
    assert_eq!(queue.active_seq(), 3);
}
