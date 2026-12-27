// SPDX-License-Identifier: Apache-2.0
//
// After quinn-proto 0.11.19's tests of src/connection/streams/send.rs, under
// the MIT licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Adopted and changed for atomos as decision 0382 records:
// the sources a write took its data from are gone, and the tests hold the
// write itself.

//! The tests of a stream's send half: a write takes its bytes in order up to
//! any limit and the stream's own, and a stream finishes once.

use super::{Send, Unfinished, Unwritten};
use crate::VarInt;

/// The bytes the tests write, whole.
const FULL: &[u8] = b"Hello World 123456789 ABCDEFGHJIJKLMNOPQRSTUVWXYZ";

/// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
///
/// For every limit from none to the whole, a write takes exactly the first
/// bytes up to it, in order, as one run of the send buffer.
#[test]
fn a_write_takes_its_bytes_in_order_up_to_any_limit() {
    for limit in 0..=FULL.len() {
        let mut send = Send::new(VarInt::MAX);
        assert_eq!(send.write(FULL, limit as u64), Ok(limit));
        assert_eq!(send.offset(), limit as u64);
        assert_eq!(send.pending.get(0..limit as u64), &FULL[..limit]);
        assert_eq!(send.is_pending(), limit != 0);
    }
}

/// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
///
/// The stream's own limit cuts a write as the connection's does, and once
/// it is reached the next write is blocked.
#[test]
fn a_write_stops_at_the_streams_own_limit() {
    let mut send = Send::new(VarInt::from_u32(10));
    assert_eq!(send.write(FULL, u64::MAX), Ok(10));
    assert_eq!(send.pending.get(0..10), &FULL[..10]);
    assert_eq!(send.write(FULL, u64::MAX), Err(Unwritten::Blocked));
}

/// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
///
/// A stream finishes once: a second finish, as a write after the first,
/// finds it closed.
#[test]
fn a_finished_stream_finishes_no_second_time() {
    let mut send = Send::new(VarInt::MAX);
    assert_eq!(send.finish(), Ok(()));
    assert_eq!(send.finish(), Err(Unfinished::ClosedStream));
    assert_eq!(send.write(FULL, u64::MAX), Err(Unwritten::ClosedStream));
}
