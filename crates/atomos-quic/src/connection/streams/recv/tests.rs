// SPDX-License-Identifier: Apache-2.0
//
// After quinn-proto 0.11.19's tests of src/connection/streams/recv.rs, under
// the MIT licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Adopted and changed for atomos as decision 0382 records.

//! The tests of a stream's receiving half: the flow-control credit it grants
//! once the application stopped it, and the frames that break its limits or
//! contradict its final size.

use bytes::Bytes;

use super::Recv;
use crate::{Dir, Side, StreamId, TransportErrorCode, VarInt, frame};

/// Verifies: REQ-QUIC-3. Technique: state-transition. Oracle: specification.
#[test]
fn reordered_frames_after_stop_issue_no_further_flow_control_credit() {
    const INITIAL_BYTES: u64 = 3;
    const INITIAL_OFFSET: u64 = 3;
    const RECEIVE_WINDOW: u64 = 8;
    let id = StreamId::new(Side::Client, Dir::Uni, 0);
    let mut stream = Recv::new(RECEIVE_WINDOW);
    let mut data_received = 0;
    // Bytes 3 to 5 arrive.
    let (new_bytes, is_closed) = stream
        .ingest(
            frame::Stream {
                id,
                offset: INITIAL_OFFSET,
                fin: false,
                data: Bytes::from_static(&[0; 3]),
            },
            data_received,
            data_received + 1024,
        )
        .expect("the frame lies within the window");
    data_received += new_bytes;
    assert_eq!(new_bytes, INITIAL_OFFSET + INITIAL_BYTES);
    assert!(!is_closed);

    let (credits, transmit) = stream.stop().expect("the stream was not stopped");
    assert!(transmit.should_transmit());
    assert_eq!(
        credits,
        INITIAL_OFFSET + INITIAL_BYTES,
        "full connection flow control credit is issued by stop"
    );

    let (max_stream_data, transmit) = stream.max_stream_data(RECEIVE_WINDOW);
    assert!(!transmit.should_transmit());
    assert_eq!(
        max_stream_data, RECEIVE_WINDOW,
        "stream flow control credit isn't issued by stop"
    );

    // Byte 7 arrives.
    let (new_bytes, is_closed) = stream
        .ingest(
            frame::Stream {
                id,
                offset: RECEIVE_WINDOW - 1,
                fin: false,
                data: Bytes::from_static(&[0; 1]),
            },
            data_received,
            data_received + 1024,
        )
        .expect("the frame lies within the window");
    data_received += new_bytes;
    assert_eq!(new_bytes, RECEIVE_WINDOW - (INITIAL_OFFSET + INITIAL_BYTES));
    assert!(!is_closed);

    let (max_stream_data, transmit) = stream.max_stream_data(RECEIVE_WINDOW);
    assert!(!transmit.should_transmit());
    assert_eq!(
        max_stream_data, RECEIVE_WINDOW,
        "stream flow control credit isn't issued after stop"
    );

    // Bytes 0 to 2 arrive.
    let (new_bytes, is_closed) = stream
        .ingest(
            frame::Stream {
                id,
                offset: 0,
                fin: false,
                data: Bytes::from_static(&[0; 3]),
            },
            data_received,
            data_received + 1024,
        )
        .expect("the frame lies within the window");
    assert_eq!(
        new_bytes, 0,
        "reordered frames don't issue connection-level flow control for stopped streams"
    );
    assert!(!is_closed);

    let (max_stream_data, transmit) = stream.max_stream_data(RECEIVE_WINDOW);
    assert!(!transmit.should_transmit());
    assert_eq!(
        max_stream_data, RECEIVE_WINDOW,
        "stream flow control credit isn't issued after stop"
    );
}

/// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
#[test]
fn a_frame_past_the_stream_window_is_a_flow_control_error() {
    const RECEIVE_WINDOW: u64 = 8;
    let id = StreamId::new(Side::Client, Dir::Uni, 0);
    let mut stream = Recv::new(RECEIVE_WINDOW);
    let at_the_limit = stream.ingest(
        frame::Stream {
            id,
            offset: RECEIVE_WINDOW - 1,
            fin: false,
            data: Bytes::from_static(&[0; 1]),
        },
        0,
        1024,
    );
    assert!(at_the_limit.is_ok(), "the window's last byte is granted");
    let past_the_limit = stream.ingest(
        frame::Stream {
            id,
            offset: RECEIVE_WINDOW,
            fin: false,
            data: Bytes::from_static(&[0; 1]),
        },
        0,
        1024,
    );
    assert!(
        past_the_limit.is_err_and(|error| error.code == TransportErrorCode::FLOW_CONTROL_ERROR),
        "a byte past the window is refused"
    );
}

/// Verifies: REQ-QUIC-3, REQ-QUIC-4. Technique: state-transition. Oracle: specification.
///
/// Unordered reads past a gap return the connection's credit, but the
/// stream's window moves only with the prefix read whole, so that what the
/// stream holds never spans more than the window.
#[test]
fn unordered_reads_past_a_gap_move_the_stream_window_only_with_the_prefix() {
    const RECEIVE_WINDOW: u64 = 8;
    let id = StreamId::new(Side::Client, Dir::Uni, 0);
    let mut stream = Recv::new(RECEIVE_WINDOW);
    stream
        .assembler
        .ensure_ordering(false)
        .expect("a new stream may be read unordered");
    let (new_bytes, _) = stream
        .ingest(
            frame::Stream {
                id,
                offset: 1,
                fin: false,
                data: Bytes::from_static(&[1; 7]),
            },
            0,
            1024,
        )
        .expect("the frame lies within the window");
    assert_eq!(new_bytes, RECEIVE_WINDOW);
    let chunk = stream
        .assembler
        .read(usize::MAX, false)
        .expect("the run past the gap is handed out");
    assert_eq!((chunk.offset, chunk.bytes.len()), (1, 7));
    assert_eq!(stream.assembler.bytes_read(), 7);
    assert_eq!(
        stream.max_stream_data(RECEIVE_WINDOW).0,
        RECEIVE_WINDOW,
        "the window stays where the prefix read whole ends"
    );

    stream
        .ingest(
            frame::Stream {
                id,
                offset: 0,
                fin: false,
                data: Bytes::from_static(&[0; 1]),
            },
            RECEIVE_WINDOW,
            1024,
        )
        .expect("the gap lies within the window");
    let chunk = stream
        .assembler
        .read(usize::MAX, false)
        .expect("the gap's byte is handed out");
    assert_eq!((chunk.offset, chunk.bytes.len()), (0, 1));
    let (max_stream_data, transmit) = stream.max_stream_data(RECEIVE_WINDOW);
    assert_eq!(max_stream_data, 2 * RECEIVE_WINDOW);
    assert!(transmit.should_transmit());
}

/// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
///
/// quinn-proto took a FIN below the data received and set the stream's final
/// size there, which RFC 9000 section 4.5 refuses as it does for
/// `RESET_STREAM`.
#[test]
fn a_fin_below_the_data_received_is_a_final_size_error() {
    const RECEIVE_WINDOW: u64 = 8;
    let id = StreamId::new(Side::Client, Dir::Uni, 0);
    let mut stream = Recv::new(RECEIVE_WINDOW);
    stream
        .ingest(
            frame::Stream {
                id,
                offset: 3,
                fin: false,
                data: Bytes::from_static(b"def"),
            },
            0,
            1024,
        )
        .expect("the frame lies within the window");
    let below = stream.ingest(
        frame::Stream {
            id,
            offset: 0,
            fin: true,
            data: Bytes::from_static(b"abc"),
        },
        6,
        1024,
    );
    assert!(
        below.is_err_and(|error| error.code == TransportErrorCode::FINAL_SIZE_ERROR),
        "a final size of 3 lies below the 6 bytes received"
    );
    let at_the_end = stream.ingest(
        frame::Stream {
            id,
            offset: 6,
            fin: true,
            data: Bytes::new(),
        },
        6,
        1024,
    );
    assert!(
        at_the_end.is_ok(),
        "a FIN at the data's end is the final size"
    );
}

/// A STREAM frame of stream 0 the client opened one way: `data` from
/// `offset` on, with `fin` where it ends the stream.
fn stream_frame(offset: u64, fin: bool, data: &'static [u8]) -> frame::Stream {
    frame::Stream {
        id: StreamId::new(Side::Client, Dir::Uni, 0),
        offset,
        fin,
        data: Bytes::from_static(data),
    }
}

/// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
///
/// A frame whose end reaches 2^62, past the largest offset a stream has
/// (RFC 9000 section 4.5), is a flow-control error, whatever the window.
#[test]
fn a_frame_ending_at_two_to_the_sixty_two_is_a_flow_control_error() {
    let mut stream = Recv::new(u64::MAX);
    let at_the_limit = stream.ingest(stream_frame((1 << 62) - 1, false, b"x"), 0, u64::MAX);
    assert!(
        at_the_limit.is_err_and(|error| error.code == TransportErrorCode::FLOW_CONTROL_ERROR),
        "a byte at offset 2^62 - 1 ends the stream at 2^62"
    );
    assert_eq!(stream.end, 0, "the refused frame adds nothing");
}

/// Verifies: REQ-QUIC-3. Technique: decision-table. Oracle: specification.
///
/// Once a FIN set the final size, data past it, and another FIN elsewhere,
/// are final-size errors (RFC 9000 section 4.5); the same FIN again is not.
#[test]
fn data_past_a_known_final_size_is_a_final_size_error() {
    let mut stream = Recv::new(1024);
    stream
        .ingest(stream_frame(0, true, b"abc"), 0, 1024)
        .expect("the frame lies within the window");
    let past = stream.ingest(stream_frame(3, false, b"d"), 3, 1024);
    assert!(past.is_err_and(|error| error.code == TransportErrorCode::FINAL_SIZE_ERROR));
    let other_fin = stream.ingest(stream_frame(0, true, b"ab"), 3, 1024);
    assert!(other_fin.is_err_and(|error| error.code == TransportErrorCode::FINAL_SIZE_ERROR));
    assert_eq!(
        stream.ingest(stream_frame(0, true, b"abc"), 3, 1024),
        Ok((0, false)),
        "the same FIN again adds nothing"
    );
}

/// Verifies: REQ-QUIC-3. Technique: decision-table. Oracle: specification.
///
/// A `RESET_STREAM` whose final size differs from the one a FIN set, or
/// lies below the data received, is a final-size error (RFC 9000 section
/// 4.5), saying which in the project's words, and leaves the stream
/// receiving.
#[test]
fn a_reset_contradicting_the_data_received_is_a_final_size_error() {
    let mut finished = Recv::new(1024);
    finished
        .ingest(stream_frame(0, true, b"abcdef"), 0, 1024)
        .expect("the frame lies within the window");
    let inconsistent = finished
        .reset(VarInt::from_u32(7), VarInt::from_u32(4), 6, 1024)
        .expect_err("another final size is refused");
    assert_eq!(inconsistent.code, TransportErrorCode::FINAL_SIZE_ERROR);
    assert_eq!(
        inconsistent.to_string(),
        "FINAL_SIZE_ERROR (0x06, a STREAM or RESET_STREAM frame gives a stream another final size than the one it has, or data beyond it): a RESET_STREAM frame gives the stream another final size than the one it has"
    );
    assert!(finished.is_receiving());

    let mut open = Recv::new(1024);
    open.ingest(stream_frame(0, false, b"abcdef"), 0, 1024)
        .expect("the frame lies within the window");
    let below = open
        .reset(VarInt::from_u32(7), VarInt::from_u32(3), 6, 1024)
        .expect_err("a final size below the data is refused");
    assert_eq!(below.code, TransportErrorCode::FINAL_SIZE_ERROR);
    assert_eq!(
        below.to_string(),
        "FINAL_SIZE_ERROR (0x06, a STREAM or RESET_STREAM frame gives a stream another final size than the one it has, or data beyond it): a final size is below the stream's data received already"
    );
    assert!(open.is_receiving());
    assert_eq!(
        open.reset(VarInt::from_u32(7), VarInt::from_u32(6), 6, 1024),
        Ok(true),
        "a final size at the data's end resets the stream"
    );
    assert!(!open.is_receiving());
}

/// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
///
/// A `MAX_STREAM_DATA` frame recorded below the limit announced already --
/// a late copy of an older frame -- lowers nothing, so no smaller limit is
/// ever announced.
#[test]
fn recording_a_smaller_announced_limit_keeps_the_larger_one() {
    let mut stream = Recv::new(8);
    stream.record_sent_max_stream_data(16);
    stream.record_sent_max_stream_data(12);
    assert_eq!(stream.sent_max_stream_data, 16);
    let (max_stream_data, transmit) = stream.max_stream_data(8);
    assert_eq!(max_stream_data, 8);
    assert!(
        !transmit.should_transmit(),
        "a limit below the one announced is not announced"
    );
}
