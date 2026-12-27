// SPDX-License-Identifier: Apache-2.0
//
// After quinn-proto 0.11.19's tests of src/connection/send_buffer.rs, under
// the MIT licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Adopted and changed for atomos as decision 0382 records.

//! The tests of a stream's send buffer: the room its frames reserve for
//! offset and length, the data sent again after a loss, and the data the
//! peer's acknowledgements release.

use bytes::Bytes;

use super::SendBuffer;

/// The data the buffer still holds, its segments joined.
fn aggregate_unacked(buffer: &SendBuffer) -> Vec<u8> {
    let mut result = Vec::new();
    for segment in &buffer.unacked_segments {
        result.extend_from_slice(segment);
    }
    result
}

/// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
#[test]
fn a_fragment_that_does_not_fill_the_frame_carries_a_length_field() {
    const MESSAGE: &[u8] = b"Hello, world!";
    let mut buffer = SendBuffer::new();
    buffer.write(MESSAGE.into());
    // Offset 0 takes no room, which leaves 19 bytes: too few for all 13
    // bytes of data and 8 for the length, so 11 bytes go.
    assert_eq!(buffer.poll_transmit(19), (0..11, true));
    assert_eq!(
        buffer.poll_transmit(MESSAGE.len() + 16 - 11),
        (11..MESSAGE.len() as u64, true)
    );
    assert_eq!(
        buffer.poll_transmit(58),
        (MESSAGE.len() as u64..MESSAGE.len() as u64, true)
    );
}

/// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
#[test]
fn a_fragment_that_fills_the_frame_omits_the_length_field() {
    const MESSAGE: &[u8] = b"Hello, world with some extra data!";
    let mut buffer = SendBuffer::new();
    buffer.write(MESSAGE.into());
    // Offset 0 takes no room, which leaves 19 bytes, all filled by the 34
    // bytes of data.
    assert_eq!(buffer.poll_transmit(19), (0..19, false));
    assert_eq!(
        buffer.poll_transmit(MESSAGE.len() - 19 + 1),
        (19..MESSAGE.len() as u64, false)
    );
    assert_eq!(
        buffer.poll_transmit(58),
        (MESSAGE.len() as u64..MESSAGE.len() as u64, true)
    );
}

/// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
#[test]
fn a_fragment_reserves_room_for_its_encoded_offset_at_each_varint_size() {
    const SIZE1: u64 = 64;
    const SIZE2: u64 = 16 * 1024;
    const SIZE3: u64 = 1024 * 1024 * 1024;
    let mut buffer = SendBuffer::new();

    // More than 1 GiB of data in the buffer.
    let chunk = Bytes::from(vec![0; 1024 * 1024]);
    for _ in 0..1025 {
        buffer.write(chunk.clone());
    }

    // Offset 0 takes no room.
    assert_eq!(buffer.poll_transmit(16), (0..16, false));
    buffer.retransmit(0..16);
    assert_eq!(buffer.poll_transmit(16), (0..16, false));
    let mut transmitted = 16u64;

    // Offset 16 takes 1 byte.
    let room = usize::try_from(SIZE1 - transmitted + 1).expect("a small room");
    assert_eq!(buffer.poll_transmit(room), (transmitted..SIZE1, false));
    buffer.retransmit(transmitted..SIZE1);
    assert_eq!(buffer.poll_transmit(room), (transmitted..SIZE1, false));
    transmitted = SIZE1;

    // Offset 64 takes 2 bytes.
    let room = usize::try_from(SIZE2 - transmitted + 2).expect("a small room");
    assert_eq!(buffer.poll_transmit(room), (transmitted..SIZE2, false));
    buffer.retransmit(transmitted..SIZE2);
    assert_eq!(buffer.poll_transmit(room), (transmitted..SIZE2, false));
    transmitted = SIZE2;

    // Offset 16384 takes 4 bytes.
    let room = usize::try_from(SIZE3 - transmitted + 4).expect("a room of a GiB");
    assert_eq!(buffer.poll_transmit(room), (transmitted..SIZE3, false));
    buffer.retransmit(transmitted..SIZE3);
    assert_eq!(buffer.poll_transmit(room), (transmitted..SIZE3, false));
    transmitted = SIZE3;

    // Offset 1 GiB takes 8 bytes.
    let end = transmitted + chunk.len() as u64;
    assert_eq!(
        buffer.poll_transmit(chunk.len() + 8),
        (transmitted..end, false)
    );
    buffer.retransmit(transmitted..end);
    assert_eq!(
        buffer.poll_transmit(chunk.len() + 8),
        (transmitted..end, false)
    );
}

/// Verifies: REQ-QUIC-2. Technique: scenario. Oracle: specification.
#[test]
fn data_written_in_several_segments_is_sent_and_released_as_one_stream() {
    const MESSAGE: &[u8] = b"Hello, world!";
    const MESSAGE_LENGTH: u64 = MESSAGE.len() as u64;
    const SEGMENT1: &[u8] = b"He";
    const SEGMENT2: &[u8] = b"llo,";
    const SEGMENT3: &[u8] = b" w";
    const SEGMENT4: &[u8] = b"o";
    const SEGMENT5: &[u8] = b"rld!";
    let mut buffer = SendBuffer::new();
    for segment in [SEGMENT1, SEGMENT2, SEGMENT3, SEGMENT4, SEGMENT5] {
        buffer.write(segment.into());
    }

    assert_eq!(aggregate_unacked(&buffer), MESSAGE);

    assert_eq!(buffer.poll_transmit(16), (0..8, true));
    assert_eq!(buffer.get(0..5), SEGMENT1);
    assert_eq!(buffer.get(2..8), SEGMENT2);
    assert_eq!(buffer.get(6..8), SEGMENT3);

    assert_eq!(buffer.poll_transmit(16), (8..MESSAGE_LENGTH, true));
    assert_eq!(buffer.get(8..MESSAGE_LENGTH), SEGMENT4);
    assert_eq!(buffer.get(9..MESSAGE_LENGTH), SEGMENT5);

    assert_eq!(
        buffer.poll_transmit(42),
        (MESSAGE_LENGTH..MESSAGE_LENGTH, true)
    );

    // The segments drain as the acknowledgements come.
    buffer.ack(0..1);
    assert_eq!(aggregate_unacked(&buffer), &MESSAGE[1..]);
    buffer.ack(0..3);
    assert_eq!(aggregate_unacked(&buffer), &MESSAGE[3..]);
    buffer.ack(3..5);
    assert_eq!(aggregate_unacked(&buffer), &MESSAGE[5..]);
    buffer.ack(7..9);
    assert_eq!(aggregate_unacked(&buffer), &MESSAGE[5..]);
    buffer.ack(4..7);
    assert_eq!(aggregate_unacked(&buffer), &MESSAGE[9..]);
    buffer.ack(0..MESSAGE_LENGTH);
    assert_eq!(aggregate_unacked(&buffer), &[] as &[u8]);
}

/// Verifies: REQ-QUIC-2. Technique: scenario. Oracle: specification.
#[test]
fn only_lost_ranges_are_retransmitted_before_fresh_data() {
    const MESSAGE: &[u8] = b"Hello, world with extra data!";
    let mut buffer = SendBuffer::new();
    buffer.write(MESSAGE.into());
    // Two frames sent.
    assert_eq!(buffer.poll_transmit(16), (0..16, false));
    assert_eq!(buffer.poll_transmit(16), (16..23, true));
    // The first lost, the second not.
    buffer.retransmit(0..16);
    // Only the lost frame is sent again, then the new data.
    assert_eq!(buffer.poll_transmit(16), (0..16, false));
    assert_eq!(buffer.poll_transmit(16), (23..MESSAGE.len() as u64, true));
    // The second lost.
    buffer.retransmit(16..23);
    assert_eq!(buffer.poll_transmit(16), (16..23, true));
}

/// Verifies: REQ-QUIC-2. Technique: scenario. Oracle: specification.
#[test]
fn acknowledged_data_is_released_from_the_send_buffer() {
    const MESSAGE: &[u8] = b"Hello, world!";
    let mut buffer = SendBuffer::new();
    buffer.write(MESSAGE.into());
    assert_eq!(buffer.poll_transmit(16), (0..8, true));
    buffer.ack(0..8);
    assert_eq!(aggregate_unacked(&buffer), &MESSAGE[8..]);
}

/// Verifies: REQ-QUIC-2. Technique: scenario. Oracle: specification.
#[test]
fn out_of_order_acknowledgements_release_data_once_the_prefix_is_acknowledged() {
    const MESSAGE: &[u8] = b"Hello, world with extra data!";
    let mut buffer = SendBuffer::new();
    buffer.write(MESSAGE.into());
    assert_eq!(buffer.poll_transmit(16), (0..16, false));
    assert_eq!(buffer.poll_transmit(16), (16..23, true));
    buffer.ack(16..23);
    assert_eq!(aggregate_unacked(&buffer), MESSAGE);
    buffer.ack(0..16);
    assert_eq!(aggregate_unacked(&buffer), &MESSAGE[23..]);
    assert!(buffer.acks.is_empty());
}

/// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
#[test]
fn an_acknowledgement_past_the_data_written_releases_only_what_was_written() {
    const MESSAGE: &[u8] = b"Hello, world!";
    let mut buffer = SendBuffer::new();
    buffer.write(MESSAGE.into());
    assert_eq!(buffer.poll_transmit(64), (0..MESSAGE.len() as u64, true));
    buffer.ack(0..1000);
    assert!(buffer.is_fully_acked());
    assert_eq!(aggregate_unacked(&buffer), &[] as &[u8]);
    assert_eq!(buffer.offset(), MESSAGE.len() as u64);
}

/// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
///
/// The data of a range is handed out segment by segment, each piece cut
/// to the range; a range the buffer no longer holds, acknowledged already
/// or past what was written, yields nothing.
#[test]
fn a_range_yields_the_data_held_segment_by_segment_and_nothing_not_held() {
    let mut buffer = SendBuffer::new();
    buffer.write(Bytes::from_static(b"Hello, "));
    buffer.write(Bytes::from_static(b"world!"));
    assert_eq!(buffer.get(2..10), b"llo, ");
    assert_eq!(buffer.get(7..10), b"wor");
    assert_eq!(buffer.get(13..20), b"");

    buffer.ack(0..7);
    assert_eq!(buffer.get(0..7), b"");
    assert_eq!(buffer.get(7..13), b"world!");
}
