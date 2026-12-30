// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/frame.rs`; its tests renamed for what each
//! verifies, with atomos's own.
//!
//! The frame reader held to RFC 9000 sections 12.4 and 19: every frame the
//! writers write read back as it was, alone and in a sequence; each
//! refusal the grammar asks for, with the transport error RFC 9000 names;
//! every frame cut short refused; and any bytes, or a written sequence
//! with a byte changed, read without a panic.

use bytes::Bytes;
use proptest::prelude::*;

use super::{
    Ack, AckFrequency, ApplicationClose, Close, ConnectionClose, Crypto, Datagram, EcnCounts,
    Frame, FrameType, InvalidFrame, Iter, NewConnectionId, NewToken, ResetStream, StopSending,
    Stream, StreamMeta,
};
use crate::{
    Dir, MAX_CID_SIZE, RESET_TOKEN_SIZE, StreamId, TransportErrorCode, VarInt,
    coding::{Codec, WriteCoded},
    range_set::ArrayRangeSet,
    shared::{ConnectionId, EcnCodepoint},
};

/// The frames the reader reads from `payload`, or the first it refuses.
fn read(payload: Vec<u8>) -> Result<Vec<Frame>, InvalidFrame> {
    Iter::new(Bytes::from(payload))
        .expect("the test's payload is not empty")
        .collect()
}

/// The frames of `payload`, which the reader must take whole.
fn frames(payload: Vec<u8>) -> Vec<Frame> {
    read(payload).expect("the frames written are read")
}

/// The refusal of `payload`, which the reader must refuse.
fn refusal(payload: Vec<u8>) -> InvalidFrame {
    read(payload).expect_err("the payload breaks the grammar")
}

/// The transport error code `value` names.
fn code(value: u64) -> TransportErrorCode {
    let mut buffer = Vec::new();
    buffer.write_var(value);
    TransportErrorCode::decode(&mut &buffer[..]).expect("a variable-length integer is a code")
}

/// Bytes a writer wrote, with the frame the reader must read from them, as
/// its debug form says it.
type Written = (Vec<u8>, String);

/// `frame` with the bytes `write` writes of it.
fn written(frame: &Frame, write: impl FnOnce(&mut Vec<u8>)) -> Written {
    let mut bytes = Vec::new();
    write(&mut bytes);
    (bytes, format!("{frame:?}"))
}

/// A value of each of the four lengths of a variable-length integer.
fn value() -> impl Strategy<Value = u64> {
    prop_oneof![
        0..1_u64 << 6,
        1_u64 << 6..1 << 14,
        1_u64 << 14..1 << 30,
        1_u64 << 30..=VarInt::MAX.into_inner(),
    ]
}

/// Data of a frame: a few bytes, or none.
fn data() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..48)
}

/// The frames of a type alone.
fn bare() -> impl Strategy<Value = Written> {
    prop_oneof![
        Just(written(&Frame::Padding, |bytes| bytes.write(FrameType::PADDING))),
        Just(written(&Frame::Ping, |bytes| bytes.write(FrameType::PING))),
        Just(written(&Frame::HandshakeDone, |bytes| {
            bytes.write(FrameType::HANDSHAKE_DONE);
        })),
        Just(written(&Frame::ImmediateAck, |bytes| {
            bytes.write(FrameType::IMMEDIATE_ACK);
        })),
    ]
}

/// The frames of one integer after their type.
fn one_integer() -> impl Strategy<Value = Written> {
    (0..7_u8, value()).prop_map(|(kind, x)| {
        let (ty, frame) = match kind {
            0 => (FrameType::MAX_DATA, Frame::MaxData(VarInt(x))),
            1 => (
                FrameType::MAX_STREAMS_BIDI,
                Frame::MaxStreams {
                    dir: Dir::Bi,
                    count: x,
                },
            ),
            2 => (
                FrameType::MAX_STREAMS_UNI,
                Frame::MaxStreams {
                    dir: Dir::Uni,
                    count: x,
                },
            ),
            3 => (FrameType::DATA_BLOCKED, Frame::DataBlocked { offset: x }),
            4 => (
                FrameType::STREAMS_BLOCKED_BIDI,
                Frame::StreamsBlocked {
                    dir: Dir::Bi,
                    limit: x,
                },
            ),
            5 => (
                FrameType::STREAMS_BLOCKED_UNI,
                Frame::StreamsBlocked {
                    dir: Dir::Uni,
                    limit: x,
                },
            ),
            _ => (
                FrameType::RETIRE_CONNECTION_ID,
                Frame::RetireConnectionId { sequence: x },
            ),
        };
        written(&frame, |bytes| {
            bytes.write(ty);
            bytes.write_var(x);
        })
    })
}

/// The frames of a stream and an integer, and those of eight bytes.
fn two_fields() -> impl Strategy<Value = Written> {
    (0..4_u8, value(), value(), any::<u64>()).prop_map(|(kind, id, x, token)| match kind {
        0 => written(
            &Frame::MaxStreamData {
                id: StreamId(id),
                offset: x,
            },
            |bytes| {
                bytes.write(FrameType::MAX_STREAM_DATA);
                bytes.write(StreamId(id));
                bytes.write_var(x);
            },
        ),
        1 => written(
            &Frame::StreamDataBlocked {
                id: StreamId(id),
                offset: x,
            },
            |bytes| {
                bytes.write(FrameType::STREAM_DATA_BLOCKED);
                bytes.write(StreamId(id));
                bytes.write_var(x);
            },
        ),
        2 => written(&Frame::PathChallenge(token), |bytes| {
            bytes.write(FrameType::PATH_CHALLENGE);
            bytes.write(token);
        }),
        _ => written(&Frame::PathResponse(token), |bytes| {
            bytes.write(FrameType::PATH_RESPONSE);
            bytes.write(token);
        }),
    })
}

/// The frames of a stream's reset and of a request to stop sending.
fn stream_control() -> impl Strategy<Value = Written> {
    (any::<bool>(), value(), value(), value()).prop_map(|(reset, id, code, offset)| {
        if reset {
            let frame = ResetStream {
                id: StreamId(id),
                error_code: VarInt(code),
                final_offset: VarInt(offset),
            };
            written(&Frame::ResetStream(frame), |bytes| frame.encode(bytes))
        } else {
            let frame = StopSending {
                id: StreamId(id),
                error_code: VarInt(code),
            };
            written(&Frame::StopSending(frame), |bytes| frame.encode(bytes))
        }
    })
}

/// The frames of data at an offset, and of a token: CRYPTO, STREAM,
/// `NEW_TOKEN` and DATAGRAM; a frame whose data runs to the payload's end
/// where `to_the_end` allows one.
fn with_data(to_the_end: bool) -> impl Strategy<Value = Written> {
    (
        0..4_u8,
        value(),
        value(),
        any::<bool>(),
        any::<bool>(),
        data(),
    )
        .prop_map(move |(kind, id, offset, fin, length, data)| {
            let length = length || !to_the_end;
            // The data ends at 2^62 - 1 at the latest (RFC 9000 section 19.8).
            let offset = offset.min(VarInt::MAX.into_inner() - data.len() as u64);
            match kind {
                0 => {
                    let frame = Crypto {
                        offset,
                        data: Bytes::from(data),
                    };
                    written(&Frame::Crypto(frame.clone()), |bytes| frame.encode(bytes))
                }
                1 => {
                    let meta = StreamMeta {
                        id: StreamId(id),
                        offsets: offset..offset + data.len() as u64,
                        fin,
                    };
                    let frame = Stream {
                        id: StreamId(id),
                        offset,
                        fin,
                        data: Bytes::from(data),
                    };
                    written(&Frame::Stream(frame.clone()), |bytes| {
                        meta.encode(length, bytes);
                        bytes.extend_from_slice(&frame.data);
                    })
                }
                2 => {
                    let token = Bytes::from(data);
                    written(
                        &Frame::NewToken(NewToken {
                            token: token.clone(),
                        }),
                        |bytes| {
                            bytes.write(FrameType::NEW_TOKEN);
                            bytes.write_var(token.len() as u64);
                            bytes.extend_from_slice(&token);
                        },
                    )
                }
                _ => {
                    let frame = Datagram {
                        data: Bytes::from(data),
                    };
                    written(&Frame::Datagram(frame.clone()), |bytes| {
                        frame.encode(length, bytes);
                    })
                }
            }
        })
}

/// The `NEW_CONNECTION_ID` frames: an ID of 1 to 20 bytes, a sequence number
/// and one at most as high to retire before.
fn new_connection_id() -> impl Strategy<Value = Written> {
    (
        value(),
        any::<u64>(),
        proptest::collection::vec(any::<u8>(), 1..=MAX_CID_SIZE),
        any::<[u8; RESET_TOKEN_SIZE]>(),
    )
        .prop_map(|(sequence, retire, id, token)| {
            let frame = NewConnectionId {
                sequence,
                retire_prior_to: retire % (sequence + 1),
                id: ConnectionId::new(&id),
                reset_token: token.into(),
            };
            written(&Frame::NewConnectionId(frame), |bytes| frame.encode(bytes))
        })
}

/// The `CONNECTION_CLOSE` frames of either type, and `ACK_FREQUENCY`.
fn closes() -> impl Strategy<Value = Written> {
    (
        0..3_u8,
        value(),
        value(),
        data(),
        [value(), value(), value()],
    )
        .prop_map(
            |(kind, error, ty, reason, [threshold, delay, reordering])| match kind {
                0 => {
                    let close = ConnectionClose {
                        error_code: code(error),
                        frame_type: (ty != 0).then_some(FrameType(ty)),
                        reason: Bytes::from(reason),
                    };
                    written(&Frame::Close(Close::Connection(close.clone())), |bytes| {
                        close.encode(bytes, usize::MAX);
                    })
                }
                1 => {
                    let close = ApplicationClose {
                        error_code: VarInt(error),
                        reason: Bytes::from(reason),
                    };
                    written(&Frame::Close(Close::Application(close.clone())), |bytes| {
                        close.encode(bytes, usize::MAX);
                    })
                }
                _ => {
                    let frame = AckFrequency {
                        sequence: VarInt(error),
                        ack_eliciting_threshold: VarInt(threshold),
                        request_max_ack_delay: VarInt(delay),
                        reordering_threshold: VarInt(reordering),
                    };
                    written(&Frame::AckFrequency(frame), |bytes| frame.encode(bytes))
                }
            },
        )
}

/// A frame of any type but ACK, which [`acks`] reads by its ranges.
fn any_frame(to_the_end: bool) -> impl Strategy<Value = Written> {
    prop_oneof![
        bare(),
        one_integer(),
        two_fields(),
        stream_control(),
        with_data(to_the_end),
        new_connection_id(),
        closes(),
    ]
}

/// The ranges of `packets`, as a receiver holds them.
fn ranges_of(packets: &[u64]) -> ArrayRangeSet {
    let mut ranges = ArrayRangeSet::new();
    for &packet in packets {
        ranges.insert(packet..packet + 1);
    }
    ranges
}

/// The packets `ack` acknowledges, in ascending order.
fn acknowledged(ack: &Ack) -> Vec<u64> {
    let mut packets = ack.iter().flatten().collect::<Vec<_>>();
    packets.sort_unstable();
    packets
}

/// The ACK frame of the frames `payload` holds, which must be one alone.
fn the_ack(payload: Vec<u8>) -> Ack {
    let mut frames = frames(payload);
    assert_eq!(frames.len(), 1, "one frame is read");
    match frames.remove(0) {
        Frame::Ack(ack) => ack,
        other => panic!("an ACK frame is read, not {other:?}"),
    }
}

/// Verifies: REQ-QUIC-1. Technique: scenario. Oracle: relation.
///
/// After quinn-proto's `ack_coding`: an `ACK_ECN` of seven packets in four
/// ranges, read back to the packets and the counts.
#[test]
fn an_ack_with_ecn_counts_reads_back_to_its_packets_and_counts() {
    const PACKETS: &[u64] = &[1, 2, 3, 5, 10, 11, 14];
    const ECN: EcnCounts = EcnCounts {
        ect0: 42,
        ect1: 24,
        ce: 12,
    };
    let mut buffer = Vec::new();
    Ack::encode(42, &ranges_of(PACKETS), Some(&ECN), &mut buffer);
    let ack = the_ack(buffer);
    assert_eq!(acknowledged(&ack), PACKETS);
    assert_eq!(ack.ecn, Some(ECN));
    assert_eq!(ack.delay, 42);
}

/// Verifies: REQ-QUIC-1. Technique: scenario. Oracle: relation.
///
/// After quinn-proto's `ack_frequency_coding`.
#[test]
fn an_ack_frequency_frame_reads_back_as_written() {
    let original = AckFrequency {
        sequence: VarInt(42),
        ack_eliciting_threshold: VarInt(20),
        request_max_ack_delay: VarInt(50_000),
        reordering_threshold: VarInt(1),
    };
    let mut buffer = Vec::new();
    original.encode(&mut buffer);
    match frames(buffer).as_slice() {
        [Frame::AckFrequency(decoded)] => assert_eq!(decoded, &original),
        other => panic!("one ACK_FREQUENCY frame is read, not {other:?}"),
    }
}

/// Verifies: REQ-QUIC-1. Technique: scenario. Oracle: relation.
///
/// After quinn-proto's `immediate_ack_coding`.
#[test]
fn an_immediate_ack_frame_reads_back_as_written() {
    let mut buffer = Vec::new();
    FrameType::IMMEDIATE_ACK.encode(&mut buffer);
    assert!(matches!(frames(buffer).as_slice(), [Frame::ImmediateAck]));
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9000 section 12.4: a packet that holds no frame is a
/// `PROTOCOL_VIOLATION`.
#[test]
fn an_empty_payload_is_a_protocol_violation() {
    let error = Iter::new(Bytes::new())
        .err()
        .expect("an empty payload is refused");
    assert_eq!(error.code, TransportErrorCode::PROTOCOL_VIOLATION);
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9000 section 12.4: a frame of a type the endpoint does not know is
/// a `FRAME_ENCODING_ERROR`, which names the type. The types on either side
/// of the ranges of STREAM and DATAGRAM, and between the others, stand for
/// every unknown one.
#[test]
fn a_frame_of_an_unknown_type_is_a_frame_encoding_error_naming_it() {
    for ty in [0x20, 0x21, 0x2f, 0x32, 0x3f, 0xae, 0xb0, 0x3fff] {
        let mut payload = Vec::new();
        payload.write_var(ty);
        let refused = refusal(payload);
        assert_eq!(
            refused.code,
            TransportErrorCode::FRAME_ENCODING_ERROR,
            "type {ty:x}"
        );
        assert_eq!(refused.ty, Some(FrameType(ty)), "type {ty:x}");
    }
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9000 section 12.4: a frame's type is written in its shortest
/// encoding; a longer one may be a `PROTOCOL_VIOLATION`, and is here.
#[test]
fn a_frame_type_in_more_bytes_than_it_needs_is_a_protocol_violation() {
    for payload in ["4001", "80000001", "c000000000000001", "401e"] {
        let refused = refusal(atomos_hexadecimal::decode(payload).expect("hexadecimal"));
        assert_eq!(
            refused.code,
            TransportErrorCode::PROTOCOL_VIOLATION,
            "{payload}"
        );
    }
}

/// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
///
/// RFC 9000 section 19.3: an ACK frame whose ranges reach below packet
/// zero is a `FRAME_ENCODING_ERROR` -- its first range by one packet, and a
/// gap after it by one -- while one that reaches packet zero exactly is
/// read.
#[test]
fn an_ack_reaching_below_packet_zero_is_refused_and_one_reaching_zero_read() {
    let ack = |largest: u64, first: u64, rest: &[(u64, u64)]| {
        let mut payload = Vec::new();
        payload.write(FrameType::ACK);
        payload.write_var(largest);
        payload.write_var(0);
        payload.write_var(rest.len() as u64);
        payload.write_var(first);
        for &(gap, length) in rest {
            payload.write_var(gap);
            payload.write_var(length);
        }
        payload
    };
    assert_eq!(acknowledged(&the_ack(ack(5, 5, &[]))), [0, 1, 2, 3, 4, 5]);
    assert_eq!(
        refusal(ack(5, 6, &[])).code,
        TransportErrorCode::FRAME_ENCODING_ERROR
    );
    // Packets 9 and 10, a gap of one (packet 8), then packets 0 to 7.
    assert_eq!(
        acknowledged(&the_ack(ack(10, 1, &[(0, 7)]))),
        [0, 1, 2, 3, 4, 5, 6, 7, 9, 10]
    );
    assert_eq!(
        refusal(ack(10, 1, &[(0, 8)])).code,
        TransportErrorCode::FRAME_ENCODING_ERROR
    );
    assert_eq!(
        refusal(ack(10, 1, &[(8, 0)])).code,
        TransportErrorCode::FRAME_ENCODING_ERROR
    );
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9000 section 19.15: a `NEW_CONNECTION_ID` frame whose Retire Prior To
/// exceeds its sequence number, or whose ID is empty or longer than 20
/// bytes, is a `FRAME_ENCODING_ERROR`; one of 1 and of 20 bytes is read.
#[test]
fn a_new_connection_id_frame_outside_its_grammar_is_refused() {
    let frame = |sequence: u64, retire: u64, length: u8| {
        let mut payload = Vec::new();
        payload.write(FrameType::NEW_CONNECTION_ID);
        payload.write_var(sequence);
        payload.write_var(retire);
        payload.write(length);
        payload.extend(std::iter::repeat_n(0xab, usize::from(length)));
        payload.extend([0xcd; RESET_TOKEN_SIZE]);
        payload
    };
    for length in [1, 20] {
        assert!(matches!(
            frames(frame(3, 3, length)).as_slice(),
            [Frame::NewConnectionId(_)]
        ));
    }
    for (sequence, retire, length) in [(3, 4, 8), (3, 0, 0), (3, 0, 21)] {
        assert_eq!(
            refusal(frame(sequence, retire, length)).code,
            TransportErrorCode::FRAME_ENCODING_ERROR,
            "sequence {sequence}, retire prior to {retire}, length {length}"
        );
    }
}

/// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
///
/// RFC 9000 sections 19.6 and 19.8: the data of a STREAM or CRYPTO frame
/// ends at 2^62 - 1 at the latest; one byte past it is a
/// `FRAME_ENCODING_ERROR`.
#[test]
fn data_ending_at_the_largest_offset_is_read_and_a_byte_beyond_refused() {
    let last = VarInt::MAX.into_inner();
    for (offset, readable) in [(last - 2, true), (last - 1, false)] {
        let mut stream = Vec::new();
        StreamMeta {
            id: StreamId(0),
            offsets: offset..offset + 2,
            fin: false,
        }
        .encode(true, &mut stream);
        stream.extend_from_slice(b"ab");
        let mut crypto = Vec::new();
        Crypto {
            offset,
            data: Bytes::from_static(b"ab"),
        }
        .encode(&mut crypto);
        for payload in [stream, crypto] {
            match read(payload) {
                Ok(frames) => assert!(readable && frames.len() == 1, "offset {offset}"),
                Err(refused) => {
                    assert!(!readable, "offset {offset}");
                    assert_eq!(refused.code, TransportErrorCode::FRAME_ENCODING_ERROR);
                }
            }
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-QUIC-1. Technique: property. Oracle: relation.
    ///
    /// Every frame but ACK, as its writer writes it, is read back as the
    /// frame it was.
    #[test]
    fn every_frame_written_reads_back_as_the_frame_it_was((payload, expected) in any_frame(true)) {
        let frames = frames(payload);
        prop_assert_eq!(frames.len(), 1);
        prop_assert_eq!(format!("{:?}", frames[0]), expected);
    }

    /// Verifies: REQ-QUIC-1. Technique: property. Oracle: relation.
    ///
    /// Frames written one after another are read back one after another.
    #[test]
    fn a_sequence_of_frames_reads_back_frame_by_frame(
        sequence in proptest::collection::vec(any_frame(false), 1..8)
    ) {
        let payload = sequence.iter().flat_map(|(bytes, _)| bytes.clone()).collect();
        let read = frames(payload)
            .iter()
            .map(|frame| format!("{frame:?}"))
            .collect::<Vec<_>>();
        let expected = sequence.into_iter().map(|(_, expected)| expected).collect::<Vec<_>>();
        prop_assert_eq!(read, expected);
    }

    /// Verifies: REQ-QUIC-1. Technique: property. Oracle: relation.
    ///
    /// Any set of packet numbers, acknowledged with any delay and ECN
    /// counts, reads back as the same packets, delay and counts.
    #[test]
    fn any_acknowledged_packets_read_back_as_the_same_packets(
        packets in proptest::collection::btree_set(0..4_096_u64, 1..64),
        delay in value(),
        ecn in proptest::option::of((value(), value(), value())),
    ) {
        let packets = packets.into_iter().collect::<Vec<_>>();
        let ecn = ecn.map(|(ect0, ect1, ce)| EcnCounts { ect0, ect1, ce });
        let mut buffer = Vec::new();
        Ack::encode(delay, &ranges_of(&packets), ecn.as_ref(), &mut buffer);
        let ack = the_ack(buffer);
        prop_assert_eq!(acknowledged(&ack), packets);
        prop_assert_eq!(ack.delay, delay);
        prop_assert_eq!(ack.ecn, ecn);
    }

    /// Verifies: REQ-QUIC-1. Technique: property. Oracle: specification.
    ///
    /// Every frame cut short of its end is a `FRAME_ENCODING_ERROR`: no
    /// field of a frame whose length is written may be left out.
    #[test]
    fn every_frame_cut_short_is_a_frame_encoding_error(
        (payload, _) in any_frame(false),
        cut in any::<prop::sample::Index>(),
    ) {
        prop_assume!(payload.len() > 1);
        let cut = 1 + cut.index(payload.len() - 1);
        let refused = refusal(payload[..cut].to_vec());
        prop_assert_eq!(refused.code, TransportErrorCode::FRAME_ENCODING_ERROR);
    }

    /// Verifies: REQ-QUIC-1. Technique: property. Oracle: invariant.
    ///
    /// Any bytes are read without a panic: frames, then at most one
    /// refusal, a `FRAME_ENCODING_ERROR` or a `PROTOCOL_VIOLATION`, after which
    /// nothing more is read.
    #[test]
    fn any_bytes_are_read_as_frames_or_refused_without_a_panic(
        payload in proptest::collection::vec(any::<u8>(), 1..256)
    ) {
        held_to_the_grammar(payload)?;
    }

    /// Verifies: REQ-QUIC-1. Technique: property. Oracle: invariant.
    ///
    /// A written sequence of frames with one byte changed is read without
    /// a panic, as any bytes are.
    #[test]
    fn a_written_sequence_with_a_byte_changed_is_read_without_a_panic(
        sequence in proptest::collection::vec(any_frame(true), 1..6),
        at in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut payload = sequence.into_iter().flat_map(|(bytes, _)| bytes).collect::<Vec<_>>();
        let at = at.index(payload.len());
        payload[at] = byte;
        held_to_the_grammar(payload)?;
    }
}

/// Holds the reader's course over `payload` to the invariant of any input:
/// it ends, and a refusal, of one of the two codes, is its last item.
fn held_to_the_grammar(payload: Vec<u8>) -> Result<(), TestCaseError> {
    let length = payload.len();
    let mut items = 0;
    let mut refused = false;
    for item in Iter::new(Bytes::from(payload)).expect("the payload is not empty") {
        prop_assert!(!refused, "nothing is read after a refusal");
        items += 1;
        prop_assert!(items <= length, "each frame takes a byte at least");
        if let Err(invalid) = item {
            refused = true;
            prop_assert!(
                invalid.code == TransportErrorCode::FRAME_ENCODING_ERROR
                    || invalid.code == TransportErrorCode::PROTOCOL_VIOLATION
            );
        }
    }
    Ok(())
}

/// The one frame `payload` holds, which the reader must read whole.
fn the_frame(payload: &str) -> Frame {
    let mut read =
        frames(atomos_hexadecimal::decode(payload.replace(' ', "")).expect("hexadecimal"));
    assert_eq!(read.len(), 1, "{payload}: one frame");
    read.remove(0)
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9000 section 19 and RFC 9221 section 4: a frame of every type is
/// read, and says the type it was read as -- a STREAM frame its FIN and
/// OFF bits alone, its LEN bit being the writer's choice, and a DATAGRAM
/// frame the type without a length -- which a connection names when the
/// frame breaks the protocol.
#[test]
fn a_frame_of_every_type_is_read_and_says_its_type() {
    let new_connection_id = format!("18 01 00 08 {} {}", "11".repeat(8), "22".repeat(16));
    let cases: [(&str, u64); 31] = [
        ("00", 0x00),
        ("01", 0x01),
        ("02 05 00 00 00", 0x02),
        ("03 05 00 00 00 01 02 03", 0x02),
        ("04 01 02 03", 0x04),
        ("05 01 02", 0x05),
        ("06 00 02 abcd", 0x06),
        ("07 02 abcd", 0x07),
        ("08 01 abcd", 0x08),
        ("0b 01 02 abcd", 0x09),
        ("0f 01 05 02 abcd", 0x0d),
        ("10 05", 0x10),
        ("11 01 05", 0x11),
        ("12 05", 0x12),
        ("13 05", 0x13),
        ("14 05", 0x14),
        ("15 01 05", 0x15),
        ("16 05", 0x16),
        ("17 05", 0x17),
        (&new_connection_id, 0x18),
        ("19 01", 0x19),
        ("1a 0102030405060708", 0x1a),
        ("1b 0102030405060708", 0x1b),
        ("1c 01 00 00", 0x1c),
        ("1d 01 00", 0x1d),
        ("1e", 0x1e),
        ("1f", 0x1f),
        ("40af 01 02 03 04", 0xaf),
        ("30 abcd", 0x30),
        ("31 02 abcd", 0x30),
        ("0c 01 05 abcd", 0x0c),
    ];
    for (payload, ty) in cases {
        assert_eq!(the_frame(payload).ty(), FrameType(ty), "{payload}");
    }
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9221 section 4: a DATAGRAM frame of type 0x30 carries no length and
/// runs to the packet's end; one of type 0x31 carries its length. Each is
/// written as the writer is told, its size the bytes it takes, and read
/// back to its data.
#[test]
fn a_datagram_frame_with_and_without_its_length_reads_back_its_data() {
    let datagram = Datagram {
        data: Bytes::from_static(b"abc"),
    };
    for (length, written) in [(false, "30616263"), (true, "3103616263")] {
        let mut buffer = Vec::new();
        datagram.encode(length, &mut buffer);
        assert_eq!(atomos_hexadecimal::encode(&buffer), written);
        assert_eq!(datagram.size(length), buffer.len());
        match frames(buffer).as_slice() {
            [Frame::Datagram(read)] => assert_eq!(read.data, datagram.data),
            other => panic!("one DATAGRAM frame is read, not {other:?}"),
        }
    }
}

/// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
///
/// A length that runs past the payload's end, and a `NEW_CONNECTION_ID`
/// frame that ends inside its ID or inside its reset token, are a
/// `FRAME_ENCODING_ERROR` naming the frame's type.
#[test]
fn a_frame_ending_inside_its_length_its_id_or_its_token_is_refused() {
    let short_token = format!("18 01 00 08 {} {}", "11".repeat(8), "22".repeat(15));
    for (payload, ty) in [
        ("07 05 abcd".to_owned(), FrameType::NEW_TOKEN),
        (
            "18 01 00 08 11111111".to_owned(),
            FrameType::NEW_CONNECTION_ID,
        ),
        (short_token, FrameType::NEW_CONNECTION_ID),
    ] {
        let refused =
            refusal(atomos_hexadecimal::decode(payload.replace(' ', "")).expect("hexadecimal"));
        assert_eq!(
            refused.code,
            TransportErrorCode::FRAME_ENCODING_ERROR,
            "{payload}"
        );
        assert_eq!(refused.ty, Some(ty), "{payload}");
        assert_eq!(refused.reason, "unexpected end", "{payload}");
    }
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// A frame type is written with the name RFC 9000 section 19 gives it,
/// STREAM and DATAGRAM for any of their ranges, and an unknown type by its
/// value; its debug form names it alike.
#[test]
fn a_frame_type_is_named_as_rfc_9000_names_it() {
    for (ty, shown, debug) in [
        (0x01, "PING", "PING"),
        (0xaf, "ACK_FREQUENCY", "ACK_FREQUENCY"),
        (0x0d, "STREAM", "Type(0d)"),
        (0x31, "DATAGRAM", "Type(31)"),
        (0x21, "<unknown 21>", "Type(21)"),
    ] {
        assert_eq!(FrameType(ty).to_string(), shown);
        assert_eq!(format!("{:?}", FrameType(ty)), debug);
    }
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9000 section 19 and the ACK frequency draft: each frame type of a
/// single value has its value and is named as the RFC names it.
#[test]
fn every_frame_type_of_one_value_has_the_rfcs_value_and_name() {
    let types = [
        (FrameType::PADDING, 0x00, "PADDING"),
        (FrameType::PING, 0x01, "PING"),
        (FrameType::ACK, 0x02, "ACK"),
        (FrameType::ACK_ECN, 0x03, "ACK_ECN"),
        (FrameType::RESET_STREAM, 0x04, "RESET_STREAM"),
        (FrameType::STOP_SENDING, 0x05, "STOP_SENDING"),
        (FrameType::CRYPTO, 0x06, "CRYPTO"),
        (FrameType::NEW_TOKEN, 0x07, "NEW_TOKEN"),
        (FrameType::MAX_DATA, 0x10, "MAX_DATA"),
        (FrameType::MAX_STREAM_DATA, 0x11, "MAX_STREAM_DATA"),
        (FrameType::MAX_STREAMS_BIDI, 0x12, "MAX_STREAMS_BIDI"),
        (FrameType::MAX_STREAMS_UNI, 0x13, "MAX_STREAMS_UNI"),
        (FrameType::DATA_BLOCKED, 0x14, "DATA_BLOCKED"),
        (FrameType::STREAM_DATA_BLOCKED, 0x15, "STREAM_DATA_BLOCKED"),
        (
            FrameType::STREAMS_BLOCKED_BIDI,
            0x16,
            "STREAMS_BLOCKED_BIDI",
        ),
        (FrameType::STREAMS_BLOCKED_UNI, 0x17, "STREAMS_BLOCKED_UNI"),
        (FrameType::NEW_CONNECTION_ID, 0x18, "NEW_CONNECTION_ID"),
        (
            FrameType::RETIRE_CONNECTION_ID,
            0x19,
            "RETIRE_CONNECTION_ID",
        ),
        (FrameType::PATH_CHALLENGE, 0x1a, "PATH_CHALLENGE"),
        (FrameType::PATH_RESPONSE, 0x1b, "PATH_RESPONSE"),
        (FrameType::CONNECTION_CLOSE, 0x1c, "CONNECTION_CLOSE"),
        (FrameType::APPLICATION_CLOSE, 0x1d, "APPLICATION_CLOSE"),
        (FrameType::HANDSHAKE_DONE, 0x1e, "HANDSHAKE_DONE"),
        (FrameType::IMMEDIATE_ACK, 0x1f, "IMMEDIATE_ACK"),
        (FrameType::ACK_FREQUENCY, 0xaf, "ACK_FREQUENCY"),
    ];
    for (ty, value, name) in types {
        assert_eq!(ty, FrameType(value), "{name}");
        assert_eq!(ty.to_string(), name);
    }
}

/// Verifies: REQ-QUIC-5. Technique: partition. Oracle: specification.
///
/// A close says its code, and its reason where it gives one: the
/// transport's its code's description then the reason, the
/// application's the reason then its code.
#[test]
fn a_close_says_its_code_and_its_reason() {
    let transport = |reason: &'static [u8]| ConnectionClose {
        error_code: TransportErrorCode::PROTOCOL_VIOLATION,
        frame_type: None,
        reason: Bytes::from_static(reason),
    };
    let description = TransportErrorCode::PROTOCOL_VIOLATION.to_string();
    assert_eq!(transport(b"").to_string(), description);
    assert_eq!(
        transport(b"bad frame").to_string(),
        format!("{description}: bad frame")
    );
    let application = |reason: &'static [u8]| ApplicationClose {
        error_code: VarInt(7),
        reason: Bytes::from_static(reason),
    };
    assert_eq!(application(b"").to_string(), "7");
    assert_eq!(application(b"bye").to_string(), "bye (code 7)");
}

/// Verifies: REQ-QUIC-1. Technique: example. Oracle: specification.
///
/// An ACK frame's debug form shows the ranges it acknowledges, the
/// largest first, rather than their bytes.
#[test]
fn an_acks_debug_form_shows_its_ranges() {
    let mut buffer = Vec::new();
    Ack::encode(3, &ranges_of(&[1, 2, 3, 5]), None, &mut buffer);
    let shown = format!("{:?}", the_ack(buffer));
    assert_eq!(
        shown,
        "Ack { largest: 5, delay: 3, ecn: None, ranges: [5..=5, 1..=3], .. }"
    );
}

/// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
///
/// An ACK of no ranges acknowledges nothing: nothing is written, so that
/// no frame RFC 9000 section 19.3 forbids -- one without a first range --
/// is ever sent.
#[test]
fn an_ack_of_no_ranges_writes_nothing() {
    let mut buffer = Vec::new();
    Ack::encode(0, &ArrayRangeSet::new(), None, &mut buffer);
    assert_eq!(buffer, b"");
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9000 section 13.4.1: each packet's ECN codepoint counts once
/// towards its own count, and towards no other.
#[test]
fn each_ecn_codepoint_counts_towards_its_own_count() {
    let mut counts = EcnCounts::ZERO;
    for codepoint in [
        EcnCodepoint::Ect0,
        EcnCodepoint::Ect1,
        EcnCodepoint::Ect1,
        EcnCodepoint::Ce,
        EcnCodepoint::Ce,
        EcnCodepoint::Ce,
    ] {
        counts += codepoint;
    }
    assert_eq!(
        counts,
        EcnCounts {
            ect0: 1,
            ect1: 2,
            ce: 3,
        }
    );
}

/// Verifies: REQ-QUIC-5. Technique: partition. Oracle: specification.
///
/// RFC 9000 section 19.19: a close is the transport's (type 0x1c) or the
/// application's (type 0x1d), and each kind of reason becomes the frame
/// of its own type, which writes that type.
#[test]
fn each_kind_of_close_becomes_the_frame_of_its_own_type() {
    let transport = Close::from(ConnectionClose {
        error_code: TransportErrorCode::PROTOCOL_VIOLATION,
        frame_type: None,
        reason: Bytes::new(),
    });
    let application = Close::from(ApplicationClose {
        error_code: VarInt(7),
        reason: Bytes::new(),
    });
    for (close, transport_layer, ty) in [(transport, true, 0x1c), (application, false, 0x1d)] {
        assert_eq!(close.is_transport_layer(), transport_layer);
        let mut buffer = Vec::new();
        close.encode(&mut buffer, 64);
        assert_eq!(buffer.first(), Some(&ty));
    }
}
