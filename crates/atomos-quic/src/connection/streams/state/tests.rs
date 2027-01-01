// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/connection/streams/state.rs`; each test renamed
//! for what it verifies, with atomos's own of the gaps a stream holds and of
//! an ordered read refused.
//!
//! The tests of a connection's streams: the flow control of data both ways,
//! the limits of streams, stopping and resetting, the order in which streams
//! send, and a stream's data held whatever the gaps within its window.

use bytes::Bytes;

use super::{StreamRecv, StreamsState};
use crate::connection::State as ConnectionState;
use crate::connection::spaces::{Retransmits, ThinRetransmits};
use crate::connection::stats::FrameStats;
use crate::connection::streams::ShouldTransmit;
use crate::transport_parameters::TransportParameters;
use crate::{
    Dir, MAX_STREAM_COUNT, RecvStream, SendStream, Side, StreamEvent, StreamId, Streams,
    TransportErrorCode, Unread, Unreadable, Unwritten, VarInt, frame,
};

/// The streams of a connection on `side`: 128 streams each way, windows of
/// 1 MiB.
fn make(side: Side) -> StreamsState {
    StreamsState::new(
        side,
        128u32.into(),
        128u32.into(),
        1024 * 1024,
        (1024 * 1024u32).into(),
        (1024 * 1024u32).into(),
    )
}

/// Verifies: REQ-QUIC-3. Technique: scenario. Oracle: specification.
#[test]
fn selectively_acknowledged_data_occupies_the_send_window_until_the_prefix_is_acknowledged() {
    let mut server = make(Side::Server);
    server.send_window = 24;
    server.set_params(&TransportParameters {
        initial_max_streams_uni: 1u32.into(),
        initial_max_data: 1000u32.into(),
        initial_max_stream_data_uni: 1000u32.into(),
        ..TransportParameters::default()
    });
    let (mut pending, state) = (Retransmits::default(), ConnectionState::Established);
    let id = Streams {
        state: &mut server,
        conn_state: &state,
    }
    .open(Dir::Uni)
    .unwrap();
    SendStream {
        id,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    }
    .write(&[42; 24])
    .unwrap();
    let send = server.send.get_mut(&id).unwrap().as_mut().unwrap();
    assert_eq!(send.pending.poll_transmit(16).0, 0..16);
    assert_eq!(send.pending.poll_transmit(16).0, 16..23);
    assert_eq!(send.pending.poll_transmit(16).0, 23..24);

    server.received_ack_of(frame::StreamMeta {
        id,
        offsets: 16..23,
        fin: false,
    });
    assert_eq!(
        server.write_limit(),
        0,
        "acknowledged suffix still occupies storage"
    );
    server.received_ack_of(frame::StreamMeta {
        id,
        offsets: 0..16,
        fin: false,
    });
    assert_eq!(
        server.write_limit(),
        0,
        "partial prefix keeps the original Bytes allocation"
    );
    server.received_ack_of(frame::StreamMeta {
        id,
        offsets: 23..24,
        fin: false,
    });
    assert_eq!(server.write_limit(), 24);
    SendStream {
        id,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    }
    .write(&[7; 24])
    .unwrap();
    assert_eq!(server.write_limit(), 0);
}

/// Verifies: REQ-QUIC-3. Technique: scenario. Oracle: specification.
#[test]
fn resetting_a_stream_releases_its_send_storage_but_keeps_the_final_offset() {
    let mut server = make(Side::Server);
    server.send_window = 24;
    server.set_params(&TransportParameters {
        initial_max_streams_uni: 1u32.into(),
        initial_max_data: 1000u32.into(),
        initial_max_stream_data_uni: 1000u32.into(),
        ..TransportParameters::default()
    });
    let (mut pending, state) = (Retransmits::default(), ConnectionState::Established);
    let id = Streams {
        state: &mut server,
        conn_state: &state,
    }
    .open(Dir::Uni)
    .unwrap();
    SendStream {
        id,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    }
    .write(&[42; 24])
    .unwrap();
    let send = server.send.get_mut(&id).unwrap().as_mut().unwrap();
    send.pending.poll_transmit(16);
    send.pending.poll_transmit(16);
    server.received_ack_of(frame::StreamMeta {
        id,
        offsets: 16..23,
        fin: false,
    });
    SendStream {
        id,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    }
    .reset(0u32.into())
    .unwrap();

    let send = server.send.get_mut(&id).unwrap().as_mut().unwrap();
    assert!(
        send.pending.is_fully_acked(),
        "reset must release the abandoned allocation"
    );
    assert_eq!(
        send.offset(),
        24,
        "RESET_STREAM must retain its final offset"
    );
    assert_eq!(server.write_limit(), 24);
    server.retransmit(frame::StreamMeta {
        id,
        offsets: 0..16,
        fin: false,
    });
    server.received_ack_of(frame::StreamMeta {
        id,
        offsets: 0..16,
        fin: false,
    });
    assert!(!server.send.get(&id).unwrap().as_ref().unwrap().is_pending());
    assert_eq!(server.write_limit(), 24);
}

/// Verifies: REQ-QUIC-3. Technique: scenario. Oracle: specification.
#[test]
fn reading_a_finished_stream_returns_connection_credit_and_stream_capacity() {
    const MESSAGE_SIZE: usize = 2048;
    let mut client = StreamsState::new(
        Side::Client,
        1u32.into(),
        1u32.into(),
        1024 * 1024,
        (1024 * 1024u32).into(),
        (1024 * 1024u32).into(),
    );
    let id = StreamId::new(Side::Server, Dir::Uni, 0);
    let initial_max = client.local_max_data;
    assert_eq!(
        client
            .received(frame::Stream {
                id,
                offset: 0,
                fin: true,
                data: Bytes::from_static(&[0; MESSAGE_SIZE]),
            },)
            .unwrap(),
        ShouldTransmit(false)
    );
    assert_eq!(client.data_recvd, 2048);
    assert_eq!(client.local_max_data - initial_max, 0);

    let mut pending = Retransmits::default();
    let mut recv = RecvStream {
        id,
        state: &mut client,
        pending: &mut pending,
    };

    let mut chunks = recv.read(true).unwrap();
    assert_eq!(
        chunks.next(MESSAGE_SIZE).unwrap().unwrap().bytes.len(),
        MESSAGE_SIZE
    );
    assert!(chunks.next(0).unwrap().is_none());
    let should_transmit = chunks.release();
    assert!(should_transmit.0);
    assert!(pending.max_stream_id[Dir::Uni as usize]);
    assert_eq!(client.local_max_data - initial_max, MESSAGE_SIZE as u64);
}

/// Verifies: REQ-QUIC-3. Technique: state-transition. Oracle: specification.
#[test]
fn a_reset_stream_returns_its_unread_bytes_as_connection_credit() {
    let mut client = make(Side::Client);
    let id = StreamId::new(Side::Server, Dir::Uni, 0);
    let initial_max = client.local_max_data;
    assert_eq!(
        client
            .received(frame::Stream {
                id,
                offset: 0,
                fin: false,
                data: Bytes::from_static(&[0; 2048]),
            },)
            .unwrap(),
        ShouldTransmit(false)
    );
    assert_eq!(client.data_recvd, 2048);
    assert_eq!(client.local_max_data - initial_max, 0);

    let mut pending = Retransmits::default();
    let mut recv = RecvStream {
        id,
        state: &mut client,
        pending: &mut pending,
    };

    let mut chunks = recv.read(true).unwrap();
    chunks.next(1024).unwrap();
    let _ = chunks.release();
    assert_eq!(client.local_max_data - initial_max, 1024);
    assert_eq!(
        client
            .received_reset(frame::ResetStream {
                id,
                error_code: 0u32.into(),
                final_offset: 4096u32.into(),
            })
            .unwrap(),
        ShouldTransmit(false)
    );

    assert_eq!(client.data_recvd, 4096);
    assert_eq!(client.local_max_data - initial_max, 4096);

    // Ensure reading after a reset doesn't issue redundant credit
    let mut recv = RecvStream {
        id,
        state: &mut client,
        pending: &mut pending,
    };
    let mut chunks = recv.read(true).unwrap();
    assert_eq!(chunks.next(1024).unwrap_err(), Unread::Reset(0u32.into()));
    let _ = chunks.release();
    assert_eq!(client.data_recvd, 4096);
    assert_eq!(client.local_max_data - initial_max, 4096);
}

/// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
#[test]
fn a_reset_after_an_empty_frame_returns_the_full_final_offset_as_credit() {
    let mut client = make(Side::Client);
    let id = StreamId::new(Side::Server, Dir::Uni, 0);
    let initial_max = client.local_max_data;
    assert_eq!(
        client
            .received(frame::Stream {
                id,
                offset: 4096,
                fin: false,
                data: Bytes::from_static(&[0; 0]),
            },)
            .unwrap(),
        ShouldTransmit(false)
    );
    assert_eq!(client.data_recvd, 4096);
    assert_eq!(client.local_max_data - initial_max, 0);
    assert_eq!(
        client
            .received_reset(frame::ResetStream {
                id,
                error_code: 0u32.into(),
                final_offset: 4096u32.into(),
            })
            .unwrap(),
        ShouldTransmit(false)
    );
    assert_eq!(client.data_recvd, 4096);
    assert_eq!(client.local_max_data - initial_max, 4096);
}

/// Verifies: REQ-QUIC-3. Technique: state-transition. Oracle: specification.
#[test]
fn a_duplicate_reset_does_not_count_received_bytes_twice() {
    let mut client = make(Side::Client);
    let id = StreamId::new(Side::Server, Dir::Uni, 0);
    assert_eq!(
        client
            .received_reset(frame::ResetStream {
                id,
                error_code: 0u32.into(),
                final_offset: 4096u32.into(),
            })
            .unwrap(),
        ShouldTransmit(false)
    );
    assert_eq!(client.data_recvd, 4096);
    assert_eq!(
        client
            .received_reset(frame::ResetStream {
                id,
                error_code: 0u32.into(),
                final_offset: 4096u32.into(),
            })
            .unwrap(),
        ShouldTransmit(false)
    );
    assert_eq!(client.data_recvd, 4096);
}

/// Verifies: REQ-QUIC-3. Technique: state-transition. Oracle: specification.
#[test]
fn stopping_a_receive_stream_returns_credit_for_received_and_later_bytes() {
    let mut client = make(Side::Client);
    let id = StreamId::new(Side::Server, Dir::Uni, 0);
    let initial_max = client.local_max_data;
    assert_eq!(
        client
            .received(frame::Stream {
                id,
                offset: 0,
                fin: false,
                data: Bytes::from_static(&[0; 32]),
            },)
            .unwrap(),
        ShouldTransmit(false)
    );
    assert_eq!(client.local_max_data, initial_max);

    let mut pending = Retransmits::default();
    let mut recv = RecvStream {
        id,
        state: &mut client,
        pending: &mut pending,
    };

    recv.stop(0u32.into()).unwrap();
    assert_eq!(recv.pending.stop_sending.len(), 1);
    assert!(!recv.pending.max_data);

    assert!(recv.stop(0u32.into()).is_err());
    assert_eq!(recv.read(true).err(), Some(Unreadable::ClosedStream));
    assert_eq!(recv.read(false).err(), Some(Unreadable::ClosedStream));

    assert_eq!(client.local_max_data - initial_max, 32);
    assert_eq!(
        client
            .received(frame::Stream {
                id,
                offset: 32,
                fin: true,
                data: Bytes::from_static(&[0; 16]),
            },)
            .unwrap(),
        ShouldTransmit(false)
    );
    assert_eq!(client.local_max_data - initial_max, 48);
    assert!(!client.recv.contains(&id));
}

/// Verifies: REQ-QUIC-3. Technique: state-transition. Oracle: specification.
#[test]
fn a_reset_answering_a_stop_frees_the_stream_and_grants_a_new_one() {
    for final_offset in [32u32, 48] {
        let mut client = make(Side::Client);
        let initial_max_data = client.local_max_data;
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        // Server opens stream
        assert_eq!(
            client
                .received(frame::Stream {
                    id,
                    offset: 0,
                    fin: false,
                    data: Bytes::from_static(&[0; 32])
                },)
                .unwrap(),
            ShouldTransmit(false)
        );

        let mut pending = Retransmits::default();
        let mut recv = RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        };

        recv.stop(0u32.into()).unwrap();
        assert_eq!(pending.stop_sending.len(), 1);
        assert!(!pending.max_data);
        assert_eq!(client.local_max_data, initial_max_data + 32);

        // Server complies
        let prev_max = client.max_remote[Dir::Uni as usize];
        assert_eq!(
            client
                .received_reset(frame::ResetStream {
                    id,
                    error_code: 0u32.into(),
                    final_offset: final_offset.into(),
                })
                .unwrap(),
            ShouldTransmit(false)
        );
        assert!(!client.recv.contains(&id), "stream state is freed");
        assert_eq!(client.max_remote[Dir::Uni as usize], prev_max + 1);
        assert_eq!(client.data_recvd, u64::from(final_offset));
        assert_eq!(
            client.local_max_data,
            initial_max_data + u64::from(final_offset)
        );
    }
}

/// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
#[test]
fn a_stop_sending_closes_the_send_stream_with_its_code_once() {
    let mut server = make(Side::Server);
    server.set_params(&TransportParameters {
        initial_max_streams_uni: 1u32.into(),
        initial_max_data: 42u32.into(),
        initial_max_stream_data_uni: 42u32.into(),
        ..TransportParameters::default()
    });

    let (mut pending, state) = (Retransmits::default(), ConnectionState::Established);
    let id = Streams {
        state: &mut server,
        conn_state: &state,
    }
    .open(Dir::Uni)
    .unwrap();

    let mut stream = SendStream {
        id,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };

    let error_code = 0u32.into();
    assert_eq!(stream.state.received_stop_sending(id, error_code), Ok(()));
    assert!(
        stream
            .state
            .events
            .contains(&StreamEvent::Stopped { id, error_code })
    );
    stream.state.events.clear();

    assert_eq!(stream.write(&[]), Err(Unwritten::Stopped(error_code)));

    stream.reset(0u32.into()).unwrap();
    assert_eq!(stream.write(&[]), Err(Unwritten::ClosedStream));

    // A duplicate frame is a no-op
    assert_eq!(stream.state.received_stop_sending(id, error_code), Ok(()));
    assert!(stream.state.events.is_empty());
}

/// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
#[test]
fn a_final_offset_beyond_the_flow_control_limit_is_a_flow_control_error() {
    let mut client = make(Side::Client);
    assert_eq!(
        client
            .received_reset(frame::ResetStream {
                id: StreamId::new(Side::Server, Dir::Uni, 0),
                error_code: 0u32.into(),
                final_offset: VarInt::MAX,
            })
            .unwrap_err()
            .code,
        TransportErrorCode::FLOW_CONTROL_ERROR
    );
}

/// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
#[test]
fn streams_send_in_order_of_priority() {
    let mut server = make(Side::Server);
    server.set_params(&TransportParameters {
        initial_max_streams_bidi: 3u32.into(),
        initial_max_data: 10u32.into(),
        initial_max_stream_data_bidi_remote: 10u32.into(),
        ..TransportParameters::default()
    });

    let (mut pending, state) = (Retransmits::default(), ConnectionState::Established);
    let mut streams = Streams {
        state: &mut server,
        conn_state: &state,
    };

    let id_high = streams.open(Dir::Bi).unwrap();
    let id_mid = streams.open(Dir::Bi).unwrap();
    let id_low = streams.open(Dir::Bi).unwrap();

    let mut mid = SendStream {
        id: id_mid,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };
    mid.write(b"mid").unwrap();

    let mut low = SendStream {
        id: id_low,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };
    low.set_priority(-1).unwrap();
    low.write(b"low").unwrap();

    let mut high = SendStream {
        id: id_high,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };
    high.set_priority(1).unwrap();
    high.write(b"high").unwrap();

    let mut buffer = Vec::with_capacity(40);
    let meta = server.write_stream_frames(&mut buffer, 40, true);
    assert_eq!(meta[0].id, id_high);
    assert_eq!(meta[1].id, id_mid);
    assert_eq!(meta[2].id, id_low);

    assert!(!server.can_send_stream_data());
    assert_eq!(server.pending.len(), 0);
}

/// Verifies: REQ-QUIC-2. Technique: scenario. Oracle: specification.
#[test]
fn a_priority_change_applies_after_the_already_queued_send() {
    let mut server = make(Side::Server);
    server.set_params(&TransportParameters {
        initial_max_streams_bidi: 3u32.into(),
        initial_max_data: 1000u32.into(),
        initial_max_stream_data_bidi_remote: 1000u32.into(),
        ..TransportParameters::default()
    });

    let (mut pending, state) = (Retransmits::default(), ConnectionState::Established);
    let mut streams = Streams {
        state: &mut server,
        conn_state: &state,
    };

    let id_high = streams.open(Dir::Bi).unwrap();
    let id_mid = streams.open(Dir::Bi).unwrap();

    let mut mid = SendStream {
        id: id_mid,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };
    assert_eq!(mid.write(b"mid").unwrap(), 3);
    assert_eq!(server.pending.len(), 1);

    let mut high = SendStream {
        id: id_high,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };
    high.set_priority(1).unwrap();
    assert_eq!(high.write(&[0; 200]).unwrap(), 200);
    assert_eq!(server.pending.len(), 2);

    // Requeue the high priority stream to lowest priority. The initial send
    // still uses high priority since it's queued that way. After that it will
    // switch to low priority
    let mut high = SendStream {
        id: id_high,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };
    high.set_priority(-1).unwrap();

    let mut buffer = Vec::with_capacity(1000);
    let meta = server.write_stream_frames(&mut buffer, 40, true);
    assert_eq!(meta.len(), 1);
    assert_eq!(meta[0].id, id_high);

    // After requeuing we should end up with 2 priorities - not 3
    assert_eq!(server.pending.len(), 2);

    // Send the remaining data. The initial mid priority one should go first now
    let meta = server.write_stream_frames(&mut buffer, 1000, true);
    assert_eq!(meta.len(), 2);
    assert_eq!(meta[0].id, id_mid);
    assert_eq!(meta[1].id, id_high);

    assert!(!server.can_send_stream_data());
    assert_eq!(server.pending.len(), 0);
}

/// Verifies: REQ-QUIC-2. Technique: decision-table. Oracle: specification.
#[test]
fn equal_priority_streams_interleave_with_fairness_and_run_to_completion_without_it() {
    for fair in [true, false] {
        let mut server = make(Side::Server);
        server.set_params(&TransportParameters {
            initial_max_streams_bidi: 3u32.into(),
            initial_max_data: 300u32.into(),
            initial_max_stream_data_bidi_remote: 300u32.into(),
            ..TransportParameters::default()
        });

        let (mut pending, state) = (Retransmits::default(), ConnectionState::Established);
        let mut streams = Streams {
            state: &mut server,
            conn_state: &state,
        };

        // a, b and c all have the same priority
        let id_a = streams.open(Dir::Bi).unwrap();
        let id_b = streams.open(Dir::Bi).unwrap();
        let id_c = streams.open(Dir::Bi).unwrap();

        let mut stream_a = SendStream {
            id: id_a,
            state: &mut server,
            pending: &mut pending,
            conn_state: &state,
        };
        stream_a.write(&[b'a'; 100]).unwrap();

        let mut stream_b = SendStream {
            id: id_b,
            state: &mut server,
            pending: &mut pending,
            conn_state: &state,
        };
        stream_b.write(&[b'b'; 100]).unwrap();

        let mut stream_c = SendStream {
            id: id_c,
            state: &mut server,
            pending: &mut pending,
            conn_state: &state,
        };
        stream_c.write(&[b'c'; 100]).unwrap();

        let mut metas = vec![];
        let mut buffer = Vec::with_capacity(1024);

        // loop until all the streams are written
        loop {
            let buffer_len = buffer.len();
            let meta = server.write_stream_frames(&mut buffer, buffer_len + 40, fair);
            if meta.is_empty() {
                break;
            }
            metas.extend(meta);
        }

        assert!(!server.can_send_stream_data());
        assert_eq!(server.pending.len(), 0);

        let stream_ids = metas.iter().map(|m| m.id).collect::<Vec<_>>();
        if fair {
            // When fairness is enabled, if we run out of buffer space to write out a stream,
            // the stream is re-queued after all the streams with the same priority.
            assert_eq!(
                stream_ids,
                vec![id_a, id_b, id_c, id_a, id_b, id_c, id_a, id_b, id_c]
            );
        } else {
            // When fairness is disabled the stream is re-queued before all the other streams
            // with the same priority.
            assert_eq!(
                stream_ids,
                vec![id_a, id_a, id_a, id_b, id_b, id_b, id_c, id_c, id_c]
            );
        }
    }
}

/// Verifies: REQ-QUIC-2. Technique: scenario. Oracle: specification.
#[test]
fn without_fairness_a_higher_priority_stream_waits_for_a_partly_sent_stream_but_overtakes_the_rest()
{
    let mut server = make(Side::Server);
    server.set_params(&TransportParameters {
        initial_max_streams_bidi: 3u32.into(),
        initial_max_data: 300u32.into(),
        initial_max_stream_data_bidi_remote: 300u32.into(),
        ..TransportParameters::default()
    });

    let (mut pending, state) = (Retransmits::default(), ConnectionState::Established);
    let mut streams = Streams {
        state: &mut server,
        conn_state: &state,
    };

    // a, and b have the same priority, c has higher priority
    let id_a = streams.open(Dir::Bi).unwrap();
    let id_b = streams.open(Dir::Bi).unwrap();
    let id_c = streams.open(Dir::Bi).unwrap();

    let mut stream_a = SendStream {
        id: id_a,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };
    stream_a.write(&[b'a'; 100]).unwrap();

    let mut stream_b = SendStream {
        id: id_b,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };
    stream_b.write(&[b'b'; 100]).unwrap();

    let mut metas = vec![];
    let mut buffer = Vec::with_capacity(1024);

    // Write the first chunk of stream_a
    let buffer_len = buffer.len();
    let meta = server.write_stream_frames(&mut buffer, buffer_len + 40, false);
    assert!(!meta.is_empty());
    metas.extend(meta);

    // Queue stream_c which has higher priority
    let mut stream_c = SendStream {
        id: id_c,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };
    stream_c.set_priority(1).unwrap();
    stream_c.write(&[b'b'; 100]).unwrap();

    // loop until all the streams are written
    loop {
        let buffer_len = buffer.len();
        let meta = server.write_stream_frames(&mut buffer, buffer_len + 40, false);
        if meta.is_empty() {
            break;
        }
        metas.extend(meta);
    }

    assert!(!server.can_send_stream_data());
    assert_eq!(server.pending.len(), 0);

    let stream_ids = metas.iter().map(|m| m.id).collect::<Vec<_>>();
    assert_eq!(
        stream_ids,
        // stream_c bumps stream_b but doesn't bump stream_a which had already been partly
        // written out
        vec![id_a, id_a, id_a, id_c, id_c, id_c, id_b, id_b, id_b]
    );
}

/// Verifies: REQ-QUIC-3. Technique: state-transition. Oracle: specification.
#[test]
fn stopping_a_fully_received_stream_frees_it() {
    let mut client = make(Side::Client);
    let id = StreamId::new(Side::Server, Dir::Uni, 0);
    // Server finishes stream
    let _ = client
        .received(frame::Stream {
            id,
            offset: 0,
            fin: true,
            data: Bytes::from_static(&[0; 32]),
        })
        .unwrap();
    let mut pending = Retransmits::default();
    let mut stream = RecvStream {
        id,
        state: &mut client,
        pending: &mut pending,
    };
    stream.stop(0u32.into()).unwrap();
    assert!(client.recv.get_mut(&id).is_none(), "stream is freed");
}

/// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
///
/// A reset stream does not appear to have data pending.
#[test]
fn a_reset_stream_has_no_pending_data_to_send() {
    let mut server = make(Side::Server);
    server.set_params(&TransportParameters {
        initial_max_streams_uni: 1u32.into(),
        initial_max_data: 42u32.into(),
        initial_max_stream_data_uni: 42u32.into(),
        ..TransportParameters::default()
    });
    let (mut pending, state) = (Retransmits::default(), ConnectionState::Established);
    let mut streams = Streams {
        state: &mut server,
        conn_state: &state,
    };

    let id = streams.open(Dir::Uni).unwrap();
    let mut stream = SendStream {
        id,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };
    stream.write(b"hello").unwrap();
    stream.reset(0u32.into()).unwrap();

    assert_eq!(pending.reset_stream, &[(id, 0u32.into())]);
    assert!(!server.can_send_stream_data());
}

/// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
#[test]
fn a_peer_exceeding_the_stream_limit_is_refused_until_a_stream_is_freed() {
    let mut client = make(Side::Client);
    // Open streams 0-127
    assert_eq!(
        client.received(frame::Stream {
            id: StreamId::new(Side::Server, Dir::Uni, 127),
            offset: 0,
            fin: true,
            data: Bytes::from_static(&[]),
        },),
        Ok(ShouldTransmit(false))
    );
    // Try to open stream 128, exceeding limit
    assert_eq!(
        client
            .received(frame::Stream {
                id: StreamId::new(Side::Server, Dir::Uni, 128),
                offset: 0,
                fin: true,
                data: Bytes::from_static(&[]),
            },)
            .unwrap_err()
            .code,
        TransportErrorCode::STREAM_LIMIT_ERROR
    );

    // Free stream 127
    let mut pending = Retransmits::default();
    let mut stream = RecvStream {
        id: StreamId::new(Side::Server, Dir::Uni, 127),
        state: &mut client,
        pending: &mut pending,
    };
    stream.stop(0u32.into()).unwrap();

    // Open stream 128
    assert_eq!(
        client.received(frame::Stream {
            id: StreamId::new(Side::Server, Dir::Uni, 128),
            offset: 0,
            fin: true,
            data: Bytes::from_static(&[]),
        },),
        Ok(ShouldTransmit(false))
    );
}

/// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
#[test]
fn raising_the_stream_limit_lets_the_peer_open_one_more_stream() {
    let mut client = make(Side::Client);
    // Open streams 0-127
    assert_eq!(
        client.received(frame::Stream {
            id: StreamId::new(Side::Server, Dir::Uni, 127),
            offset: 0,
            fin: true,
            data: Bytes::from_static(&[]),
        },),
        Ok(ShouldTransmit(false))
    );
    // Try to open stream 128, exceeding limit
    assert_eq!(
        client
            .received(frame::Stream {
                id: StreamId::new(Side::Server, Dir::Uni, 128),
                offset: 0,
                fin: true,
                data: Bytes::from_static(&[]),
            },)
            .unwrap_err()
            .code,
        TransportErrorCode::STREAM_LIMIT_ERROR
    );

    // Relax limit by one
    client.set_max_concurrent(Dir::Uni, 129u32.into());

    // Open stream 128
    assert_eq!(
        client.received(frame::Stream {
            id: StreamId::new(Side::Server, Dir::Uni, 128),
            offset: 0,
            fin: true,
            data: Bytes::from_static(&[]),
        },),
        Ok(ShouldTransmit(false))
    );
}

/// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
#[test]
fn lowering_the_stream_limit_takes_effect_as_streams_are_freed() {
    let mut client = make(Side::Client);
    // Open streams 0-127
    assert_eq!(
        client.received(frame::Stream {
            id: StreamId::new(Side::Server, Dir::Uni, 127),
            offset: 0,
            fin: true,
            data: Bytes::from_static(&[]),
        },),
        Ok(ShouldTransmit(false))
    );

    // Tighten limit by one
    client.set_max_concurrent(Dir::Uni, 127u32.into());

    // Free stream 127
    let mut pending = Retransmits::default();
    let mut stream = RecvStream {
        id: StreamId::new(Side::Server, Dir::Uni, 127),
        state: &mut client,
        pending: &mut pending,
    };
    stream.stop(0u32.into()).unwrap();

    // Try to open stream 128, still exceeding limit
    assert_eq!(
        client
            .received(frame::Stream {
                id: StreamId::new(Side::Server, Dir::Uni, 128),
                offset: 0,
                fin: true,
                data: Bytes::from_static(&[]),
            },)
            .unwrap_err()
            .code,
        TransportErrorCode::STREAM_LIMIT_ERROR
    );

    // Free stream 126
    assert_eq!(
        client.received_reset(frame::ResetStream {
            id: StreamId::new(Side::Server, Dir::Uni, 126),
            error_code: 0u32.into(),
            final_offset: 0u32.into(),
        }),
        Ok(ShouldTransmit(false))
    );
    let mut pending = Retransmits::default();
    let mut stream = RecvStream {
        id: StreamId::new(Side::Server, Dir::Uni, 126),
        state: &mut client,
        pending: &mut pending,
    };
    stream.stop(0u32.into()).unwrap();

    // Open stream 128
    assert_eq!(
        client.received(frame::Stream {
            id: StreamId::new(Side::Server, Dir::Uni, 128),
            offset: 0,
            fin: true,
            data: Bytes::from_static(&[]),
        },),
        Ok(ShouldTransmit(false))
    );
}

/// Verifies: REQ-QUIC-3. Technique: scenario. Oracle: specification.
#[test]
fn setting_the_concurrency_limit_twice_allocates_the_streams_once() {
    let mut client = make(Side::Client);
    for _ in 0..2 {
        client.set_max_concurrent(Dir::Uni, 200u32.into());
        client.set_max_concurrent(Dir::Bi, 201u32.into());
        assert_eq!(client.recv.len(), 200 + 201);
        assert_eq!(client.max_remote[Dir::Uni as usize], 200);
        assert_eq!(client.max_remote[Dir::Bi as usize], 201);
    }
}

/// Verifies: REQ-QUIC-3. Technique: scenario. Oracle: specification.
#[test]
fn a_larger_receive_window_raises_the_connection_limit_at_once() {
    let mut server = make(Side::Server);
    let new_receive_window = 2 * server.receive_window;
    let expanded = server.set_receive_window(
        VarInt::from_u64(new_receive_window).expect("a window of 2 MiB is a VarInt"),
    );
    assert!(expanded);
    assert_eq!(server.receive_window, new_receive_window);
    assert_eq!(server.local_max_data, new_receive_window);
    assert_eq!(server.receive_window_shrink_debt, 0);
    let prev_local_max_data = server.local_max_data;

    // credit, expecting all of them added to local_max_data
    let credits = 1024u64;
    let should_transmit = server.add_read_credits(credits);
    assert_eq!(server.receive_window_shrink_debt, 0);
    assert_eq!(server.local_max_data, prev_local_max_data + credits);
    assert!(should_transmit.should_transmit());
}

/// Verifies: REQ-QUIC-3. Technique: scenario. Oracle: specification.
#[test]
fn a_smaller_receive_window_withholds_credit_until_the_shrink_is_absorbed() {
    let mut server = make(Side::Server);
    let new_receive_window = server.receive_window / 2;
    let prev_local_max_data = server.local_max_data;

    // Shrinking the receive window leaves `local_max_data` as it is.
    let shrink_difference = server.receive_window - new_receive_window;
    let expanded = server.set_receive_window(
        VarInt::from_u64(new_receive_window).expect("a window of 512 KiB is a VarInt"),
    );
    assert!(!expanded);
    assert_eq!(server.receive_window, new_receive_window);
    assert_eq!(server.local_max_data, prev_local_max_data);
    assert_eq!(server.receive_window_shrink_debt, shrink_difference);
    let prev_local_max_data = server.local_max_data;

    // credit twice, local_max_data does not change as it is absorbed by receive_window_shrink_debt
    let credits = 1024u64;
    for _ in 0..2 {
        let expected_receive_window_shrink_debt = server.receive_window_shrink_debt - credits;
        let should_transmit = server.add_read_credits(credits);
        assert_eq!(
            server.receive_window_shrink_debt,
            expected_receive_window_shrink_debt
        );
        assert_eq!(server.local_max_data, prev_local_max_data);
        assert!(!should_transmit.should_transmit());
    }

    // credit again which exceeds all remaining expected_receive_window_shrink_debt
    let credits = 1024 * 512;
    let prev_local_max_data = server.local_max_data;
    let expected_local_max_data =
        server.local_max_data + (credits - server.receive_window_shrink_debt);
    let _should_transmit = server.add_read_credits(credits);
    assert_eq!(server.receive_window_shrink_debt, 0);
    assert_eq!(server.local_max_data, expected_local_max_data);
    assert!(server.local_max_data > prev_local_max_data);

    // credit again, all should be added to local_max_data
    let credits = 1024 * 512;
    let expected_local_max_data = server.local_max_data + credits;
    let should_transmit = server.add_read_credits(credits);
    assert_eq!(server.receive_window_shrink_debt, 0);
    assert_eq!(server.local_max_data, expected_local_max_data);
    assert!(should_transmit.should_transmit());
}

/// Verifies: REQ-QUIC-3. Technique: scenario. Oracle: specification.
#[test]
fn a_larger_send_window_makes_the_stream_writable_again() {
    let mut server = make(Side::Server);

    let initial_send_window = server.send_window;
    let larger_send_window = initial_send_window * 2;

    // Set `initial_max_data` larger than `send_window` so we're limited by local flow control
    server.set_params(&TransportParameters {
        initial_max_data: VarInt::MAX,
        initial_max_stream_data_uni: VarInt::MAX,
        initial_max_streams_uni: VarInt::from_u32(100),
        ..TransportParameters::default()
    });

    assert_eq!(server.write_limit(), initial_send_window);
    assert_eq!(server.poll(), None);

    let mut retransmits = Retransmits::default();
    let connection_state = ConnectionState::Established;

    let stream_id = Streams {
        state: &mut server,
        conn_state: &connection_state,
    }
    .open(Dir::Uni)
    .expect("should be able to open a stream");

    let mut stream = SendStream {
        id: stream_id,
        state: &mut server,
        pending: &mut retransmits,
        conn_state: &connection_state,
    };

    // Check that the stream accepts `initial_send_window` bytes
    let initial_send_len = usize::try_from(initial_send_window).expect("a window of 1 MiB");
    let data = vec![0xFFu8; initial_send_len];

    assert_eq!(stream.write(&data), Ok(initial_send_len));

    // Try to write the same data again, observe that it's blocked
    assert_eq!(stream.write(&data), Err(Unwritten::Blocked));

    // Check that we get a `Writable` event after increasing the send window
    stream.state.set_send_window(larger_send_window);
    assert_eq!(
        stream.state.poll(),
        Some(StreamEvent::Writable { id: stream_id })
    );

    // Check that the stream accepts the exact same amount of data again
    assert_eq!(stream.write(&data), Ok(initial_send_len));
    assert_eq!(stream.write(&data), Err(Unwritten::Blocked));

    assert_eq!(stream.state.poll(), None);

    // Ack the data
    stream.state.received_ack_of(frame::StreamMeta {
        id: stream_id,
        offsets: 0..larger_send_window,
        fin: false,
    });

    assert_eq!(
        stream.state.poll(),
        Some(StreamEvent::Writable { id: stream_id })
    );

    // Check that our full send window is available again
    assert_eq!(stream.write(&data), Ok(initial_send_len));
    assert_eq!(stream.write(&data), Ok(initial_send_len));
    assert_eq!(stream.write(&data), Err(Unwritten::Blocked));
}

/// Verifies: REQ-QUIC-3. Technique: scenario. Oracle: specification.
#[test]
fn a_smaller_send_window_takes_effect_once_outstanding_data_is_acknowledged() {
    let mut server = make(Side::Server);

    let initial_send_window = server.send_window;
    let smaller_send_window = server.send_window / 2;

    // Set `initial_max_data` larger than `send_window` so we're limited by local flow control
    server.set_params(&TransportParameters {
        initial_max_data: VarInt::MAX,
        initial_max_stream_data_uni: VarInt::MAX,
        initial_max_streams_uni: VarInt::from_u32(100),
        ..TransportParameters::default()
    });

    assert_eq!(server.write_limit(), initial_send_window);
    assert_eq!(server.poll(), None);

    let mut retransmits = Retransmits::default();
    let connection_state = ConnectionState::Established;

    let stream_id = Streams {
        state: &mut server,
        conn_state: &connection_state,
    }
    .open(Dir::Uni)
    .expect("should be able to open a stream");

    let mut stream = SendStream {
        id: stream_id,
        state: &mut server,
        pending: &mut retransmits,
        conn_state: &connection_state,
    };

    let initial_send_len = usize::try_from(initial_send_window).expect("a window of 1 MiB");

    let data = vec![0xFFu8; initial_send_len];

    // Assert that the full send window is accepted
    assert_eq!(stream.write(&data), Ok(initial_send_len));
    assert_eq!(stream.write(&data), Err(Unwritten::Blocked));

    assert_eq!(stream.state.write_limit(), 0);
    assert_eq!(stream.state.poll(), None);

    // Shrink our send window, assert that it's still not writable
    stream.state.set_send_window(smaller_send_window);
    assert_eq!(stream.state.write_limit(), 0);
    assert_eq!(stream.state.poll(), None);

    // Assert that data is still not accepted
    assert_eq!(stream.write(&data), Err(Unwritten::Blocked));

    // Ack some data, assert that writes are still not accepted due to outstanding sends
    stream.state.received_ack_of(frame::StreamMeta {
        id: stream_id,
        offsets: 0..smaller_send_window,
        fin: false,
    });

    assert_eq!(stream.write(&data), Err(Unwritten::Blocked));

    // Ack the rest of the data
    stream.state.received_ack_of(frame::StreamMeta {
        id: stream_id,
        offsets: smaller_send_window..initial_send_window,
        fin: false,
    });

    // This should generate a `Writable` event
    assert_eq!(
        stream.state.poll(),
        Some(StreamEvent::Writable { id: stream_id })
    );
    assert_eq!(stream.state.write_limit(), smaller_send_window);

    // Assert that only `smaller_send_window` bytes are accepted
    assert_eq!(
        stream.write(&data),
        Ok(usize::try_from(smaller_send_window).expect("half a window of 1 MiB"))
    );
    assert_eq!(stream.write(&data), Err(Unwritten::Blocked));
}

/// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
/// Regression: RUSTSEC-2026-0523.
#[test]
fn max_stream_data_for_a_stream_beyond_the_limit_is_a_stream_limit_error() {
    let mut server = make(Side::Server);
    // The limit is 128 streams, so the client may open the streams 0 to 127.
    let id = StreamId::new(Side::Client, Dir::Bi, 1 << 40);
    let result = server.received_max_stream_data(id, 1);
    assert_eq!(
        result.map_err(|error| error.code),
        Err(TransportErrorCode::STREAM_LIMIT_ERROR),
        "next_remote is now {}",
        server.next_remote[Dir::Bi as usize]
    );
}

/// The low byte of `offset`, the stream's byte there in the tests of gaps.
fn byte_at(offset: usize) -> u8 {
    offset.to_le_bytes()[0]
}

/// Verifies: REQ-QUIC-4, REQ-QUIC-2. Technique: boundary. Oracle: specification.
///
/// quinn-proto closed the connection with `INTERNAL_ERROR` ("too many gaps in
/// stream buffer") once a stream held more than 1024 fragments apart: frames
/// of one byte with a gap of one byte between each, across the whole stream
/// window, held over half a million, and read back whole once the gaps fill.
#[test]
fn a_stream_window_of_one_byte_frames_and_gaps_is_held_and_read_back_whole() {
    const LENGTH: usize = 1024 * 1024;
    let mut client = make(Side::Client);
    let id = StreamId::new(Side::Server, Dir::Uni, 0);
    for offset in (1..LENGTH).step_by(2).chain((0..LENGTH).step_by(2)) {
        let frame = frame::Stream {
            id,
            offset: offset as u64,
            fin: offset == LENGTH - 1,
            data: Bytes::copy_from_slice(&[byte_at(offset)]),
        };
        assert!(
            client.received(frame).is_ok(),
            "the frame at {offset} lies within the window, whatever the gaps before it"
        );
    }

    let mut pending = Retransmits::default();
    let mut stream = RecvStream {
        id,
        state: &mut client,
        pending: &mut pending,
    };
    let mut chunks = stream.read(true).expect("the stream is open for reading");
    let mut read = Vec::with_capacity(LENGTH);
    while let Some(chunk) = chunks.next(usize::MAX).expect("the stream is read whole") {
        assert_eq!(chunk.offset, read.len() as u64);
        read.extend_from_slice(&chunk.bytes);
    }
    let _ = chunks.release();
    let sent: Vec<u8> = (0..LENGTH).map(byte_at).collect();
    assert!(read == sent, "the stream read back differs");
    assert!(!client.recv.contains(&id), "the stream read whole is freed");
}

/// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
///
/// quinn-proto took the stream's receiving half out of the connection's
/// streams before it refused the ordered read, and dropped it.
#[test]
fn an_ordered_read_refused_after_unordered_reads_keeps_the_stream() {
    let mut client = make(Side::Client);
    let id = StreamId::new(Side::Server, Dir::Uni, 0);
    let frame = frame::Stream {
        id,
        offset: 3,
        fin: true,
        data: Bytes::from_static(b"def"),
    };
    assert_eq!(client.received(frame), Ok(ShouldTransmit(false)));

    let mut pending = Retransmits::default();
    let mut stream = RecvStream {
        id,
        state: &mut client,
        pending: &mut pending,
    };
    let mut chunks = stream.read(false).expect("the stream is open for reading");
    let chunk = chunks
        .next(usize::MAX)
        .expect("the stream is not reset")
        .expect("a run arrived");
    assert_eq!((chunk.offset, &chunk.bytes[..]), (3, &b"def"[..]));
    let _ = chunks.release();

    assert_eq!(
        stream.read(true).err(),
        Some(Unreadable::IllegalOrderedRead)
    );
    let mut chunks = stream
        .read(false)
        .expect("the stream outlives the refused read");
    assert_eq!(chunks.next(usize::MAX), Err(Unread::Blocked));
    let _ = chunks.release();

    let frame = frame::Stream {
        id,
        offset: 0,
        fin: false,
        data: Bytes::from_static(b"abc"),
    };
    assert_eq!(client.received(frame), Ok(ShouldTransmit(false)));
    let mut stream = RecvStream {
        id,
        state: &mut client,
        pending: &mut pending,
    };
    let mut chunks = stream.read(false).expect("the stream is open for reading");
    let chunk = chunks
        .next(usize::MAX)
        .expect("the stream is not reset")
        .expect("the gap filled");
    assert_eq!((chunk.offset, &chunk.bytes[..]), (0, &b"abc"[..]));
    assert_eq!(
        chunks.next(usize::MAX),
        Ok(None),
        "the stream is read whole"
    );
    let _ = chunks.release();
}

/// A server whose peer lets it open `uni` unidirectional streams, one
/// bidirectional, and send `max_data` bytes on the connection and 42 on each
/// stream; its streams opened in `dir`, `count` of them.
fn server_with_streams(
    uni: u32,
    max_data: u32,
    dir: Dir,
    count: usize,
) -> (StreamsState, Vec<StreamId>) {
    let mut server = make(Side::Server);
    server.set_params(&TransportParameters {
        initial_max_streams_uni: uni.into(),
        initial_max_streams_bidi: 1u32.into(),
        initial_max_data: max_data.into(),
        initial_max_stream_data_uni: 42u32.into(),
        initial_max_stream_data_bidi_remote: 42u32.into(),
        ..TransportParameters::default()
    });
    let state = ConnectionState::Established;
    let ids = (0..count)
        .map(|_| {
            Streams {
                state: &mut server,
                conn_state: &state,
            }
            .open(dir)
            .expect("the peer lets the stream open")
        })
        .collect();
    (server, ids)
}

/// A STREAM frame of `id` carrying `data` from offset 0, with `fin` where
/// it ends the stream.
fn first_frame(id: StreamId, fin: bool, data: Bytes) -> frame::Stream {
    frame::Stream {
        id,
        offset: 0,
        fin,
        data,
    }
}

/// Verifies: REQ-QUIC-2. Technique: example. Oracle: specification.
///
/// The application's handles print the stream they act on, and nothing of
/// the connection's streams behind them.
#[test]
fn the_stream_handles_print_their_stream_and_nothing_of_the_connection() {
    let (mut server, ids) = server_with_streams(1, 42, Dir::Uni, 1);
    let (id, remote) = (ids[0], StreamId::new(Side::Client, Dir::Uni, 0));
    let state = ConnectionState::Established;
    let mut pending = Retransmits::default();
    let streams = Streams {
        state: &mut server,
        conn_state: &state,
    };
    assert_eq!(format!("{streams:?}"), "Streams { .. }");
    let send = SendStream {
        id,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };
    assert_eq!(
        format!("{send:?}"),
        format!("SendStream {{ id: {id:?}, .. }}")
    );
    let mut recv = RecvStream {
        id: remote,
        state: &mut server,
        pending: &mut pending,
    };
    assert_eq!(
        format!("{recv:?}"),
        format!("RecvStream {{ id: {remote:?}, .. }}")
    );
    let chunks = recv
        .read(true)
        .expect("the peer's stream is open for reading");
    assert_eq!(
        format!("{chunks:?}"),
        format!("Chunks {{ id: {remote:?}, ordered: true, read: 0, .. }}")
    );
}

/// Verifies: REQ-QUIC-5. Technique: partition. Oracle: specification.
///
/// Once either end closed the connection, no stream opens and no write is
/// taken, though the peer's limits would allow both.
#[test]
fn a_closed_connection_opens_no_stream_and_takes_no_write() {
    let (mut server, ids) = server_with_streams(1, 42, Dir::Uni, 1);
    let closed = ConnectionState::Draining;
    let mut pending = Retransmits::default();
    let opened = Streams {
        state: &mut server,
        conn_state: &closed,
    }
    .open(Dir::Bi);
    assert_eq!(opened, None);
    let written = SendStream {
        id: ids[0],
        state: &mut server,
        pending: &mut pending,
        conn_state: &closed,
    }
    .write(b"hello");
    assert_eq!(written, Err(Unwritten::Blocked));
    assert_eq!(server.data_sent, 0);
    assert!(
        Streams {
            state: &mut server,
            conn_state: &ConnectionState::Established,
        }
        .open(Dir::Bi)
        .is_some(),
        "the same stream opens on a connection still open"
    );
}

/// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
///
/// A stream this end only sends on has no receiving half: it can be neither
/// stopped nor read.
#[test]
fn a_stream_without_a_receiving_half_can_be_neither_stopped_nor_read() {
    let (mut server, ids) = server_with_streams(1, 42, Dir::Uni, 1);
    let mut pending = Retransmits::default();
    let mut recv = RecvStream {
        id: ids[0],
        state: &mut server,
        pending: &mut pending,
    };
    assert!(recv.stop(0u32.into()).is_err());
    assert_eq!(recv.read(true).err(), Some(Unreadable::ClosedStream));
    assert!(pending.stop_sending.is_empty());
}

/// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
///
/// Stopping a stream returns the credit of its unread data to the
/// connection; where that is an eighth of the receive window, a `MAX_DATA`
/// frame is queued at once beside the `STOP_SENDING`.
#[test]
fn stopping_a_stream_with_an_eighth_of_the_window_unread_queues_max_data() {
    let mut client = make(Side::Client);
    let id = StreamId::new(Side::Server, Dir::Uni, 0);
    let eighth = client.receive_window / 8;
    let data = Bytes::from(vec![
        0;
        usize::try_from(eighth).expect("an eighth of 1 MiB")
    ]);
    assert_eq!(
        client.received(first_frame(id, false, data)),
        Ok(ShouldTransmit(false))
    );
    let initial_max = client.local_max_data;
    let mut pending = Retransmits::default();
    RecvStream {
        id,
        state: &mut client,
        pending: &mut pending,
    }
    .stop(7u32.into())
    .expect("the stream was not stopped");
    assert!(pending.max_data);
    assert_eq!(pending.stop_sending.len(), 1);
    assert_eq!(client.local_max_data, initial_max + eighth);
}

/// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
///
/// A stream is reset once: a second reset finds it closed and queues no
/// second `RESET_STREAM`.
#[test]
fn a_stream_reset_already_is_not_reset_again() {
    let (mut server, ids) = server_with_streams(1, 42, Dir::Uni, 1);
    let state = ConnectionState::Established;
    let mut pending = Retransmits::default();
    let mut stream = SendStream {
        id: ids[0],
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };
    assert_eq!(stream.reset(1u32.into()), Ok(()));
    assert!(stream.reset(2u32.into()).is_err());
    assert_eq!(pending.reset_stream, &[(ids[0], 1u32.into())]);
}

/// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
///
/// A read after the stream was read whole says again that it ended, and a
/// read after a reset says the reset again.
#[test]
fn a_read_after_the_end_or_a_reset_says_so_again() {
    let mut client = make(Side::Client);
    let finished = StreamId::new(Side::Server, Dir::Uni, 0);
    let reset = StreamId::new(Side::Server, Dir::Uni, 1);
    assert!(
        client
            .received(first_frame(finished, true, Bytes::from_static(b"abc")))
            .is_ok()
    );
    assert!(
        client
            .received_reset(frame::ResetStream {
                id: reset,
                error_code: 9u32.into(),
                final_offset: 0u32.into(),
            })
            .is_ok()
    );
    let mut pending = Retransmits::default();

    let mut recv = RecvStream {
        id: finished,
        state: &mut client,
        pending: &mut pending,
    };
    let mut chunks = recv.read(true).expect("the stream is open for reading");
    let chunk = chunks.next(usize::MAX).expect("the stream is not reset");
    assert_eq!(
        chunk.map(|chunk| chunk.bytes),
        Some(Bytes::from_static(b"abc"))
    );
    assert_eq!(chunks.next(usize::MAX), Ok(None));
    assert_eq!(chunks.next(usize::MAX), Ok(None));
    let _ = chunks.release();

    let mut recv = RecvStream {
        id: reset,
        state: &mut client,
        pending: &mut pending,
    };
    let mut chunks = recv.read(true).expect("the reset is read");
    assert_eq!(chunks.next(usize::MAX), Err(Unread::Reset(9u32.into())));
    assert_eq!(chunks.next(usize::MAX), Err(Unread::Reset(9u32.into())));
    let _ = chunks.release();
    assert!(!client.recv.contains(&finished));
    assert!(!client.recv.contains(&reset));
}

/// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
///
/// A STREAM or `RESET_STREAM` frame repeated after its stream was read
/// whole and freed is ignored, and counts no data twice.
#[test]
fn frames_for_a_stream_freed_already_are_ignored() {
    let mut client = make(Side::Client);
    let id = StreamId::new(Side::Server, Dir::Uni, 0);
    let data = Bytes::from_static(b"abc");
    assert!(client.received(first_frame(id, true, data.clone())).is_ok());
    let mut pending = Retransmits::default();
    let mut recv = RecvStream {
        id,
        state: &mut client,
        pending: &mut pending,
    };
    let mut chunks = recv.read(true).expect("the stream is open for reading");
    while chunks
        .next(usize::MAX)
        .expect("the stream is not reset")
        .is_some()
    {}
    let _ = chunks.release();
    assert!(!client.recv.contains(&id));

    assert_eq!(
        client.received(first_frame(id, true, data)),
        Ok(ShouldTransmit(false))
    );
    assert_eq!(
        client.received_reset(frame::ResetStream {
            id,
            error_code: 0u32.into(),
            final_offset: 3u32.into(),
        }),
        Ok(ShouldTransmit(false))
    );
    assert_eq!(client.data_recvd, 3);
    assert!(!client.recv.contains(&id));
}

/// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
///
/// Data that arrives after the peer reset its stream is dropped, and counts
/// nothing against the connection.
#[test]
fn data_arriving_after_a_reset_is_ignored() {
    let mut client = make(Side::Client);
    let id = StreamId::new(Side::Server, Dir::Uni, 0);
    assert!(
        client
            .received_reset(frame::ResetStream {
                id,
                error_code: 0u32.into(),
                final_offset: 3u32.into(),
            })
            .is_ok()
    );
    assert_eq!(client.data_recvd, 3);
    assert_eq!(
        client.received(first_frame(id, false, Bytes::from_static(b"ab"))),
        Ok(ShouldTransmit(false))
    );
    assert_eq!(client.data_recvd, 3);
}

/// Verifies: REQ-QUIC-3. Technique: state-transition. Oracle: specification.
///
/// A stopped stream returns the credit of data still arriving at once, and
/// is kept until its FIN tells its final size.
#[test]
fn a_stopped_stream_returns_later_credit_at_once_and_waits_for_its_fin() {
    let mut client = make(Side::Client);
    let id = StreamId::new(Side::Server, Dir::Uni, 0);
    let initial_max = client.local_max_data;
    assert!(
        client
            .received(first_frame(id, false, Bytes::from_static(&[0; 32])))
            .is_ok()
    );
    let mut pending = Retransmits::default();
    RecvStream {
        id,
        state: &mut client,
        pending: &mut pending,
    }
    .stop(0u32.into())
    .expect("the stream was not stopped");
    let later = frame::Stream {
        id,
        offset: 32,
        fin: false,
        data: Bytes::from_static(&[0; 16]),
    };
    assert_eq!(client.received(later), Ok(ShouldTransmit(false)));
    assert_eq!(client.local_max_data, initial_max + 48);
    assert!(client.recv.contains(&id), "no FIN has come yet");
}

/// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
///
/// A `STOP_SENDING` for a stream this end holds no send half of -- one of
/// its own it has not opened, which the connection refuses before -- stops
/// nothing and tells the application nothing.
#[test]
fn a_stop_sending_for_a_stream_without_a_send_half_changes_nothing() {
    let mut client = make(Side::Client);
    let unopened = StreamId::new(Side::Client, Dir::Bi, 200);
    assert_eq!(client.received_stop_sending(unopened, 0u32.into()), Ok(()));
    assert!(!client.send.contains(&unopened));
    assert_eq!(client.poll(), None);
}

/// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
/// Regression: RUSTSEC-2026-0523.
///
/// A `STOP_SENDING` for the peer's stream past the limit this end gave is a
/// `STREAM_LIMIT_ERROR` (RFC 9000 section 4.6); the last stream within the
/// limit is taken.
#[test]
fn a_stop_sending_beyond_the_peers_stream_limit_is_a_stream_limit_error() {
    let mut client = make(Side::Client);
    let limit = client.max_remote[Dir::Bi as usize];
    let beyond = StreamId::new(Side::Server, Dir::Bi, limit);
    let refused = client
        .received_stop_sending(beyond, 0u32.into())
        .expect_err("a stream past the limit");
    assert_eq!(refused.code, TransportErrorCode::STREAM_LIMIT_ERROR);
    let last = StreamId::new(Side::Server, Dir::Bi, limit - 1);
    assert_eq!(client.received_stop_sending(last, 0u32.into()), Ok(()));
}

/// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
///
/// Only the acknowledgement of a `RESET_STREAM` frees a stream's send half:
/// for a stream not reset it frees nothing.
#[test]
fn an_acknowledged_reset_frees_only_a_stream_that_was_reset() {
    let (mut server, ids) = server_with_streams(1, 42, Dir::Uni, 1);
    let state = ConnectionState::Established;
    let mut pending = Retransmits::default();
    SendStream {
        id: ids[0],
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    }
    .write(b"hello")
    .expect("the peer's limits take five bytes");
    server.reset_acked(ids[0]);
    assert!(server.send.contains(&ids[0]));
    assert_eq!(server.send_streams, 1);
}

/// Verifies: REQ-QUIC-2. Technique: example. Oracle: specification.
///
/// A `MAX_DATA` frame sent again after a loss carries the limit announced
/// already, and holds back no larger one.
#[test]
fn a_lost_max_data_is_sent_again_with_the_same_limit() {
    let mut client = make(Side::Client);
    let announced = client.sent_max_data;
    let mut pending = Retransmits {
        max_data: true,
        ..Retransmits::default()
    };
    let (mut buffer, mut retransmits, mut stats) = (
        Vec::new(),
        ThinRetransmits::default(),
        FrameStats::default(),
    );
    client.write_control_frames(
        &mut buffer,
        &mut pending,
        &mut retransmits,
        &mut stats,
        1200,
    );
    assert_eq!(stats.max_data, 1);
    assert_ne!(buffer, b"");
    assert!(!pending.max_data);
    assert!(retransmits.get().is_some_and(|sent| sent.max_data));
    assert_eq!(client.sent_max_data, announced);
}

/// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
///
/// A `RESET_STREAM` queued for a stream whose state is gone writes nothing.
#[test]
fn a_reset_queued_for_a_stream_gone_writes_no_frame() {
    let mut client = make(Side::Client);
    let gone = StreamId::new(Side::Client, Dir::Uni, 5);
    let mut pending = Retransmits::default();
    pending.reset_stream.push((gone, 0u32.into()));
    let (mut buffer, mut retransmits, mut stats) = (
        Vec::new(),
        ThinRetransmits::default(),
        FrameStats::default(),
    );
    client.write_control_frames(
        &mut buffer,
        &mut pending,
        &mut retransmits,
        &mut stats,
        1200,
    );
    assert_eq!(buffer, b"");
    assert_eq!(stats.reset_stream, 0);
    assert_eq!(pending.reset_stream, []);
    assert!(retransmits.get().is_none());
}

/// Verifies: REQ-QUIC-3. Technique: decision-table. Oracle: specification.
///
/// `MAX_STREAM_DATA` goes only for a stream still receiving with its final
/// size unknown: not for one whose FIN came, nor for one whose receiving
/// half waits free for a stream the peer has not opened yet.
#[test]
fn max_stream_data_is_written_only_for_open_streams_still_receiving() {
    let mut client = make(Side::Client);
    let read_whole = StreamId::new(Side::Server, Dir::Uni, 0);
    let finished = StreamId::new(Side::Server, Dir::Uni, 1);
    let receiving = StreamId::new(Side::Server, Dir::Uni, 2);
    let reused = StreamId::new(Side::Server, Dir::Uni, 128);
    for (id, fin) in [(read_whole, true), (finished, true), (receiving, false)] {
        assert!(
            client
                .received(first_frame(id, fin, Bytes::from_static(b"abc")))
                .is_ok()
        );
    }
    // Reading the first stream whole frees its receiving half, which waits
    // for the next stream the peer may open.
    let mut pending = Retransmits::default();
    let mut recv = RecvStream {
        id: read_whole,
        state: &mut client,
        pending: &mut pending,
    };
    let mut chunks = recv.read(true).expect("the stream is open for reading");
    while chunks
        .next(usize::MAX)
        .expect("the stream is not reset")
        .is_some()
    {}
    let _ = chunks.release();
    assert!(matches!(
        client.recv.get(&reused),
        Some(Some(StreamRecv::Free(_)))
    ));
    assert!(!client.can_send_flow_control(reused));
    assert!(!client.can_send_flow_control(finished));
    assert!(client.can_send_flow_control(receiving));

    let mut pending = Retransmits::default();
    pending
        .max_stream_data
        .extend([reused, finished, receiving]);
    let (mut buffer, mut retransmits, mut stats) = (
        Vec::new(),
        ThinRetransmits::default(),
        FrameStats::default(),
    );
    client.write_control_frames(
        &mut buffer,
        &mut pending,
        &mut retransmits,
        &mut stats,
        1200,
    );
    assert_eq!(stats.max_stream_data, 1);
    assert!(pending.max_stream_data.is_empty());
    let sent = retransmits.get().expect("one frame was written");
    assert_eq!(
        sent.max_stream_data.iter().collect::<Vec<_>>(),
        [&receiving]
    );
}

/// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
///
/// A stream reset with data queued, and its reset acknowledged, is gone:
/// it sends no STREAM frame, though it was queued.
#[test]
fn a_stream_freed_after_its_reset_sends_no_stream_frame() {
    let (mut server, ids) = server_with_streams(1, 42, Dir::Uni, 1);
    let state = ConnectionState::Established;
    let mut pending = Retransmits::default();
    let mut stream = SendStream {
        id: ids[0],
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };
    stream
        .write(b"hello")
        .expect("the peer's limits take five bytes");
    stream.reset(0u32.into()).expect("the stream was not reset");
    server.reset_acked(ids[0]);
    assert!(!server.send.contains(&ids[0]));
    let mut buffer = Vec::new();
    assert!(
        server
            .write_stream_frames(&mut buffer, 1200, true)
            .is_empty()
    );
    assert_eq!(buffer, b"");
}

/// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
///
/// Once a finished stream's data is acknowledged whole it is freed, once:
/// a late acknowledgement or loss of its data changes nothing.
#[test]
fn a_stream_acknowledged_whole_ignores_late_acknowledgements_and_losses() {
    let (mut server, ids) = server_with_streams(1, 42, Dir::Uni, 1);
    let id = ids[0];
    let state = ConnectionState::Established;
    let mut pending = Retransmits::default();
    let mut stream = SendStream {
        id,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };
    stream
        .write(b"hi")
        .expect("the peer's limits take two bytes");
    stream.finish().expect("the stream is open");
    let mut buffer = Vec::new();
    let sent = server.write_stream_frames(&mut buffer, 1200, true);
    assert_eq!(sent.len(), 1);
    let meta = sent[0].clone();
    assert!(meta.fin);

    server.received_ack_of(meta.clone());
    assert_eq!(server.poll(), Some(StreamEvent::Finished { id }));
    assert!(!server.send.contains(&id));
    assert_eq!(server.send_streams, 0);

    server.received_ack_of(meta.clone());
    server.retransmit(meta);
    assert_eq!(server.poll(), None);
    assert_eq!(server.send_streams, 0);
    assert!(!server.can_send_stream_data());
}

/// Verifies: REQ-QUIC-1, REQ-QUIC-3. Technique: boundary. Oracle: specification.
///
/// A `MAX_STREAMS` beyond 2^60 is a frame encoding error (RFC 9000 section
/// 19.11); one below the limit known lowers nothing and tells nothing.
#[test]
fn max_streams_beyond_two_to_the_sixty_is_refused_and_a_lower_one_ignored() {
    let mut server = make(Side::Server);
    assert_eq!(
        server
            .received_max_streams(Dir::Bi, MAX_STREAM_COUNT + 1)
            .map_err(|error| error.code),
        Err(TransportErrorCode::FRAME_ENCODING_ERROR)
    );
    assert_eq!(server.received_max_streams(Dir::Bi, 5), Ok(()));
    assert_eq!(server.poll(), Some(StreamEvent::Available { dir: Dir::Bi }));
    assert_eq!(server.received_max_streams(Dir::Bi, 3), Ok(()));
    assert_eq!(server.max[Dir::Bi as usize], 5);
    assert_eq!(server.poll(), None);
}

/// Verifies: REQ-QUIC-3. Technique: decision-table. Oracle: specification.
///
/// `MAX_STREAM_DATA` for a stream this end only receives on, or for one of
/// its own it has not opened, is a stream state error (RFC 9000 section
/// 19.10); for one of its own freed already it is ignored.
#[test]
fn max_stream_data_for_a_stream_this_end_cannot_send_on_is_checked() {
    let (mut server, ids) = server_with_streams(2, 42, Dir::Uni, 1);
    let state = ConnectionState::Established;
    let mut pending = Retransmits::default();
    let mut stream = SendStream {
        id: ids[0],
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };
    stream.reset(0u32.into()).expect("the stream was not reset");
    server.reset_acked(ids[0]);

    let receive_only = StreamId::new(Side::Client, Dir::Uni, 0);
    let unopened = StreamId::new(Side::Server, Dir::Uni, 1);
    for id in [receive_only, unopened] {
        assert_eq!(
            server
                .received_max_stream_data(id, 100)
                .map_err(|error| error.code),
            Err(TransportErrorCode::STREAM_STATE_ERROR),
            "{id:?}"
        );
    }
    assert_eq!(server.received_max_stream_data(ids[0], 100), Ok(()));
    assert!(!server.send.contains(&ids[0]));
    assert_eq!(server.poll(), None);
}

/// Verifies: REQ-QUIC-3. Technique: state-transition. Oracle: specification.
///
/// A stream whose own limit rises while the connection's window is still
/// spent is listed as blocked by the connection, once, whether a write
/// listed it already or not, and told writable when that window opens.
#[test]
fn a_stream_unblocked_while_the_connection_is_blocked_waits_for_the_connection() {
    let (mut server, ids) = server_with_streams(2, 84, Dir::Uni, 2);
    let (unlisted, listed) = (ids[0], ids[1]);
    let state = ConnectionState::Established;
    let mut pending = Retransmits::default();
    for id in [unlisted, listed] {
        let written = SendStream {
            id,
            state: &mut server,
            pending: &mut pending,
            conn_state: &state,
        }
        .write(&[0; 42]);
        assert_eq!(written, Ok(42), "the stream's own limit takes 42 bytes");
    }
    assert_eq!(server.write_limit(), 0);
    let written = SendStream {
        id: listed,
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    }
    .write(b"more");
    assert_eq!(written, Err(Unwritten::Blocked));
    assert_eq!(server.connection_blocked, [listed]);

    for id in [unlisted, listed] {
        assert_eq!(server.received_max_stream_data(id, 100), Ok(()));
    }
    assert_eq!(server.connection_blocked, [listed, unlisted]);
    assert_eq!(server.poll(), None);

    server.received_max_data(200u32.into());
    assert_eq!(server.poll(), Some(StreamEvent::Writable { id: unlisted }));
    assert_eq!(server.poll(), Some(StreamEvent::Writable { id: listed }));
}

/// Verifies: REQ-QUIC-3. Technique: decision-table. Oracle: specification.
///
/// When the connection's window opens, a stream it blocked is told writable
/// only where it still takes writes: not once finished, nor once freed.
#[test]
fn a_stream_blocked_by_the_connection_is_told_writable_only_while_it_takes_writes() {
    let (mut server, ids) = server_with_streams(2, 0, Dir::Uni, 2);
    let state = ConnectionState::Established;
    let mut pending = Retransmits::default();
    for &id in &ids {
        let written = SendStream {
            id,
            state: &mut server,
            pending: &mut pending,
            conn_state: &state,
        }
        .write(b"hello");
        assert_eq!(written, Err(Unwritten::Blocked));
    }
    assert_eq!(server.connection_blocked, ids);
    let mut freed = SendStream {
        id: ids[0],
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    };
    freed.reset(0u32.into()).expect("the stream was not reset");
    server.reset_acked(ids[0]);
    SendStream {
        id: ids[1],
        state: &mut server,
        pending: &mut pending,
        conn_state: &state,
    }
    .finish()
    .expect("the stream is open");

    server.received_max_data(100u32.into());
    assert_eq!(server.poll(), None);
    assert_eq!(server.connection_blocked, []);
    assert!(
        server
            .send
            .get(&ids[1])
            .unwrap()
            .as_ref()
            .is_some_and(|stream| !stream.connection_blocked)
    );
}

/// Verifies: REQ-QUIC-3. Technique: partition. Oracle: specification.
///
/// The peer may send on no stream of this end's but a bidirectional one it
/// opened (RFC 9000 sections 2.1 and 19.8): data on one of its
/// unidirectional streams, or on a bidirectional one not opened, is a
/// stream state error.
#[test]
fn data_on_a_stream_the_peer_may_not_send_on_is_a_stream_state_error() {
    let mut client = make(Side::Client);
    let own_unidirectional = StreamId::new(Side::Client, Dir::Uni, 0);
    let unopened = StreamId::new(Side::Client, Dir::Bi, 0);
    for id in [own_unidirectional, unopened] {
        assert_eq!(
            client
                .received(first_frame(id, false, Bytes::from_static(b"abc")))
                .map_err(|error| error.code),
            Err(TransportErrorCode::STREAM_STATE_ERROR),
            "{id:?}"
        );
    }
    assert_eq!(client.data_recvd, 0);
}

/// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: invariant.
///
/// A frame naming a peer's stream beyond the limit opens no stream and
/// tells the application nothing; every caller refuses such a frame first,
/// and this holds even where one would not.
#[test]
fn a_frame_beyond_the_peers_stream_limit_opens_no_stream() {
    let mut client = make(Side::Client);
    client.on_stream_frame(true, StreamId::new(Side::Server, Dir::Bi, 500));
    assert_eq!(client.next_remote[Dir::Bi as usize], 0);
    assert_eq!(client.poll(), None);
}

/// Verifies: REQ-QUIC-3. Technique: scenario. Oracle: specification.
///
/// The peer's send half of a bidirectional stream made before the
/// transport parameters came takes their stream limit once they do.
#[test]
fn transport_parameters_set_the_limit_of_a_peers_stream_made_before_them() {
    let mut client = make(Side::Client);
    let id = StreamId::new(Side::Server, Dir::Bi, 0);
    assert_eq!(client.received_stop_sending(id, 0u32.into()), Ok(()));
    assert_eq!(
        client
            .send
            .get(&id)
            .unwrap()
            .as_ref()
            .map(|stream| stream.max_data),
        Some(0)
    );
    client.set_params(&TransportParameters {
        initial_max_stream_data_bidi_local: 500u32.into(),
        ..TransportParameters::default()
    });
    assert_eq!(
        client
            .send
            .get(&id)
            .unwrap()
            .as_ref()
            .map(|stream| stream.max_data),
        Some(500)
    );
}

/// Verifies: REQ-QUIC-3. Technique: state-transition. Oracle: specification.
///
/// The number of streams the peer may have open at once falls to a lowered
/// limit only as its streams are freed.
#[test]
fn the_concurrency_limit_reported_falls_only_as_streams_are_freed() {
    let mut client = make(Side::Client);
    assert_eq!(client.max_concurrent(Dir::Uni), 128);
    client.set_max_concurrent(Dir::Uni, 127u32.into());
    assert_eq!(client.max_concurrent(Dir::Uni), 128);
    let id = StreamId::new(Side::Server, Dir::Uni, 0);
    assert!(client.received(first_frame(id, true, Bytes::new())).is_ok());
    let mut pending = Retransmits::default();
    RecvStream {
        id,
        state: &mut client,
        pending: &mut pending,
    }
    .stop(0u32.into())
    .expect("the stream was not stopped");
    assert_eq!(client.max_concurrent(Dir::Uni), 127);
}

/// Verifies: REQ-QUIC-3. Technique: state-transition. Oracle: specification.
///
/// After quinn's `duplicate_reset_with_used_receive_window` (quinn
/// 815162be, after 0.11.19): a `RESET_STREAM` repeated, as loss recovery
/// repeats it until acknowledged (RFC 9000 section 13.3), takes no credit of
/// the connection's window a second time, though another stream used the
/// credit the first returned; one of another final size is still a
/// `FINAL_SIZE_ERROR` (section 4.5).
#[test]
fn a_repeated_reset_takes_no_credit_again_after_another_stream_used_the_window() {
    let mut client = StreamsState::new(
        Side::Client,
        128u32.into(),
        128u32.into(),
        1024 * 1024,
        100u32.into(),
        (1024 * 1024u32).into(),
    );
    let reset = |final_offset: u32| frame::ResetStream {
        id: StreamId::new(Side::Server, Dir::Uni, 0),
        error_code: 0u32.into(),
        final_offset: final_offset.into(),
    };
    // Reset before any of its data came: its final size counts against the
    // window, and is credited back at once, as none of it will be read: a
    // `MAX_DATA` is owed for it.
    assert_eq!(client.received_reset(reset(60)), Ok(ShouldTransmit(true)));
    assert_eq!(client.data_recvd, 60);
    assert_eq!(client.local_max_data, 160);

    // Another stream uses most of the window.
    assert!(
        client
            .received(frame::Stream {
                id: StreamId::new(Side::Server, Dir::Uni, 1),
                offset: 0,
                fin: false,
                data: Bytes::from_static(&[0; 80]),
            })
            .is_ok()
    );
    assert_eq!(client.data_recvd, 140);

    assert_eq!(client.received_reset(reset(60)), Ok(ShouldTransmit(false)));
    assert_eq!(client.data_recvd, 140);
    assert_eq!(client.local_max_data, 160);

    assert_eq!(
        client.received_reset(reset(61)).map_err(|error| error.code),
        Err(TransportErrorCode::FINAL_SIZE_ERROR)
    );
}

/// Verifies: REQ-QUIC-3. Technique: state-transition. Oracle: specification.
///
/// After quinn's `stop_after_reset_flow_control` (quinn 6c69f9f4, after
/// 0.11.19): a reset returns the connection's credit up to its final size,
/// and stopping the stream after it returns none again, so that the window
/// granted grows by what the peer sent and no more.
#[test]
fn stopping_a_reset_stream_returns_no_credit_a_second_time() {
    let mut client = make(Side::Client);
    let id = StreamId::new(Side::Server, Dir::Uni, 0);
    let initial_max = client.local_max_data;
    assert!(
        client
            .received(frame::Stream {
                id,
                offset: 0,
                fin: false,
                data: Bytes::from_static(&[0; 32]),
            })
            .is_ok()
    );
    assert!(
        client
            .received_reset(frame::ResetStream {
                id,
                error_code: 0u32.into(),
                final_offset: 48u32.into(),
            })
            .is_ok()
    );
    assert_eq!(client.local_max_data - initial_max, 48);

    let mut pending = Retransmits::default();
    assert!(
        RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        }
        .stop(0u32.into())
        .is_ok()
    );
    assert_eq!(client.local_max_data - initial_max, 48);
}

/// Verifies: REQ-QUIC-4. Technique: fault-injection. Oracle: invariant.
///
/// What the streams hold holds each receiving half to its own bound: one
/// half past it -- as only a broken flow control would let it, so filled
/// here past its window directly -- counts as over, though the two halves'
/// bounds summed still cover it, and what they hold is then not within.
#[test]
fn a_receiving_half_past_its_own_bound_is_over_though_the_sum_is_within() {
    let mut client = make(Side::Client);
    let ids = [0, 1].map(|index| StreamId::new(Side::Server, Dir::Uni, index));
    for id in ids {
        let frame = frame::Stream {
            id,
            offset: 0,
            fin: false,
            data: Bytes::from_static(&[1]),
        };
        assert!(client.received(frame).is_ok(), "{id:?} opens");
    }
    let held = client.held();
    assert_eq!(held.over, 0, "{held:?}");
    assert!(held.within(), "{held:?}");

    let window = client.stream_receive_window;
    let recv = client
        .recv
        .get_mut(&ids[0])
        .and_then(Option::as_mut)
        .and_then(StreamRecv::as_open_recv_mut)
        .expect("the first stream is open");
    let mut offset = window;
    while recv.assembler.held() <= recv.assembler.bound(window) {
        recv.assembler.insert(offset, &[7]);
        offset += 4_096;
    }
    let held = client.held();
    assert!(
        held.bytes <= held.bytes_bound,
        "{held:?}: the sums alone pass"
    );
    assert_eq!(held.over, 1, "{held:?}");
    assert!(!held.within(), "{held:?}");
}
