// SPDX-License-Identifier: Apache-2.0
//
// After quinn-proto 0.11.19's end-to-end tests (src/tests/mod.rs), under the
// MIT licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Ported for atomos as decision 0382 records.

//! quinn's end-to-end tests through two endpoints, by topic: streams,
//! datagrams, the path MTU and acknowledgement frequency, each a module,
//! driven through the harness of the crate's test module
//! ([`crate::tests::pair`]).

/// Streams end to end: data delivered in order and finished, streams reset
/// and stopped, opened implicitly, limited in number, and held to the
/// peer's flow-control credit, with each blocked frame sent once per limit.
mod streams {
    use std::sync::Arc;

    use crate::tests::pair::{Pair, endpoint_config, server_config};
    use crate::{
        ConnectionHandle, Dir, Event, FrameStats, ServerConfig, StreamEvent, StreamId,
        TransportConfig, Unfinished, Unread, Unwritten, VarInt,
    };

    /// What every stream test writes, unless it says otherwise.
    const MESSAGE: &[u8] = b"hello";

    /// The code a stream is reset or stopped with.
    const ERROR: VarInt = VarInt(42);

    /// A server's configuration whose transport `configure` changes.
    fn server_config_where(configure: impl FnOnce(&mut TransportConfig)) -> ServerConfig {
        let mut transport = TransportConfig::default();
        configure(&mut transport);
        let mut config = server_config();
        config.transport = Arc::new(transport);
        config
    }

    /// A connected pair whose server's transport `configure` changes.
    fn connected_where(
        configure: impl FnOnce(&mut TransportConfig),
    ) -> (Pair, ConnectionHandle, ConnectionHandle) {
        let mut pair = Pair::new(Arc::new(endpoint_config()), server_config_where(configure));
        let (client_handle, server_handle) = pair.connect();
        (pair, client_handle, server_handle)
    }

    /// Holds that `event` is the opening of a peer's stream of `dir`.
    fn assert_opened(event: Option<&Event>, dir: Dir) {
        assert!(
            matches!(event, Some(Event::Stream(StreamEvent::Opened { dir: opened })) if *opened == dir),
            "{event:?}"
        );
    }

    /// Holds that `event` is the end of sending on `stream`, all of it
    /// acknowledged.
    fn assert_finished(event: Option<&Event>, stream: StreamId) {
        assert!(
            matches!(event, Some(Event::Stream(StreamEvent::Finished { id })) if *id == stream),
            "{event:?}"
        );
    }

    /// Holds that the server's side of `stream` reads `expected` at offset 0,
    /// and then the stream's end where `then_end`.
    fn assert_server_reads(
        pair: &mut Pair,
        server_handle: ConnectionHandle,
        stream: StreamId,
        expected: &[u8],
        then_end: bool,
    ) {
        let mut receiving = pair.server_receive(server_handle, stream);
        let mut chunks = receiving.read(false).expect("the stream is readable");
        let chunk = chunks.next(usize::MAX);
        assert!(
            matches!(&chunk, Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == expected),
            "{chunk:?}"
        );
        if then_end {
            let end = chunks.next(usize::MAX);
            assert!(matches!(end, Ok(None)), "{end:?}");
        }
        let _ = chunks.release();
    }

    /// Reads the server's side of `stream` until it would block; answers how
    /// many bytes it read.
    fn read_until_blocked(
        pair: &mut Pair,
        server_handle: ConnectionHandle,
        stream: StreamId,
    ) -> usize {
        let mut read = 0;
        let mut receiving = pair.server_receive(server_handle, stream);
        let mut chunks = receiving.read(true).expect("the stream is readable");
        loop {
            match chunks.next(usize::MAX) {
                Ok(Some(chunk)) => read += chunk.bytes.len(),
                Ok(None) => panic!("the stream ended"),
                Err(Unread::Blocked) => break,
                Err(error) => panic!("{}", atomos_error::said(&error)),
            }
        }
        let _ = chunks.release();
        read
    }

    /// Verifies: REQ-QUIC-2. Technique: scenario. Oracle: specification.
    ///
    /// A unidirectional stream written and finished reaches the server whole,
    /// its end after it; the client is told it finished, and no end keeps a
    /// sending stream.
    #[test]
    fn a_finished_unidirectional_stream_delivers_its_data_and_reports_finished_to_the_sender() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(MESSAGE)
            .expect("the stream takes the write");
        assert_eq!(pair.client_streams(client_handle).send_streams(), 1);
        pair.client_send(client_handle, stream)
            .finish()
            .expect("the stream finishes");
        pair.drive();

        assert_finished(
            pair.client_connection(client_handle).poll().as_ref(),
            stream,
        );
        assert!(pair.client_connection(client_handle).poll().is_none());
        assert_eq!(pair.client_streams(client_handle).send_streams(), 0);
        assert_eq!(pair.server_streams(server_handle).send_streams(), 0);
        assert_opened(
            pair.server_connection(server_handle).poll().as_ref(),
            Dir::Uni,
        );
        // A stream that only receives is told no `Finished`.
        assert_eq!(pair.server_streams(server_handle).send_streams(), 0);
        assert_eq!(
            pair.server_streams(server_handle).accept(Dir::Uni),
            Some(stream)
        );
        assert!(pair.server_connection(server_handle).poll().is_none());
        assert_server_reads(&mut pair, server_handle, stream, MESSAGE, true);
    }

    /// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
    ///
    /// A stream its sender resets reads as reset, with the sender's code.
    #[test]
    fn a_reset_stream_reports_the_reset_code_to_the_reader() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(MESSAGE)
            .expect("the stream takes the write");
        pair.drive();
        pair.client_send(client_handle, stream)
            .reset(ERROR)
            .expect("the stream resets");
        pair.drive();

        assert_opened(
            pair.server_connection(server_handle).poll().as_ref(),
            Dir::Uni,
        );
        assert_eq!(
            pair.server_streams(server_handle).accept(Dir::Uni),
            Some(stream)
        );
        let mut receiving = pair.server_receive(server_handle, stream);
        let mut chunks = receiving.read(false).expect("the stream is readable");
        assert_eq!(chunks.next(usize::MAX), Err(Unread::Reset(ERROR)));
        let _ = chunks.release();
        assert!(pair.client_connection(client_handle).poll().is_none());
    }

    /// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
    ///
    /// Once the receiver stops a stream, the sender's writes and its finish
    /// fail with the receiver's code.
    #[test]
    fn a_stopped_stream_refuses_further_writes_and_finish_with_the_stop_code() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(MESSAGE)
            .expect("the stream takes the write");
        pair.drive();
        pair.server_receive(server_handle, stream)
            .stop(ERROR)
            .expect("the stream stops");
        pair.drive();

        assert_opened(
            pair.server_connection(server_handle).poll().as_ref(),
            Dir::Uni,
        );
        assert_eq!(
            pair.server_streams(server_handle).accept(Dir::Uni),
            Some(stream)
        );
        assert_eq!(
            pair.client_send(client_handle, stream).write(b"foo"),
            Err(Unwritten::Stopped(ERROR))
        );
        assert_eq!(
            pair.client_send(client_handle, stream).finish(),
            Err(Unfinished::Stopped(ERROR))
        );
    }

    /// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
    ///
    /// With one concurrent unidirectional stream allowed, the client cannot
    /// open a second until the server's application has taken the first and
    /// the server granted another.
    #[test]
    fn a_peer_cannot_open_more_unidirectional_streams_than_allowed_until_one_is_consumed() {
        let (mut pair, client_handle, server_handle) = connected_where(|transport| {
            transport.max_concurrent_uni_streams(1u32.into());
        });
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("the first stream opens");
        assert_eq!(
            pair.client_streams(client_handle).open(Dir::Uni),
            None,
            "only one stream is allowed at a time"
        );
        pair.client_send(client_handle, stream)
            .write(MESSAGE)
            .expect("the stream takes the write");
        pair.client_send(client_handle, stream)
            .finish()
            .expect("the stream finishes");
        pair.drive();
        assert_finished(
            pair.client_connection(client_handle).poll().as_ref(),
            stream,
        );
        assert_eq!(
            pair.client_streams(client_handle).open(Dir::Uni),
            None,
            "the server grants no credit before its application took the stream"
        );
        assert_opened(
            pair.server_connection(server_handle).poll().as_ref(),
            Dir::Uni,
        );
        assert_eq!(
            pair.server_streams(server_handle).accept(Dir::Uni),
            Some(stream)
        );
        assert_server_reads(&mut pair, server_handle, stream, MESSAGE, true);

        // Only now that its application has the stream does the server send
        // MAX_STREAMS.
        pair.drive();
        let event = pair.client_connection(client_handle).poll();
        assert!(
            matches!(
                event,
                Some(Event::Stream(StreamEvent::Available { dir: Dir::Uni }))
            ),
            "{event:?}"
        );
        assert!(pair.client_connection(client_handle).poll().is_none());

        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("the granted stream opens");
        pair.client_send(client_handle, stream)
            .finish()
            .expect("the stream finishes");
        pair.drive();
        assert_opened(
            pair.server_connection(server_handle).poll().as_ref(),
            Dir::Uni,
        );
        assert_eq!(
            pair.server_streams(server_handle).accept(Dir::Uni),
            Some(stream)
        );
        assert!(pair.server_connection(server_handle).poll().is_none());
        let mut receiving = pair.server_receive(server_handle, stream);
        let mut chunks = receiving.read(false).expect("the stream is readable");
        assert_eq!(chunks.next(usize::MAX), Ok(None));
        let _ = chunks.release();
    }

    /// Fills a window of 10 bytes -- the connection's or the stream's, as
    /// `configure` sets -- runs into it twice, then again after the server's
    /// reading raised it, holding the blocked frames `count` counts to one per
    /// limit; answers the frames the client sent.
    fn run_into_a_ten_byte_window_twice(
        configure: impl FnOnce(&mut TransportConfig),
        count: impl Fn(&FrameStats) -> u64,
    ) -> FrameStats {
        let (mut pair, client_handle, server_handle) = connected_where(configure);
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        assert_eq!(
            pair.client_send(client_handle, stream)
                .write(b"0123456789ab"),
            Ok(10)
        );
        assert_eq!(
            pair.client_send(client_handle, stream).write(b"c"),
            Err(Unwritten::Blocked)
        );
        pair.drive();
        assert_eq!(
            count(&pair.client_connection(client_handle).stats().frame_tx),
            1
        );
        assert_eq!(
            count(&pair.server_connection(server_handle).stats().frame_rx),
            1
        );

        // Being refused again at the same limit sends no second frame.
        assert_eq!(
            pair.client_send(client_handle, stream).write(b"c"),
            Err(Unwritten::Blocked)
        );
        pair.drive();
        assert_eq!(
            count(&pair.client_connection(client_handle).stats().frame_tx),
            1
        );

        // Running into the raised limit is said again.
        assert_eq!(
            pair.server_streams(server_handle).accept(Dir::Uni),
            Some(stream)
        );
        let mut receiving = pair.server_receive(server_handle, stream);
        let mut chunks = receiving.read(true).expect("the stream is readable");
        let chunk = chunks.next(usize::MAX);
        assert!(
            matches!(&chunk, Ok(Some(chunk)) if chunk.bytes.len() == 10),
            "{chunk:?}"
        );
        let _ = chunks.release();
        pair.drive();
        assert_eq!(
            pair.client_send(client_handle, stream)
                .write(b"0123456789ab"),
            Ok(10)
        );
        assert_eq!(
            pair.client_send(client_handle, stream).write(b"c"),
            Err(Unwritten::Blocked)
        );
        pair.drive();
        let frames = pair.client_connection(client_handle).stats().frame_tx;
        assert_eq!(count(&frames), 2);
        frames
    }

    /// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
    ///
    /// `DATA_BLOCKED` is sent once at the connection's limit, not again at the
    /// same limit, and once more at the limit raised; no `STREAM_DATA_BLOCKED`
    /// goes with it.
    #[test]
    fn a_sender_reports_data_blocked_once_per_connection_flow_control_limit() {
        let frames = run_into_a_ten_byte_window_twice(
            |transport| {
                transport.receive_window(10u32.into());
            },
            |frames| frames.data_blocked,
        );
        assert_eq!(frames.stream_data_blocked, 0);
    }

    /// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
    ///
    /// `STREAM_DATA_BLOCKED` is sent once at the stream's limit, not again at
    /// the same limit, and once more at the limit raised; no `DATA_BLOCKED`
    /// goes with it.
    #[test]
    fn a_sender_reports_stream_data_blocked_once_per_stream_flow_control_limit() {
        let frames = run_into_a_ten_byte_window_twice(
            |transport| {
                transport.stream_receive_window(10u32.into());
            },
            |frames| frames.stream_data_blocked,
        );
        assert_eq!(frames.data_blocked, 0);
    }

    /// Verifies: REQ-QUIC-3. Technique: partition. Oracle: specification.
    ///
    /// A small write under the default windows sends no blocked frame.
    #[test]
    fn no_blocked_frame_is_sent_while_writes_stay_under_the_flow_control_limits() {
        let mut pair = Pair::default();
        let (client_handle, _) = pair.connect();
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(b"hi")
            .expect("the stream takes the write");
        pair.drive();
        let frames = pair.client_connection(client_handle).stats().frame_tx;
        assert_eq!(frames.data_blocked, 0);
        assert_eq!(frames.stream_data_blocked, 0);
    }

    /// Verifies: REQ-QUIC-3. Technique: partition. Oracle: specification.
    ///
    /// Running out of the sender's own send window is no limit of the peer's,
    /// and sends no `DATA_BLOCKED`.
    #[test]
    fn running_out_of_the_local_send_window_sends_no_data_blocked_frame() {
        let mut pair = Pair::default();
        let (client_handle, _) = pair.connect();
        pair.client_connection(client_handle).set_send_window(5);
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        assert_eq!(
            pair.client_send(client_handle, stream).write(b"0123456789"),
            Ok(5)
        );
        assert_eq!(
            pair.client_send(client_handle, stream).write(b"x"),
            Err(Unwritten::Blocked)
        );
        pair.drive();
        assert_eq!(
            pair.client_connection(client_handle)
                .stats()
                .frame_tx
                .data_blocked,
            0
        );
    }

    /// Verifies: REQ-QUIC-3. Technique: state-transition. Oracle: specification.
    ///
    /// A `DATA_BLOCKED` queued but not yet sent is dropped when the peer raises
    /// the limit first.
    #[test]
    fn a_queued_data_blocked_frame_is_dropped_when_the_peer_raises_the_limit_first() {
        let (mut pair, client_handle, server_handle) = connected_where(|transport| {
            transport.receive_window(10u32.into());
        });
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        assert_eq!(
            pair.client_send(client_handle, stream)
                .write(b"0123456789ab"),
            Ok(10)
        );
        assert_eq!(
            pair.client_send(client_handle, stream).write(b"c"),
            Err(Unwritten::Blocked)
        );
        pair.server_connection(server_handle)
            .set_receive_window(100u32.into());
        pair.drive_server();
        pair.drive();
        assert_eq!(
            pair.client_connection(client_handle)
                .stats()
                .frame_tx
                .data_blocked,
            0
        );
    }

    /// Verifies: REQ-QUIC-3. Technique: state-transition. Oracle: specification.
    ///
    /// A `STREAM_DATA_BLOCKED` queued but not yet sent is dropped when its
    /// stream is reset; the reset goes.
    #[test]
    fn a_queued_stream_data_blocked_frame_is_dropped_when_the_stream_is_reset() {
        let (mut pair, client_handle, _) = connected_where(|transport| {
            transport.stream_receive_window(10u32.into());
        });
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        assert_eq!(
            pair.client_send(client_handle, stream)
                .write(b"0123456789ab"),
            Ok(10)
        );
        assert_eq!(
            pair.client_send(client_handle, stream).write(b"c"),
            Err(Unwritten::Blocked)
        );
        pair.client_send(client_handle, stream)
            .reset(0u32.into())
            .expect("the stream resets");
        pair.drive();
        let frames = pair.client_connection(client_handle).stats().frame_tx;
        assert_eq!(frames.stream_data_blocked, 0);
        assert_eq!(frames.reset_stream, 1);
    }

    /// Verifies: REQ-QUIC-2, REQ-QUIC-3. Technique: fault-injection. Oracle: specification.
    ///
    /// A `DATA_BLOCKED` lost while its sender is still blocked is sent again
    /// and reaches the peer.
    #[test]
    fn a_lost_data_blocked_frame_is_retransmitted_while_still_blocked() {
        let (mut pair, client_handle, server_handle) = connected_where(|transport| {
            transport.receive_window(10u32.into());
        });
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        assert_eq!(
            pair.client_send(client_handle, stream)
                .write(b"0123456789ab"),
            Ok(10)
        );
        assert_eq!(
            pair.client_send(client_handle, stream).write(b"c"),
            Err(Unwritten::Blocked)
        );
        pair.drive_client();
        pair.server.inbound.clear();
        pair.drive();
        // A probe timeout may send several probes, each with the frame: it was
        // sent again and it arrived.
        assert!(
            pair.client_connection(client_handle)
                .stats()
                .frame_tx
                .data_blocked
                > 1
        );
        assert!(
            pair.server_connection(server_handle)
                .stats()
                .frame_rx
                .data_blocked
                > 0
        );
    }

    /// Writes past a window of 2,000 bytes, the connection's or the stream's as
    /// `configure` sets: a stream reset before it is read, then one read until
    /// it blocks, twice, each time exactly the window.
    fn writes_stop_at_a_window_of_two_thousand_bytes(configure: impl FnOnce(&mut TransportConfig)) {
        const WINDOW: usize = 2000;
        let (mut pair, client_handle, server_handle) = connected_where(configure);
        let message = vec![0xab; WINDOW + 10];

        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        assert_eq!(
            pair.client_send(client_handle, stream).write(&message),
            Ok(WINDOW)
        );
        assert_eq!(
            pair.client_send(client_handle, stream)
                .write(&message[WINDOW..]),
            Err(Unwritten::Blocked)
        );
        pair.drive();
        pair.client_send(client_handle, stream)
            .reset(ERROR)
            .expect("the stream resets");
        pair.drive();
        let mut receiving = pair.server_receive(server_handle, stream);
        let mut chunks = receiving.read(true).expect("the stream is readable");
        assert_eq!(chunks.next(usize::MAX).err(), Some(Unread::Reset(ERROR)));
        let _ = chunks.release();

        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        for _ in 0..2 {
            assert_eq!(
                pair.client_send(client_handle, stream).write(&message),
                Ok(WINDOW)
            );
            assert_eq!(
                pair.client_send(client_handle, stream)
                    .write(&message[WINDOW..]),
                Err(Unwritten::Blocked)
            );
            pair.drive();
            assert_eq!(read_until_blocked(&mut pair, server_handle, stream), WINDOW);
            pair.drive();
        }
    }

    /// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
    ///
    /// Writes stop at the stream's receive window, a reset stream gives its
    /// credit back, and the window opens again as the receiver reads.
    #[test]
    fn stream_flow_control_limits_writes_to_the_stream_window_and_reopens_after_reading() {
        writes_stop_at_a_window_of_two_thousand_bytes(|transport| {
            transport.stream_receive_window(2000u32.into());
        });
    }

    /// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
    ///
    /// Writes stop at the connection's receive window, a reset stream gives its
    /// credit back, and the window opens again as the receiver reads.
    #[test]
    fn connection_flow_control_limits_writes_to_the_connection_window_and_reopens_after_reading() {
        writes_stop_at_a_window_of_two_thousand_bytes(|transport| {
            transport.receive_window(2000u32.into());
        });
    }

    /// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
    ///
    /// `STOP_SENDING` on a bidirectional stream the client never wrote to opens
    /// it at the server, whose writes then fail with the client's code.
    #[test]
    fn stop_sending_on_an_unused_bidirectional_stream_opens_it_at_the_peer_and_stops_its_writes() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        assert_eq!(pair.client_streams(client_handle).send_streams(), 0);
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Bi)
            .expect("a stream opens");
        assert_eq!(pair.client_streams(client_handle).send_streams(), 1);
        pair.client_receive(client_handle, stream)
            .stop(ERROR)
            .expect("the stream stops");
        pair.drive();

        assert_opened(
            pair.server_connection(server_handle).poll().as_ref(),
            Dir::Bi,
        );
        assert_eq!(pair.server_streams(server_handle).send_streams(), 0);
        assert_eq!(
            pair.server_streams(server_handle).accept(Dir::Bi),
            Some(stream)
        );
        assert_eq!(pair.server_streams(server_handle).send_streams(), 1);
        let mut receiving = pair.server_receive(server_handle, stream);
        let mut chunks = receiving.read(false).expect("the stream is readable");
        assert_eq!(chunks.next(usize::MAX), Err(Unread::Blocked));
        let _ = chunks.release();

        assert_eq!(
            pair.server_send(server_handle, stream).write(b"foo"),
            Err(Unwritten::Stopped(ERROR))
        );
        let event = pair.server_connection(server_handle).poll();
        assert!(
            matches!(
                event,
                Some(Event::Stream(StreamEvent::Stopped {
                    error_code: ERROR,
                    ..
                }))
            ),
            "{event:?}"
        );
        assert!(pair.server_connection(server_handle).poll().is_none());
    }

    /// Verifies: REQ-QUIC-2. Technique: scenario. Oracle: specification.
    ///
    /// Data on the second stream a client opened opens both at the server, in
    /// order.
    #[test]
    fn writing_to_a_later_stream_opens_all_earlier_streams_at_the_peer() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        let first = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        let second = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, second)
            .write(MESSAGE)
            .expect("the stream takes the write");
        pair.drive();
        assert_opened(
            pair.server_connection(server_handle).poll().as_ref(),
            Dir::Uni,
        );
        assert_eq!(
            pair.server_streams(server_handle).accept(Dir::Uni),
            Some(first)
        );
        assert_eq!(
            pair.server_streams(server_handle).accept(Dir::Uni),
            Some(second)
        );
        assert_eq!(pair.server_streams(server_handle).accept(Dir::Uni), None);
    }

    /// Verifies: REQ-QUIC-2. Technique: fault-injection. Oracle: specification.
    ///
    /// A FIN acknowledged before the receiver's flow-control updates, held back
    /// and sent after, still finishes the stream at both ends.
    #[test]
    fn a_fin_acknowledged_before_reordered_flow_control_updates_still_finishes_the_stream() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(MESSAGE)
            .expect("the stream takes the write");
        pair.drive_client();
        let (now, client_address) = (pair.time, pair.client.address);
        pair.server.drive(now, client_address);

        // Reading issues flow-control credit, which is held back.
        assert_server_reads(&mut pair, server_handle, stream, MESSAGE, false);
        pair.server.drive(now, client_address);
        pair.server.delay_outbound();

        pair.client_send(client_handle, stream)
            .finish()
            .expect("the stream finishes");
        pair.drive_client();
        pair.server.drive(now, client_address);
        pair.server.finish_delay();
        pair.drive();

        assert_finished(
            pair.client_connection(client_handle).poll().as_ref(),
            stream,
        );
        assert!(pair.client_connection(client_handle).poll().is_none());
        assert_opened(
            pair.server_connection(server_handle).poll().as_ref(),
            Dir::Uni,
        );
        assert_eq!(
            pair.server_streams(server_handle).accept(Dir::Uni),
            Some(stream)
        );
        let mut receiving = pair.server_receive(server_handle, stream);
        let mut chunks = receiving.read(false).expect("the stream is readable");
        assert_eq!(chunks.next(usize::MAX), Ok(None));
        let _ = chunks.release();
    }

    /// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
    ///
    /// Finishing a stream its receiver already stopped fails with the
    /// receiver's code.
    #[test]
    fn finishing_a_stream_the_peer_has_stopped_fails_with_the_stop_code() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(MESSAGE)
            .expect("the stream takes the write");
        pair.drive();
        pair.server_receive(server_handle, stream)
            .stop(ERROR)
            .expect("the stream stops");
        pair.drive();
        assert_eq!(
            pair.client_send(client_handle, stream).finish(),
            Err(Unfinished::Stopped(ERROR))
        );
    }

    /// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
    ///
    /// A `STOP_SENDING` that arrives while the sender finishes tells the sender
    /// the stream was stopped, with the receiver's code.
    #[test]
    fn a_stop_arriving_while_finishing_reports_stopped_to_the_sender() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(MESSAGE)
            .expect("the stream takes the write");
        pair.drive();
        assert_eq!(
            pair.server_streams(server_handle).accept(Dir::Uni),
            Some(stream)
        );
        pair.server_receive(server_handle, stream)
            .stop(ERROR)
            .expect("the stream stops");
        pair.drive_server();
        pair.client_send(client_handle, stream)
            .finish()
            .expect("the stream finishes");
        pair.drive_client();
        let event = pair.client_connection(client_handle).poll();
        assert!(
            matches!(
                event,
                Some(Event::Stream(StreamEvent::Stopped { id, error_code: ERROR })) if id == stream
            ),
            "{event:?}"
        );
    }

    /// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
    ///
    /// The sender is told a stream finished only once its FIN is acknowledged,
    /// not when the data before it is.
    #[test]
    fn finished_is_reported_only_after_the_fin_itself_is_acknowledged() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(MESSAGE)
            .expect("the stream takes the write");
        pair.drive_client();
        pair.drive_server();

        assert_opened(
            pair.server_connection(server_handle).poll().as_ref(),
            Dir::Uni,
        );
        assert!(pair.server_connection(server_handle).poll().is_none());
        assert_eq!(
            pair.server_streams(server_handle).accept(Dir::Uni),
            Some(stream)
        );
        let mut receiving = pair.server_receive(server_handle, stream);
        let mut chunks = receiving.read(false).expect("the stream is readable");
        let chunk = chunks.next(usize::MAX);
        assert!(
            matches!(&chunk, Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MESSAGE),
            "{chunk:?}"
        );
        assert_eq!(chunks.next(usize::MAX), Err(Unread::Blocked));
        let _ = chunks.release();

        // Finished before the data's acknowledgement came; the FIN goes as the
        // acknowledgement comes, and is not yet acknowledged itself.
        pair.client_send(client_handle, stream)
            .finish()
            .expect("the stream finishes");
        pair.drive_client();
        assert!(pair.client_connection(client_handle).poll().is_none());
        pair.drive();
        assert_finished(
            pair.client_connection(client_handle).poll().as_ref(),
            stream,
        );
        let mut receiving = pair.server_receive(server_handle, stream);
        let mut chunks = receiving.read(false).expect("the stream is readable");
        assert_eq!(chunks.next(usize::MAX), Ok(None));
        let _ = chunks.release();
    }

    /// Verifies: REQ-QUIC-2. Technique: fault-injection. Oracle: specification.
    ///
    /// The sender is not told a stream finished while data before the FIN is
    /// unacknowledged, though the FIN is; once the lost data is retransmitted,
    /// it is, and the receiver reads it all.
    #[test]
    fn finished_is_not_reported_while_earlier_stream_data_is_unacknowledged() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(MESSAGE)
            .expect("the stream takes the write");
        pair.drive_client();
        pair.server.inbound.clear();

        pair.client_send(client_handle, stream)
            .finish()
            .expect("the stream finishes");
        pair.drive_client();
        pair.drive_server();
        pair.drive_client();
        assert!(pair.client_connection(client_handle).poll().is_none());
        pair.drive();
        assert_finished(
            pair.client_connection(client_handle).poll().as_ref(),
            stream,
        );
        assert_opened(
            pair.server_connection(server_handle).poll().as_ref(),
            Dir::Uni,
        );
        assert_eq!(
            pair.server_streams(server_handle).accept(Dir::Uni),
            Some(stream)
        );
        assert_server_reads(&mut pair, server_handle, stream, MESSAGE, true);
    }

    /// Verifies: REQ-QUIC-3. Technique: scenario. Oracle: specification.
    ///
    /// With one concurrent bidirectional stream allowed, three rounds of a
    /// request and its response each on a stream of its own succeed.
    #[test]
    fn request_and_response_streams_can_be_repeated_beyond_the_initial_stream_limit() {
        const REQUEST: &[u8] = b"hello";
        const RESPONSE: &[u8] = b"world";
        let (mut pair, client_handle, server_handle) = connected_where(|transport| {
            transport.max_concurrent_bidi_streams(1u32.into());
        });
        for _ in 0..3 {
            let stream = pair
                .client_streams(client_handle)
                .open(Dir::Bi)
                .expect("a stream opens");
            pair.client_send(client_handle, stream)
                .write(REQUEST)
                .expect("the stream takes the write");
            pair.client_send(client_handle, stream)
                .finish()
                .expect("the stream finishes");
            pair.drive();

            assert_eq!(
                pair.server_streams(server_handle).accept(Dir::Bi),
                Some(stream)
            );
            assert_server_reads(&mut pair, server_handle, stream, REQUEST, true);
            pair.server_send(server_handle, stream)
                .write(RESPONSE)
                .expect("the stream takes the write");
            pair.server_send(server_handle, stream)
                .finish()
                .expect("the stream finishes");
            pair.drive();

            let mut receiving = pair.client_receive(client_handle, stream);
            let mut chunks = receiving.read(false).expect("the stream is readable");
            let chunk = chunks.next(usize::MAX);
            assert!(
                matches!(&chunk, Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == RESPONSE),
                "{chunk:?}"
            );
            assert_eq!(chunks.next(usize::MAX), Ok(None));
            let _ = chunks.release();
        }
    }
}

/// Unreliable datagrams end to end (RFC 9221): delivered at most once,
/// bounded by both ends' buffers -- each datagram's bookkeeping counted --
/// refused where too large or unsupported, and dropped where a path no
/// longer carries them, the sender then told it may send again.
mod datagrams {
    use std::{iter, mem::size_of, sync::Arc};

    use bytes::Bytes;

    use crate::tests::pair::{
        Pair, client_config, client_config_with_deterministic_packet_numbers, endpoint_config,
        next_client_port, server_config,
    };
    use crate::{
        ClientConfig, Datagram, DatagramEvent, Event, TransportConfig, Unsent, frame::FrameStruct,
    };

    /// Bytes of payload two datagrams of a test's window share.
    const PAYLOAD_WINDOW: usize = 100;

    /// The bookkeeping of two datagrams in a buffer.
    const METADATA_WINDOW: usize = 2 * size_of::<Datagram>();

    /// A buffer that holds two datagrams of a third of the payload window.
    const WINDOW: usize = PAYLOAD_WINDOW + METADATA_WINDOW;

    /// A client's configuration whose datagram send buffer holds `size` bytes.
    fn client_config_with_send_buffer(size: usize) -> ClientConfig {
        let mut config = client_config();
        let mut transport = TransportConfig::default();
        transport.datagram_send_buffer_size(size);
        config.transport_config(Arc::new(transport));
        config
    }

    /// Verifies: REQ-QUIC-2. Technique: scenario. Oracle: specification.
    ///
    /// A datagram the client sends reaches the server, which is told one came,
    /// once.
    #[test]
    fn an_unreliable_datagram_sent_by_the_client_is_received_by_the_server() {
        const DATA: &[u8] = b"whee";
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        assert!(pair.server_connection(server_handle).poll().is_none());
        assert!(
            pair.client_datagrams(client_handle)
                .max_size()
                .is_some_and(|size| size > 0)
        );
        pair.client_datagrams(client_handle)
            .send(DATA.into(), true)
            .expect("the datagram is queued");
        pair.drive();
        let event = pair.server_connection(server_handle).poll();
        assert!(matches!(event, Some(Event::DatagramReceived)), "{event:?}");
        assert_eq!(
            pair.server_datagrams(server_handle).recv().as_deref(),
            Some(DATA)
        );
        assert_eq!(pair.server_datagrams(server_handle).recv(), None);
    }

    /// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
    ///
    /// A receive buffer sized for two datagrams drops the oldest of three, and
    /// the largest datagram the client may send is the buffer less a frame's
    /// bound.
    #[test]
    fn a_full_datagram_receive_buffer_drops_the_oldest_datagrams() {
        const DATA1: &[u8] = &[0xab; (PAYLOAD_WINDOW / 3) + 1];
        const DATA2: &[u8] = &[0xbc; (PAYLOAD_WINDOW / 3) + 1];
        const DATA3: &[u8] = &[0xcd; (PAYLOAD_WINDOW / 3) + 1];
        let mut config = server_config();
        config.transport = Arc::new(TransportConfig {
            datagram_receive_buffer_size: Some(WINDOW),
            ..TransportConfig::default()
        });
        let mut pair = Pair::new(Arc::new(endpoint_config()), config);
        let (client_handle, server_handle) = pair.connect();
        assert!(pair.server_connection(server_handle).poll().is_none());
        assert_eq!(
            pair.client_datagrams(client_handle).max_size(),
            Some(WINDOW - Datagram::SIZE_BOUND)
        );

        for data in [DATA1, DATA2, DATA3] {
            pair.client_datagrams(client_handle)
                .send(data.into(), true)
                .expect("the datagram is queued");
        }
        pair.drive();
        let event = pair.server_connection(server_handle).poll();
        assert!(matches!(event, Some(Event::DatagramReceived)), "{event:?}");
        assert_eq!(
            pair.server_datagrams(server_handle).recv().as_deref(),
            Some(DATA2)
        );
        assert_eq!(
            pair.server_datagrams(server_handle).recv().as_deref(),
            Some(DATA3)
        );
        assert_eq!(pair.server_datagrams(server_handle).recv(), None);

        pair.client_datagrams(client_handle)
            .send(DATA1.into(), true)
            .expect("the datagram is queued");
        pair.drive();
        assert_eq!(
            pair.server_datagrams(server_handle).recv().as_deref(),
            Some(DATA1)
        );
        assert_eq!(pair.server_datagrams(server_handle).recv(), None);
    }

    /// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
    ///
    /// A send buffer for two datagrams, their bookkeeping counted, kept full by
    /// ten sends that may drop: each evicts the oldest, and the last two
    /// arrive.
    #[test]
    fn a_full_datagram_send_buffer_evicts_the_oldest_datagrams_when_dropping_is_allowed() {
        const LENGTH: usize = (PAYLOAD_WINDOW / 3) + 1;
        let mut pair = Pair::default();
        let (client_handle, server_handle) =
            pair.connect_with(client_config_with_send_buffer(WINDOW));
        assert!(pair.server_connection(server_handle).poll().is_none());
        for value in 0..10u8 {
            pair.client_datagrams(client_handle)
                .send(vec![value; LENGTH].into(), true)
                .expect("the datagram is queued");
        }
        pair.drive();
        let event = pair.server_connection(server_handle).poll();
        assert!(matches!(event, Some(Event::DatagramReceived)), "{event:?}");
        for value in 8..10u8 {
            assert_eq!(
                pair.server_datagrams(server_handle).recv(),
                Some(Bytes::from(vec![value; LENGTH]))
            );
        }
        assert_eq!(pair.server_datagrams(server_handle).recv(), None);
    }

    /// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
    ///
    /// A datagram exactly as large as the send buffer's room said evicts none
    /// queued before it: all three arrive.
    #[test]
    fn a_datagram_filling_the_reported_send_buffer_space_evicts_nothing() {
        let mut pair = Pair::default();
        let config = client_config_with_send_buffer(100 + 3 * size_of::<Datagram>());
        let (client_handle, server_handle) = pair.connect_with(config);
        let first = Bytes::from_static(&[1; 7]);
        let second = Bytes::from_static(&[2; 2]);
        for data in [&first, &second] {
            pair.client_datagrams(client_handle)
                .send(data.clone(), true)
                .expect("the datagram is queued");
        }
        let available = pair.client_datagrams(client_handle).send_buffer_space();
        assert!(available > 0);
        let third = Bytes::from(vec![3; available]);
        pair.client_datagrams(client_handle)
            .send(third.clone(), true)
            .expect("the datagram is queued");
        pair.drive();
        for data in [first, second, third] {
            assert_eq!(pair.server_datagrams(server_handle).recv(), Some(data));
        }
        assert_eq!(pair.server_datagrams(server_handle).recv(), None);
    }

    /// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
    ///
    /// A datagram larger than the whole send buffer is refused as too large,
    /// whether it may drop others or not.
    #[test]
    fn a_datagram_larger_than_the_send_buffer_is_refused_as_too_large() {
        let mut pair = Pair::default();
        let config = client_config_with_send_buffer(1 + size_of::<Datagram>());
        let (client_handle, _) = pair.connect_with(config);
        for drop in [true, false] {
            assert_eq!(
                pair.client_datagrams(client_handle)
                    .send(Bytes::from_static(&[0; 2]), drop),
                Err(Unsent::TooLarge)
            );
        }
    }

    /// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
    ///
    /// At send buffers around one datagram's bookkeeping -- none, one byte
    /// less, exactly, one byte more -- an empty datagram is refused where its
    /// bookkeeping does not fit, one exactly fitting is taken, and one a byte
    /// larger is refused without losing the one queued.
    #[test]
    fn the_datagram_send_buffer_counts_per_datagram_metadata_at_its_boundaries() {
        for window in [
            0,
            size_of::<Datagram>() - 1,
            size_of::<Datagram>(),
            size_of::<Datagram>() + 1,
        ] {
            for drop in [true, false] {
                let mut pair = Pair::default();
                let (client_handle, server_handle) =
                    pair.connect_with(client_config_with_send_buffer(window));
                let Some(capacity) = window.checked_sub(size_of::<Datagram>()) else {
                    assert_eq!(
                        pair.client_datagrams(client_handle)
                            .send(Bytes::new(), drop),
                        Err(Unsent::TooLarge)
                    );
                    continue;
                };
                let data = Bytes::from(vec![0xab; capacity]);
                pair.client_datagrams(client_handle)
                    .send(data.clone(), drop)
                    .expect("the datagram is queued");
                assert_eq!(
                    pair.client_datagrams(client_handle)
                        .send(vec![0; capacity + 1].into(), drop),
                    Err(Unsent::TooLarge)
                );
                pair.drive();
                assert_eq!(pair.server_datagrams(server_handle).recv(), Some(data));
                assert_eq!(pair.server_datagrams(server_handle).recv(), None);
            }
        }
    }

    /// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
    ///
    /// A send that may not drop others, into a full send buffer, is handed back
    /// blocked, until the queue drains; nothing queued is lost.
    #[test]
    fn a_full_datagram_send_buffer_blocks_without_dropping_until_it_drains() {
        const LENGTH: usize = 4;
        let mut pair = Pair::default();
        let config = client_config_with_send_buffer(2 * (LENGTH + size_of::<Datagram>()));
        let (client_handle, server_handle) = pair.connect_with(config);
        for value in 0..2u8 {
            pair.client_datagrams(client_handle)
                .send(vec![value; LENGTH].into(), false)
                .expect("the datagram is queued");
        }
        let data = Bytes::from_static(&[2; LENGTH]);
        assert_eq!(
            pair.client_datagrams(client_handle)
                .send(data.clone(), false),
            Err(Unsent::Blocked(data.clone()))
        );
        pair.drive();
        for value in 0..2u8 {
            assert_eq!(
                pair.server_datagrams(server_handle).recv(),
                Some(Bytes::from(vec![value; LENGTH]))
            );
        }
        assert_eq!(pair.server_datagrams(server_handle).recv(), None);

        pair.client_datagrams(client_handle)
            .send(data.clone(), false)
            .expect("the datagram is queued");
        pair.drive();
        assert_eq!(pair.server_datagrams(server_handle).recv(), Some(data));
        assert_eq!(pair.server_datagrams(server_handle).recv(), None);
    }

    /// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
    ///
    /// A datagram to a peer that takes none is refused as unsupported by it.
    #[test]
    fn sending_a_datagram_to_a_peer_without_datagram_support_fails() {
        let mut config = server_config();
        config.transport = Arc::new(TransportConfig {
            datagram_receive_buffer_size: None,
            ..TransportConfig::default()
        });
        let mut pair = Pair::new(Arc::new(endpoint_config()), config);
        let (client_handle, server_handle) = pair.connect();
        assert!(pair.server_connection(server_handle).poll().is_none());
        assert_eq!(pair.client_datagrams(client_handle).max_size(), None);
        assert_eq!(
            pair.client_datagrams(client_handle)
                .send(Bytes::new(), true),
            Err(Unsent::UnsupportedByPeer)
        );
    }

    /// Verifies: REQ-QUIC-6. Technique: scenario. Oracle: specification.
    ///
    /// An end that only sends datagrams still acknowledges, now and then, the
    /// packets its peer sends that only acknowledge.
    #[test]
    fn a_pure_sender_voluntarily_acknowledges_the_receivers_ack_only_packets() {
        const MESSAGE: &[u8] = b"hello";
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        let before = pair.server_connection(server_handle).stats().frame_rx.acks;
        for _ in 0..100 {
            pair.client_datagrams(client_handle)
                .send(Bytes::from_static(MESSAGE), true)
                .expect("the datagram is queued");
            pair.drive();
            assert_eq!(
                pair.server_datagrams(server_handle).recv().as_deref(),
                Some(MESSAGE)
            );
        }
        assert!(pair.server_connection(server_handle).stats().frame_rx.acks > before);
    }

    /// Verifies: REQ-QUIC-2, REQ-QUIC-6. Technique: boundary. Oracle: specification.
    ///
    /// A datagram of the largest size and an acknowledgement too large to go
    /// with it -- of ten lost packets' gaps -- leave in exactly two packets.
    #[test]
    fn a_maximum_size_datagram_and_a_large_ack_leave_in_exactly_two_packets() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        for _ in 0..10 {
            pair.server_connection(server_handle).ping();
            pair.drive_server();
            pair.client.inbound.pop_back();
            pair.server_connection(server_handle).ping();
            pair.drive_server();
        }
        let largest = pair
            .client_datagrams(client_handle)
            .max_size()
            .expect("the peer takes datagrams");
        let message = Bytes::from(vec![0; largest]);
        pair.client_datagrams(client_handle)
            .send(message.clone(), true)
            .expect("the datagram is queued");
        let before = pair
            .client_connection(client_handle)
            .stats()
            .udp_tx
            .datagrams;
        pair.drive();
        let after = pair
            .client_connection(client_handle)
            .stats()
            .udp_tx
            .datagrams;
        assert_eq!(pair.server_datagrams(server_handle).recv(), Some(message));
        assert_eq!(after - before, 2);
    }

    /// Verifies: REQ-QUIC-6. Technique: scenario. Oracle: specification.
    ///
    /// Acknowledgements an end owes for many packets that only acknowledge go
    /// in packets of their own beside datagrams too large to share one.
    #[test]
    fn voluntary_acks_are_sent_beside_datagrams_too_large_to_share_a_packet() {
        // Enough packets that some packet numbers are skipped, so that larger
        // acknowledgements occur.
        const COUNT: u64 = 256;
        let mut pair = Pair::default();
        let (client_handle, _) = pair.connect();
        let before = pair
            .client_connection(client_handle)
            .stats()
            .udp_tx
            .datagrams;
        for _ in 0..COUNT {
            let largest = pair
                .client_datagrams(client_handle)
                .max_size()
                .expect("the peer takes datagrams");
            pair.client_datagrams(client_handle)
                .send(vec![0; largest].into(), true)
                .expect("the datagram is queued");
            pair.drive();
        }
        let after = pair
            .client_connection(client_handle)
            .stats()
            .udp_tx
            .datagrams;
        // Equal would mean every acknowledgement fit beside a datagram, which is
        // fair but leaves the test without its subject.
        assert_ne!(
            after - before,
            COUNT,
            "the client sent acknowledgements alone"
        );
    }

    /// Verifies: REQ-QUIC-2, REQ-QUIC-15. Technique: state-transition. Oracle: specification.
    ///
    /// A change of path -- the client moving, or the server told its path
    /// changed -- drops the queued datagrams the new path cannot carry, gives
    /// their room back, and tells the sender it may send again; a small one
    /// then arrives alone.
    #[test]
    fn a_path_change_drops_queued_datagrams_that_no_longer_fit_and_unblocks_the_sender() {
        for migrate in [false, true] {
            let mut pair = Pair::default();
            let (client_handle, server_handle) = pair.connect();
            pair.drive();
            let old_max = pair
                .server_datagrams(server_handle)
                .max_size()
                .expect("the peer takes datagrams");
            assert!(old_max > 1200);
            let empty_space = pair.server_datagrams(server_handle).send_buffer_space();
            let data = Bytes::from(vec![42; old_max]);
            loop {
                match pair
                    .server_datagrams(server_handle)
                    .send(data.clone(), false)
                {
                    Ok(()) => {}
                    Err(Unsent::Blocked(_)) => break,
                    Err(error) => panic!("unexpected send error: {}", atomos_error::said(&error)),
                }
            }
            while pair.server_connection(server_handle).poll().is_some() {}

            pair.mtu = 1200;
            if migrate {
                pair.client.address.set_port(next_client_port());
                pair.client_connection(client_handle).ping();
                pair.drive_client();
                // The move is taken in without anything sent, so that no send
                // frees the buffer first.
                let mut buffer = Vec::new();
                let client_address = pair.client.address;
                while let Some((received, ecn, packet)) = pair.server.inbound.pop_front() {
                    let event = pair.server.handle(
                        received,
                        client_address,
                        None,
                        ecn,
                        packet,
                        &mut buffer,
                    );
                    let Some(DatagramEvent::ConnectionEvent(handle, event)) = event else {
                        panic!("expected a connection event: {event:?}");
                    };
                    assert_eq!(handle, server_handle);
                    pair.server_connection(handle).handle_event(event);
                }
                assert_eq!(
                    pair.server_connection(server_handle).remote_address(),
                    client_address
                );
            } else {
                let now = pair.time;
                pair.server_connection(server_handle).path_changed(now);
            }

            assert!(
                pair.server_datagrams(server_handle)
                    .max_size()
                    .is_some_and(|size| size < old_max)
            );
            assert_eq!(
                pair.server_datagrams(server_handle).send_buffer_space(),
                empty_space
            );
            assert!(
                iter::from_fn(|| pair.server_connection(server_handle).poll())
                    .any(|event| matches!(event, Event::DatagramsUnblocked))
            );

            let small = Bytes::from_static(b"small");
            pair.server_datagrams(server_handle)
                .send(small.clone(), false)
                .expect("the datagram is queued");
            pair.drive();
            assert_eq!(pair.client_datagrams(client_handle).recv(), Some(small));
            assert_eq!(pair.client_datagrams(client_handle).recv(), None);
        }
    }

    /// Verifies: REQ-QUIC-2, REQ-QUIC-15. Technique: state-transition. Oracle: specification.
    ///
    /// Once a black hole lowers the path's MTU, the queued datagrams too large
    /// for it are dropped, the send buffer empties, and the sender is told it
    /// may send again.
    #[test]
    fn dropping_oversized_datagrams_after_a_black_hole_unblocks_the_sender() {
        const START_MTU: usize = 1300;
        let mut pair = Pair {
            mtu: START_MTU,
            ..Pair::default()
        };
        let mut config = client_config();
        let mut transport = TransportConfig::default();
        let send_buffer_size = transport.datagram_send_buffer_size;
        transport.initial_mtu(u16::try_from(START_MTU).expect("an MTU fits"));
        config.transport_config(Arc::new(transport));
        let (client_handle, _) = pair.connect_with(config);

        let largest = pair
            .client_datagrams(client_handle)
            .max_size()
            .expect("the peer takes datagrams");
        let data = Bytes::from(vec![0; largest]);
        loop {
            match pair
                .client_datagrams(client_handle)
                .send(data.clone(), false)
            {
                Ok(()) => {}
                Err(Unsent::Blocked(_)) => break,
                Err(error) => panic!("unexpected error: {}", atomos_error::said(&error)),
            }
        }
        // The queued datagrams no longer fit the path.
        pair.mtu = 1200;
        while pair.step() {
            let refused = loop {
                if let Err(error) = pair
                    .client_datagrams(client_handle)
                    .send(data.clone(), false)
                {
                    break error;
                }
            };
            match refused {
                // Those that went out unblocked the sender: its events are
                // passed over until the MTU drops.
                Unsent::Blocked(_) => {
                    while pair.client_connection(client_handle).poll().is_some() {}
                }
                Unsent::TooLarge => break,
                error => panic!("unexpected error: {}", atomos_error::said(&error)),
            }
        }

        assert_eq!(
            pair.client_connection(client_handle)
                .stats()
                .path
                .black_holes_detected,
            1,
            "a black hole was detected"
        );
        assert_eq!(
            pair.client_datagrams(client_handle).send_buffer_space(),
            send_buffer_size - size_of::<Datagram>(),
            "the datagrams too large were dropped"
        );
        let event = pair.client_connection(client_handle).poll();
        assert!(
            matches!(event, Some(Event::DatagramsUnblocked)),
            "{event:?}"
        );
    }

    /// Verifies: REQ-QUIC-6. Technique: scenario. Oracle: specification.
    ///
    /// An acknowledgement the server owes rides in the packet of the datagram
    /// it sends next, and is not sent again.
    #[test]
    fn a_pending_ack_rides_along_with_an_outgoing_datagram() {
        let mut pair = Pair::default_with_deterministic_packet_numbers();
        let (client_handle, server_handle) =
            pair.connect_with(client_config_with_deterministic_packet_numbers());
        pair.client_datagrams(client_handle)
            .send(vec![0; 1].into(), false)
            .expect("the datagram is queued");
        pair.drive_client();
        pair.drive_server();

        let before = pair.server_connection(server_handle).stats();
        pair.server_datagrams(server_handle)
            .send(vec![0; 1].into(), false)
            .expect("the datagram is queued");
        pair.drive_server();
        let after = pair.server_connection(server_handle).stats();
        assert_eq!(
            before.frame_tx.acks + 1,
            after.frame_tx.acks,
            "the acknowledgement went with the datagram"
        );
        assert_eq!(
            before.udp_tx.datagrams + 1,
            after.udp_tx.datagrams,
            "in one packet"
        );

        pair.drive();
        assert_eq!(
            after.frame_tx.acks,
            pair.server_connection(server_handle).stats().frame_tx.acks,
            "no acknowledgement followed"
        );
    }
}

/// Datagram sizes end to end (RFC 8899, RFC 9000 section 14): path MTU
/// discovery's probes and what it finds, again after a move and after ten
/// minutes, a black hole repaired, writes split to the size found, and
/// Initials padded to the configured least MTU but never beyond the peer's
/// largest payload.
mod mtu {
    use std::{
        collections::VecDeque,
        net::{Ipv4Addr, SocketAddr},
        sync::Arc,
    };

    use bytes::Bytes;

    use crate::tests::pair::{
        Pair, client_config, endpoint_config, next_client_port, server_config, stream_chunks,
    };
    use crate::{Dir, Duration, Endpoint, INITIAL_MTU, Transmit, TransportConfig};

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    ///
    /// Over a path whose largest payload is 1,000 bytes, below the 1,200 every
    /// QUIC path carries, no connection is made: the network drops what is
    /// larger, as the harness must.
    #[test]
    fn no_connection_is_made_over_a_path_below_the_minimum_mtu() {
        let mut pair = Pair {
            mtu: 1000,
            ..Pair::default()
        };
        pair.begin_connect(client_config());
        pair.drive();
        pair.server.assert_no_accept();
    }

    /// Verifies: REQ-QUIC-6, REQ-QUIC-15. Technique: scenario. Oracle: specification.
    ///
    /// On a path of 1,200 bytes every one of the nine probes each end sends is
    /// lost, and no loss of a probe counts as a congestion event.
    #[test]
    fn lost_mtu_probes_cause_no_congestion_events() {
        let mut pair = Pair {
            mtu: 1200,
            ..Pair::default()
        };
        let (client_handle, server_handle) = pair.connect();
        pair.drive();
        for stats in [
            pair.client_connection(client_handle).stats(),
            pair.server_connection(server_handle).stats(),
        ] {
            assert_eq!(stats.path.sent_plpmtud_probes, 9);
            assert_eq!(stats.path.lost_plpmtud_probes, 9);
            assert_eq!(stats.path.congestion_events, 0);
        }
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    ///
    /// Discovery finds 1,200, 1,389 and 1,452 bytes on paths of 1,200, 1,400 and
    /// 1,500: the largest it reaches by its search, up to the endpoint's own
    /// largest payload.
    #[test]
    fn mtu_discovery_finds_the_largest_payload_each_path_carries() {
        for (path, expected) in [(1200, 1200), (1400, 1389), (1500, 1452)] {
            let mut pair = Pair {
                mtu: path,
                ..Pair::default()
            };
            let (client_handle, server_handle) = pair.connect();
            pair.drive();
            assert_eq!(
                pair.client_connection(client_handle).current_mtu(),
                expected
            );
            assert_eq!(
                pair.server_connection(server_handle).current_mtu(),
                expected
            );
        }
    }

    /// Verifies: REQ-QUIC-14, REQ-QUIC-15. Technique: scenario. Oracle: specification.
    ///
    /// After the client moves to a path that carries more, the server's
    /// discovery runs again and stops at the client's largest payload of 1,400;
    /// the client, which did not see its own path change, keeps its MTU.
    #[test]
    fn mtu_discovery_reruns_after_migration_within_the_peers_maximum_payload_size() {
        const CLIENT_MAX_UDP_PAYLOAD_SIZE: u16 = 1400;
        let server = Endpoint::new(
            Arc::new(endpoint_config()),
            Some(Arc::new(server_config())),
            true,
        )
        .expect("the server endpoint is made");
        let mut client_endpoint = endpoint_config();
        client_endpoint
            .max_udp_payload_size(CLIENT_MAX_UDP_PAYLOAD_SIZE)
            .expect("a size in bounds");
        let client = Endpoint::new(Arc::new(client_endpoint), None, true)
            .expect("the client endpoint is made");
        let mut pair = Pair::new_from_endpoint(client, server);
        pair.mtu = 1300;
        let (client_handle, server_handle) = pair.connect();
        pair.drive();
        // The search stops once a step is below 20 bytes, so the ends settle
        // apart.
        assert_eq!(pair.client_connection(client_handle).current_mtu(), 1293);
        assert_eq!(pair.server_connection(server_handle).current_mtu(), 1300);

        pair.mtu = 1500;
        pair.client.address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), next_client_port());
        pair.client_connection(client_handle).ping();
        pair.drive();
        assert_eq!(
            pair.server_connection(server_handle).remote_address(),
            pair.client.address
        );
        assert_eq!(
            pair.server_connection(server_handle).current_mtu(),
            CLIENT_MAX_UDP_PAYLOAD_SIZE
        );
        assert_eq!(pair.client_connection(client_handle).current_mtu(), 1293);
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    ///
    /// Once discovery found 1,389 bytes, a path that carries more is not probed
    /// again until 600 s have passed; then 1,452 is found.
    #[test]
    fn mtu_discovery_runs_again_after_six_hundred_seconds() {
        let mut server = server_config();
        let mut client = client_config();
        // No idle timeout, so that the connection lives through the wait.
        Arc::get_mut(&mut server.transport)
            .expect("the transport is not shared")
            .max_idle_timeout(None);
        Arc::get_mut(&mut client.transport)
            .expect("the transport is not shared")
            .max_idle_timeout(None);
        let mut pair = Pair::new(Arc::new(endpoint_config()), server);
        pair.mtu = 1400;
        let (client_handle, server_handle) = pair.connect_with(client);
        pair.drive();
        for (mtu, stats) in [
            (
                pair.client_connection(client_handle).current_mtu(),
                pair.client_connection(client_handle).stats(),
            ),
            (
                pair.server_connection(server_handle).current_mtu(),
                pair.server_connection(server_handle).stats(),
            ),
        ] {
            assert_eq!(mtu, 1389);
            assert_eq!(stats.path.sent_plpmtud_probes, 5);
            assert_eq!(stats.path.lost_plpmtud_probes, 3);
        }

        // The path carries more now, but nothing probes it yet.
        pair.mtu = 1500;
        pair.drive();
        assert_eq!(pair.client_connection(client_handle).current_mtu(), 1389);
        assert_eq!(pair.server_connection(server_handle).current_mtu(), 1389);

        pair.time += Duration::from_secs(600);
        pair.drive();
        assert!(!pair.client_connection(client_handle).is_closed());
        assert!(!pair.server_connection(server_handle).is_closed());
        assert_eq!(pair.client_connection(client_handle).current_mtu(), 1452);
        assert_eq!(pair.server_connection(server_handle).current_mtu(), 1452);
    }

    /// Verifies: REQ-QUIC-2, REQ-QUIC-15. Technique: fault-injection. Oracle: specification.
    ///
    /// When the path's MTU drops below what discovery found, the write sent in
    /// one packet of the old size is lost until a black hole is detected --
    /// once -- and then arrives whole.
    #[test]
    fn a_black_hole_after_the_path_mtu_drops_is_detected_and_repaired() {
        let mut pair = Pair {
            mtu: 1500,
            ..Pair::default()
        };
        let (client_handle, server_handle) = pair.connect();
        pair.drive();
        assert_eq!(pair.client_connection(client_handle).current_mtu(), 1452);
        assert_eq!(pair.server_connection(server_handle).current_mtu(), 1452);

        pair.mtu = 1200;
        let payload = vec![42; 1300];
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(&payload)
            .expect("the stream takes the write");
        assert!(!pair.drive_bounded(), "the ends never fell idle");

        assert_eq!(
            stream_chunks(&mut pair.server_receive(server_handle, stream)).len(),
            1300
        );
        let stats = pair.client_connection(client_handle).stats();
        assert!(stats.path.lost_packets >= 3);
        assert!(stats.path.congestion_events >= 3);
        assert_eq!(stats.path.black_holes_detected, 1);
    }

    /// Verifies: REQ-QUIC-15. Technique: scenario. Oracle: specification.
    ///
    /// Each of the four probes discovery sends carries a `PING` and an
    /// `IMMEDIATE_ACK`.
    #[test]
    fn each_mtu_probe_carries_a_ping_and_an_immediate_ack() {
        let mut pair = Pair::default();
        let (client_handle, _) = pair.connect();
        pair.drive();
        let stats = pair.client_connection(client_handle).stats();
        assert_eq!(stats.path.sent_plpmtud_probes, 4);
        assert_eq!(stats.frame_tx.ping, 4);
        assert_eq!(stats.frame_tx.immediate_ack, 4);
    }

    /// Sends a write of 1,300 bytes on a connection over a path of `mtu` bytes,
    /// once discovery is done; answers how many datagrams it left in and how
    /// many reached the server.
    fn datagrams_of_a_1300_byte_write(mtu: usize) -> (usize, usize) {
        let mut pair = Pair {
            mtu,
            ..Pair::default()
        };
        let (client_handle, _) = pair.connect();
        pair.drive();
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(&[42; 1300])
            .expect("the stream takes the write");
        let (now, server_address) = (pair.time, pair.server.address);
        pair.client.drive(now, server_address);
        let sent = pair.client.outbound.len();
        pair.drive_client();
        (sent, pair.server.inbound.len())
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    ///
    /// A write of 1,300 bytes over a path of the base 1,200 leaves in two
    /// packets, both of which arrive.
    #[test]
    fn a_write_larger_than_the_base_mtu_is_split_into_two_packets() {
        assert_eq!(datagrams_of_a_1300_byte_write(1200), (2, 2));
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    ///
    /// Once 1,452 bytes were found, the same write leaves in one packet, which
    /// arrives.
    #[test]
    fn a_write_that_fits_the_discovered_mtu_is_sent_in_one_packet() {
        assert_eq!(datagrams_of_a_1300_byte_write(1500), (1, 1));
    }

    /// The initial MTU of the padding tests, above every least MTU they set.
    const LARGE_INITIAL_MTU: u16 = 1452;

    /// Holds that each datagram of a flight is either filled to the initial MTU
    /// by its handshake data or padded to exactly `min_mtu`, the last always
    /// padded: the flight's end is never shorter than the least MTU.
    fn assert_flight_padded(flight: &VecDeque<(Transmit, Bytes)>, min_mtu: u16) {
        assert!(!flight.is_empty(), "something was sent");
        for (transmit, data) in flight {
            assert_eq!(transmit.size, data.len());
            assert!(
                data.len() == usize::from(min_mtu) || data.len() == usize::from(LARGE_INITIAL_MTU),
                "a datagram of {} bytes",
                data.len()
            );
        }
        let (_, last) = flight.back().expect("something was sent");
        assert_eq!(last.len(), usize::from(min_mtu));
    }

    /// Verifies: REQ-QUIC-13, REQ-QUIC-15. Technique: boundary. Oracle: specification.
    ///
    /// A client's Initials, and both of their retransmissions after loss, are
    /// padded to the least MTU configured -- 1,200, 1,280, 1,333 -- though its
    /// initial MTU is larger. Adapted: the link's `ClientHello` is longer than
    /// one datagram, so the first of its flight is filled to the initial MTU
    /// and the rest padded; upstream's fit in one, which was padded.
    #[test]
    fn client_initials_and_their_retransmissions_are_padded_to_the_minimum_mtu() {
        for min_mtu in [INITIAL_MTU, 1280, 1333] {
            let mut transport = TransportConfig::default();
            transport
                .initial_mtu(LARGE_INITIAL_MTU)
                .min_mtu(min_mtu)
                .mtu_discovery_config(None);
            let mut config = client_config();
            config.transport_config(Arc::new(transport));
            let mut pair = Pair::default();
            let client_handle = pair.begin_connect(config);
            for attempt in 0..3 {
                let (now, server_address) = (pair.time, pair.server.address);
                pair.client.drive(now, server_address);
                assert_flight_padded(&pair.client.outbound, min_mtu);
                if attempt < 2 {
                    pair.client.outbound.clear();
                    pair.time = pair.client.next_wakeup().expect("a probe is due");
                }
            }
            pair.drive();
            let server_handle = pair.server.assert_accept();
            pair.finish_connect(client_handle, server_handle);
        }
    }

    /// Verifies: REQ-QUIC-15. Technique: partition. Oracle: specification.
    ///
    /// The least MTU pads no 1-RTT datagram.
    #[test]
    fn the_minimum_mtu_does_not_pad_application_data_packets() {
        const MTU: u16 = 1333;
        let mut transport = TransportConfig::default();
        transport.min_mtu(MTU).mtu_discovery_config(None);
        let mut config = client_config();
        config.transport_config(Arc::new(transport));
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect_with(config);
        let message = Bytes::from_static(b"hello");
        pair.client_datagrams(client_handle)
            .send(message.clone(), false)
            .expect("the datagram is queued");
        let (now, server_address) = (pair.time, pair.server.address);
        pair.client.drive(now, server_address);
        assert_eq!(pair.client.outbound.len(), 1);
        assert!(pair.client.outbound[0].0.size < usize::from(MTU));
        assert!(pair.client.outbound[0].1.len() < usize::from(MTU));
        pair.drive();
        assert_eq!(pair.server_datagrams(server_handle).recv(), Some(message));
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    ///
    /// A loss probe filled with stream data is no larger than the least MTU,
    /// where the initial MTU is larger.
    #[test]
    fn application_loss_probes_are_no_larger_than_the_minimum_mtu() {
        const MIN_MTU: u16 = 1280;
        const MTU: u16 = 1452;
        let mut transport = TransportConfig::default();
        transport
            .initial_mtu(MTU)
            .min_mtu(MIN_MTU)
            .mtu_discovery_config(None)
            .pad_to_mtu(true);
        let mut config = client_config();
        config.transport_config(Arc::new(transport));
        let mut pair = Pair::default();
        let (client_handle, _) = pair.connect_with(config);

        pair.client_connection(client_handle).ping();
        let (now, server_address) = (pair.time, pair.server.address);
        pair.client.drive(now, server_address);
        assert_eq!(pair.client.outbound.len(), 1);
        assert_eq!(pair.client.outbound[0].0.size, usize::from(MTU));
        pair.client.outbound.clear();

        // The probe is filled with stream data, so that the least MTU is what
        // bounds it.
        pair.time = pair.client.next_wakeup().expect("a probe is due");
        let now = pair.time;
        let client = pair.client_connection(client_handle);
        client.handle_timeout(now);
        let stream = client.streams().open(Dir::Uni).expect("a stream opens");
        client
            .send_stream(stream)
            .write(&[42; 3000])
            .expect("the stream takes the write");
        let mut buffer = Vec::new();
        let transmit = client
            .poll_transmit(now, 1, &mut buffer)
            .expect("the probe goes");
        assert_eq!(transmit.size, usize::from(MIN_MTU));
        assert_eq!(buffer.len(), usize::from(MIN_MTU));
        pair.drive();
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    ///
    /// The server's first Initial flight is padded to its least MTU, where its
    /// initial MTU is larger. Adapted: the link's `ServerHello` is longer than one
    /// datagram, so the first of the flight is filled to the initial MTU and
    /// the rest padded; upstream's fit in one, which was padded.
    #[test]
    fn server_initials_are_padded_to_the_minimum_mtu() {
        const MIN_MTU: u16 = 1333;
        let mut transport = TransportConfig::default();
        transport
            .initial_mtu(LARGE_INITIAL_MTU)
            .min_mtu(MIN_MTU)
            .mtu_discovery_config(None);
        let mut config = server_config();
        config.transport_config(Arc::new(transport));
        let mut pair = Pair::new(Arc::new(endpoint_config()), config);
        let client_handle = pair.begin_connect(client_config());
        pair.drive_client();
        let (now, client_address) = (pair.time, pair.client.address);
        pair.server.drive(now, client_address);
        assert_flight_padded(&pair.server.outbound, MIN_MTU);
        pair.drive();
        let server_handle = pair.server.assert_accept();
        pair.finish_connect(client_handle, server_handle);
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    ///
    /// The server pads its first Initial no further than the client's largest
    /// payload of 1,280 bytes, though its least MTU is 1,452.
    #[test]
    fn initial_padding_never_exceeds_the_peers_maximum_payload_size() {
        const PEER_MAX: u16 = 1280;
        let mut transport = TransportConfig::default();
        transport.min_mtu(1452).mtu_discovery_config(None);
        let mut config = server_config();
        config.transport_config(Arc::new(transport));
        let server = Endpoint::new(Arc::new(endpoint_config()), Some(Arc::new(config)), true)
            .expect("the server endpoint is made");
        let mut client_endpoint = endpoint_config();
        client_endpoint
            .max_udp_payload_size(PEER_MAX)
            .expect("a size in bounds");
        let client = Endpoint::new(Arc::new(client_endpoint), None, true)
            .expect("the client endpoint is made");
        let mut pair = Pair::new_from_endpoint(client, server);
        let client_handle = pair.begin_connect(client_config());
        pair.drive_client();
        let (now, client_address) = (pair.time, pair.client.address);
        pair.server.drive(now, client_address);
        let (transmit, data) = pair.server.outbound.front().expect("the server answered");
        assert_eq!(transmit.size, usize::from(PEER_MAX));
        assert_eq!(data.len(), usize::from(PEER_MAX));
        pair.drive();
        let server_handle = pair.server.assert_accept();
        pair.finish_connect(client_handle, server_handle);
    }

    /// Verifies: REQ-QUIC-15. Technique: partition. Oracle: specification.
    ///
    /// With `pad_to_mtu`, two datagrams too large to share one packet are each
    /// padded to the MTU, and leave in one segmentation offload batch.
    #[test]
    fn with_pad_to_mtu_every_datagram_is_padded_to_the_mtu() {
        const MTU: u16 = 1333;
        const FIRST: usize = 800;
        const SECOND: usize = 600;
        let mut config = client_config();
        config.transport_config(Arc::new(TransportConfig {
            initial_mtu: MTU,
            mtu_discovery_config: None,
            pad_to_mtu: true,
            ..TransportConfig::default()
        }));
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect_with(config);
        let before = pair.client_connection(client_handle).stats().udp_tx.ios;
        pair.server.capture_inbound_packets = true;

        for length in [FIRST, SECOND] {
            pair.client_datagrams(client_handle)
                .send(vec![0; length].into(), false)
                .expect("the datagram is queued");
        }
        let (now, server_address) = (pair.time, pair.server.address);
        pair.client.drive(now, server_address);
        assert_eq!(pair.client.outbound.len(), 2);
        for (transmit, data) in &pair.client.outbound {
            assert_eq!(transmit.size, usize::from(MTU));
            assert_eq!(data.len(), usize::from(MTU));
        }
        pair.drive_client();
        assert_eq!(pair.server.inbound.len(), 2);
        for (_, _, data) in &pair.server.inbound {
            assert_eq!(data.len(), usize::from(MTU));
        }
        pair.drive();

        assert_eq!(
            pair.client_connection(client_handle).stats().udp_tx.ios - before,
            1
        );
        for length in [FIRST, SECOND] {
            let received = pair
                .server_datagrams(server_handle)
                .recv()
                .expect("the datagram arrived");
            assert_eq!(received.len(), length);
        }
    }
}

/// When acknowledgements are sent, end to end (RFC 9000 section 13.2 and the
/// acknowledgement frequency extension, draft 4): after the maximum delay
/// for one packet, at once for an `IMMEDIATE_ACK`, a gap or a congestion
/// mark, and as a peer's `ACK_FREQUENCY` asks -- counted from the first
/// packet unacknowledged, by its threshold of packets and of reordering.
mod ack_frequency {
    use std::sync::Arc;

    use crate::tests::pair::{DEFAULT_MTU, Pair, client_config_with_deterministic_packet_numbers};
    use crate::{
        AckFrequencyConfig, ConnectionHandle, ConnectionStats, Duration, frame::Frame, frame::Iter,
        transport_parameters::TransportParameters,
    };

    /// A connected pair that never skips a packet number.
    fn deterministic_pair() -> (Pair, ConnectionHandle, ConnectionHandle) {
        let mut pair = Pair::default_with_deterministic_packet_numbers();
        let (client_handle, server_handle) =
            pair.connect_with(client_config_with_deterministic_packet_numbers());
        pair.drive();
        (pair, client_handle, server_handle)
    }

    /// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
    ///
    /// A single ack-eliciting packet is acknowledged after exactly the maximum
    /// acknowledgement delay, in an ACK that says that delay, and its sender
    /// sends no probe meanwhile.
    #[test]
    fn a_single_ack_eliciting_packet_is_acknowledged_after_the_maximum_ack_delay() {
        let (mut pair, client_handle, _) = deterministic_pair();
        let after_connect = pair.client_connection(client_handle).stats();
        let start = pair.time;
        pair.client_connection(client_handle).ping();
        pair.drive_client();
        pair.drive_server();
        // The client may take in an acknowledgement, which would fail the test.
        pair.drive_client();
        assert_eq!(pair.time, start, "the clock stood still");
        let after_ping = pair.client_connection(client_handle).stats();
        assert_eq!(after_ping.frame_tx.ping - after_connect.frame_tx.ping, 1);
        assert_eq!(after_ping.frame_rx.acks - after_connect.frame_rx.acks, 0);

        pair.client.capture_inbound_packets = true;
        pair.drive();
        let after_drive = pair.client_connection(client_handle).stats();
        assert_eq!(after_drive.frame_rx.acks - after_ping.frame_rx.acks, 1);
        let parameters = TransportParameters::default();
        let max_ack_delay = parameters.max_ack_delay.into_inner();
        assert_eq!(pair.time, start + Duration::from_millis(max_ack_delay));

        assert_eq!(pair.client.captured_packets.len(), 1);
        let mut frames = Iter::new(pair.client.captured_packets.remove(0).into())
            .expect("the packet's frames read")
            .collect::<Result<Vec<_>, _>>()
            .expect("every frame reads");
        assert_eq!(frames.len(), 1);
        let Frame::Ack(ack) = frames.remove(0) else {
            panic!("expected an ACK frame");
        };
        let delay = ack.delay << parameters.ack_delay_exponent.into_inner();
        assert_eq!(delay, max_ack_delay * 1_000);
        assert_eq!(after_drive.frame_tx.ping - after_connect.frame_tx.ping, 1);
    }

    /// Verifies: REQ-QUIC-6. Technique: partition. Oracle: specification.
    ///
    /// An `IMMEDIATE_ACK` is acknowledged at once.
    #[test]
    fn an_immediate_ack_frame_is_acknowledged_at_once() {
        let (mut pair, client_handle, _) = deterministic_pair();
        let before = pair.client_connection(client_handle).stats().frame_rx.acks;
        pair.client_connection(client_handle).immediate_ack();
        pair.drive_client();
        pair.drive_server();
        pair.drive_client();
        assert_eq!(
            pair.client_connection(client_handle).stats().frame_rx.acks - before,
            1
        );
    }

    /// Verifies: REQ-QUIC-6. Technique: partition. Oracle: specification.
    ///
    /// A ping that arrives after a gap -- the one before it lost -- is
    /// acknowledged at once.
    #[test]
    fn an_out_of_order_ack_eliciting_packet_is_acknowledged_at_once() {
        let (mut pair, client_handle, server_handle) = deterministic_pair();
        let default_mtu = pair.mtu;
        let client_before = pair.client_connection(client_handle).stats();
        let server_before = pair.server_connection(server_handle).stats();

        // A ping that does not arrive now.
        pair.mtu = 0;
        pair.client_connection(client_handle).ping();
        pair.drive_client();
        let client_after_first = pair.client_connection(client_handle).stats();
        assert_eq!(
            client_after_first.frame_tx.ping - client_before.frame_tx.ping,
            1
        );
        assert_eq!(
            client_after_first.frame_rx.acks - client_before.frame_rx.acks,
            0
        );

        // Another, which arrives before the lost one.
        pair.mtu = default_mtu;
        pair.client_connection(client_handle).ping();
        pair.drive_client();
        pair.drive_server();
        pair.drive_client();
        let client_after_second = pair.client_connection(client_handle).stats();
        assert_eq!(
            client_after_second.frame_tx.ping - client_before.frame_tx.ping,
            2
        );
        assert_eq!(
            client_after_second.frame_rx.acks - client_before.frame_rx.acks,
            1
        );
        let server_after = pair.server_connection(server_handle).stats();
        assert_eq!(server_after.frame_rx.ping - server_before.frame_rx.ping, 1);
        assert_eq!(server_after.frame_tx.acks - server_before.frame_tx.acks, 1);
    }

    /// Verifies: REQ-QUIC-6. Technique: partition. Oracle: specification.
    ///
    /// A ping marked congestion experienced is acknowledged at once, and its
    /// sender counts one congestion event.
    #[test]
    fn a_congestion_experienced_packet_is_acknowledged_at_once_and_counts_a_congestion_event() {
        let (mut pair, client_handle, _) = deterministic_pair();
        let before = pair.client_connection(client_handle).stats();
        let start = pair.time;
        pair.client_connection(client_handle).ping();
        pair.congestion_experienced = true;
        pair.drive_client();
        pair.congestion_experienced = false;
        pair.drive_server();
        pair.drive_client();
        assert_eq!(pair.time, start, "the clock stood still");
        let after = pair.client_connection(client_handle).stats();
        assert_eq!(after.frame_tx.ping - before.frame_tx.ping, 1);
        assert_eq!(after.frame_rx.acks - before.frame_rx.acks, 1);
        assert_eq!(
            after.path.congestion_events - before.path.congestion_events,
            1
        );
    }

    /// A pair whose client asks, by `ACK_FREQUENCY`, for an acknowledgement
    /// every 10 ack-eliciting packets or after `max_ack_delay`, with 10 ms each
    /// way, discovery off; held to one `ACK_FREQUENCY` sent and no ping.
    fn ack_frequency_pair(max_ack_delay: Duration) -> (Pair, ConnectionHandle, ConnectionHandle) {
        let mut client_config = client_config_with_deterministic_packet_numbers();
        let mut ack_frequency = AckFrequencyConfig::default();
        ack_frequency
            .ack_eliciting_threshold(10u32.into())
            .max_ack_delay(Some(max_ack_delay));
        Arc::get_mut(&mut client_config.transport)
            .expect("the transport is not shared")
            .ack_frequency_config(Some(ack_frequency))
            // Discovery off, so that its probes do not mix in.
            .mtu_discovery_config(None);
        let mut pair = Pair::default_with_deterministic_packet_numbers();
        // Latency, so that the round trip is not nought.
        pair.latency = Duration::from_millis(10);
        let (client_handle, server_handle) = pair.connect_with(client_config);
        pair.drive();
        let frames = pair.client_connection(client_handle).stats().frame_tx;
        assert_eq!(frames.ack_frequency, 1);
        assert_eq!(frames.ping, 0);
        (pair, client_handle, server_handle)
    }

    /// Runs the server at the time `advance` later; answers how many pings it
    /// took in and how many acknowledgements it sent meanwhile.
    fn server_takes_in(
        pair: &mut Pair,
        server_handle: ConnectionHandle,
        advance: Duration,
    ) -> (u64, u64) {
        pair.time += advance;
        let before: ConnectionStats = pair.server_connection(server_handle).stats();
        pair.drive_server();
        let after = pair.server_connection(server_handle).stats();
        (
            after.frame_rx.ping - before.frame_rx.ping,
            after.frame_tx.acks - before.frame_tx.acks,
        )
    }

    /// Has the client send `count` pings, each in a packet of its own.
    fn client_pings(pair: &mut Pair, client_handle: ConnectionHandle, count: usize) {
        for _ in 0..count {
            pair.client_connection(client_handle).ping();
            pair.drive_client();
        }
    }

    /// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
    ///
    /// With a requested delay of 30 ms, the delay is counted from the first
    /// unacknowledged ack-eliciting packet: pings at 0 and 5 ms, taken in at 10
    /// and 20 ms, are acknowledged at 40 ms, not before.
    #[test]
    fn the_requested_ack_delay_is_counted_from_the_first_unacknowledged_packet() {
        let (mut pair, client_handle, server_handle) =
            ack_frequency_pair(Duration::from_millis(30));
        client_pings(&mut pair, client_handle, 1);
        pair.time += Duration::from_millis(5);
        client_pings(&mut pair, client_handle, 2);
        assert_eq!(
            server_takes_in(&mut pair, server_handle, Duration::from_millis(5)),
            (1, 0)
        );
        assert_eq!(
            server_takes_in(&mut pair, server_handle, Duration::from_millis(10)),
            (2, 0)
        );
        assert_eq!(
            server_takes_in(&mut pair, server_handle, Duration::from_millis(20)).1,
            1
        );
    }

    /// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
    ///
    /// A ping is acknowledged once the requested maximum delay has passed since
    /// it arrived, not before.
    #[test]
    fn an_ack_is_sent_once_the_requested_maximum_ack_delay_has_passed() {
        let max_ack_delay = Duration::from_millis(30);
        let (mut pair, client_handle, server_handle) = ack_frequency_pair(max_ack_delay);
        client_pings(&mut pair, client_handle, 1);
        let latency = pair.latency;
        assert_eq!(server_takes_in(&mut pair, server_handle, latency), (1, 0));
        assert_eq!(
            server_takes_in(&mut pair, server_handle, max_ack_delay),
            (0, 1)
        );
    }

    /// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
    ///
    /// More ack-eliciting packets than the threshold of 10 force an
    /// acknowledgement before the delay passed.
    #[test]
    fn an_ack_is_sent_once_more_ack_eliciting_packets_than_the_threshold_arrive() {
        let (mut pair, client_handle, server_handle) =
            ack_frequency_pair(Duration::from_millis(30));
        client_pings(&mut pair, client_handle, 1);
        pair.time += Duration::from_millis(5);
        client_pings(&mut pair, client_handle, 11);
        assert_eq!(
            server_takes_in(&mut pair, server_handle, Duration::from_millis(5)),
            (1, 0)
        );
        assert_eq!(
            server_takes_in(&mut pair, server_handle, Duration::from_millis(5)),
            (11, 1)
        );
    }

    /// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
    ///
    /// One packet missing -- within the reordering threshold -- forces no
    /// acknowledgement.
    #[test]
    fn reordering_below_the_reordering_threshold_does_not_force_an_ack() {
        let (mut pair, client_handle, server_handle) =
            ack_frequency_pair(Duration::from_millis(30));
        client_pings(&mut pair, client_handle, 1);
        pair.time += Duration::from_millis(5);
        // One ack-eliciting packet lost, then one that arrives.
        pair.mtu = 0;
        client_pings(&mut pair, client_handle, 1);
        pair.mtu = DEFAULT_MTU;
        client_pings(&mut pair, client_handle, 1);
        assert_eq!(
            server_takes_in(&mut pair, server_handle, Duration::from_millis(5)),
            (1, 0)
        );
        assert_eq!(
            server_takes_in(&mut pair, server_handle, Duration::from_millis(5)),
            (1, 0)
        );
    }

    /// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
    ///
    /// Two packets missing -- beyond the reordering threshold -- force an
    /// acknowledgement.
    #[test]
    fn reordering_beyond_the_reordering_threshold_forces_an_ack() {
        let (mut pair, client_handle, server_handle) =
            ack_frequency_pair(Duration::from_millis(30));
        client_pings(&mut pair, client_handle, 1);
        pair.time += Duration::from_millis(5);
        pair.mtu = 0;
        client_pings(&mut pair, client_handle, 2);
        pair.mtu = DEFAULT_MTU;
        client_pings(&mut pair, client_handle, 1);
        assert_eq!(
            server_takes_in(&mut pair, server_handle, Duration::from_millis(5)),
            (1, 0)
        );
        assert_eq!(
            server_takes_in(&mut pair, server_handle, Duration::from_millis(5)),
            (1, 1)
        );
    }

    /// Verifies: REQ-QUIC-6. Technique: scenario. Oracle: specification.
    ///
    /// When the round trip grows tenfold, the sender asks for a new
    /// acknowledgement delay by another `ACK_FREQUENCY`; while it stays, it
    /// asks for none.
    #[test]
    fn a_sender_updates_the_requested_ack_delay_when_the_round_trip_time_grows() {
        let (mut pair, client_handle, server_handle) =
            ack_frequency_pair(Duration::from_millis(200));
        assert_eq!(
            pair.server_connection(server_handle)
                .stats()
                .frame_rx
                .ack_frequency,
            1
        );
        pair.client_connection(client_handle).ping();
        pair.drive();
        assert_eq!(
            pair.server_connection(server_handle)
                .stats()
                .frame_rx
                .ack_frequency,
            1
        );
        pair.latency *= 10;
        pair.client_connection(client_handle).ping();
        pair.drive();
        assert!(
            pair.server_connection(server_handle)
                .stats()
                .frame_rx
                .ack_frequency
                >= 2
        );
    }
}

/// The endpoint's own work: the connections it refuses to start, the
/// attempts it refuses to accept or to retry, the Initials it drops, the
/// bounds of what it keeps of an attempt that waits, the stateless resets
/// it sends, and what it routes once a connection is gone.
mod endpoint_state {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use bytes::{Bytes, BytesMut};

    use crate::connection::Lost;
    use crate::endpoint::{Incoming, Unretried, Unstarted, closing_error};
    use crate::frame::FrameType;
    use crate::packet::{Header, InitialHeader, PacketNumber};
    use crate::shared::{ConnectionEventInner, EndpointEventInner};
    use crate::tests::pair::{
        IncomingConnectionBehaviour, OTHER_CONTACT_KEY, Pair, client_config, cryptography,
        endpoint_config, link_of, server_config, server_config_with, version,
    };
    use crate::{
        ConnectionEvent, ConnectionId, DatagramEvent, Endpoint, EndpointEvent, Instant,
        MIN_INITIAL_SIZE, ResetToken, ServerConfig, Side, TransportError, TransportErrorCode,
        VarInt, crypto::Cryptography,
    };

    /// A client's Initial of the link's version to the destination ID of 8
    /// times 1, carrying `frames` and padded to 1,200 bytes, its reserved
    /// bits set where `reserved` says, sealed and protected under the
    /// Initial keys of that ID.
    fn forged_initial(frames: &[u8], reserved: bool) -> Vec<u8> {
        let dst_cid = ConnectionId::new(&[1; 8]);
        let keys = cryptography()
            .initial_keys(version(), &dst_cid, Side::Client)
            .expect("the Initial keys are made");
        let header = Header::Initial(InitialHeader {
            dst_cid,
            src_cid: ConnectionId::new(&[2; 8]),
            token: Bytes::new(),
            number: PacketNumber::U8(0),
            version: version(),
        });
        let mut datagram = Vec::new();
        let partial = header.encode(&mut datagram);
        if reserved {
            // The reserved bits of a long header's first byte (RFC 9000
            // section 17.2), under its protection and in what seals it.
            datagram[0] |= 0x0c;
        }
        datagram.extend_from_slice(frames);
        // PADDING to 1,200 bytes, the tag's room last.
        datagram.resize(usize::from(MIN_INITIAL_SIZE), 0);
        partial
            .finish(
                &mut datagram,
                &keys.header.local,
                Some((0, &keys.packet.local)),
            )
            .expect("the packet is sealed and protected");
        datagram
    }

    /// What `server` makes of `datagram` from `from` at `now`, the answer
    /// it writes into `buffer`.
    fn handled(
        server: &mut Endpoint,
        now: Instant,
        from: SocketAddr,
        datagram: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Option<DatagramEvent> {
        server.handle(now, from, None, None, BytesMut::from(datagram), buffer)
    }

    /// The attempt `datagram` from `from` starts at `server`.
    fn attempt(server: &mut Endpoint, now: Instant, from: SocketAddr, datagram: &[u8]) -> Incoming {
        match handled(server, now, from, datagram, &mut Vec::new()) {
            Some(DatagramEvent::NewConnection(incoming)) => incoming,
            other => panic!("the datagram starts an attempt, not {other:?}"),
        }
    }

    /// A pair whose server keeps every attempt waiting, its client's first
    /// datagram taken off the network before the server sees it.
    fn waiting_pair(config: ServerConfig) -> (Pair, Vec<u8>) {
        let mut pair = Pair::new(Arc::new(endpoint_config()), config);
        pair.server.handle_incoming = Box::new(|_| IncomingConnectionBehaviour::Wait);
        pair.begin_connect(client_config());
        pair.drive_client();
        let (_, _, first) = pair
            .server
            .inbound
            .pop_front()
            .expect("the client's first Initial is on its way");
        (pair, first.to_vec())
    }

    /// Verifies: REQ-QUIC-8. Technique: partition. Oracle: specification.
    ///
    /// A client starts no connection to an address no datagram can be
    /// sent to -- port 0, or an unspecified address -- nor in a version
    /// its endpoint does not speak.
    #[test]
    fn a_connection_to_no_address_or_in_an_unspoken_version_is_not_started() {
        let mut endpoint =
            Endpoint::new(Arc::new(endpoint_config()), None, true).expect("the endpoint is made");
        let now = Instant::now();
        for remote in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 4433)),
        ] {
            assert!(matches!(
                endpoint.connect(now, client_config(), remote),
                Err(Unstarted::InvalidRemoteAddress(refused)) if refused == remote
            ));
        }
        let mut other = client_config();
        other.version(link_of(OTHER_CONTACT_KEY).version().number());
        let remote = SocketAddr::from((Ipv4Addr::LOCALHOST, 4433));
        assert!(matches!(
            endpoint.connect(now, other, remote),
            Err(Unstarted::UnsupportedVersion)
        ));
        assert_eq!(endpoint.open_connections(), 0);
        assert_eq!(endpoint.known_cids(), 0);
    }

    /// Verifies: REQ-QUIC-5. Technique: state-transition. Oracle: specification.
    ///
    /// A connection drained is removed with every ID it was routed by; one
    /// drained again is removed no more, and one the endpoint holds no
    /// longer is issued no new IDs, nor routed by any.
    #[test]
    fn a_connection_drained_twice_is_removed_once_and_issued_nothing_after() {
        let mut pair = Pair::default();
        let (client_handle, _) = pair.connect();
        let drained = || EndpointEvent(EndpointEventInner::Drained);
        assert!(pair.client.handle_event(client_handle, drained()).is_none());
        assert_eq!(pair.client.open_connections(), 0);
        assert_eq!(pair.client.known_cids(), 0);
        assert!(pair.client.handle_event(client_handle, drained()).is_none());
        assert_eq!(pair.client.open_connections(), 0);

        let now = pair.time;
        let asked = EndpointEvent(EndpointEventInner::NeedIdentifiers(now, 3));
        let Some(ConnectionEvent(ConnectionEventInner::NewIdentifiers(ids, _))) =
            pair.client.handle_event(client_handle, asked)
        else {
            panic!("identifiers asked for are answered");
        };
        assert!(ids.is_empty());
        assert_eq!(pair.client.known_cids(), 0);
    }

    /// Verifies: REQ-QUIC-13. Technique: boundary. Oracle: specification.
    ///
    /// The datagrams of an attempt that waits are kept up to the attempt's
    /// bound and to the endpoint's over all attempts, each to the byte;
    /// one beyond either is dropped, and what was kept goes with the
    /// attempt.
    #[test]
    fn an_attempt_that_waits_keeps_datagrams_up_to_its_bound_and_the_endpoints() {
        for per_attempt in [true, false] {
            let (mut pair, first) = waiting_pair(server_config());
            let length = first.len() as u64;
            let mut config = server_config();
            if per_attempt {
                config.incoming_buffer_size = 2 * length;
            } else {
                config.incoming_buffer_size_total = 2 * length;
            }
            pair.server.set_server_config(Some(Arc::new(config)));
            let (now, client) = (pair.time, pair.client.address);
            let incoming = attempt(&mut pair.server.endpoint, now, client, &first);
            for kept in [1, 2, 2] {
                let event = handled(
                    &mut pair.server.endpoint,
                    now,
                    client,
                    &first,
                    &mut Vec::new(),
                );
                assert!(
                    event.is_none(),
                    "a datagram of an attempt is kept or dropped"
                );
                assert_eq!(
                    pair.server.endpoint.all_incoming_buffers_total_bytes,
                    kept * length,
                    "bounded per attempt: {per_attempt}"
                );
            }
            pair.server
                .try_accept(incoming, now)
                .expect("the attempt is accepted");
            assert_eq!(pair.server.endpoint.all_incoming_buffers_total_bytes, 0);
        }
    }

    /// Verifies: REQ-QUIC-10. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9000 section 10.3: a stateless reset is shorter than the
    /// datagram it answers and has five bytes before its token at least;
    /// a datagram of 21 bytes -- the token's 16 and five -- leaves no room
    /// for one, and one of 22 is answered with a reset of 21 that reads as
    /// a short header and ends in the ID's token.
    #[test]
    fn a_datagram_too_short_to_answer_with_a_shorter_reset_gets_none() {
        let config = Arc::new(endpoint_config());
        let mut endpoint = Endpoint::new(config.clone(), None, true).expect("the endpoint is made");
        let id = endpoint
            .local_cid_generator
            .generate_cid()
            .expect("an ID is made");
        let remote = SocketAddr::from((Ipv4Addr::LOCALHOST, 42));
        let now = Instant::now();
        let short_header = |length: usize| {
            let mut datagram = vec![0x40];
            datagram.extend_from_slice(&id);
            datagram.resize(length, 0);
            datagram
        };
        let mut buffer = Vec::new();
        assert!(handled(&mut endpoint, now, remote, &short_header(21), &mut buffer).is_none());
        assert_eq!(buffer, b"");
        let Some(DatagramEvent::Response(reset)) =
            handled(&mut endpoint, now, remote, &short_header(22), &mut buffer)
        else {
            panic!("a datagram of 22 bytes is answered with a reset");
        };
        assert_eq!(reset.size, 21);
        assert_eq!(buffer.len(), 21);
        assert_eq!(buffer[0] & 0xc0, 0x40, "a short header's first bits");
        let token = ResetToken::new(&config.reset_key, &id).expect("the token is made");
        assert_eq!(&buffer[5..], &token[..]);
    }

    /// Verifies: REQ-QUIC-5. Technique: fault-injection. Oracle: specification.
    ///
    /// An attempt accepted after it waited past the idle timeout is
    /// refused as timed out, with nothing to send, and the endpoint keeps
    /// nothing of it.
    #[test]
    fn an_attempt_accepted_after_its_idle_timeout_is_refused_as_timed_out() {
        let (mut pair, first) = waiting_pair(server_config());
        let (now, client) = (pair.time, pair.client.address);
        let incoming = attempt(&mut pair.server.endpoint, now, client, &first);
        let timeout = pair
            .server
            .endpoint
            .server_config
            .as_ref()
            .and_then(|config| config.transport.max_idle_timeout)
            .expect("a server times out by default");
        let late = now + crate::Duration::from_millis(timeout.into());
        let refused = pair
            .server
            .endpoint
            .accept(incoming, late, &mut Vec::new(), None)
            .expect_err("the attempt waited too long");
        assert_eq!(refused.cause, Lost::TimedOut);
        assert!(refused.response.is_none());
        assert_eq!(pair.server.open_connections(), 0);
        assert!(pair.server.endpoint.index.initials.is_empty());
        assert!(pair.server.endpoint.incoming_buffers.is_empty());
    }

    /// Verifies: REQ-QUIC-8. Technique: fault-injection. Oracle: specification.
    ///
    /// RFC 9001 section 5: an Initial whose header protection comes off but
    /// whose payload does not open -- a byte of its tag changed -- is
    /// refused at its acceptance as a `PROTOCOL_VIOLATION`, with nothing
    /// sent back, and the endpoint keeps nothing of it.
    #[test]
    fn an_initial_whose_payload_does_not_open_is_refused_at_its_acceptance() {
        let (mut pair, mut first) = waiting_pair(server_config());
        let last = first.len() - 1;
        first[last] ^= 1;
        let (now, client) = (pair.time, pair.client.address);
        let incoming = attempt(&mut pair.server.endpoint, now, client, &first);
        let refused = pair
            .server
            .endpoint
            .accept(incoming, now, &mut Vec::new(), None)
            .expect_err("the payload does not open");
        assert!(matches!(
            &refused.cause,
            Lost::TransportError(error) if error.code == TransportErrorCode::PROTOCOL_VIOLATION
        ));
        assert!(refused.response.is_none());
        assert_eq!(pair.server.open_connections(), 0);
        assert_eq!(pair.server.known_cids(), 0);
        assert!(pair.server.endpoint.index.initials.is_empty());
    }

    /// Verifies: REQ-QUIC-8. Technique: fault-injection. Oracle: specification.
    ///
    /// An attempt accepted under a configuration whose links do not speak
    /// its version starts no handshake: it is refused with
    /// `INTERNAL_ERROR`, and its client is sent a close of
    /// `CONNECTION_REFUSED`, which ends its connection.
    #[test]
    fn an_attempt_accepted_under_links_that_do_not_speak_its_version_is_refused() {
        let (mut pair, first) = waiting_pair(server_config());
        let (now, client) = (pair.time, pair.client.address);
        let incoming = attempt(&mut pair.server.endpoint, now, client, &first);
        let other = server_config_with(Cryptography::new(link_of(OTHER_CONTACT_KEY), vec![]));
        let mut buffer = Vec::new();
        let refused = pair
            .server
            .endpoint
            .accept(incoming, now, &mut buffer, Some(Arc::new(other)))
            .expect_err("no link speaks the attempt's version");
        assert!(matches!(
            &refused.cause,
            Lost::TransportError(error) if error.code == TransportErrorCode::INTERNAL_ERROR
        ));
        let response = refused.response.expect("a close is sent");
        assert_eq!(response.destination, client);
        assert_eq!(response.size, buffer.len());
        assert_eq!(pair.server.open_connections(), 0);
        assert_eq!(pair.server.known_cids(), 0);
    }

    /// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
    ///
    /// RFC 9000 section 12.4, table 3: an Initial carries no `MAX_DATA`
    /// frame; a first Initial that does is refused at its acceptance with
    /// a `PROTOCOL_VIOLATION` naming the frame, answered with a close, and
    /// the connection made for it is gone with every ID it had.
    #[test]
    fn a_first_initial_carrying_a_frame_no_initial_may_is_refused_with_a_close() {
        let mut server = Endpoint::new(
            Arc::new(endpoint_config()),
            Some(Arc::new(server_config())),
            true,
        )
        .expect("the endpoint is made");
        let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 50_000));
        let now = Instant::now();
        let incoming = attempt(
            &mut server,
            now,
            client,
            &forged_initial(&[0x10, 0x05], false),
        );
        let mut buffer = Vec::new();
        let refused = server
            .accept(incoming, now, &mut buffer, None)
            .expect_err("MAX_DATA is no Initial's frame");
        assert!(matches!(
            &refused.cause,
            Lost::TransportError(error)
                if error.code == TransportErrorCode::PROTOCOL_VIOLATION
                    && error.frame == Some(FrameType::MAX_DATA)
        ));
        let response = refused.response.expect("a close is sent");
        assert_eq!(response.destination, client);
        assert_ne!(buffer, b"");
        assert_eq!(server.open_connections(), 0);
        assert_eq!(server.known_cids(), 0);
        assert!(server.index.initials.is_empty());
    }

    /// Verifies: REQ-QUIC-5. Technique: fault-injection. Oracle: specification.
    ///
    /// A first packet ends its attempt with a transport error, which the
    /// client is told of in a close; any other cause, injected here as no
    /// first packet can give one, is told nothing.
    #[test]
    fn only_a_transport_error_ending_a_first_packet_is_closed_with() {
        let error = TransportError::PROTOCOL_VIOLATION("illegal frame type in handshake");
        assert_eq!(
            closing_error(&Lost::TransportError(error.clone())),
            Some(error)
        );
        for cause in [Lost::TimedOut, Lost::Reset, Lost::VersionMismatch] {
            assert_eq!(closing_error(&cause), None, "{cause:?}");
        }
    }

    /// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
    ///
    /// RFC 9000 section 17.2: a packet whose reserved bits are set once its
    /// protection is off is no client's; such a first Initial, though it
    /// opens, starts no attempt and is not answered.
    #[test]
    fn a_first_initial_with_its_reserved_bits_set_is_dropped_unanswered() {
        let mut server = Endpoint::new(
            Arc::new(endpoint_config()),
            Some(Arc::new(server_config())),
            true,
        )
        .expect("the endpoint is made");
        let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 50_000));
        let mut buffer = Vec::new();
        let datagram = forged_initial(&[0x01], true);
        assert!(handled(&mut server, Instant::now(), client, &datagram, &mut buffer).is_none());
        assert_eq!(buffer, b"");
        assert!(server.incoming_buffers.is_empty());
        let datagram = forged_initial(&[0x01], false);
        assert!(matches!(
            handled(&mut server, Instant::now(), client, &datagram, &mut buffer),
            Some(DatagramEvent::NewConnection(_))
        ));
    }

    /// Verifies: REQ-QUIC-9. Technique: state-transition. Oracle: specification.
    ///
    /// RFC 9000 section 17.2.5: a client takes one Retry an attempt; an
    /// attempt that answers a Retry is not retried again but handed back
    /// whole, and can then be accepted. A Retry that could not be made
    /// hands back nothing.
    #[test]
    fn an_attempt_that_answers_a_retry_is_handed_back_rather_than_retried() {
        let mut pair = Pair::default();
        pair.server.handle_incoming = Box::new(|incoming| {
            if incoming.remote_address_validated() {
                IncomingConnectionBehaviour::Wait
            } else {
                IncomingConnectionBehaviour::Retry
            }
        });
        pair.begin_connect(client_config());
        // The client's Initial, the server's Retry, and the client's
        // Initial with the Retry's token, all at one moment.
        for _ in 0..2 {
            pair.drive_client();
            pair.drive_server();
        }
        let incoming = pair
            .server
            .waiting_incoming
            .pop()
            .expect("the attempt that answers the Retry waits");
        assert!(!incoming.may_retry());
        let refused = pair
            .server
            .endpoint
            .retry(incoming, &mut Vec::new())
            .expect_err("an attempt is retried once");
        assert_eq!(
            refused.to_string(),
            "retry() with an Incoming that answers a Retry"
        );
        let incoming = refused.into_incoming().expect("the attempt is handed back");
        let now = pair.time;
        pair.server
            .try_accept(incoming, now)
            .expect("the attempt handed back is accepted");
        assert!(Unretried::Unmade.into_incoming().is_none());
    }

    /// Verifies: REQ-QUIC-10. Technique: state-transition. Oracle: specification.
    ///
    /// The reset tokens a client was given are routed by its server's
    /// address while a connection to it holds one: two connections to one
    /// server keep its address until the second is gone, and then the
    /// endpoint forgets it.
    #[test]
    fn a_servers_address_routes_reset_tokens_until_its_last_connection_is_gone() {
        let mut pair = Pair::default();
        let (first, _) = pair.connect();
        let (second, _) = pair.connect();
        let server = pair.server.address;
        let tokens = |pair: &Pair| {
            pair.client
                .endpoint
                .index
                .reset_tokens
                .0
                .get(&server)
                .map_or(0, std::collections::HashMap::len)
        };
        assert_eq!(tokens(&pair), 2);
        for (handle, left) in [(first, 1), (second, 0)] {
            let now = pair.time;
            pair.client_connection(handle)
                .close(now, VarInt(0), Bytes::new());
            pair.drive();
            assert_eq!(tokens(&pair), left);
        }
        assert!(pair.client.endpoint.index.reset_tokens.0.is_empty());
    }

    /// Verifies: REQ-QUIC-8. Technique: example. Oracle: specification.
    ///
    /// The debug forms of an endpoint and of an attempt say what they
    /// hold by count and address, and nothing of an attempt's keys or
    /// packet.
    #[test]
    fn the_debug_forms_of_an_endpoint_and_an_attempt_withhold_their_keys() {
        let (mut pair, first) = waiting_pair(server_config());
        let (now, client) = (pair.time, pair.client.address);
        let incoming = attempt(&mut pair.server.endpoint, now, client, &first);
        let shown = format!("{incoming:?}");
        assert!(shown.starts_with("Incoming { addresses: "), "{shown}");
        assert!(shown.contains("slot: 0"), "{shown}");
        assert!(!shown.contains("crypto"), "{shown}");
        assert!(!shown.contains("packet"), "{shown}");
        let shown = format!("{:?}", pair.server.endpoint);
        assert!(shown.starts_with("Endpoint { index: "), "{shown}");
        assert!(shown.contains("incoming_buffers.len: 1"), "{shown}");
        assert!(
            shown.ends_with("all_incoming_buffers_total_bytes: 0, .. }"),
            "{shown}"
        );
    }
}
