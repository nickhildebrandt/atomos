// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/tests/mod.rs`; the end-to-end tests of streams,
//! acknowledgements and MTU beside the endpoint, each renamed for what it
//! verifies.
//!
//! quinn's end-to-end tests through two endpoints, by topic: streams, the
//! path MTU and acknowledgements, each a module,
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
    /// Each of the four probes discovery sends carries a `PING`. After
    /// quinn's `mtud_probes_include_immediate_ack`. Adapted: a `PING` where
    /// upstream's probes carried an `IMMEDIATE_ACK`, the ACK frequency
    /// draft being gone.
    #[test]
    fn each_mtu_probe_carries_a_ping() {
        let mut pair = Pair::default();
        let (client_handle, _) = pair.connect();
        pair.drive();
        let stats = pair.client_connection(client_handle).stats();
        assert_eq!(stats.path.sent_plpmtud_probes, 4);
        assert_eq!(stats.frame_tx.ping, 4);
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
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(b"hello")
            .expect("the stream takes the write");
        let (now, server_address) = (pair.time, pair.server.address);
        pair.client.drive(now, server_address);
        assert_eq!(pair.client.outbound.len(), 1);
        assert!(pair.client.outbound[0].0.size < usize::from(MTU));
        assert!(pair.client.outbound[0].1.len() < usize::from(MTU));
        let before = pair
            .server_connection(server_handle)
            .stats()
            .frame_rx
            .stream;
        pair.drive();
        assert_eq!(
            pair.server_connection(server_handle)
                .stats()
                .frame_rx
                .stream
                - before,
            1
        );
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
    /// With `pad_to_mtu`, a write too large for one packet leaves in two,
    /// each padded to the MTU, in one segmentation offload batch.
    #[test]
    fn with_pad_to_mtu_every_datagram_is_padded_to_the_mtu() {
        const MTU: u16 = 1333;
        const WRITE: usize = 1400;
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

        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(&[0; WRITE])
            .expect("the stream takes the write");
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
        assert_eq!(
            pair.server_connection(server_handle)
                .stats()
                .frame_rx
                .stream,
            2
        );
    }
}

/// When acknowledgements are sent, end to end (RFC 9000 section 13.2):
/// after the maximum delay for one packet, at once for a gap or a
/// congestion mark, and beside what an end sends anyway.
mod acknowledgements {
    use crate::tests::pair::{Pair, client_config_with_deterministic_packet_numbers};
    use crate::{
        ConnectionHandle, Dir, Duration, frame::Frame, frame::Iter,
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

    /// Verifies: REQ-QUIC-6. Technique: scenario. Oracle: specification.
    ///
    /// An end that only sends stream data still acknowledges, now and then,
    /// the packets its peer sends that only acknowledge (RFC 9000 section
    /// 13.2.1).
    #[test]
    fn a_pure_sender_voluntarily_acknowledges_the_receivers_ack_only_packets() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        let before = pair.server_connection(server_handle).stats().frame_rx.acks;
        for _ in 0..100 {
            pair.client_send(client_handle, stream)
                .write(b"hello")
                .expect("the stream takes the write");
            pair.drive();
        }
        assert!(pair.server_connection(server_handle).stats().frame_rx.acks > before);
    }

    /// Verifies: REQ-QUIC-6. Technique: scenario. Oracle: specification.
    ///
    /// An acknowledgement the server owes rides in the packet of the stream
    /// data it sends next, and is not sent again. After quinn's
    /// `ack_bundled_with_datagrams`. Adapted: the data is a stream's where
    /// upstream's was a datagram, `DATAGRAM` frames being gone.
    #[test]
    fn a_pending_ack_rides_along_with_outgoing_stream_data() {
        let mut pair = Pair::default_with_deterministic_packet_numbers();
        let (client_handle, server_handle) =
            pair.connect_with(client_config_with_deterministic_packet_numbers());
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(&[0])
            .expect("the stream takes the write");
        pair.drive_client();
        pair.drive_server();

        let before = pair.server_connection(server_handle).stats();
        let stream = pair
            .server_streams(server_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.server_send(server_handle, stream)
            .write(&[0])
            .expect("the stream takes the write");
        pair.drive_server();
        let after = pair.server_connection(server_handle).stats();
        assert_eq!(
            before.frame_tx.acks + 1,
            after.frame_tx.acks,
            "the acknowledgement went with the stream data"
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

/// The endpoint's own work: the connections it refuses to start, the
/// attempts it refuses to accept or to retry, the Initials it drops, the
/// bounds of what it keeps of an attempt that waits, the stateless resets
/// it sends, and what it routes once a connection is gone.
mod endpoint_state {
    use std::io::Cursor;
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
        endpoint_config, link_of, server_config, server_config_with, validate_incoming, version,
    };
    use crate::{
        Connection, ConnectionEvent, ConnectionId, DatagramEvent, Endpoint, EndpointEvent,
        FixedLengthConnectionIdParser, Instant, MIN_INITIAL_SIZE, ProtectedHeader,
        ProtectedInitialHeader, ResetToken, ServerConfig, Side, TransportError, TransportErrorCode,
        VarInt, cid_generator, crypto::Cryptography,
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
        assert_eq!(endpoint.known_connections(), 0);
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
        assert_eq!(pair.client.known_connections(), 0);
        assert_eq!(pair.client.known_cids(), 0);
        assert!(pair.client.handle_event(client_handle, drained()).is_none());
        assert_eq!(pair.client.known_connections(), 0);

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
        assert_eq!(pair.server.known_connections(), 0);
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
        assert_eq!(pair.server.known_connections(), 0);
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
        assert_eq!(pair.server.known_connections(), 0);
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
        assert_eq!(server.known_connections(), 0);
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
        let error =
            TransportError::PROTOCOL_VIOLATION(crate::transport_error::reason::FRAME_IN_HANDSHAKE);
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
            "the attempt answers a Retry already, and a server sends one Retry at most; accept or refuse it"
        );
        let Unretried::Retried(incoming) = refused else {
            panic!("the attempt that answers a Retry is handed back");
        };
        let now = pair.time;
        pair.server
            .try_accept(*incoming, now)
            .expect("the attempt handed back is accepted");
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
                .map_or(0, atomos_lookup::Lookup::len)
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

    /// Verifies: REQ-QUIC-9, REQ-QUIC-7. Technique: state-transition. Oracle: specification.
    /// Regression: RUSTSEC-2024-0373.
    ///
    /// An attempt kept waiting while the rest of its first flight -- the
    /// link's `ClientHello` fills two Initials -- is buffered for it, then
    /// retried, which drops what was buffered; the server accepts one
    /// connection of the client's Initials that carry the token, which
    /// completes; once it is closed, the endpoint holds no connection, no
    /// ID and no buffer of it. quinn-proto before 0.11.7 left the attempt's
    /// routes and buffers behind in `Endpoint::retry`, and panicked at the
    /// datagrams that came to them.
    #[test]
    fn a_waiting_attempt_retried_with_its_flight_buffered_leaves_one_connection_and_then_none() {
        let mut pair = Pair::default();
        pair.server.handle_incoming = Box::new(|_| IncomingConnectionBehaviour::Wait);
        let client_handle = pair.begin_connect(client_config());
        pair.drive_client();
        let (now, client_address) = (pair.time, pair.client.address);
        pair.server.drive_incoming(now, client_address);
        let incoming = pair
            .server
            .waiting_incoming
            .pop()
            .expect("the attempt waits");
        assert!(pair.server.waiting_incoming.is_empty(), "one attempt");
        let buffered = pair.server.endpoint.all_incoming_buffers_total_bytes;
        assert!(buffered > 0, "the flight's rest waits");
        pair.server.retry(incoming);
        assert_eq!(pair.server.endpoint.all_incoming_buffers_total_bytes, 0);
        pair.server.handle_incoming = Box::new(validate_incoming);
        pair.drive();
        let server_handle = pair.server.assert_accept();
        assert_eq!(pair.server.known_connections(), 1);
        pair.finish_connect(client_handle, server_handle);

        let now = pair.time;
        pair.client_connection(client_handle)
            .close(now, VarInt(0), Bytes::new());
        pair.drive();
        for end in [&pair.client, &pair.server] {
            assert_eq!((end.known_connections(), end.known_cids()), (0, 0));
        }
        assert_eq!(pair.server.endpoint.all_incoming_buffers_total_bytes, 0);
    }

    /// A client's connection to `address`, begun at `now` on `endpoint`,
    /// which has sent its first Initial; and that Initial's header as read.
    fn first_initial(
        endpoint: &mut Endpoint,
        now: Instant,
        address: SocketAddr,
    ) -> (Connection, ProtectedInitialHeader) {
        let (_, mut connection) = endpoint
            .connect(now, client_config(), address)
            .expect("the client starts its connection");
        let mut buffer = Vec::new();
        let _ = connection
            .poll_transmit(now, 1, &mut buffer)
            .expect("the client sends its first Initial");
        let ProtectedHeader::Initial(initial) = ProtectedHeader::decode(
            &mut Cursor::new(BytesMut::from(&buffer[..])),
            &FixedLengthConnectionIdParser::new(cid_generator::LENGTH),
            &[version()],
            true,
        )
        .expect("the client's Initial reads") else {
            panic!("expected an Initial packet");
        };
        (connection, initial)
    }

    /// A Retry from `source` answering `initial`, its token `token_length`
    /// bytes of nought, its tag the link's for the Initial's destination ID.
    fn retry_answering(
        initial: &ProtectedInitialHeader,
        source: ConnectionId,
        token_length: usize,
    ) -> Vec<u8> {
        let mut retry = Vec::new();
        let _ = Header::Retry {
            src_cid: source,
            dst_cid: initial.src_cid,
            version: initial.version,
        }
        .encode(&mut retry);
        retry.resize(retry.len() + token_length, 0);
        let tag = server_config()
            .crypto
            .retry_tag(initial.version, &initial.dst_cid, &retry)
            .expect("the link tags the Retry");
        retry.extend_from_slice(&tag);
        retry
    }

    /// `retry` from `address` handed at `now` to `endpoint`, and on to the
    /// client's `connection` it is routed to.
    fn take_retry(
        endpoint: &mut Endpoint,
        connection: &mut Connection,
        now: Instant,
        address: SocketAddr,
        retry: &[u8],
    ) {
        let mut buffer = Vec::new();
        let event = endpoint.handle(now, address, None, None, BytesMut::from(retry), &mut buffer);
        let Some(DatagramEvent::ConnectionEvent(_, event)) = event else {
            panic!("the Retry is routed to the client's connection: {event:?}");
        };
        connection.handle_event(event);
    }

    /// Verifies: REQ-QUIC-9. Technique: partition. Oracle: specification.
    ///
    /// RFC 9000 section 17.2.5.1: a client discards a Retry whose Source
    /// Connection ID is the Destination Connection ID of its first Initial
    /// -- its Initial sent again, when its loss timer runs out, carries no
    /// token -- and takes one from any other ID, its next Initial carrying
    /// the Retry's token to the Retry's ID.
    #[test]
    fn a_retry_from_the_clients_first_destination_id_is_discarded() {
        for from_first_destination in [true, false] {
            let address = "[::1]:4433".parse().expect("an address");
            let mut endpoint = Endpoint::new(Arc::new(endpoint_config()), None, true)
                .expect("the endpoint is made");
            let now = Instant::now();
            let (mut connection, initial) = first_initial(&mut endpoint, now, address);
            let source = if from_first_destination {
                initial.dst_cid
            } else {
                ConnectionId::new(&[1; 20])
            };
            take_retry(
                &mut endpoint,
                &mut connection,
                now,
                address,
                &retry_answering(&initial, source, 64),
            );

            // A Retry taken queues the Initial again at once; one discarded
            // leaves it to the loss timer.
            let now = if from_first_destination {
                let due = connection.poll_timeout().expect("the loss timer runs");
                connection.handle_timeout(due);
                due
            } else {
                now
            };
            let mut buffer = Vec::new();
            let _ = connection
                .poll_transmit(now, 1, &mut buffer)
                .expect("the client sends an Initial");
            let ProtectedHeader::Initial(next) = ProtectedHeader::decode(
                &mut Cursor::new(BytesMut::from(&buffer[..])),
                &FixedLengthConnectionIdParser::new(cid_generator::LENGTH),
                &[version()],
                true,
            )
            .expect("the client's Initial reads") else {
                panic!("expected an Initial packet");
            };
            assert_eq!(next.dst_cid, source);
            assert_eq!(
                next.token.is_empty(),
                from_first_destination,
                "the Retry from {source:?} taken"
            );
        }
    }
}

/// What the endpoint's errors and those of what it reads say: every
/// variant of the errors of the cryptography, the endpoint, packets,
/// transport parameters and values, as a person reads it (REQ-QUIC-16).
mod texts {
    use std::net::{Ipv6Addr, SocketAddr};

    use crate::{
        ConnectionId, Lost, Misconfigured, TransportError, Undecoded, Unretried, Unstarted,
        VarIntBoundsExceeded,
        crypto::{Unexported, Unprotected},
        link,
        transport_error::reason,
        transport_parameters,
    };

    /// Each reason the transport closes a connection with, and the text it
    /// is to read as: what happened, in the project's words, never a
    /// fragment of quinn's.
    const REASONS: [(&str, &str); 39] = [
        (
            reason::RETIRE_UNISSUED,
            "a RETIRE_CONNECTION_ID frame names a sequence number this end never issued",
        ),
        (
            reason::CRYPTO_AT_PASSED_LEVEL,
            "data in CRYPTO frames arrived beyond what an encryption level the handshake has passed carried",
        ),
        (
            reason::IDS_UNAUTHENTICATED,
            "the connection IDs the transport parameters name differ from those the packets used",
        ),
        (
            reason::TOKEN_FILLS_INITIAL,
            "the peer's token leaves no room in an Initial packet for its frames",
        ),
        (
            reason::CONFIDENTIALITY_LIMIT,
            "this end protected as many packets under one key as the AEAD's confidentiality limit allows",
        ),
        (
            reason::RESERVED_BITS,
            "a packet's reserved header bits are set",
        ),
        (
            reason::INTEGRITY_LIMIT,
            "more packets failed to open under one key than the AEAD's integrity limit allows",
        ),
        (reason::RETRY_FROM_CLIENT, "a client sent a Retry packet"),
        (
            reason::PARAMETERS_MISSING,
            "the peer's handshake carries no transport parameters",
        ),
        (
            reason::FRAME_IN_HANDSHAKE,
            "an Initial or Handshake packet carries a frame of a type it may not",
        ),
        (
            reason::BLOCKED_ON_SEND_ONLY,
            "a STREAM_DATA_BLOCKED frame names a stream this end only sends on",
        ),
        (
            reason::STREAM_COUNT_UNREPRESENTABLE,
            "a stream count is above 2^60, which no stream ID holds",
        ),
        (
            reason::STOP_SENDING_ON_RECEIVE_ONLY,
            "a STOP_SENDING frame names a stream this end only receives on",
        ),
        (
            reason::STOP_SENDING_UNOPENED,
            "a STOP_SENDING frame names a stream of this end's it has not opened",
        ),
        (
            reason::STOP_SENDING_BEYOND_LIMIT,
            "a STOP_SENDING frame names a stream beyond the limit this end gave",
        ),
        (
            reason::NEW_TOKEN_FROM_CLIENT,
            "a client sent a NEW_TOKEN frame",
        ),
        (
            reason::EMPTY_TOKEN,
            "a NEW_TOKEN frame carries an empty token",
        ),
        (
            reason::HANDSHAKE_DONE_FROM_CLIENT,
            "a client sent a HANDSHAKE_DONE frame",
        ),
        (
            reason::NEW_ID_WITHOUT_IDS,
            "a NEW_CONNECTION_ID frame came while the peer's connection IDs are empty",
        ),
        (
            reason::ACK_OF_UNSENT,
            "an ACK frame acknowledges a packet number this end has not sent",
        ),
        (
            reason::ACK_OF_SKIPPED,
            "an ACK frame acknowledges a packet number this end skipped and never sent",
        ),
        (
            reason::RETIREMENTS_QUEUED,
            "the peer asks to retire more connection IDs than this end keeps queued to send",
        ),
        (
            reason::OFFSET_PAST_LIMIT,
            "stream data runs past 2^62 - 1, the largest offset a stream has",
        ),
        (
            reason::FINAL_SIZE_BELOW_RECEIVED,
            "a final size is below the stream's data received already",
        ),
        (
            reason::FINAL_SIZE_CHANGED,
            "a RESET_STREAM frame gives the stream another final size than the one it has",
        ),
        (
            reason::MAX_STREAM_DATA_ON_RECEIVE_ONLY,
            "a MAX_STREAM_DATA frame names a stream this end only receives on",
        ),
        (
            reason::MAX_STREAM_DATA_UNOPENED,
            "a MAX_STREAM_DATA frame names a stream of this end's it has not opened",
        ),
        (
            reason::SEND_ONLY_STREAM_NAMED,
            "a frame of the peer's sending names a stream this end only sends on",
        ),
        (
            reason::UNOPENED_STREAM_NAMED,
            "a frame names a stream of this end's it has not opened",
        ),
        (
            reason::INITIAL_UNOPENED,
            "a client's first Initial did not open under its keys",
        ),
        (
            reason::SHORT_FIRST_ID,
            "a client's first destination connection ID is shorter than 8 bytes",
        ),
        (reason::EMPTY_PAYLOAD, "a packet carries no frame"),
        (
            reason::FIRST_UPDATE_KEYS_UNMADE,
            "the keys of the first key update could not be made",
        ),
        (
            reason::NEXT_PHASE_KEYS_UNMADE,
            "the keys of the next key phase could not be made",
        ),
        (reason::NO_RANDOMNESS, "this machine produced no randomness"),
        (
            reason::PROTECTION_NOT_LAID,
            "a packet's protection could not be laid",
        ),
        (
            reason::NO_INITIAL_KEYS_AFTER_RETRY,
            "no Initial keys were made after a Retry",
        ),
        (reason::NO_INITIAL_KEYS, "no Initial keys were made"),
        (reason::LINK_HANDSHAKE_FAILED, "the link's handshake failed"),
    ];

    /// Verifies: REQ-QUIC-16. Technique: partition. Oracle: specification.
    ///
    /// Every reason the transport closes a connection with reads as its
    /// own text, each a whole clause beginning in lower case, none twice;
    /// beside its code it reads as one sentence: a reset repeated with
    /// another final size says what happened after the code's meaning.
    #[test]
    fn every_reason_the_transport_closes_with_reads_as_its_own_text() {
        let mut said = Vec::new();
        for (reason, expected) in REASONS {
            assert_eq!(reason, expected);
            assert!(
                reason.starts_with(|first: char| first.is_ascii_lowercase()),
                "{reason}"
            );
            assert!(!said.contains(&reason), "{reason}");
            said.push(reason);
        }
        assert_eq!(
            TransportError::FINAL_SIZE_ERROR(reason::FINAL_SIZE_CHANGED).to_string(),
            "FINAL_SIZE_ERROR (0x06, a STREAM or RESET_STREAM frame gives a stream another final size than the one it has, or data beyond it): a RESET_STREAM frame gives the stream another final size than the one it has"
        );
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-16. Technique: partition. Oracle: specification.
    ///
    /// Every error of the crate's cryptography, endpoint, packets,
    /// transport parameters and values reads in the project's own words,
    /// one variant each, as the connection's do: input cut short by where
    /// it ends and the field it ends inside. The variants that are
    /// transparent say their cause's text, which its own crate holds; and
    /// the link's seed and the Retry that answers a Retry need values only
    /// an endpoint makes.
    #[test]
    fn every_endpoint_and_reader_error_reads_as_its_own_text() {
        let address = SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0);
        let texts: Vec<(String, &str)> = vec![
            (
                Unprotected.to_string(),
                "the packet's protection did not open",
            ),
            (
                Unexported.to_string(),
                "keying material asked for before the handshake was complete",
            ),
            (
                Unstarted::InvalidRemoteAddress(address).to_string(),
                "no datagram can be sent to [::]:0: its port is 0 or its address unspecified",
            ),
            (
                Unstarted::UnsupportedVersion.to_string(),
                "the endpoint or its cryptography does not speak the QUIC version asked for",
            ),
            (
                Unstarted::Unrandom.to_string(),
                "this machine produced no randomness for the connection",
            ),
            (
                Unstarted::Handshake(TransportError::INTERNAL_ERROR("")).to_string(),
                "the handshake could not be started",
            ),
            (
                Unstarted::Connection(Lost::LocallyClosed).to_string(),
                "the connection could not be made",
            ),
            (Unretried::Unmade.to_string(), "no Retry could be made"),
            (
                link::Error::Configured(Misconfigured::OutOfBounds).to_string(),
                "the transport's configuration could not be made",
            ),
            (
                Undecoded::UnsupportedVersion {
                    src_cid: ConnectionId::new(&[]),
                    dst_cid: ConnectionId::new(&[]),
                    version: 0xff00_001d,
                }
                .to_string(),
                "the packet's QUIC version 0xff00001d is not one this endpoint speaks",
            ),
            (
                Undecoded::InvalidHeader("the fixed bit is unset").to_string(),
                "the packet's header breaks RFC 9000 section 17: the fixed bit is unset",
            ),
            (
                Undecoded::Short {
                    at: 3,
                    what: "version",
                }
                .to_string(),
                "the datagram ends 3 bytes into a packet, inside its version",
            ),
            (
                transport_parameters::Error::Short {
                    at: 3,
                    what: "a parameter's length",
                }
                .to_string(),
                "the transport parameters end at byte 3, inside a parameter's length",
            ),
            (
                transport_parameters::Error::ShortValue { at: 2 }.to_string(),
                "a transport parameter's value ends at byte 2, as its length says, inside the integer it holds",
            ),
            (
                VarIntBoundsExceeded.to_string(),
                "the value is 2^62 or more, beyond what a QUIC variable-length integer holds",
            ),
        ];
        for (said, expected) in texts {
            assert_eq!(said, expected);
        }
    }
}

/// The endpoint's table of the reset tokens peers gave: written by address,
/// in order, with how many tokens each routes, and never a token itself.
mod reset_tokens {
    use std::net::SocketAddr;

    use super::super::ResetTokenTable;
    use crate::ConnectionHandle;
    use crate::token::ResetToken;

    /// Verifies: M0.784. Technique: partition. Oracle: specification.
    #[test]
    fn the_table_writes_each_address_in_order_with_its_count_of_tokens() {
        let near: SocketAddr = "[::1]:4433".parse().expect("an address");
        let far: SocketAddr = "192.0.2.7:443".parse().expect("an address");
        let mut table = ResetTokenTable::default();
        assert_eq!(format!("{table:?}"), "{}");
        table.insert(near, ResetToken::from([1; 16]), ConnectionHandle(0));
        table.insert(far, ResetToken::from([2; 16]), ConnectionHandle(1));
        table.insert(near, ResetToken::from([3; 16]), ConnectionHandle(2));
        assert_eq!(format!("{table:?}"), "{192.0.2.7:443: 1, [::1]:4433: 2}");
        table.remove(near, ResetToken::from([1; 16]));
        table.remove(far, ResetToken::from([2; 16]));
        assert_eq!(format!("{table:?}"), "{[::1]:4433: 1}");
    }
}
