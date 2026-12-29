// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/connection/mod.rs), under the MIT licence or
// the Apache License 2.0; its notice is in this crate's ATTRIBUTION.md.
// Adopted and changed for atomos as decision 0382 records: split along its
// seams into the transmission, reception, recovery, handshake and migration
// of its child modules.

//! One QUIC connection's state and the calls it is driven by: what the
//! application asks of it, the events it hands back, its timers and the
//! states RFC 9000 section 10 has it pass through. How packets are written,
//! read, recovered, keyed and moved to another path are child modules of
//! their own, each an `impl Connection` of the part it holds.

mod ack_frequency;
mod assembler;
mod cid_state;
mod datagrams;
mod handshake;
mod migration;
mod mtud;
mod pacing;
mod packet_builder;
mod packet_crypto;
mod paths;
mod reception;
mod recovery;
mod send_buffer;
mod spaces;
mod stats;
mod streams;
mod timer;
mod transmission;

use std::{
    cmp,
    collections::VecDeque,
    fmt, mem,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use atomos_cryptography::random::Seeded;
use bytes::Bytes;
use thiserror::Error;

use crate::{
    Dir, Duration, EndpointConfig, Instant, Side, StreamId, TransportError, VarInt,
    cid_generator::ConnectionIdGenerator,
    cid_queue::CidQueue,
    config::{ServerConfig, TransportConfig},
    congestion,
    crypto::{self, KeyPair, Keys, PacketKey},
    frame::{self, Close},
    packet::SpaceId,
    shared::{
        ConnectionEvent, ConnectionEventInner, ConnectionId, DatagramConnectionEvent,
        EndpointEvent, EndpointEventInner,
    },
    transport_parameters::TransportParameters,
};
use ack_frequency::AckFrequencyState;
use cid_state::CidState;
use datagrams::DatagramState;
use packet_crypto::PrevCrypto;
use paths::{PathData, PathResponses};
use spaces::{PacketNumberFilter, PacketSpace};
use streams::StreamsState;
use timer::{Timer, TimerTable};

pub use assembler::Chunk;
pub use datagrams::{Datagrams, Unsent};
pub use paths::RttEstimator;
pub use stats::{ConnectionStats, FrameStats, PathStats, UdpStats};
pub use streams::{
    Chunks, ClosedStream, RecvStream, SendStream, ShouldTransmit, StreamEvent, Streams, Unfinished,
    Unread, Unreadable, Unwritten,
};

/// Protocol state and logic for a single QUIC connection
///
/// Objects of this type receive [`ConnectionEvent`]s and emit [`EndpointEvent`]s and application
/// [`Event`]s to make progress. To handle timeouts, a `Connection` returns timer updates and
/// expects timeouts through various methods. A number of simple getter methods are exposed
/// to allow callers to inspect some of the connection state.
///
/// `Connection` has roughly 4 types of methods:
///
/// - A. Simple getters, taking `&self`
/// - B. Handlers for incoming events from the network or system, named `handle_*`.
/// - C. State machine mutators, for incoming commands from the application. For convenience we
///   refer to this as "performing I/O" below, however as per the design of this library none of the
///   functions actually perform system-level I/O. For example, [`read`](RecvStream::read) and
///   [`write`](SendStream::write), but also things like [`reset`](SendStream::reset).
/// - D. Polling functions for outgoing events or actions for the caller to
///   take, named `poll_*`.
///
/// The simplest way to use this API correctly is to call (B) and (C) whenever
/// appropriate, then after each of those calls, as soon as feasible call all
/// polling methods (D) and deal with their outputs appropriately, e.g. by
/// passing it to the application or by making a system-level I/O call. You
/// should call the polling functions in this order:
///
/// 1. [`poll_transmit`](Self::poll_transmit)
/// 2. [`poll_timeout`](Self::poll_timeout)
/// 3. [`poll_endpoint_events`](Self::poll_endpoint_events)
/// 4. [`poll`](Self::poll)
///
/// Currently the only actual dependency is from (2) to (1), however additional
/// dependencies may be added in future, so the above order is recommended.
///
/// (A) may be called whenever desired.
///
/// Care should be made to ensure that the input events represent monotonically
/// increasing time. Specifically, calling [`handle_timeout`](Self::handle_timeout)
/// with events of the same [`Instant`] may be interleaved in any order with a
/// call to [`handle_event`](Self::handle_event) at that same instant; however
/// events or timeouts with different instants must not be interleaved.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is an independent fact of RFC 9000's state -- the key phase, the spin \
              bit, a close owed -- that no state machine of its own would hold more plainly"
)]
pub struct Connection {
    endpoint_config: Arc<EndpointConfig>,
    config: Arc<TransportConfig>,
    /// The numbers it draws where nothing needs to be unpredictable.
    rng: Seeded,
    crypto: crypto::Session,
    /// The CID we initially chose, for use during the handshake
    handshake_cid: ConnectionId,
    /// The CID the peer initially chose, for use during the handshake
    rem_handshake_cid: ConnectionId,
    /// The "real" local IP address which was was used to receive the initial packet.
    /// This is only populated for the server case, and if known
    local_ip: Option<IpAddr>,
    path: PathData,
    /// Incremented every time we see a new path
    ///
    /// Stored separately from `path.generation` to account for aborted migrations
    path_counter: u64,
    /// Whether MTU detection is supported in this environment
    allow_mtud: bool,
    prev_path: Option<(ConnectionId, PathData)>,
    state: State,
    side: ConnectionSide,
    key_phase: bool,
    /// How many packets are in the current key phase. Used only for `Data` space.
    key_phase_size: u64,
    /// Transport parameters set by the peer
    peer_params: TransportParameters,
    /// Source `ConnectionId` of the first packet received from the peer
    orig_rem_cid: ConnectionId,
    /// Destination `ConnectionId` sent by the client on the first Initial
    initial_dst_cid: ConnectionId,
    /// The value that the server included in the Source Connection ID field of a Retry packet, if
    /// one was received
    retry_src_cid: Option<ConnectionId>,
    events: VecDeque<Event>,
    endpoint_events: VecDeque<EndpointEventInner>,
    /// Whether the spin bit is in use for this connection
    spin_enabled: bool,
    /// Outgoing spin bit state
    spin: bool,
    /// Packet number spaces: initial, handshake, 1-RTT
    spaces: [PacketSpace; 3],
    /// Highest usable packet number space
    highest_space: SpaceId,
    /// 1-RTT keys used prior to a key update
    prev_crypto: Option<PrevCrypto>,
    /// 1-RTT keys to be used for the next key update
    ///
    /// These are generated in advance to prevent timing attacks and denial of service by
    /// third-party attackers spoofing key updates.
    next_crypto: Option<KeyPair<PacketKey>>,
    /// Whether the idle timer should be reset the next time an ack-eliciting packet is transmitted.
    permit_idle_reset: bool,
    /// Negotiated idle timeout
    idle_timeout: Option<Duration>,
    /// The time we send next bundled ACK
    ///
    /// The goal is to wait long enough for the peer to acknowledge our previous
    /// bundled ACK (see `next_bundled_ack_delay`).
    /// A packet-count threshold would over- or under-shoot this depending on how fast we happen
    /// to be sending, so a time threshold is used instead.
    next_bundled_ack_time: Option<Instant>,
    timers: TimerTable,
    /// Number of packets received which could not be authenticated
    authentication_failures: u64,
    /// Why the connection was lost, if it has been
    error: Option<Lost>,
    /// Identifies Data-space packet numbers to skip. Not used in earlier spaces.
    packet_number_filter: PacketNumberFilter,

    //
    // Queued non-retransmittable 1-RTT data
    //
    /// Responses to `PATH_CHALLENGE` frames
    path_responses: PathResponses,
    close: bool,

    //
    // ACK frequency
    //
    ack_frequency: AckFrequencyState,

    //
    // Loss Detection
    //
    /// The number of times a PTO has been sent without receiving an ack.
    pto_count: u32,

    //
    // Congestion Control
    //
    /// Whether the most recently received packet had an ECN codepoint set
    receiving_ecn: bool,
    /// Number of packets authenticated
    total_authed_packets: u64,
    /// Whether the last `poll_transmit` call yielded no data because there was
    /// no outgoing application data.
    app_limited: bool,
    /// Whether the congestion window held back what the last
    /// `poll_transmit` call could have sent.
    window_limited: bool,
    /// The packets the acknowledgement being taken settled for the
    /// congestion controller, kept between acknowledgements so that none
    /// allocates the list anew.
    congestion_acked: Vec<congestion::Acked>,

    streams: StreamsState,
    /// Surplus remote CIDs for future use on new paths
    rem_cids: CidQueue,
    // Attributes of CIDs generated by local peer
    local_cid_state: CidState,
    /// State of the unreliable datagram extension
    datagrams: DatagramState,
    /// Connection level statistics
    stats: ConnectionStats,
    /// QUIC version used for the connection.
    version: u32,
}

impl Connection {
    /// Makes the connection the endpoint accepted or started, in its
    /// handshake: its Initial keys and TLS session, its first connection
    /// IDs, its path to `remote`, and on a client its first flight queued.
    ///
    /// # Errors
    ///
    /// `INTERNAL_ERROR` where the machine produced no randomness for the
    /// packet numbers it skips, or the first flight's keys could not be made.
    #[expect(
        clippy::too_many_arguments,
        reason = "a connection is made of all of them, as quinn-proto made it; its one caller is \
                  the endpoint's add_connection"
    )]
    pub(crate) fn new(
        endpoint_config: Arc<EndpointConfig>,
        config: Arc<TransportConfig>,
        init_cid: ConnectionId,
        loc_cid: ConnectionId,
        rem_cid: ConnectionId,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        (crypto, initial): (crypto::Session, Keys),
        cid_gen: &ConnectionIdGenerator,
        now: Instant,
        version: u32,
        allow_mtud: bool,
        rng_seed: u64,
        side_args: SideArgs,
    ) -> Result<Self, Lost> {
        let pref_addr_cid = side_args.pref_addr_cid();
        let path_validated = side_args.path_validated();
        let connection_side = ConnectionSide::from(side_args);
        let side = connection_side.side();
        let initial_space = PacketSpace {
            crypto: Some(initial),
            ..PacketSpace::new(now)
        };
        let state = State::Handshake(state::Handshake {
            rem_cid_set: side.is_server(),
            expected_token: Bytes::new(),
            client_hello: None,
        });
        let mut rng = Seeded::new(rng_seed);
        let packet_number_filter = randomness(PacketNumberFilter::new())?;
        // A test's transport may ask for every packet number to be used, so
        // that it counts acknowledgements packet by packet.
        #[cfg(test)]
        let packet_number_filter = if config.deterministic_packet_numbers {
            PacketNumberFilter::disabled()
        } else {
            packet_number_filter
        };
        let mut this = Self {
            endpoint_config,
            crypto,
            handshake_cid: loc_cid,
            rem_handshake_cid: rem_cid,
            local_cid_state: CidState::new(
                cid_gen.cid_len(),
                cid_gen.cid_lifetime(),
                now,
                if pref_addr_cid.is_some() { 2 } else { 1 },
            ),
            path: PathData::new(remote, allow_mtud, None, 0, now, &config),
            path_counter: 0,
            allow_mtud,
            local_ip,
            prev_path: None,
            state,
            side: connection_side,
            key_phase: false,
            // A small initial key phase size ensures peers that don't handle key updates correctly
            // fail sooner rather than later. It's okay for both peers to do this, as the first one
            // to perform an update will reset the other's key phase size in `update_keys`, and a
            // simultaneous key update by both is just like a regular key update with a really fast
            // response. Inspired by quic-go's similar behavior of performing the first key update
            // at the 100th short-header packet.
            key_phase_size: 10 + rng.up_to(989),
            peer_params: TransportParameters::default(),
            orig_rem_cid: rem_cid,
            initial_dst_cid: init_cid,
            retry_src_cid: None,
            events: VecDeque::new(),
            endpoint_events: VecDeque::new(),
            spin_enabled: config.allow_spin && rng.up_to(7) != 0,
            spin: false,
            spaces: [initial_space, PacketSpace::new(now), PacketSpace::new(now)],
            highest_space: SpaceId::Initial,
            prev_crypto: None,
            next_crypto: None,
            permit_idle_reset: true,
            idle_timeout: match config.max_idle_timeout {
                None | Some(VarInt(0)) => None,
                Some(timeout) => Some(Duration::from_millis(timeout.0)),
            },
            timers: TimerTable::default(),
            authentication_failures: 0,
            error: None,
            packet_number_filter,

            path_responses: PathResponses::default(),
            close: false,

            ack_frequency: AckFrequencyState::new(get_max_ack_delay(
                &TransportParameters::default(),
            )),
            next_bundled_ack_time: None,

            pto_count: 0,

            app_limited: false,
            window_limited: false,
            congestion_acked: Vec::new(),
            receiving_ecn: false,
            total_authed_packets: 0,

            streams: StreamsState::new(
                side,
                config.max_concurrent_uni_streams,
                config.max_concurrent_bidi_streams,
                config.send_window,
                config.receive_window,
                config.stream_receive_window,
            ),
            datagrams: DatagramState::default(),
            config,
            rem_cids: CidQueue::new(rem_cid),
            rng,
            stats: ConnectionStats::default(),
            version,
        };
        if path_validated {
            this.on_path_validated();
        }
        if side.is_client() {
            // Kick off the connection
            this.write_crypto()?;
        }
        Ok(this)
    }

    /// Returns the next time at which `handle_timeout` should be called
    ///
    /// The value returned may change after:
    /// - the application performed some I/O on the connection
    /// - a call was made to `handle_event`
    /// - a call to `poll_transmit` returned `Some`
    /// - a call was made to `handle_timeout`
    #[must_use]
    pub fn poll_timeout(&mut self) -> Option<Instant> {
        self.timers.next_timeout()
    }

    /// Returns application-facing events
    ///
    /// Connections should be polled for events after:
    /// - a call was made to `handle_event`
    /// - a call was made to `handle_timeout`
    #[must_use]
    pub fn poll(&mut self) -> Option<Event> {
        if let Some(event) = self.events.pop_front() {
            return Some(event);
        }

        if let Some(event) = self.streams.poll() {
            return Some(Event::Stream(event));
        }

        if let Some(error) = self.error.take() {
            return Some(Event::ConnectionLost { reason: error });
        }

        None
    }

    /// Return endpoint-facing events
    #[must_use]
    pub fn poll_endpoint_events(&mut self) -> Option<EndpointEvent> {
        self.endpoint_events.pop_front().map(EndpointEvent)
    }

    /// Provide control over streams
    #[must_use]
    pub fn streams(&mut self) -> Streams<'_> {
        Streams {
            state: &mut self.streams,
            conn_state: &self.state,
        }
    }

    /// Provide control over the receiving half of stream `id`
    ///
    /// # Panics
    ///
    /// Where `id` names a unidirectional stream this end opened, which has
    /// no receiving half: the caller's error.
    #[must_use]
    pub fn recv_stream(&mut self, id: StreamId) -> RecvStream<'_> {
        assert!(
            id.dir() == Dir::Bi || id.initiator() != self.side.side(),
            "a unidirectional stream this end opened has no receiving half"
        );
        RecvStream {
            id,
            state: &mut self.streams,
            pending: &mut self.spaces[SpaceId::Data].pending,
        }
    }

    /// Provide control over the sending half of stream `id`
    ///
    /// # Panics
    ///
    /// Where `id` names a unidirectional stream the peer opened, which has
    /// no sending half: the caller's error.
    #[must_use]
    pub fn send_stream(&mut self, id: StreamId) -> SendStream<'_> {
        assert!(
            id.dir() == Dir::Bi || id.initiator() == self.side.side(),
            "a unidirectional stream the peer opened has no sending half"
        );
        SendStream {
            id,
            state: &mut self.streams,
            pending: &mut self.spaces[SpaceId::Data].pending,
            conn_state: &self.state,
        }
    }

    /// Process `ConnectionEvent`s generated by the associated `Endpoint`
    ///
    /// Will execute protocol logic upon receipt of a connection event, in turn preparing signals
    /// (including application `Event`s, `EndpointEvent`s and outgoing datagrams) that should be
    /// extracted through the relevant methods.
    pub fn handle_event(&mut self, event: ConnectionEvent) {
        match event.0 {
            ConnectionEventInner::Datagram(DatagramConnectionEvent {
                now,
                remote,
                ecn,
                first_decode,
                remaining,
            }) => {
                // If this packet could initiate a migration and we're a client or a server that
                // forbids migration, drop the datagram. This could be relaxed to heuristically
                // permit NAT-rebinding-like migration.
                if remote != self.path.remote && !self.side.remote_may_migrate() {
                    return;
                }

                let was_anti_amplification_blocked = self.path.anti_amplification_blocked(1);

                self.stats.udp_rx.datagrams += 1;
                self.stats.udp_rx.bytes += first_decode.len() as u64;
                let data_len = first_decode.len();

                self.handle_decode(now, remote, ecn, first_decode);
                // The current `path` might have changed inside `handle_decode`,
                // since the packet could have triggered a migration. Make sure
                // the data received is accounted for the most recent path by accessing
                // `path` after `handle_decode`.
                self.path.total_recvd = self.path.total_recvd.saturating_add(data_len as u64);

                if let Some(data) = remaining {
                    self.stats.udp_rx.bytes += data.len() as u64;
                    self.handle_coalesced(now, remote, ecn, data);
                }

                if was_anti_amplification_blocked {
                    // A prior attempt to set the loss detection timer may have failed due to
                    // anti-amplification, so ensure it's set now. Prevents a handshake deadlock if
                    // the server's first flight is lost.
                    self.set_loss_detection_timer(now);
                }
            }
            ConnectionEventInner::NewIdentifiers(ids, now) => {
                self.local_cid_state.new_cids(&ids, now);
                for issued in ids.into_iter().rev() {
                    self.spaces[SpaceId::Data].pending.new_cids.push(issued);
                }
                // Update Timer::PushNewCid
                if self
                    .timers
                    .get(Timer::PushNewCid)
                    .is_none_or(|deadline| deadline <= now)
                {
                    self.reset_cid_retirement();
                }
            }
        }
    }

    /// Process timer expirations
    ///
    /// Executes protocol logic, potentially preparing signals (including application `Event`s,
    /// `EndpointEvent`s and outgoing datagrams) that should be extracted through the relevant
    /// methods.
    ///
    /// It is most efficient to call this immediately after the system clock reaches the latest
    /// `Instant` that was output by `poll_timeout`; however spurious extra calls will simply
    /// no-op and therefore are safe.
    pub fn handle_timeout(&mut self, now: Instant) {
        for &timer in &Timer::VALUES {
            if !self.timers.is_expired(timer, now) {
                continue;
            }
            self.timers.stop(timer);
            match timer {
                Timer::Close => {
                    self.state = State::Drained;
                    self.endpoint_events.push_back(EndpointEventInner::Drained);
                }
                Timer::Idle => {
                    self.kill(Lost::TimedOut);
                }
                Timer::KeepAlive => {
                    self.ping();
                }
                Timer::LossDetection => {
                    self.on_loss_detection_timeout(now);
                }
                Timer::KeyDiscard => {
                    self.prev_crypto = None;
                }
                Timer::PathValidation => {
                    // The path the connection moved from, which a migration
                    // always keeps (`migrate`), is taken up again, and the new
                    // one dropped.
                    let _abandoned = self
                        .prev_path
                        .take()
                        .map(|(_, prev)| mem::replace(&mut self.path, prev));
                    self.path.challenge = None;
                    self.path.challenge_pending = false;
                }
                Timer::Pacing => (),
                Timer::PushNewCid => {
                    // Update `retire_prior_to` field in NEW_CONNECTION_ID frame
                    let num_new_cid = self.local_cid_state.on_cid_timeout().into();
                    if !self.state.is_closed() {
                        self.endpoint_events
                            .push_back(EndpointEventInner::NeedIdentifiers(now, num_new_cid));
                    }
                }
                Timer::MaxAckDelay => {
                    // This timer is only armed in the Data space
                    self.spaces[SpaceId::Data]
                        .pending_acks
                        .on_max_ack_delay_timeout();
                }
            }
        }
    }

    /// Close a connection immediately
    ///
    /// This does not ensure delivery of outstanding data. It is the application's responsibility to
    /// call this only when all important communications have been completed, e.g. by calling
    /// [`SendStream::finish`] on outstanding streams and waiting for the corresponding
    /// [`StreamEvent::Finished`] event.
    ///
    /// If [`Streams::send_streams`] returns 0, all outstanding stream data has been
    /// delivered. There may still be data from the peer that has not been received.
    ///
    /// [`StreamEvent::Finished`]: crate::StreamEvent::Finished
    pub fn close(&mut self, now: Instant, error_code: VarInt, reason: Bytes) {
        self.close_inner(
            now,
            Close::Application(frame::ApplicationClose { error_code, reason }),
        );
    }

    /// Closes the connection for `reason` unless it is closed already:
    /// every timer stopped, the close timer set to three probe timeouts,
    /// and a `CONNECTION_CLOSE` owed (RFC 9000 section 10.2).
    fn close_inner(&mut self, now: Instant, reason: Close) {
        let was_closed = self.state.is_closed();
        if !was_closed {
            self.close_common();
            self.set_close_timer(now);
            self.close = true;
            self.state = State::Closed(state::Closed { reason });
        }
    }

    /// Control datagrams
    pub fn datagrams(&mut self) -> Datagrams<'_> {
        Datagrams { conn: self }
    }

    /// Returns connection statistics
    pub fn stats(&self) -> ConnectionStats {
        let mut stats = self.stats;
        stats.path.rtt = self.path.rtt.get();
        stats.path.min_rtt = self.path.rtt.min();
        stats.path.cwnd = self.path.congestion.window();
        stats.path.current_mtu = self.path.mtud.current_mtu();

        stats
    }

    /// Ping the remote endpoint
    ///
    /// Causes an ACK-eliciting packet to be transmitted.
    pub fn ping(&mut self) {
        self.spaces[self.highest_space].ping_pending = true;
    }

    /// Update traffic keys spontaneously
    ///
    /// This can be useful for testing key updates, as they otherwise only happen infrequently.
    /// Where the next generation's keys cannot be made, the connection ends with
    /// `INTERNAL_ERROR` (REQ-QUIC-8).
    pub fn force_key_update(&mut self) {
        if !self.state.is_established() {
            return;
        }
        if self.prev_crypto.is_some() {
            // We already just updated, or are currently updating, the keys. Concurrent key updates
            // are illegal.
            return;
        }
        if let Err(error) = self.update_keys(None, false) {
            self.kill(error.into());
        }
    }

    /// Fills `output` with keying material exported from the connection's
    /// TLS session under `label` and `context` (RFC 8446 section 7.5):
    /// what the link attestation's evidence is bound to its session by.
    ///
    /// # Errors
    ///
    /// [`crypto::Unexported`] before the handshake is
    /// complete.
    pub fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &str,
        context: &[u8],
    ) -> Result<(), crypto::Unexported> {
        self.crypto.export_keying_material(output, label, context)
    }

    /// Whether the connection is in the process of being established
    ///
    /// If this returns `false`, the connection may be either established or closed, signaled by the
    /// emission of a `Connected` or `ConnectionLost` message respectively.
    pub fn is_handshaking(&self) -> bool {
        self.state.is_handshake()
    }

    /// Whether the connection is closed
    ///
    /// Closed connections cannot transport any further data. A connection becomes closed when
    /// either peer application intentionally closes it, or when either transport layer detects an
    /// error such as a time-out or certificate validation failure.
    ///
    /// A `ConnectionLost` event is emitted with details when the connection becomes closed.
    pub fn is_closed(&self) -> bool {
        self.state.is_closed()
    }

    /// Whether there is no longer any need to keep the connection around
    ///
    /// Closed connections become drained after a brief timeout to absorb any remaining in-flight
    /// packets from the peer. All drained connections have been closed.
    pub fn is_drained(&self) -> bool {
        self.state.is_drained()
    }

    /// The latest socket address for this connection's peer
    pub fn remote_address(&self) -> SocketAddr {
        self.path.remote
    }

    /// Resets path-specific settings.
    ///
    /// This will force-reset several subsystems related to a specific network path.
    /// Currently this is the congestion controller, round-trip estimator, pacer, and MTU
    /// discovery.
    ///
    /// This is useful when it is known the underlying network path has changed and the old
    /// state of these subsystems is no longer valid or optimal. In this case it might be
    /// faster or reduce loss to settle on optimal values by restarting from the initial
    /// configuration in the [`TransportConfig`].
    pub fn path_changed(&mut self, now: Instant) {
        self.path.reset(now, &self.config);
        self.datagrams().drop_oversized();
    }

    /// Modify the number of remotely initiated streams that may be concurrently open
    ///
    /// No streams may be opened by the peer unless fewer than `count` are already open. Large
    /// `count`s increase both minimum and worst-case memory consumption.
    pub fn set_max_concurrent_streams(&mut self, dir: Dir, count: VarInt) {
        self.streams.set_max_concurrent(dir, count);
        // If the limit was reduced, then a flow control update previously deemed insignificant may
        // now be significant.
        let pending = &mut self.spaces[SpaceId::Data].pending;
        self.streams.queue_max_stream_id(pending);
    }

    /// Current number of remotely initiated streams that may be concurrently open
    ///
    /// If the target for this limit is reduced using [`set_max_concurrent_streams`](Self::set_max_concurrent_streams),
    /// it will not change immediately, even if fewer streams are open. Instead, it will
    /// decrement by one for each time a remotely initiated stream of matching directionality is closed.
    pub fn max_concurrent_streams(&self, dir: Dir) -> u64 {
        self.streams.max_concurrent(dir)
    }

    /// See [`TransportConfig::send_window()`]
    pub fn set_send_window(&mut self, send_window: u64) {
        self.streams.set_send_window(send_window);
    }

    /// See [`TransportConfig::receive_window()`]
    pub fn set_receive_window(&mut self, receive_window: VarInt) {
        if self.streams.set_receive_window(receive_window) {
            self.spaces[SpaceId::Data].pending.max_data = true;
        }
    }

    /// Sets the idle timer anew from `now`: the negotiated idle timeout,
    /// but never less than three probe timeouts (RFC 9000 section 10.1).
    fn reset_idle_timeout(&mut self, now: Instant, space: SpaceId) {
        let Some(timeout) = self.idle_timeout else {
            return;
        };
        // A closed connection authenticates no packet and tracks none it
        // sends (`handle_packet`, `poll_transmit`), so this is never called
        // once it closed.
        let bound = cmp::max(timeout, 3 * self.pto(space));
        self.timers.set(Timer::Idle, now + bound);
    }

    /// Sets the keep-alive timer anew from `now`, where one is configured
    /// and the connection is established.
    fn reset_keep_alive(&mut self, now: Instant) {
        let interval = match self.config.keep_alive_interval {
            Some(interval) if self.state.is_established() => interval,
            _ => return,
        };
        self.timers.set(Timer::KeepAlive, now + interval);
    }

    /// Sets the timer of the next local connection ID to retire.
    fn reset_cid_retirement(&mut self) {
        if let Some(deadline) = self.local_cid_state.next_timeout() {
            self.timers.set(Timer::PushNewCid, deadline);
        }
    }

    /// Stops every timer: a closed connection keeps none but the close
    /// timer its caller sets again.
    fn close_common(&mut self) {
        for &timer in &Timer::VALUES {
            self.timers.stop(timer);
        }
    }

    /// Sets the end of the closing or draining period: three probe
    /// timeouts from `now` (RFC 9000 section 10.2).
    fn set_close_timer(&mut self, now: Instant) {
        self.timers
            .set(Timer::Close, now + 3 * self.pto(self.highest_space));
    }

    /// Whether the peer takes `ACK_FREQUENCY` frames: it sent a minimum
    /// acknowledgement delay.
    fn peer_supports_ack_frequency(&self) -> bool {
        self.peer_params.min_ack_delay.is_some()
    }

    /// Send an `IMMEDIATE_ACK` frame to the remote endpoint
    ///
    /// According to the spec, this will result in an error if the remote endpoint does not support
    /// the Acknowledgement Frequency extension
    pub(crate) fn immediate_ack(&mut self) {
        self.spaces[self.highest_space].immediate_ack_pending = true;
    }

    /// Terminate the connection instantly, without sending a close packet
    fn kill(&mut self, reason: Lost) {
        self.close_common();
        self.error = Some(reason);
        self.state = State::Drained;
        self.endpoint_events.push_back(EndpointEventInner::Drained);
    }

    /// `result`'s value; where it failed, nothing, and the connection ends
    /// at once for its error, as for a failure of this machine's own
    /// (REQ-QUIC-8).
    fn or_killed<T>(&mut self, result: Result<T, TransportError>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                self.kill(error.into());
                None
            }
        }
    }

    /// Storage size required for the largest packet known to be supported by the current path
    ///
    /// Buffers passed to [`Connection::poll_transmit`] should be at least this large.
    pub fn current_mtu(&self) -> u16 {
        self.path.current_mtu()
    }

    /// Marks the path as validated.
    fn on_path_validated(&mut self) {
        self.path.validated = true;
    }

    /// Decodes a datagram event's single packet and returns its decrypted
    /// payload, so that a test can read the frames a connection received.
    #[cfg(test)]
    pub(crate) fn decode_packet(&self, event: &ConnectionEvent) -> Option<Vec<u8>> {
        let ConnectionEventInner::Datagram(DatagramConnectionEvent {
            first_decode,
            remaining,
            ..
        }) = &event.0
        else {
            return None;
        };
        assert!(
            remaining.is_none(),
            "the test network never coalesces packets"
        );
        let decrypted_header = packet_crypto::unprotect_header(
            first_decode.clone(),
            &self.spaces,
            self.peer_params.stateless_reset_token,
        )?;
        let mut packet = decrypted_header.packet?;
        packet_crypto::decrypt_packet_body(
            &mut packet,
            &self.spaces,
            self.key_phase,
            self.prev_crypto.as_ref(),
            self.next_crypto.as_ref(),
        )
        .ok()?;
        Some(packet.payload.to_vec())
    }

    /// Bytes of retransmittable packets neither acknowledged nor declared lost.
    #[cfg(test)]
    pub(crate) fn bytes_in_flight(&self) -> u64 {
        self.path.in_flight.bytes
    }

    /// Bytes of packets that are not only acknowledgements that may be sent now.
    #[cfg(test)]
    pub(crate) fn congestion_window(&self) -> u64 {
        self.path
            .congestion
            .window()
            .saturating_sub(self.path.in_flight.bytes)
    }

    /// Whether no timer but keep-alive, identifier push, key discard and idle runs.
    #[cfg(test)]
    pub(crate) fn is_idle(&self) -> bool {
        Timer::VALUES
            .iter()
            .filter(|&&timer| {
                !matches!(
                    timer,
                    Timer::KeepAlive | Timer::PushNewCid | Timer::KeyDiscard
                )
            })
            .filter_map(|&timer| Some((timer, self.timers.get(timer)?)))
            .min_by_key(|&(_, time)| time)
            .is_none_or(|(timer, _)| timer == Timer::Idle)
    }

    /// Whether outgoing packets carry explicit congestion notification.
    #[cfg(test)]
    pub(crate) fn using_ecn(&self) -> bool {
        self.path.sending_ecn
    }

    /// Bytes received on the current path.
    #[cfg(test)]
    pub(crate) fn total_recvd(&self) -> u64 {
        self.path.total_recvd
    }

    /// The lowest and highest sequence numbers of the local identifiers in use.
    #[cfg(test)]
    pub(crate) fn active_local_cid_seq(&self) -> (u64, u64) {
        self.local_cid_state.active_seq()
    }

    /// Asks the peer, by `NEW_CONNECTION_ID`, to retire every local
    /// identifier below `sequence`.
    #[cfg(test)]
    pub(crate) fn rotate_local_cid(&mut self, sequence: u64, now: Instant) {
        let retired = self.local_cid_state.assign_retire_seq(sequence);
        self.endpoint_events
            .push_back(EndpointEventInner::NeedIdentifiers(now, retired));
    }

    /// The sequence number of the peer's identifier in use.
    #[cfg(test)]
    pub(crate) fn active_rem_cid_seq(&self) -> u64 {
        self.rem_cids.active_seq()
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Connection")
            .field("handshake_cid", &self.handshake_cid)
            .finish_non_exhaustive()
    }
}

/// Fields of `Connection` specific to it being client-side or server-side
enum ConnectionSide {
    Client {
        /// A Retry's token, sent in every Initial after it; emptied once the
        /// Initial keys are dropped.
        token: Bytes,
    },
    Server {
        server_config: Arc<ServerConfig>,
    },
}

impl ConnectionSide {
    /// Whether a packet from another address may move the connection: on
    /// a server that allows migration alone.
    fn remote_may_migrate(&self) -> bool {
        match self {
            Self::Server { server_config } => server_config.migration,
            Self::Client { .. } => false,
        }
    }

    fn is_client(&self) -> bool {
        self.side().is_client()
    }

    fn is_server(&self) -> bool {
        self.side().is_server()
    }

    fn side(&self) -> Side {
        match *self {
            Self::Client { .. } => Side::Client,
            Self::Server { .. } => Side::Server,
        }
    }
}

impl From<SideArgs> for ConnectionSide {
    fn from(side: SideArgs) -> Self {
        match side {
            SideArgs::Client => Self::Client {
                token: Bytes::new(),
            },
            SideArgs::Server {
                server_config,
                pref_addr_cid: _,
                path_validated: _,
            } => Self::Server { server_config },
        }
    }
}

/// Parameters to `Connection::new` specific to it being client-side or server-side
pub(crate) enum SideArgs {
    /// A connection this end starts.
    Client,
    /// A connection a client started, accepted by this end.
    Server {
        /// The server's configuration the connection runs by.
        server_config: Arc<ServerConfig>,
        /// The connection ID offered with a preferred address, if any.
        pref_addr_cid: Option<ConnectionId>,
        /// Whether the client's address is validated already, by a Retry
        /// token.
        path_validated: bool,
    },
}

impl SideArgs {
    /// The connection ID offered with a preferred address: a server's, if
    /// it offers one.
    pub(crate) fn pref_addr_cid(&self) -> Option<ConnectionId> {
        match *self {
            Self::Client => None,
            Self::Server { pref_addr_cid, .. } => pref_addr_cid,
        }
    }

    /// Whether the peer's address counts as validated from the start: a
    /// client's peer always, a server's where a Retry token proved it.
    pub(crate) fn path_validated(&self) -> bool {
        match *self {
            Self::Client => true,
            Self::Server { path_validated, .. } => path_validated,
        }
    }

    /// The side of the connection these parameters make.
    pub(crate) fn side(&self) -> Side {
        match *self {
            Self::Client => Side::Client,
            Self::Server { .. } => Side::Server,
        }
    }
}

/// Reasons why a connection might be lost
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Lost {
    /// The peer doesn't implement any supported version
    #[error("peer doesn't implement any supported version")]
    VersionMismatch,
    /// The peer violated the QUIC specification as understood by this implementation
    #[error(transparent)]
    TransportError(#[from] TransportError),
    /// The peer's QUIC stack aborted the connection automatically
    #[error("aborted by peer: {0}")]
    ConnectionClosed(frame::ConnectionClose),
    /// The peer closed the connection
    #[error("closed by peer: {0}")]
    ApplicationClosed(frame::ApplicationClose),
    /// The peer is unable to continue processing this connection, usually due to having restarted
    #[error("reset by peer")]
    Reset,
    /// Communication with the peer has lapsed for longer than the negotiated idle timeout
    ///
    /// If neither side is sending keep-alives, a connection will time out after a long enough idle
    /// period even if the peer is still reachable. See also [`TransportConfig::max_idle_timeout()`]
    /// and [`TransportConfig::keep_alive_interval()`].
    #[error("timed out")]
    TimedOut,
    /// The local application closed the connection
    #[error("closed")]
    LocallyClosed,
}

impl From<Close> for Lost {
    fn from(close: Close) -> Self {
        match close {
            Close::Connection(reason) => Self::ConnectionClosed(reason),
            Close::Application(reason) => Self::ApplicationClosed(reason),
        }
    }
}

/// Where a connection stands among RFC 9000 section 10's states.
#[derive(Clone)]
pub(crate) enum State {
    /// The handshake runs.
    Handshake(state::Handshake),
    /// The handshake is complete; both ends send 1-RTT packets.
    Established,
    /// This end closed the connection and answers what comes with its
    /// `CONNECTION_CLOSE` (RFC 9000 section 10.2.1).
    Closed(state::Closed),
    /// The peer closed the connection; nothing more is sent (RFC 9000
    /// section 10.2.2).
    Draining,
    /// Waiting for application to call close so we can dispose of the resources
    Drained,
}

impl State {
    /// The closing state for `reason`.
    fn closed<R: Into<Close>>(reason: R) -> Self {
        Self::Closed(state::Closed {
            reason: reason.into(),
        })
    }

    /// Whether the handshake still runs.
    fn is_handshake(&self) -> bool {
        matches!(*self, Self::Handshake(_))
    }

    /// Whether the handshake is complete and the connection not closed.
    fn is_established(&self) -> bool {
        matches!(*self, Self::Established)
    }

    /// Whether either end closed the connection.
    fn is_closed(&self) -> bool {
        matches!(*self, Self::Closed(_) | Self::Draining | Self::Drained)
    }

    /// Whether the connection is over, its state no longer needed.
    fn is_drained(&self) -> bool {
        matches!(*self, Self::Drained)
    }
}

/// What the states of a connection hold.
mod state {
    use super::{Bytes, Close};

    /// What a connection holds while its handshake runs.
    #[derive(Clone)]
    pub(crate) struct Handshake {
        /// Whether the remote CID has been set by the peer yet
        ///
        /// Always set for servers
        pub(super) rem_cid_set: bool,
        /// Stateless retry token received in the first Initial by a server.
        ///
        /// Must be present in every Initial. Always empty for clients.
        pub(super) expected_token: Bytes,
        /// First cryptographic message
        ///
        /// Only set for clients
        pub(super) client_hello: Option<Bytes>,
    }

    /// What a connection this end closed holds.
    #[derive(Clone)]
    pub(crate) struct Closed {
        /// Why this end closed it, sent in each `CONNECTION_CLOSE`.
        pub(super) reason: Close,
    }
}

/// Events of interest to the application
#[derive(Debug)]
pub enum Event {
    /// The connection's handshake data is ready
    HandshakeDataReady,
    /// The connection was successfully established
    Connected,
    /// The connection was lost
    ///
    /// Emitted if the peer closes the connection or an error is encountered.
    ConnectionLost {
        /// Reason that the connection was closed
        reason: Lost,
    },
    /// Stream events
    Stream(StreamEvent),
    /// One or more application datagrams have been received
    DatagramReceived,
    /// One or more application datagrams have been sent after blocking
    DatagramsUnblocked,
}

/// `drawn`, a draw from the system's random source, or `INTERNAL_ERROR`
/// where the machine produced no randomness (REQ-QUIC-8).
fn randomness<T, E>(drawn: Result<T, E>) -> Result<T, TransportError> {
    drawn.map_err(|_| TransportError::INTERNAL_ERROR("this machine produced no randomness"))
}

/// The peer's maximum acknowledgement delay, which its transport
/// parameters give in milliseconds (RFC 9000 section 18.2).
fn get_max_ack_delay(params: &TransportParameters) -> Duration {
    Duration::from_micros(params.max_ack_delay.0 * 1000)
}

/// Compute the negotiated idle timeout based on local and remote `max_idle_timeout` transport parameters.
///
/// According to the definition of `max_idle_timeout`, a value of `0` means the timeout is disabled; see <https://www.rfc-editor.org/rfc/rfc9000#section-18.2-4.4.1.>
///
/// According to the negotiation procedure, either the minimum of the timeouts or one specified is used as the negotiated value; see <https://www.rfc-editor.org/rfc/rfc9000#section-10.1-2.>
///
/// Returns the negotiated idle timeout as a `Duration`, or `None` when both endpoints have opted out of idle timeout.
fn negotiate_max_idle_timeout(x: Option<VarInt>, y: Option<VarInt>) -> Option<Duration> {
    match (x, y) {
        (Some(VarInt(0)) | None, Some(VarInt(0)) | None) => None,
        (Some(VarInt(0)) | None, Some(y)) => Some(Duration::from_millis(y.0)),
        (Some(x), Some(VarInt(0)) | None) => Some(Duration::from_millis(x.0)),
        (Some(x), Some(y)) => Some(Duration::from_millis(cmp::min(x, y).0)),
    }
}

#[cfg(test)]
mod tests;
