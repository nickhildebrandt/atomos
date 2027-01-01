// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/tests/mod.rs`, `src/tests/token.rs`,
//! `src/tests/util.rs`; the pair of endpoints, its simulated network and the
//! connection-level and Retry tests on the link's pre-shared key in place of
//! certificates, without tracing or a key log, each connection's events and
//! timer kept apart.
//!
//! The transport end to end: a client and a server endpoint joined by a
//! simulated network in memory ([`pair`]), driven on the tests' own clock,
//! each topic of what passes between them a module. The topics of streams,
//! datagrams, the path MTU and acknowledgement frequency are the endpoint's
//! test module's.

/// Two endpoints joined by a simulated network in memory: what every
/// end-to-end test drives. Time is the tests' own -- it moves only to the
/// next moment either end asked to be woken at, or to a datagram's arrival
/// -- and the network drops each datagram larger than its MTU, delays each
/// by its latency, and marks it congestion experienced where asked.
pub(crate) mod pair {
    use std::{
        cmp,
        collections::{BTreeMap, VecDeque},
        mem,
        net::{Ipv6Addr, SocketAddr},
        ops::{Deref, DerefMut},
        sync::{
            Arc,
            atomic::{AtomicU16, Ordering},
        },
    };

    use atomos_cryptography::quic::{ContactKey, Link};
    use atomos_secret::SecretBox;
    use bytes::{Bytes, BytesMut};

    use crate::{
        ClientConfig, Connection, ConnectionHandle, DatagramEvent, Duration, EcnCodepoint,
        Endpoint, EndpointConfig, Event, Incoming, Instant, Lost, RecvStream, SendStream,
        ServerConfig, StreamId, Streams, Transmit, TransportConfig,
        crypto::Cryptography,
        shared::{ConnectionEvent, EndpointEvent},
    };

    /// The MTU of the simulated network unless a test sets another: the largest
    /// UDP payload an Ethernet frame carries less the IPv6 header's extra 20
    /// bytes, as quinn-proto's harness has it.
    pub(crate) const DEFAULT_MTU: usize = 1452;

    /// The contact key both ends of a test share unless it says otherwise.
    pub(crate) const CONTACT_KEY: [u8; 32] = [7; 32];

    /// Another project's contact key: a link made of it speaks another version
    /// under another pre-shared key.
    pub(crate) const OTHER_CONTACT_KEY: [u8; 32] = [9; 32];

    /// The most datagrams [`TestEndpoint`] asks of one `poll_transmit`, so that
    /// a test can count segmentation offload batches.
    const MAX_DATAGRAMS: usize = 10;

    /// The next port a server of a test listens on: every pair its own address.
    static SERVER_PORTS: AtomicU16 = AtomicU16::new(4433);

    /// The next port a client of a test sends from.
    static CLIENT_PORTS: AtomicU16 = AtomicU16::new(44433);

    /// A port for a client no other client of the test run had: where a test
    /// moves its client to another address.
    pub(crate) fn next_client_port() -> u16 {
        // Ordering: Relaxed -- a sequence that makes ports distinct; the read-modify-write
        // alone yields distinct values, and no other data is published through it.
        CLIENT_PORTS.fetch_add(1, Ordering::Relaxed)
    }

    /// The link of the project whose contact key is `key`.
    pub(crate) fn link_of(key: [u8; 32]) -> Arc<Link> {
        let contact = ContactKey::new(SecretBox::new(Box::new(key)));
        Arc::new(Link::new(&contact).expect("OpenSSL makes the link of a contact key"))
    }

    /// The cryptography of the link of [`CONTACT_KEY`].
    pub(crate) fn cryptography() -> Cryptography {
        Cryptography::new(link_of(CONTACT_KEY), vec![])
    }

    /// The QUIC version of [`CONTACT_KEY`]'s link: the one every endpoint of a
    /// test speaks unless it says otherwise.
    pub(crate) fn version() -> u32 {
        link_of(CONTACT_KEY).version().number()
    }

    /// An endpoint's configuration speaking the version of [`CONTACT_KEY`]'s
    /// link, its keys drawn.
    pub(crate) fn endpoint_config() -> EndpointConfig {
        EndpointConfig::new(cryptography().versions()).expect("the endpoint's keys are drawn")
    }

    /// A server's configuration on [`CONTACT_KEY`]'s link.
    pub(crate) fn server_config() -> ServerConfig {
        server_config_with(cryptography())
    }

    /// A server's configuration on `crypto`.
    pub(crate) fn server_config_with(crypto: Cryptography) -> ServerConfig {
        ServerConfig::new(crypto, Instant::now()).expect("the Retry token key is drawn")
    }

    /// A client's configuration on [`CONTACT_KEY`]'s link.
    pub(crate) fn client_config() -> ClientConfig {
        ClientConfig::new(cryptography())
    }

    /// A client's configuration whose packet numbers are never skipped, so
    /// that a test can count acknowledgements packet by packet.
    pub(crate) fn client_config_with_deterministic_packet_numbers() -> ClientConfig {
        let mut config = client_config();
        let mut transport = TransportConfig::default();
        transport.deterministic_packet_numbers(true);
        config.transport_config(Arc::new(transport));
        config
    }

    /// Holds that `connection`'s next events are its peer's handshake data,
    /// then its being connected.
    pub(crate) fn assert_handshake_completed(connection: &mut Connection) {
        let first = connection.poll();
        assert!(
            matches!(first, Some(Event::HandshakeDataReady)),
            "{first:?}"
        );
        let second = connection.poll();
        assert!(matches!(second, Some(Event::Connected)), "{second:?}");
    }

    /// The earlier of two moments, either of which may be absent.
    pub(crate) fn earliest<T: Ord>(x: Option<T>, y: Option<T>) -> Option<T> {
        match (x, y) {
            (Some(x), Some(y)) => Some(cmp::min(x, y)),
            (Some(x), None) => Some(x),
            (None, y) => y,
        }
    }

    /// A client and a server on a simulated network.
    pub(crate) struct Pair {
        /// The server.
        pub(crate) server: TestEndpoint,
        /// The client.
        pub(crate) client: TestEndpoint,
        /// The tests' clock.
        pub(crate) time: Instant,
        /// The largest UDP payload the network carries; larger ones are
        /// dropped.
        pub(crate) mtu: usize,
        /// Whether every datagram sent with an ECN codepoint arrives marked
        /// congestion experienced.
        pub(crate) congestion_experienced: bool,
        /// The one-way delay of every datagram.
        pub(crate) latency: Duration,
    }

    impl Default for Pair {
        fn default() -> Self {
            Self::new(Arc::new(endpoint_config()), server_config())
        }
    }

    impl Pair {
        /// A pair whose server and client never skip a packet number.
        pub(crate) fn default_with_deterministic_packet_numbers() -> Self {
            let mut config = server_config();
            let mut transport = TransportConfig::default();
            transport.deterministic_packet_numbers(true);
            config.transport = Arc::new(transport);
            Self::new(Arc::new(endpoint_config()), config)
        }

        /// A pair whose endpoints share `endpoint_config`, its server accepting
        /// under `server_config`.
        pub(crate) fn new(
            endpoint_config: Arc<EndpointConfig>,
            server_config: ServerConfig,
        ) -> Self {
            let server =
                Endpoint::new(endpoint_config.clone(), Some(Arc::new(server_config)), true)
                    .expect("the server endpoint is made");
            let client =
                Endpoint::new(endpoint_config, None, true).expect("the client endpoint is made");
            Self::new_from_endpoint(client, server)
        }

        /// A pair of the endpoints given.
        pub(crate) fn new_from_endpoint(client: Endpoint, server: Endpoint) -> Self {
            // Ordering: Relaxed -- a sequence that makes ports distinct; the read-modify-write
            // alone yields distinct values, and no other data is published through it.
            let server_address = SocketAddr::new(
                Ipv6Addr::LOCALHOST.into(),
                SERVER_PORTS.fetch_add(1, Ordering::Relaxed),
            );
            let client_address = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), next_client_port());
            Self {
                server: TestEndpoint::new(server, server_address),
                client: TestEndpoint::new(client, client_address),
                time: Instant::now(),
                mtu: DEFAULT_MTU,
                latency: Duration::ZERO,
                congestion_experienced: false,
            }
        }

        /// Drives both ends once and moves the clock to the next moment either
        /// asked for; answers whether either still has work.
        pub(crate) fn step(&mut self) -> bool {
            self.drive_client();
            self.drive_server();
            if self.client.is_idle() && self.server.is_idle() {
                return false;
            }
            match earliest(self.client.next_wakeup(), self.server.next_wakeup()) {
                Some(time) => {
                    self.time = self.time.max(time);
                    true
                }
                None => false,
            }
        }

        /// Steps until both ends are idle.
        pub(crate) fn drive(&mut self) {
            while self.step() {}
        }

        /// Steps until both ends are idle or 100 steps have passed; answers
        /// whether the bound was reached first.
        pub(crate) fn drive_bounded(&mut self) -> bool {
            for _ in 0..100 {
                if !self.step() {
                    return false;
                }
            }
            true
        }

        /// Runs the client once and puts what it sent on the network.
        pub(crate) fn drive_client(&mut self) {
            self.client.drive(self.time, self.server.address);
            let sent: Vec<_> = self.client.outbound.drain(..).collect();
            for (transmit, datagram) in sent {
                self.carry(&transmit, &datagram, Towards::Server);
            }
        }

        /// Runs the server once and puts what it sent on the network.
        pub(crate) fn drive_server(&mut self) {
            self.server.drive(self.time, self.client.address);
            let sent: Vec<_> = self.server.outbound.drain(..).collect();
            for (transmit, datagram) in sent {
                self.carry(&transmit, &datagram, Towards::Client);
            }
        }

        /// Carries one datagram to the end it is for, where the network's MTU
        /// lets it through and that end is at its destination.
        fn carry(&mut self, transmit: &Transmit, datagram: &Bytes, towards: Towards) {
            assert!(
                transmit.segment_size.is_none(),
                "a transmit reaches the network split into its datagrams"
            );
            if datagram.len() > self.mtu {
                return;
            }
            let ecn = transmit.ecn.map(|codepoint| {
                if self.congestion_experienced {
                    EcnCodepoint::Ce
                } else {
                    codepoint
                }
            });
            let arrival = self.time + self.latency;
            let receiver = match towards {
                Towards::Server => &mut self.server,
                Towards::Client => &mut self.client,
            };
            if receiver.address == transmit.destination {
                receiver
                    .inbound
                    .push_back((arrival, ecn, BytesMut::from(datagram.as_ref())));
            }
        }

        /// Connects a client configured as usual; answers both ends' handles.
        pub(crate) fn connect(&mut self) -> (ConnectionHandle, ConnectionHandle) {
            self.connect_with(client_config())
        }

        /// Connects a client configured by `config`; answers both ends' handles.
        pub(crate) fn connect_with(
            &mut self,
            config: ClientConfig,
        ) -> (ConnectionHandle, ConnectionHandle) {
            let client_handle = self.begin_connect(config);
            self.drive();
            let server_handle = self.server.assert_accept();
            self.finish_connect(client_handle, server_handle);
            (client_handle, server_handle)
        }

        /// Starts a client's connection, sending nothing yet.
        pub(crate) fn begin_connect(&mut self, config: ClientConfig) -> ConnectionHandle {
            let (client_handle, connection) = self
                .client
                .connect(self.time, config, self.server.address)
                .expect("the client starts its connection");
            self.client.connections.insert(client_handle, connection);
            client_handle
        }

        /// Holds both ends to a completed handshake: each first has its peer's
        /// handshake data, then is connected.
        pub(crate) fn finish_connect(
            &mut self,
            client_handle: ConnectionHandle,
            server_handle: ConnectionHandle,
        ) {
            assert_handshake_completed(self.client_connection(client_handle));
            assert_handshake_completed(self.server_connection(server_handle));
        }

        /// The client's connection `handle`.
        pub(crate) fn client_connection(&mut self, handle: ConnectionHandle) -> &mut Connection {
            self.client
                .connections
                .get_mut(&handle)
                .expect("the client holds the connection")
        }

        /// The streams of the client's connection `handle`.
        pub(crate) fn client_streams(&mut self, handle: ConnectionHandle) -> Streams<'_> {
            self.client_connection(handle).streams()
        }

        /// The sending side of stream `stream` of the client's connection `handle`.
        pub(crate) fn client_send(
            &mut self,
            handle: ConnectionHandle,
            stream: StreamId,
        ) -> SendStream<'_> {
            self.client_connection(handle).send_stream(stream)
        }

        /// The receiving side of stream `stream` of the client's connection `handle`.
        pub(crate) fn client_receive(
            &mut self,
            handle: ConnectionHandle,
            stream: StreamId,
        ) -> RecvStream<'_> {
            self.client_connection(handle).recv_stream(stream)
        }

        /// The server's connection `handle`.
        pub(crate) fn server_connection(&mut self, handle: ConnectionHandle) -> &mut Connection {
            self.server
                .connections
                .get_mut(&handle)
                .expect("the server holds the connection")
        }

        /// The streams of the server's connection `handle`.
        pub(crate) fn server_streams(&mut self, handle: ConnectionHandle) -> Streams<'_> {
            self.server_connection(handle).streams()
        }

        /// The sending side of stream `stream` of the server's connection `handle`.
        pub(crate) fn server_send(
            &mut self,
            handle: ConnectionHandle,
            stream: StreamId,
        ) -> SendStream<'_> {
            self.server_connection(handle).send_stream(stream)
        }

        /// The receiving side of stream `stream` of the server's connection `handle`.
        pub(crate) fn server_receive(
            &mut self,
            handle: ConnectionHandle,
            stream: StreamId,
        ) -> RecvStream<'_> {
            self.server_connection(handle).recv_stream(stream)
        }
    }

    /// Which way a datagram goes.
    #[derive(Debug, Clone, Copy)]
    enum Towards {
        /// From the client to the server.
        Server,
        /// From the server to the client.
        Client,
    }

    /// What a server's test does with a connection attempt.
    #[derive(Debug, Clone, Copy)]
    pub(crate) enum IncomingConnectionBehaviour {
        /// Accepts it.
        Accept,
        /// Refuses it with `CONNECTION_REFUSED`.
        Reject,
        /// Answers it with a Retry.
        Retry,
        /// Keeps it waiting in [`TestEndpoint::waiting_incoming`].
        Wait,
    }

    /// Accepts an attempt whose address a Retry validated, and retries every
    /// other.
    pub(crate) fn validate_incoming(incoming: &Incoming) -> IncomingConnectionBehaviour {
        if incoming.remote_address_validated() {
            IncomingConnectionBehaviour::Accept
        } else {
            IncomingConnectionBehaviour::Retry
        }
    }

    /// What decides each connection attempt a test's server sees.
    pub(crate) type IncomingHandler = Box<dyn FnMut(&Incoming) -> IncomingConnectionBehaviour>;

    /// A datagram on its way: when it arrives, its ECN codepoint and its bytes.
    pub(crate) type InFlight = (Instant, Option<EcnCodepoint>, BytesMut);

    /// One end of a [`Pair`]: an endpoint, its connections and its queues.
    pub(crate) struct TestEndpoint {
        /// The endpoint.
        pub(crate) endpoint: Endpoint,
        /// Its address.
        pub(crate) address: SocketAddr,
        /// When each connection asked to be woken.
        timeouts: BTreeMap<ConnectionHandle, Instant>,
        /// The datagrams it sent and the network has not yet taken.
        pub(crate) outbound: VecDeque<(Transmit, Bytes)>,
        /// Datagrams a test holds back to send later.
        delayed: VecDeque<(Transmit, Bytes)>,
        /// The datagrams on their way to it.
        pub(crate) inbound: VecDeque<InFlight>,
        /// The outcome of the last attempt it accepted.
        accepted: Option<Result<ConnectionHandle, Lost>>,
        /// Its connections.
        pub(crate) connections: BTreeMap<ConnectionHandle, Connection>,
        /// The events of each connection it has not yet handed over.
        connection_events: BTreeMap<ConnectionHandle, VecDeque<ConnectionEvent>>,
        /// The payloads of the packets it received, where it captures them.
        pub(crate) captured_packets: Vec<Vec<u8>>,
        /// Whether it decrypts and keeps each packet it receives.
        pub(crate) capture_inbound_packets: bool,
        /// What it does with each connection attempt.
        pub(crate) handle_incoming: IncomingHandler,
        /// The attempts it keeps waiting.
        pub(crate) waiting_incoming: Vec<Incoming>,
    }

    impl TestEndpoint {
        /// The end of `endpoint` at `address`, accepting every attempt.
        fn new(endpoint: Endpoint, address: SocketAddr) -> Self {
            Self {
                endpoint,
                address,
                timeouts: BTreeMap::new(),
                outbound: VecDeque::new(),
                delayed: VecDeque::new(),
                inbound: VecDeque::new(),
                accepted: None,
                connections: BTreeMap::new(),
                connection_events: BTreeMap::new(),
                captured_packets: Vec::new(),
                capture_inbound_packets: false,
                handle_incoming: Box::new(|_| IncomingConnectionBehaviour::Accept),
                waiting_incoming: Vec::new(),
            }
        }

        /// Takes in what arrived by `now` from `remote`, then runs every
        /// connection and queues what it sends.
        pub(crate) fn drive(&mut self, now: Instant, remote: SocketAddr) {
            self.drive_incoming(now, remote);
            self.drive_outgoing(now);
        }

        /// Takes in every datagram that arrived by `now`, as from `remote`.
        pub(crate) fn drive_incoming(&mut self, now: Instant, remote: SocketAddr) {
            let capacity = usize::try_from(self.endpoint.config().get_max_udp_payload_size())
                .expect("a UDP payload size fits in memory");
            let mut buffer = Vec::with_capacity(capacity);
            while self.inbound.front().is_some_and(|arrived| arrived.0 <= now) {
                let Some((received, ecn, datagram)) = self.inbound.pop_front() else {
                    break;
                };
                let Some(event) =
                    self.endpoint
                        .handle(received, remote, None, ecn, datagram, &mut buffer)
                else {
                    continue;
                };
                match event {
                    DatagramEvent::NewConnection(incoming) => {
                        match (self.handle_incoming)(&incoming) {
                            IncomingConnectionBehaviour::Accept => {
                                let _ = self.try_accept(incoming, now);
                            }
                            IncomingConnectionBehaviour::Reject => self.reject(incoming),
                            IncomingConnectionBehaviour::Retry => self.retry(incoming),
                            IncomingConnectionBehaviour::Wait => {
                                self.waiting_incoming.push(incoming);
                            }
                        }
                    }
                    DatagramEvent::ConnectionEvent(handle, event) => {
                        if self.capture_inbound_packets {
                            let payload = self.connections[&handle].decode_packet(&event);
                            self.captured_packets.extend(payload);
                        }
                        self.connection_events
                            .entry(handle)
                            .or_default()
                            .push_back(event);
                    }
                    DatagramEvent::Response(transmit) => {
                        let size = transmit.size;
                        self.outbound
                            .extend(split_transmit(transmit, &buffer[..size]));
                        buffer.clear();
                    }
                }
            }
        }

        /// Runs every connection at `now`: its timer where it is due, the
        /// events that came for it, its endpoint's answers, and what it sends.
        pub(crate) fn drive_outgoing(&mut self, now: Instant) {
            let capacity = usize::try_from(self.endpoint.config().get_max_udp_payload_size())
                .expect("a UDP payload size fits in memory");
            let mut buffer = Vec::with_capacity(capacity);
            loop {
                let mut endpoint_events: Vec<(ConnectionHandle, EndpointEvent)> = vec![];
                for (handle, connection) in &mut self.connections {
                    if self.timeouts.get(handle).is_some_and(|due| *due <= now) {
                        self.timeouts.remove(handle);
                        connection.handle_timeout(now);
                    }
                    for event in self.connection_events.remove(handle).into_iter().flatten() {
                        connection.handle_event(event);
                    }
                    while let Some(event) = connection.poll_endpoint_events() {
                        endpoint_events.push((*handle, event));
                    }
                    while let Some(transmit) =
                        connection.poll_transmit(now, MAX_DATAGRAMS, &mut buffer)
                    {
                        let size = transmit.size;
                        self.outbound
                            .extend(split_transmit(transmit, &buffer[..size]));
                        buffer.clear();
                    }
                    match connection.poll_timeout() {
                        Some(due) => self.timeouts.insert(*handle, due),
                        None => self.timeouts.remove(handle),
                    };
                }
                if endpoint_events.is_empty() {
                    break;
                }
                for (handle, event) in endpoint_events {
                    if let Some(event) = self.endpoint.handle_event(handle, event)
                        && let Some(connection) = self.connections.get_mut(&handle)
                    {
                        connection.handle_event(event);
                    }
                }
            }
        }

        /// The next moment it has work: a connection's timer or a datagram's
        /// arrival.
        pub(crate) fn next_wakeup(&self) -> Option<Instant> {
            let timer = self.timeouts.values().min().copied();
            earliest(timer, self.inbound.front().map(|arrived| arrived.0))
        }

        /// Whether every connection waits only on timers that keep no exchange
        /// going (its idle and keep-alive timers and the like).
        fn is_idle(&self) -> bool {
            self.connections.values().all(Connection::is_idle)
        }

        /// Holds back everything it sent so far.
        pub(crate) fn delay_outbound(&mut self) {
            assert!(self.delayed.is_empty(), "one batch is held back at a time");
            mem::swap(&mut self.delayed, &mut self.outbound);
        }

        /// Sends what it held back, after what it sent since.
        pub(crate) fn finish_delay(&mut self) {
            self.outbound.append(&mut self.delayed);
        }

        /// Accepts `incoming` at `now`; answers the connection's handle, or why
        /// it was refused, whose close it sends.
        pub(crate) fn try_accept(
            &mut self,
            incoming: Incoming,
            now: Instant,
        ) -> Result<ConnectionHandle, Lost> {
            let mut buffer = Vec::new();
            match self.endpoint.accept(incoming, now, &mut buffer, None) {
                Ok((handle, connection)) => {
                    self.connections.insert(handle, connection);
                    self.accepted = Some(Ok(handle));
                    Ok(handle)
                }
                Err(error) => {
                    if let Some(transmit) = error.response {
                        let size = transmit.size;
                        self.outbound
                            .extend(split_transmit(transmit, &buffer[..size]));
                    }
                    self.accepted = Some(Err(error.cause.clone()));
                    Err(error.cause)
                }
            }
        }

        /// Answers `incoming` with a Retry.
        pub(crate) fn retry(&mut self, incoming: Incoming) {
            let mut buffer = Vec::new();
            let transmit = self
                .endpoint
                .retry(incoming, &mut buffer)
                .expect("the attempt is retried");
            let size = transmit.size;
            self.outbound
                .extend(split_transmit(transmit, &buffer[..size]));
        }

        /// Refuses `incoming` with `CONNECTION_REFUSED`.
        pub(crate) fn reject(&mut self, incoming: Incoming) {
            let mut buffer = Vec::new();
            let transmit = self
                .endpoint
                .refuse(incoming, &mut buffer)
                .expect("the refusal is protected");
            let size = transmit.size;
            self.outbound
                .extend(split_transmit(transmit, &buffer[..size]));
        }

        /// The handle of the connection it last accepted, which it must have
        /// accepted.
        pub(crate) fn assert_accept(&mut self) -> ConnectionHandle {
            self.accepted
                .take()
                .expect("the server saw an attempt")
                .expect("the server accepted the attempt")
        }

        /// Holds that it accepted no connection.
        pub(crate) fn assert_no_accept(&self) {
            assert!(self.accepted.is_none(), "the server accepted a connection");
        }
    }

    impl Deref for TestEndpoint {
        type Target = Endpoint;
        fn deref(&self) -> &Endpoint {
            &self.endpoint
        }
    }

    impl DerefMut for TestEndpoint {
        fn deref_mut(&mut self) -> &mut Endpoint {
            &mut self.endpoint
        }
    }

    /// A transmit cut into its datagrams, each with its bytes.
    fn split_transmit(transmit: Transmit, buffer: &[u8]) -> Vec<(Transmit, Bytes)> {
        let mut buffer = Bytes::copy_from_slice(buffer);
        let Some(segment_size) = transmit.segment_size else {
            return vec![(transmit, buffer)];
        };
        let mut transmits = Vec::new();
        while !buffer.is_empty() {
            let end = segment_size.min(buffer.len());
            let contents = buffer.split_to(end);
            transmits.push((
                Transmit {
                    destination: transmit.destination,
                    size: contents.len(),
                    ecn: transmit.ecn,
                    segment_size: None,
                    src_ip: transmit.src_ip,
                },
                contents,
            ));
        }
        transmits
    }

    /// Everything a stream's receiving side holds now, read in order.
    pub(crate) fn stream_chunks(receiving: &mut RecvStream<'_>) -> Vec<u8> {
        let mut read = Vec::new();
        let mut chunks = receiving.read(true).expect("the stream is readable");
        while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
            read.extend(chunk.bytes);
        }
        let _ = chunks.release();
        read
    }
}

/// The handshake end to end: versions negotiated or refused, Initials lost
/// and retransmitted, attempts that wait, are refused or dropped, and the
/// readers of a first packet held to what a peer may send.
mod handshake {
    use std::{
        io::Cursor,
        net::{Ipv6Addr, SocketAddr},
        sync::Arc,
    };

    use bytes::{Bytes, BytesMut};

    use super::pair::{
        CONTACT_KEY, IncomingConnectionBehaviour, OTHER_CONTACT_KEY, Pair,
        assert_handshake_completed, client_config, endpoint_config, link_of, server_config,
        server_config_with, version,
    };
    use crate::{
        ClientConfig, Connection, DatagramEvent, Dir, Duration, Endpoint, EndpointConfig, Event,
        FixedLengthConnectionIdParser, Instant, Lost, MIN_INITIAL_SIZE, ProtectedHeader,
        TransportConfig, TransportErrorCode, VarInt, cid_generator, crypto::Cryptography,
        packet::Header,
    };

    /// Verifies: REQ-QUIC-5. Technique: state-transition. Oracle: specification.
    ///
    /// After quinn's `close_in_first_initial_drains_server_connection`
    /// (quinn 6e62fda9, after 0.11.19): a client that closes before it sends
    /// anything else sends an Initial that carries only `CONNECTION_CLOSE`;
    /// the server drains the connection it accepts for it on its close
    /// timer, as it does a close received later (RFC 9000 section 10.2.2),
    /// where no idle timeout would. Adapted: the client's transport sets no
    /// idle timeout either, so that the server's alone is off.
    #[test]
    fn a_close_in_a_client_s_first_initial_drains_the_server_s_connection() {
        let mut transport = TransportConfig::default();
        transport.max_idle_timeout(None);
        let transport = Arc::new(transport);
        let mut server = server_config();
        server.transport_config(Arc::clone(&transport));
        let mut pair = Pair::new(Arc::new(endpoint_config()), server);
        let mut client = client_config();
        client.transport_config(transport);
        let client_handle = pair.begin_connect(client);
        let now = pair.time;
        pair.client_connection(client_handle)
            .close(now, VarInt(42), Bytes::new());
        pair.drive_client();
        pair.drive_server();
        assert_eq!(
            pair.server.known_connections(),
            1,
            "the Initial is accepted"
        );

        while pair.server.known_connections() > 0 {
            pair.time = pair
                .server
                .next_wakeup()
                .expect("the server's close timer runs");
            pair.drive_server();
        }
    }

    /// Runs a handshake over a path of 10 ms each way, the server's first
    /// flight reaching the client in reverse order when `reversed`; answers
    /// how long the client took to connect and how many datagrams it
    /// received by then.
    fn connect_with_first_flight(reversed: bool) -> (Duration, u64) {
        let mut pair = Pair {
            latency: Duration::from_millis(10),
            ..Pair::default()
        };
        let start = pair.time;
        let client_handle = pair.begin_connect(client_config());
        pair.drive_client();
        pair.time = pair
            .server
            .inbound
            .front()
            .map(|(arrival, _, _)| *arrival)
            .expect("the client's Initial is on its way");
        let (now, client_address) = (pair.time, pair.client.address);
        pair.server.drive(now, client_address);
        let mut flight: Vec<_> = pair.server.outbound.drain(..).collect();
        assert_eq!(
            flight.len(),
            2,
            "the server's Initial and Handshake packets need two datagrams"
        );
        if reversed {
            flight.reverse();
        }
        let arrival = now + pair.latency;
        for (transmit, datagram) in flight {
            pair.client.inbound.push_back((
                arrival,
                transmit.ecn,
                BytesMut::from(datagram.as_ref()),
            ));
        }
        while pair.client_connection(client_handle).is_handshaking() {
            assert!(pair.step(), "the pair runs until the client connects");
        }
        let server_handle = pair.server.assert_accept();
        assert_eq!(
            pair.server_connection(server_handle)
                .stats()
                .path
                .lost_packets,
            0,
            "the server lost none of its packets"
        );
        let received = pair
            .client_connection(client_handle)
            .stats()
            .udp_rx
            .datagrams;
        (pair.time - start, received)
    }

    /// Verifies: REQ-QUIC-1. Technique: fault-injection. Oracle: differential.
    ///
    /// After quinn's `handshake_packet_before_initial` (quinn 3d5ea8ee,
    /// after 0.11.19): the server's first flight spans two datagrams, the
    /// key share being post-quantum, the second carrying the first
    /// Handshake packet. Delivered first, that packet arrives before the
    /// client has the keys to open it; the client keeps it until the
    /// Initial that brings them, so the handshake takes no longer than in
    /// order, receives nothing again, and the server loses nothing. Adapted:
    /// the oracle is the same handshake with the flight in order.
    #[test]
    fn a_handshake_packet_ahead_of_its_keys_waits_for_them() {
        let in_order = connect_with_first_flight(false);
        let reversed = connect_with_first_flight(true);
        assert_eq!(reversed, in_order);
    }

    /// The address of the peer a test's lone endpoint talks to.
    fn peer_address() -> SocketAddr {
        SocketAddr::new(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 2).into(), 7890)
    }

    /// A server endpoint of its own, not paired.
    fn lone_server() -> Endpoint {
        Endpoint::new(
            Arc::new(endpoint_config()),
            Some(Arc::new(server_config())),
            true,
        )
        .expect("the server endpoint is made")
    }

    /// Whether `connection`'s events, drained, include `Connected`.
    fn drained_events_connect(connection: &mut Connection) -> bool {
        std::iter::from_fn(|| connection.poll()).any(|event| matches!(event, Event::Connected))
    }

    /// Verifies: REQ-QUIC-5. Technique: state-transition. Oracle: specification.
    ///
    /// An attempt that waits keeps the server configuration it arrived under:
    /// its retransmitted Initial is still buffered after the endpoint's
    /// configuration is removed or replaced by another project's -- whose link
    /// would refuse the handshake were it applied -- and it completes.
    #[test]
    fn a_pending_incoming_connection_keeps_the_server_configuration_it_arrived_under() {
        let replacement = server_config_with(Cryptography::new(link_of(OTHER_CONTACT_KEY), vec![]));
        for replacement in [None, Some(Arc::new(replacement))] {
            let mut pair = Pair::default();
            let client_handle = pair.begin_connect(client_config());
            pair.drive_client();
            let (received, ecn, data) = pair
                .server
                .inbound
                .pop_front()
                .expect("the client's first Initial arrived");
            let mut response = Vec::new();
            let client_address = pair.client.address;
            let Some(DatagramEvent::NewConnection(incoming)) = pair.server.handle(
                received,
                client_address,
                None,
                ecn,
                data.clone(),
                &mut response,
            ) else {
                panic!("expected an incoming connection");
            };

            pair.server.set_server_config(replacement);
            assert!(
                pair.server
                    .handle(received, client_address, None, ecn, data, &mut response)
                    .is_none(),
                "a retransmitted Initial is buffered for the attempt that waits"
            );
            let now = pair.time;
            let server_handle = pair
                .server
                .try_accept(incoming, now)
                .expect("the attempt is accepted under its own configuration");
            pair.drive();
            assert!(drained_events_connect(
                pair.client_connection(client_handle)
            ));
            assert!(drained_events_connect(
                pair.server_connection(server_handle)
            ));
        }
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-13. Technique: boundary. Oracle: specification.
    ///
    /// A long header of a version the server does not speak is dropped while
    /// shorter than a client's first datagram may be (RFC 9000 section 5.2.2),
    /// and at that size is answered with a Version Negotiation that echoes the
    /// connection IDs and lists the server's version.
    #[test]
    fn a_server_drops_a_short_unknown_version_packet_and_answers_a_full_one_with_version_negotiation()
     {
        let mut server = lone_server();
        let now = Instant::now();
        let capacity = usize::try_from(server.config().get_max_udp_payload_size())
            .expect("a UDP payload size fits in memory");
        let mut buffer = Vec::with_capacity(capacity);
        // A long header of the reserved version 0x0a1a2a3a, both IDs four zero
        // bytes long.
        let header = [
            0x80, 0x0a, 0x1a, 0x2a, 0x3a, 0x04, 0, 0, 0, 0, 0x04, 0, 0, 0, 0, 0x00,
        ];

        let event = server.handle(
            now,
            peer_address(),
            None,
            None,
            header[..].into(),
            &mut buffer,
        );
        assert!(event.is_none());
        assert_eq!(buffer, [0_u8; 0]);

        let mut packet = header.to_vec();
        packet.resize(usize::from(MIN_INITIAL_SIZE), 0);
        let event = server.handle(
            now,
            peer_address(),
            None,
            None,
            packet[..].into(),
            &mut buffer,
        );
        assert!(
            matches!(event, Some(DatagramEvent::Response(_))),
            "{event:?}"
        );
        assert_ne!(buffer[0] & 0x80, 0);
        assert_eq!(&buffer[1..15], &[0, 0, 0, 0, 4, 0, 0, 0, 0, 4, 0, 0, 0, 0]);
        let ours = version().to_be_bytes();
        assert!(buffer[15..].chunks(4).any(|listed| listed == ours));
    }

    /// Verifies: REQ-QUIC-5. Technique: state-transition. Oracle: specification.
    ///
    /// A client whose first Initial is answered by a Version Negotiation that
    /// lists no version it speaks closes with a version mismatch. Adapted:
    /// upstream wrote the packet by hand for zero-length IDs, which atomos never
    /// issues; here it answers the client's own Initial's IDs.
    #[test]
    fn a_client_closes_with_a_version_mismatch_when_the_server_offers_no_common_version() {
        let server_address = peer_address();
        let mut client = Endpoint::new(Arc::new(endpoint_config()), None, true)
            .expect("the client endpoint is made");
        let now = Instant::now();
        let (_, mut connection) = client
            .connect(now, client_config(), server_address)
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

        let mut negotiation = Vec::new();
        let _ = Header::VersionNegotiate {
            random: 0,
            src_cid: initial.dst_cid,
            dst_cid: initial.src_cid,
        }
        .encode(&mut negotiation);
        negotiation.extend_from_slice(&0x0a1a_2a3a_u32.to_be_bytes());
        buffer.clear();
        let event = client.handle(
            now,
            server_address,
            None,
            None,
            negotiation[..].into(),
            &mut buffer,
        );
        let Some(DatagramEvent::ConnectionEvent(_, event)) = event else {
            panic!("the Version Negotiation is routed to the connection: {event:?}");
        };
        connection.handle_event(event);
        let event = connection.poll();
        assert!(
            matches!(
                event,
                Some(Event::ConnectionLost {
                    reason: Lost::VersionMismatch
                })
            ),
            "{event:?}"
        );
    }

    /// Verifies: REQ-QUIC-5, REQ-QUIC-8. Technique: partition. Oracle: specification.
    ///
    /// A client of another project's contact key speaks another version, which
    /// the server answers with a Version Negotiation: the client closes with a
    /// version mismatch and the server accepts nothing. Adapted from upstream's
    /// refusal of a certificate of an unknown authority: the link has no
    /// certificate, its key is what sets two projects apart.
    #[test]
    fn a_client_of_another_contact_key_is_refused_with_a_version_mismatch() {
        let other = Cryptography::new(link_of(OTHER_CONTACT_KEY), vec![]);
        let client = Endpoint::new(
            Arc::new(EndpointConfig::new(other.versions()).expect("the endpoint's keys are drawn")),
            None,
            true,
        )
        .expect("the client endpoint is made");
        let server = lone_server();
        let mut pair = Pair::new_from_endpoint(client, server);
        let client_handle = pair.begin_connect(ClientConfig::new(other));
        pair.drive();
        pair.server.assert_no_accept();
        let event = pair.client_connection(client_handle).poll();
        assert!(
            matches!(
                event,
                Some(Event::ConnectionLost {
                    reason: Lost::VersionMismatch
                })
            ),
            "{event:?}"
        );
    }

    /// Verifies: REQ-QUIC-5, REQ-QUIC-8. Technique: scenario. Oracle: specification.
    ///
    /// A connection started in the version of the second link a transition
    /// answers runs its whole lifecycle: connected, closed by the application
    /// with its code and reason, every connection and ID of both ends freed.
    /// Adapted from upstream's draft-32 client: atomos speaks no draft, and its
    /// other version is the transition's.
    #[test]
    fn a_connection_on_the_transitions_second_version_runs_its_full_lifecycle() {
        const REASON: &[u8] = b"whee";
        let crypto = Cryptography::new(link_of(CONTACT_KEY), vec![link_of(OTHER_CONTACT_KEY)]);
        let second = crypto.versions()[1];
        let endpoint = Arc::new(
            EndpointConfig::new(crypto.versions()).expect("the endpoint's keys are drawn"),
        );
        let mut pair = Pair::new(endpoint, server_config_with(crypto.clone()));
        let mut config = ClientConfig::new(crypto);
        config.version(second);
        let (client_handle, server_handle) = pair.connect_with(config);

        assert!(pair.client_connection(client_handle).poll().is_none());
        assert!(pair.client_connection(client_handle).using_ecn());
        assert!(pair.server_connection(server_handle).using_ecn());

        let now = pair.time;
        pair.client_connection(client_handle)
            .close(now, VarInt(42), REASON.into());
        pair.drive();
        let event = pair.server_connection(server_handle).poll();
        assert!(
            matches!(
                &event,
                Some(Event::ConnectionLost {
                    reason: Lost::ApplicationClosed(close)
                }) if close.error_code == VarInt(42) && close.reason == REASON
            ),
            "{event:?}"
        );
        assert!(pair.client_connection(client_handle).poll().is_none());
        assert_eq!(pair.client.known_connections(), 0);
        assert_eq!(pair.client.known_cids(), 0);
        assert_eq!(pair.server.known_connections(), 0);
        assert_eq!(pair.server.known_cids(), 0);
    }

    /// Verifies: REQ-QUIC-8. Technique: scenario. Oracle: relation.
    ///
    /// Both ends of a connection export the same keying material for the same
    /// label and context (RFC 9846 section 7.5).
    #[test]
    fn both_ends_export_the_same_keying_material_for_the_same_label_and_context() {
        const LABEL: &str = "test_label";
        const CONTEXT: &[u8] = b"test_context";
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();

        let mut client_material = [0u8; 64];
        pair.client_connection(client_handle)
            .export_keying_material(&mut client_material, LABEL, CONTEXT)
            .expect("the client exports once the handshake is complete");
        let mut server_material = [0u8; 64];
        pair.server_connection(server_handle)
            .export_keying_material(&mut server_material, LABEL, CONTEXT)
            .expect("the server exports once the handshake is complete");
        assert_eq!(client_material, server_material);
        assert_ne!(client_material, [0u8; 64]);
    }

    /// Verifies: REQ-QUIC-5, REQ-QUIC-6. Technique: scenario. Oracle: specification.
    ///
    /// A handshake over a path of 200 ms each way ends with nothing in flight
    /// at either end and ECN in use both ways.
    #[test]
    fn a_handshake_over_a_high_latency_path_ends_with_nothing_in_flight_and_ecn_in_use() {
        let mut pair = Pair {
            latency: Duration::from_millis(200),
            ..Pair::default()
        };
        let (client_handle, server_handle) = pair.connect();
        assert_eq!(pair.client_connection(client_handle).bytes_in_flight(), 0);
        assert_eq!(pair.server_connection(server_handle).bytes_in_flight(), 0);
        assert!(pair.client_connection(client_handle).using_ecn());
        assert!(pair.server_connection(server_handle).using_ecn());
    }

    /// Verifies: REQ-QUIC-8. Technique: scenario. Oracle: specification.
    ///
    /// A handshake on the link completes at both ends, each first having its
    /// peer's handshake data: the provider answers a handshake complete only
    /// once it holds to the link's profile, its one application protocol among
    /// it. Adapted from upstream's ALPN lists: the link's protocol is fixed, and
    /// the provider answers no handshake data that names it.
    #[test]
    fn a_completed_handshake_holds_to_the_links_profile() {
        let mut pair = Pair::default();
        let client_handle = pair.begin_connect(client_config());
        pair.drive();
        let server_handle = pair.server.assert_accept();
        pair.finish_connect(client_handle, server_handle);
        assert!(!pair.client_connection(client_handle).is_handshaking());
        assert!(!pair.server_connection(server_handle).is_handshaking());
    }

    /// Verifies: REQ-QUIC-2, REQ-QUIC-5. Technique: fault-injection. Oracle: specification.
    ///
    /// A client's first flight lost whole is retransmitted, and the handshake
    /// completes.
    #[test]
    fn a_lost_client_initial_is_retransmitted_and_the_handshake_completes() {
        let mut pair = Pair::default();
        let client_handle = pair.begin_connect(client_config());
        let now = pair.time;
        let server_address = pair.server.address;
        pair.client.drive(now, server_address);
        pair.client.outbound.clear();
        pair.drive();
        assert_handshake_completed(pair.client_connection(client_handle));
    }

    /// Verifies: REQ-QUIC-2, REQ-QUIC-5. Technique: fault-injection. Oracle: specification.
    ///
    /// A server's Initial and Handshake flight lost whole is retransmitted, and
    /// the handshake completes.
    #[test]
    fn a_lost_server_handshake_flight_is_retransmitted_and_the_handshake_completes() {
        let mut pair = Pair::default();
        let client_handle = pair.begin_connect(client_config());
        pair.step();
        assert!(
            !pair.client.inbound.is_empty(),
            "the server sent its flight"
        );
        pair.client.inbound.clear();
        pair.drive();
        assert_handshake_completed(pair.client_connection(client_handle));
    }

    /// Verifies: REQ-QUIC-2. Technique: fault-injection. Oracle: specification.
    ///
    /// 1-RTT data that reaches the server before the client's Finished is lost
    /// to it once, and delivered whole after its retransmission.
    #[test]
    fn one_rtt_data_arriving_before_the_client_finished_is_delivered_after_retransmission() {
        const MESSAGE: &[u8] = b"hello";
        let mut pair = Pair::default();
        let client_handle = pair.begin_connect(client_config());
        pair.drive_client();
        pair.drive_server();
        let server_handle = pair.server.assert_accept();
        // The server has 1-RTT keys, but stays in its handshake until the
        // client's Finished: that flight is held back.
        let (now, server_address) = (pair.time, pair.server.address);
        pair.client.drive(now, server_address);
        pair.client.delay_outbound();

        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(MESSAGE)
            .expect("the stream takes the write");
        pair.client_send(client_handle, stream)
            .finish()
            .expect("the stream finishes");
        pair.client.drive(now, server_address);
        pair.client.finish_delay();
        pair.drive();

        assert_ne!(
            pair.client_connection(client_handle)
                .stats()
                .path
                .lost_packets,
            0
        );
        let mut receiving = pair.server_receive(server_handle, stream);
        let mut chunks = receiving.read(false).expect("the stream is readable");
        let chunk = chunks.next(usize::MAX);
        assert!(
            matches!(&chunk, Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MESSAGE),
            "{chunk:?}"
        );
        let _ = chunks.release();
    }

    /// Verifies: REQ-QUIC-5. Technique: scenario. Oracle: specification.
    ///
    /// A `ClientHello` that spans more than one Initial datagram is put back
    /// together by the server and the handshake completes. Adapted: upstream
    /// inflated its `ClientHello` with a thousand ALPN entries; the link's key
    /// share of the hybrid group (`SecP384r1MLKEM1024`) makes every
    /// `ClientHello` longer than one Initial, which the test first holds.
    #[test]
    fn a_client_hello_spanning_several_initial_packets_completes_the_handshake() {
        let mut pair = Pair::default();
        let client_handle = pair.begin_connect(client_config());
        let (now, server_address) = (pair.time, pair.server.address);
        pair.client.drive(now, server_address);
        assert!(
            pair.client.outbound.len() >= 2,
            "the first flight spans {} datagrams",
            pair.client.outbound.len()
        );
        pair.drive();
        let server_handle = pair.server.assert_accept();
        pair.finish_connect(client_handle, server_handle);
    }

    /// Verifies: REQ-QUIC-1. Technique: syntax. Oracle: invariant.
    ///
    /// An Initial whose token length runs past the datagram's end is dropped,
    /// the server unharmed. Adapted: upstream's regression input in version 1,
    /// here in the link's version so that the reader reaches the token.
    #[test]
    fn a_server_survives_an_initial_with_a_malformed_token_length() {
        let mut server = lone_server();
        let capacity = usize::try_from(server.config().get_max_udp_payload_size())
            .expect("a UDP payload size fits in memory");
        let mut buffer = Vec::with_capacity(capacity);
        let mut datagram = vec![0x89];
        datagram.extend_from_slice(&version().to_be_bytes());
        // One-byte destination ID, empty source ID, then a token said to be 27
        // bytes long with nine left.
        datagram.extend_from_slice(&[
            0x01, 0x00, 0x00, 0x1b, 0x1b, 0x84, 0x1b, 0x00, 0x00, 0x00, 0x00, 0x3f, 0x00,
        ]);
        let event = server.handle(
            Instant::now(),
            peer_address(),
            None,
            None,
            datagram[..].into(),
            &mut buffer,
        );
        assert!(event.is_none(), "{event:?}");
        assert_eq!(server.open_connections(), 0);
    }

    /// Verifies: REQ-QUIC-5, REQ-QUIC-13. Technique: scenario. Oracle: specification.
    ///
    /// Initials beyond the number of attempts that may wait are dropped
    /// without a reply: the client hears nothing and times out.
    #[test]
    fn initials_beyond_the_incoming_limit_are_dropped_without_reply_and_the_client_times_out() {
        let mut config = server_config();
        config.max_incoming(0);
        let mut pair = Pair::new(Arc::new(endpoint_config()), config);
        let client_handle = pair.begin_connect(client_config());
        pair.drive();
        pair.server.assert_no_accept();
        assert!(pair.client.inbound.is_empty(), "the server sent nothing");
        // The client's last timer is its idle timeout, which `drive` does not
        // wait for: the clock is moved past it.
        pair.time += Duration::from_secs(60);
        pair.drive();
        let event = pair.client_connection(client_handle).poll();
        assert!(
            matches!(
                event,
                Some(Event::ConnectionLost {
                    reason: Lost::TimedOut
                })
            ),
            "{event:?}"
        );
    }

    /// Verifies: REQ-QUIC-5. Technique: state-transition. Oracle: specification.
    ///
    /// An attempt the server refuses by hand closes the client with
    /// `CONNECTION_REFUSED`.
    #[test]
    fn a_manually_refused_connection_is_closed_with_connection_refused() {
        let mut pair = Pair::default();
        pair.server.handle_incoming = Box::new(|_| IncomingConnectionBehaviour::Reject);
        let client_handle = pair.begin_connect(client_config());
        pair.drive();
        pair.server.assert_no_accept();
        let client = pair.client_connection(client_handle);
        assert!(client.is_closed());
        let event = client.poll();
        assert!(
            matches!(
                &event,
                Some(Event::ConnectionLost {
                    reason: Lost::ConnectionClosed(close)
                }) if close.error_code == TransportErrorCode::CONNECTION_REFUSED
            ),
            "{event:?}"
        );
    }

    /// Verifies: REQ-QUIC-8. Technique: partition. Oracle: specification.
    ///
    /// An endpoint can move to another thread, and be shared between threads;
    /// a connection can move to another thread. Adapted: a connection is not
    /// `Sync`, as upstream's was, since the provider's OpenSSL session must
    /// never be used from two threads at once.
    #[test]
    fn endpoints_are_send_and_sync_and_connections_are_send() {
        const fn is_send_sync<T: Send + Sync>() {}
        const fn is_send<T: Send>() {}
        is_send_sync::<Endpoint>();
        is_send::<Connection>();
    }

    /// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
    ///
    /// An Initial whose destination ID is shorter than RFC 9000 section 7.2's
    /// eight bytes -- here empty -- is answered with an Initial that closes the
    /// attempt. Adapted: the Initial is in the link's version, not version 1.
    #[test]
    fn a_server_answers_an_initial_with_a_too_short_destination_connection_id_with_a_close() {
        let mut server = lone_server();
        let capacity = usize::try_from(server.config().get_max_udp_payload_size())
            .expect("a UDP payload size fits in memory");
        let mut buffer = Vec::with_capacity(capacity);
        // An Initial with empty IDs and an empty token, otherwise well formed.
        let mut initial = BytesMut::from(&[0xc4][..]);
        initial.extend_from_slice(&version().to_be_bytes());
        initial.extend_from_slice(&[0x00, 0x00, 0x00, 0x3f]);
        initial.resize(MIN_INITIAL_SIZE.into(), 0);
        let event = server.handle(
            Instant::now(),
            peer_address(),
            None,
            None,
            initial,
            &mut buffer,
        );
        assert!(
            matches!(event, Some(DatagramEvent::Response(_))),
            "expected an Initial close: {event:?}"
        );
    }
}

/// How a connection ends: closed by either application, at once or after
/// the handshake, by its idle timeout or not while keep-alives run, and by a
/// stateless reset from an end that lost it -- each reset within its least
/// interval.
mod close {
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
    };

    use bytes::Bytes;

    use super::pair::{Pair, client_config, earliest, endpoint_config, server_config};
    use crate::{
        DatagramEvent, Duration, Endpoint, Event, Instant, Lost, TransportConfig,
        TransportErrorCode, VarInt, cid_generator::ConnectionIdGenerator,
    };

    /// Holds that `event` is the connection's loss for `expected`'s reason.
    fn assert_lost(event: Option<&Event>, expected: &Lost) {
        assert!(
            matches!(event, Some(Event::ConnectionLost { reason }) if reason == expected),
            "{event:?}"
        );
    }

    /// Holds that `event` is the connection's loss by a peer's
    /// `CONNECTION_CLOSE` with `APPLICATION_ERROR`, what a close before the
    /// handshake's end becomes (RFC 9000 section 10.2.3).
    fn assert_closed_with_application_error(event: Option<&Event>) {
        assert!(
            matches!(
                event,
                Some(Event::ConnectionLost {
                    reason: Lost::ConnectionClosed(close)
                }) if close.error_code == TransportErrorCode::APPLICATION_ERROR
            ),
            "{event:?}"
        );
    }

    /// Verifies: REQ-QUIC-5. Technique: state-transition. Oracle: specification.
    ///
    /// A connection, established with ECN both ways, that the client's
    /// application closes tells the server its code and reason, and both ends
    /// then forget every connection and connection ID.
    #[test]
    fn a_connection_closed_by_the_application_reports_code_and_reason_and_frees_all_state() {
        const REASON: &[u8] = b"whee";
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        assert!(pair.client_connection(client_handle).poll().is_none());
        assert!(pair.client_connection(client_handle).using_ecn());
        assert!(pair.server_connection(server_handle).using_ecn());

        let now = pair.time;
        pair.client_connection(client_handle)
            .close(now, VarInt(42), REASON.into());
        pair.drive();
        let event = pair.server_connection(server_handle).poll();
        assert!(
            matches!(
                &event,
                Some(Event::ConnectionLost {
                    reason: Lost::ApplicationClosed(close)
                }) if close.error_code == VarInt(42) && close.reason == REASON
            ),
            "{event:?}"
        );
        assert!(pair.client_connection(client_handle).poll().is_none());
        assert_eq!(pair.client.known_connections(), 0);
        assert_eq!(pair.client.known_cids(), 0);
        assert_eq!(pair.server.known_connections(), 0);
        assert_eq!(pair.server.known_cids(), 0);
    }

    /// Verifies: REQ-QUIC-5, REQ-QUIC-10. Technique: scenario. Oracle: specification.
    ///
    /// A server endpoint restarted with the same keys answers the client's next
    /// packet with a stateless reset, the smallest it can make, and the client
    /// takes it as a reset. Adapted: the restarted endpoint knows its old IDs
    /// by their MAC under the endpoint's key, which upstream keyed by a hash.
    #[test]
    fn a_client_treats_a_stateless_reset_from_a_restarted_server_as_reset() {
        let config = Arc::new(endpoint_config());
        let mut pair = Pair::new(config.clone(), server_config());
        let (client_handle, _) = pair.connect();
        // Whatever the handshake left to send goes first.
        pair.drive();
        pair.server.endpoint = Endpoint::new(config, Some(Arc::new(server_config())), true)
            .expect("the server endpoint is made again");
        pair.client_connection(client_handle).ping();
        pair.drive();
        assert_lost(
            pair.client_connection(client_handle).poll().as_ref(),
            &Lost::Reset,
        );
    }

    /// Verifies: REQ-QUIC-5, REQ-QUIC-10. Technique: scenario. Oracle: specification.
    ///
    /// A client endpoint restarted with the same keys answers the server's
    /// close -- large enough for a smaller reset -- with a stateless reset, and
    /// the server takes it as a reset. Adapted as the server's twin above.
    #[test]
    fn a_server_treats_a_stateless_reset_from_a_restarted_client_as_reset() {
        let config = Arc::new(endpoint_config());
        let mut pair = Pair::new(config.clone(), server_config());
        let (_, server_handle) = pair.connect();
        pair.client.endpoint = Endpoint::new(config, Some(Arc::new(server_config())), true)
            .expect("the client endpoint is made again");
        let now = pair.time;
        pair.server_connection(server_handle)
            .close(now, VarInt(42), (&[0xab; 128][..]).into());
        pair.drive();
        assert_lost(
            pair.server_connection(server_handle).poll().as_ref(),
            &Lost::Reset,
        );
    }

    /// Verifies: REQ-QUIC-10. Technique: boundary. Oracle: specification.
    ///
    /// An endpoint sends at most one stateless reset to an address in its least
    /// interval: a second at once and one a nanosecond before the interval ends
    /// get none, one at its end gets one. Adapted: the datagram's destination
    /// ID carries the endpoint's own tag, since an endpoint answers no other
    /// with a reset (REQ-QUIC-10); upstream's took any.
    #[test]
    fn an_endpoint_sends_at_most_one_stateless_reset_per_minimum_interval() {
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42);
        let config = Arc::new(endpoint_config());
        let mut endpoint = Endpoint::new(config.clone(), Some(Arc::new(server_config())), true)
            .expect("the endpoint is made");
        let id = ConnectionIdGenerator::new(config.cid_key.clone(), None)
            .generate_cid()
            .expect("an ID is made");
        // A short header to that ID, of no connection the endpoint holds.
        let mut datagram = vec![0x40];
        datagram.extend_from_slice(&id);
        datagram.resize(1024, 0);
        let time = Instant::now();
        let mut buffer = Vec::new();
        let mut handle = |at: Instant| {
            buffer.clear();
            endpoint.handle(at, remote, None, None, datagram[..].into(), &mut buffer)
        };
        assert!(matches!(handle(time), Some(DatagramEvent::Response(_))));
        assert!(handle(time).is_none());
        let just_before = (time + config.min_reset_interval)
            .checked_sub(Duration::from_nanos(1))
            .expect("an instant after the start");
        assert!(handle(just_before).is_none());
        assert!(matches!(
            handle(time + config.min_reset_interval),
            Some(DatagramEvent::Response(_))
        ));
    }

    /// A short header to `id`, of no connection, padded to 1,024 bytes.
    fn short_header_to(id: &[u8]) -> Vec<u8> {
        let mut datagram = vec![0x40];
        datagram.extend_from_slice(id);
        datagram.resize(1024, 0);
        datagram
    }

    /// Verifies: REQ-QUIC-10. Technique: decision-table. Oracle: specification.
    ///
    /// An endpoint with stateless resets switched off answers a short header
    /// of no connection with nothing, even one to an ID its own key made --
    /// the datagram the endpoint with resets on answers with a reset.
    #[test]
    fn an_endpoint_with_stateless_resets_off_sends_none() {
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42);
        let mut config = endpoint_config();
        config.stateless_reset(false);
        let config = Arc::new(config);
        let mut endpoint = Endpoint::new(config.clone(), Some(Arc::new(server_config())), true)
            .expect("the endpoint is made");
        let id = ConnectionIdGenerator::new(config.cid_key.clone(), None)
            .generate_cid()
            .expect("an ID is made");
        let datagram = short_header_to(&id);
        let mut buffer = Vec::new();
        let event = endpoint.handle(
            Instant::now(),
            remote,
            None,
            None,
            datagram[..].into(),
            &mut buffer,
        );
        assert!(event.is_none(), "{event:?}");
        assert_eq!(buffer, [0_u8; 0]);
    }

    /// Verifies: REQ-QUIC-10. Technique: decision-table. Oracle: specification.
    ///
    /// An endpoint with stateless resets on answers a short header to an ID
    /// its key did not make with nothing: a reset is sent only for an ID
    /// that carries the endpoint's own tag.
    #[test]
    fn an_endpoint_sends_no_stateless_reset_for_an_id_its_key_did_not_make() {
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42);
        let config = Arc::new(endpoint_config());
        let mut endpoint = Endpoint::new(config, Some(Arc::new(server_config())), true)
            .expect("the endpoint is made");
        let datagram = short_header_to(&[0x5a; 16]);
        let mut buffer = Vec::new();
        let event = endpoint.handle(
            Instant::now(),
            remote,
            None,
            None,
            datagram[..].into(),
            &mut buffer,
        );
        assert!(event.is_none(), "{event:?}");
        assert_eq!(buffer, [0_u8; 0]);
    }

    /// Verifies: REQ-QUIC-5. Technique: state-transition. Oracle: specification.
    ///
    /// A client that closes before it sent anything still closes the server's
    /// side, with `APPLICATION_ERROR`, and has nothing left to report.
    #[test]
    fn a_client_closing_before_its_first_flight_closes_the_server_with_application_error() {
        let mut pair = Pair::default();
        let client_handle = pair.begin_connect(client_config());
        let now = pair.time;
        pair.client_connection(client_handle)
            .close(now, VarInt(0), Bytes::new());
        pair.drive();
        let server_handle = pair.server.assert_accept();
        assert!(pair.client_connection(client_handle).poll().is_none());
        assert_closed_with_application_error(pair.server_connection(server_handle).poll().as_ref());
    }

    /// Verifies: REQ-QUIC-5. Technique: state-transition. Oracle: specification.
    ///
    /// A client that closes after the server saw its first Initial closes the
    /// server's side, with `APPLICATION_ERROR`, after the server has the
    /// client's handshake data.
    #[test]
    fn a_client_closing_after_its_first_initial_closes_the_server_with_application_error() {
        let mut pair = Pair::default();
        let client_handle = pair.begin_connect(client_config());
        pair.drive_client();
        let now = pair.time;
        pair.client_connection(client_handle)
            .close(now, VarInt(42), Bytes::new());
        pair.drive();
        assert!(pair.client_connection(client_handle).poll().is_none());
        let server_handle = pair.server.assert_accept();
        let event = pair.server_connection(server_handle).poll();
        assert!(
            matches!(event, Some(Event::HandshakeDataReady)),
            "{event:?}"
        );
        assert_closed_with_application_error(pair.server_connection(server_handle).poll().as_ref());
    }

    /// Verifies: REQ-QUIC-5. Technique: state-transition. Oracle: specification.
    ///
    /// A server that closes right after it accepted closes the client with
    /// `APPLICATION_ERROR`.
    #[test]
    fn a_server_closing_right_after_accepting_closes_the_client_with_application_error() {
        let mut pair = Pair::default();
        let client_handle = pair.begin_connect(client_config());
        pair.drive_client();
        let (now, client_address) = (pair.time, pair.client.address);
        pair.server.drive_incoming(now, client_address);
        let server_handle = pair.server.assert_accept();
        pair.server_connection(server_handle)
            .close(now, VarInt(42), Bytes::new());
        pair.drive();
        assert_closed_with_application_error(pair.client_connection(client_handle).poll().as_ref());
    }

    /// Verifies: REQ-QUIC-5. Technique: fault-injection. Oracle: specification.
    ///
    /// With every datagram from the server to the client lost, both ends time
    /// out, within twice the idle timeout of the last ping.
    #[test]
    fn both_ends_time_out_within_twice_the_idle_timeout_under_total_loss() {
        const IDLE_TIMEOUT: u64 = 100;
        let mut config = server_config();
        config.transport = Arc::new(TransportConfig {
            max_idle_timeout: Some(VarInt(IDLE_TIMEOUT)),
            ..TransportConfig::default()
        });
        let mut pair = Pair::new(Arc::new(endpoint_config()), config);
        let (client_handle, server_handle) = pair.connect();
        pair.client_connection(client_handle).ping();
        let start = pair.time;

        while !pair.client_connection(client_handle).is_closed()
            || !pair.server_connection(server_handle).is_closed()
        {
            if !pair.step()
                && let Some(time) = earliest(pair.client.next_wakeup(), pair.server.next_wakeup())
            {
                pair.time = time;
            }
            pair.client.inbound.clear();
        }

        assert!(pair.time - start < Duration::from_millis(2 * IDLE_TIMEOUT));
        assert_lost(
            pair.client_connection(client_handle).poll().as_ref(),
            &Lost::TimedOut,
        );
        assert_lost(
            pair.server_connection(server_handle).poll().as_ref(),
            &Lost::TimedOut,
        );
    }

    /// Verifies: REQ-QUIC-5. Technique: scenario. Oracle: specification.
    ///
    /// A `CONNECTION_CLOSE` carries the acknowledgements its end owed.
    #[test]
    fn a_connection_close_carries_the_pending_acknowledgements() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        let acknowledgements = pair.client_connection(client_handle).stats().frame_rx.acks;
        pair.client_connection(client_handle).ping();
        pair.drive_client();
        let now = pair.time;
        pair.server_connection(server_handle)
            .close(now, VarInt(42), Bytes::new());
        pair.drive();
        assert!(
            pair.client_connection(client_handle).stats().frame_rx.acks > acknowledgements,
            "the close carried the pending acknowledgement"
        );
    }

    /// Verifies: REQ-QUIC-5. Technique: scenario. Oracle: specification.
    ///
    /// Keep-alives at half the idle timeout hold an otherwise idle connection
    /// open at both ends for twenty idle timeouts.
    #[test]
    fn keep_alives_hold_an_idle_connection_open_beyond_the_idle_timeout() {
        const IDLE_TIMEOUT: u64 = 10;
        let mut config = server_config();
        config.transport = Arc::new(TransportConfig {
            keep_alive_interval: Some(Duration::from_millis(IDLE_TIMEOUT / 2)),
            max_idle_timeout: Some(VarInt(IDLE_TIMEOUT)),
            ..TransportConfig::default()
        });
        let mut pair = Pair::new(Arc::new(endpoint_config()), config);
        let (client_handle, server_handle) = pair.connect();
        let end = pair.time + Duration::from_millis(20 * IDLE_TIMEOUT);
        while pair.time < end {
            if !pair.step()
                && let Some(time) = earliest(pair.client.next_wakeup(), pair.server.next_wakeup())
            {
                pair.time = time;
            }
            assert!(!pair.client_connection(client_handle).is_closed());
            assert!(!pair.server_connection(server_handle).is_closed());
        }
    }
}

/// Address validation by Retry end to end (RFC 9000 section 8.1): a client
/// retried connects, a retried attempt is refused or answered after the
/// server stopped accepting, a token too large for an Initial ends the
/// connection, and an expired one validates nothing.
mod retry {
    use std::{cell::RefCell, io::Cursor, rc::Rc, sync::Arc};

    use bytes::{Bytes, BytesMut};

    use super::pair::{
        IncomingConnectionBehaviour, Pair, client_config, cryptography, endpoint_config,
        server_config, validate_incoming, version,
    };
    use crate::{
        ConnectionId, DatagramEvent, Duration, Endpoint, Event, FixedLengthConnectionIdParser,
        Instant, Lost, ProtectedHeader, ServerConfig, TransportErrorCode, VarInt, cid_generator,
        packet::Header,
    };

    /// Holds that neither end knows a connection or a connection ID any longer.
    fn assert_all_state_freed(pair: &Pair) {
        assert_eq!(pair.client.known_connections(), 0);
        assert_eq!(pair.client.known_cids(), 0);
        assert_eq!(pair.server.known_connections(), 0);
        assert_eq!(pair.server.known_cids(), 0);
    }

    /// Holds that `event` is the connection's loss by a peer's
    /// `CONNECTION_CLOSE` with `code`.
    fn assert_closed_with(event: Option<&Event>, code: TransportErrorCode) {
        assert!(
            matches!(
                event,
                Some(Event::ConnectionLost {
                    reason: Lost::ConnectionClosed(close)
                }) if close.error_code == code
            ),
            "{event:?}"
        );
    }

    /// Verifies: REQ-QUIC-9. Technique: state-transition. Oracle: specification.
    ///
    /// An attempt that waits can still be answered with a Retry once the server
    /// stopped accepting, and the client's retried attempt is taken as
    /// validated and connects.
    #[test]
    fn a_pending_incoming_connection_can_be_retried_after_the_server_configuration_is_removed() {
        let config = server_config();
        let mut pair = Pair::new(Arc::new(endpoint_config()), config.clone());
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

        pair.server.set_server_config(None);
        pair.server.retry(incoming);
        pair.server.set_server_config(Some(Arc::new(config)));
        pair.server.handle_incoming = Box::new(|incoming| {
            assert!(incoming.remote_address_validated());
            IncomingConnectionBehaviour::Accept
        });
        pair.drive();
        pair.server.assert_accept();
        assert!(
            std::iter::from_fn(|| pair.client_connection(client_handle).poll())
                .any(|event| matches!(event, Event::Connected))
        );
    }

    /// Verifies: REQ-QUIC-5, REQ-QUIC-9. Technique: state-transition. Oracle: specification.
    ///
    /// An attempt retried and then, validated, refused closes the client with
    /// `CONNECTION_REFUSED`, and both ends free all they held of it. Adapted:
    /// the link's `ClientHello` spans two datagrams, each of which the server
    /// sees as an attempt of its own once the one before was answered, so the
    /// test holds the order -- unvalidated attempts retried, then validated
    /// ones refused -- where upstream counted exactly one of each.
    #[test]
    fn a_connection_refused_after_retry_validation_is_closed_and_frees_all_state() {
        let attempts = Rc::new(RefCell::new(Vec::new()));
        let mut pair = Pair::default();
        pair.server.handle_incoming = Box::new({
            let attempts = Rc::clone(&attempts);
            move |incoming| {
                let validated = incoming.remote_address_validated();
                attempts.borrow_mut().push(validated);
                if validated {
                    IncomingConnectionBehaviour::Reject
                } else {
                    IncomingConnectionBehaviour::Retry
                }
            }
        });
        let client_handle = pair.begin_connect(client_config());
        pair.drive();
        pair.server.assert_no_accept();
        let client = pair.client_connection(client_handle);
        assert!(client.is_closed());
        assert_closed_with(
            client.poll().as_ref(),
            TransportErrorCode::CONNECTION_REFUSED,
        );
        pair.drive();
        assert!(pair.client_connection(client_handle).poll().is_none());
        assert_all_state_freed(&pair);

        let attempts = attempts.borrow();
        let first_validated = attempts
            .iter()
            .position(|validated| *validated)
            .expect("a validated attempt came");
        assert!(first_validated > 0, "{attempts:?}");
        assert!(
            attempts[first_validated..]
                .iter()
                .all(|validated| *validated),
            "{attempts:?}"
        );
    }

    /// Verifies: REQ-QUIC-9. Technique: boundary. Oracle: specification.
    /// Regression: RUSTSEC-2026-0524.
    ///
    /// A client takes a Retry whose token leaves room for its frames in the
    /// 1,200 bytes of its next Initial, and sends that Initial with CRYPTO in
    /// it; a Retry whose token leaves too little closes the connection with
    /// `PROTOCOL_VIOLATION`, and the client sends nothing. Adapted: the
    /// client's own ID is 16 bytes, upstream's 8, so every bound is 8 bytes
    /// lower.
    #[test]
    fn a_retry_token_too_large_for_the_initial_closes_the_connection_with_protocol_violation() {
        // The next Initial's header: flags, version, the Retry's 20-byte ID
        // behind its length, the client's own behind its length, the token's
        // two-byte length, the payload's two-byte length and a one-byte packet
        // number. Behind it the tag, and 25 bytes of frames: a CONNECTION_CLOSE
        // must always fit.
        const HEADER: usize = 1 + 4 + 1 + 20 + 1 + cid_generator::LENGTH + 2 + 2 + 1;
        const LARGEST: usize = 1200 - HEADER - 16 - 25;
        for (token_length, fits) in [
            (64, true),
            (LARGEST - 1, true),
            (LARGEST, true),
            (LARGEST + 1, false),
            (LARGEST + 21, false),
            (1200, false),
        ] {
            let address = "[::1]:4433".parse().expect("an address");
            let mut endpoint = Endpoint::new(Arc::new(endpoint_config()), None, true)
                .expect("the endpoint is made");
            let now = Instant::now();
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
            let mut retry = Vec::new();
            let _ = Header::Retry {
                src_cid: ConnectionId::new(&[1; 20]),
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
            let event = endpoint.handle(
                now,
                address,
                None,
                None,
                BytesMut::from(&retry[..]),
                &mut buffer,
            );
            let Some(DatagramEvent::ConnectionEvent(_, event)) = event else {
                panic!("the Retry is routed to the client's connection: {event:?}");
            };
            connection.handle_event(event);

            let now = now + Duration::from_secs(1);
            let crypto_before = connection.stats().frame_tx.crypto;
            buffer.clear();
            let sent = connection.poll_transmit(now, 1, &mut buffer).is_some();
            assert_eq!(sent, fits, "a token of {token_length} bytes");
            if fits {
                assert!(connection.stats().frame_tx.crypto > crypto_before);
                assert!(buffer.len() <= 1200);
            } else {
                let event = connection.poll();
                assert!(
                    matches!(
                        &event,
                        Some(Event::ConnectionLost {
                            reason: Lost::TransportError(error)
                        }) if error.code == TransportErrorCode::PROTOCOL_VIOLATION
                    ),
                    "{event:?}"
                );
                assert!(connection.poll_transmit(now, 1, &mut buffer).is_none());
                assert_eq!(buffer, [0_u8; 0]);
            }
        }
    }

    /// Verifies: REQ-QUIC-9. Technique: scenario. Oracle: specification.
    ///
    /// A connection whose address a Retry validated completes, and once closed
    /// both ends free all they held of it.
    #[test]
    fn a_connection_validated_by_retry_completes_and_frees_all_state_after_close() {
        let mut pair = Pair::default();
        pair.server.handle_incoming = Box::new(validate_incoming);
        let (client_handle, _) = pair.connect();
        let now = pair.time;
        pair.client_connection(client_handle)
            .close(now, VarInt(42), Bytes::new());
        pair.drive();
        assert_all_state_freed(&pair);
    }

    /// Verifies: REQ-QUIC-9. Technique: boundary. Oracle: specification.
    ///
    /// A Retry token presented after its lifetime of 1 s, by the server's own
    /// clock, validates no address: the server keeps no connection for the
    /// attempt and the client is not connected. Adapted: upstream closes
    /// with `INVALID_TOKEN` (RFC 9000 section 8.1.3's SHOULD); atomos-quic
    /// answers a token that does not validate as one never shown, with a
    /// Retry, so that a stale or replayed token earns a stranger nothing but
    /// that (decision 0382); upstream's fake wall clock is the server's
    /// monotonic clock, moved past the lifetime before the client answers.
    #[test]
    fn an_expired_retry_token_validates_no_address_and_opens_no_connection() {
        let lifetime = Duration::from_secs(1);
        let mut pair = Pair::default();
        pair.server.handle_incoming = Box::new(validate_incoming);
        // The server's clock begins with the pair's, so that a token's age is
        // the time the test moved on.
        let mut config =
            ServerConfig::new(cryptography(), pair.time).expect("the token key is drawn");
        config.retry_token_lifetime(lifetime);
        pair.server.set_server_config(Some(Arc::new(config)));

        let client_handle = pair.begin_connect(client_config());
        pair.drive_client();
        pair.drive_server();
        // The client answers the Retry only once its token expired.
        pair.time += lifetime + Duration::from_millis(1);
        pair.drive();
        assert_eq!(
            pair.server.known_connections(),
            0,
            "an expired token validates nothing"
        );
        let event = pair.client_connection(client_handle).poll();
        assert!(!matches!(event, Some(Event::Connected)), "{event:?}");
    }
}

/// Paths and connection IDs end to end: a client that moves, and the IDs
/// each end issues, replaced as they age and retired when the peer says so.
mod migration {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::Arc,
    };

    use bytes::BytesMut;

    use super::pair::{
        DEFAULT_MTU, Pair, earliest, endpoint_config, next_client_port, server_config,
    };
    use crate::{
        Dir, Duration, Endpoint, INITIAL_MTU, Instant, LOC_CID_COUNT, cid_queue::CidQueue,
    };

    /// Verifies: REQ-QUIC-13, REQ-QUIC-14. Technique: scenario. Oracle: specification.
    ///
    /// A client that moves to another address is followed by the server, which
    /// counts what it received there toward the new path's amplification limit;
    /// the client answers the server's `PATH_CHALLENGE` on its path with a
    /// second ping (RFC 9000 section 9.2.1). After quinn's `migration`.
    /// Adapted: the answer carries a `PING` where upstream's carried an
    /// `IMMEDIATE_ACK`, the ACK frequency draft being gone.
    #[test]
    fn a_server_follows_a_migrating_client_and_the_client_answers_the_challenge_with_a_ping() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        pair.drive();
        let before = pair.client_connection(client_handle).stats();

        pair.client.address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), next_client_port());
        pair.client_connection(client_handle).ping();
        // Receiving the ping alone counts toward the new path's budget.
        pair.drive_client();
        pair.drive_server();
        assert_ne!(pair.server_connection(server_handle).total_recvd(), 0);

        pair.drive();
        assert!(pair.client_connection(client_handle).poll().is_none());
        assert_eq!(
            pair.server_connection(server_handle).remote_address(),
            pair.client.address
        );
        let after = pair.client_connection(client_handle).stats();
        assert_eq!(after.frame_tx.ping - before.frame_tx.ping, 2);
    }

    /// Verifies: REQ-QUIC-13, REQ-QUIC-15. Technique: fault-injection. Oracle: specification.
    ///
    /// After quinn's `migration_mtu_probes_respect_anti_amplification_limit`
    /// (quinn aea1e538, after 0.11.19): a client that shows up at a new
    /// address, every `PATH_CHALLENGE` the server sends there lost, gets no
    /// more than three times the bytes it sent there (RFC 9000 section 8)
    /// and no MTU probe until the path is validated; once a challenge gets
    /// through, discovery runs on the new path up to the network's MTU.
    /// Adapted: the server's MTU is its `current_mtu`.
    #[test]
    fn a_server_sends_no_mtu_probe_to_an_address_it_has_not_validated() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        pair.drive();
        assert_eq!(
            usize::from(pair.server_connection(server_handle).current_mtu()),
            DEFAULT_MTU
        );
        let before = pair.server_connection(server_handle).stats();
        let path_responses = |pair: &mut Pair| {
            pair.client_connection(client_handle)
                .stats()
                .frame_tx
                .path_response
        };
        let path_responses_before = path_responses(&mut pair);

        pair.client.address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), next_client_port());
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(&[0xab; 700])
            .expect("the stream takes the write");

        // Until the path is validated every packet the server sends there
        // carries a PATH_CHALLENGE and is padded to the initial MTU; only MTU
        // probes are larger. Those are lost, the probes delivered.
        let lose = |datagram: &[u8]| datagram.len() <= usize::from(INITIAL_MTU);
        assert!(step_losing_server_datagrams(&mut pair, lose));
        assert_eq!(
            pair.server_connection(server_handle).remote_address(),
            pair.client.address
        );
        assert_eq!(
            pair.server_connection(server_handle).current_mtu(),
            INITIAL_MTU
        );

        // The path stays unvalidated until the server's path validation
        // ends, every challenge lost.
        while pair.server_connection(server_handle).remote_address() == pair.client.address {
            let now = pair.server_connection(server_handle).stats();
            let sent = now.udp_tx.bytes - before.udp_tx.bytes;
            let received = now.udp_rx.bytes - before.udp_rx.bytes;
            // A datagram of the full initial MTU starts while any budget is
            // left, and the one challenge to the old address counts here
            // too: two such datagrams beyond three times what came.
            assert!(
                sent < 3 * received + 2 * u64::from(INITIAL_MTU),
                "{sent} bytes sent to an address {received} came from"
            );
            assert_eq!(
                now.path.sent_plpmtud_probes, before.path.sent_plpmtud_probes,
                "an MTU probe to an address not validated"
            );
            assert_eq!(
                pair.server_connection(server_handle).current_mtu(),
                INITIAL_MTU
            );
            if !step_losing_server_datagrams(&mut pair, lose) {
                break;
            }
        }
        assert_eq!(path_responses(&mut pair), path_responses_before);

        // More data from the client lifts the limit, a challenge gets
        // through, and discovery runs on the validated path.
        pair.client_send(client_handle, stream)
            .write(&[0xab; 700])
            .expect("the stream takes the write");
        pair.drive();
        assert_eq!(
            pair.server_connection(server_handle).remote_address(),
            pair.client.address
        );
        assert!(path_responses(&mut pair) > path_responses_before);
        assert!(
            pair.server_connection(server_handle)
                .stats()
                .path
                .sent_plpmtud_probes
                > before.path.sent_plpmtud_probes
        );
        assert_eq!(
            usize::from(pair.server_connection(server_handle).current_mtu()),
            DEFAULT_MTU
        );
    }

    /// One step of `pair`, as [`Pair::step`], but the server's datagrams to
    /// the client's address for which `lose` holds, and all to any other
    /// address, are lost; answers whether either end has anything due.
    fn step_losing_server_datagrams(pair: &mut Pair, lose: impl Fn(&[u8]) -> bool) -> bool {
        pair.drive_client();
        let (now, client_address) = (pair.time, pair.client.address);
        pair.server.drive(now, client_address);
        for (transmit, datagram) in pair.server.outbound.drain(..) {
            if transmit.destination != client_address
                || lose(&datagram)
                || datagram.len() > pair.mtu
            {
                continue;
            }
            pair.client.inbound.push_back((
                now + pair.latency,
                transmit.ecn,
                BytesMut::from(datagram.as_ref()),
            ));
        }
        match earliest(pair.client.next_wakeup(), pair.server.next_wakeup()) {
            Some(time) => {
                pair.time = pair.time.max(time);
                true
            }
            None => false,
        }
    }

    /// Verifies: REQ-QUIC-7. Technique: scenario. Oracle: specification.
    ///
    /// With a lifetime of 2 s on its connection IDs, a server replaces all it
    /// has active each lifetime: once each rotation is done, the sequence
    /// numbers of its active IDs have moved on by their count, the client's
    /// limit of five, a lifetime after the rotation before. Adapted: the
    /// lifetime is the endpoint's configuration, upstream's its generator's;
    /// and the IDs are looked at once each rotation is done, where upstream
    /// looked at the moment of the timer and counted the one ID issued beyond
    /// the window then too; a rotation is waited for by its IDs, where
    /// upstream counted lifetimes from the end of the handshake, which a
    /// delayed acknowledgement moves.
    #[test]
    fn a_server_replaces_its_connection_ids_each_time_their_lifetime_ends() {
        const CID_TIMEOUT: Duration = Duration::from_secs(2);
        let mut server_endpoint = endpoint_config();
        server_endpoint.cid_lifetime(Some(CID_TIMEOUT));
        // Only the server's IDs age, so that its rotation alone is seen.
        let server = Endpoint::new(
            Arc::new(server_endpoint),
            Some(Arc::new(server_config())),
            true,
        )
        .expect("the server endpoint is made");
        let client = Endpoint::new(Arc::new(endpoint_config()), None, true)
            .expect("the client endpoint is made");
        let mut pair = Pair::new_from_endpoint(client, server);
        let (_, server_handle) = pair.connect();

        let active = (CidQueue::LEN as u64).min(LOC_CID_COUNT);
        let mut bounds = (0, active - 1);
        assert_eq!(
            pair.server_connection(server_handle).active_local_cid_seq(),
            bounds
        );
        let mut previous: Option<Instant> = None;
        for _ in 0..5 {
            // Until the timer that pushes new IDs sets a rotation off, then
            // all it sets off.
            while pair.server_connection(server_handle).active_local_cid_seq() == bounds {
                if !pair.step()
                    && let Some(time) =
                        earliest(pair.client.next_wakeup(), pair.server.next_wakeup())
                {
                    pair.time = time;
                }
            }
            if let Some(previous) = previous {
                assert_eq!(pair.time - previous, CID_TIMEOUT);
            }
            previous = Some(pair.time);
            pair.drive();
            bounds = (bounds.0 + active, bounds.1 + active);
            assert_eq!(
                pair.server_connection(server_handle).active_local_cid_seq(),
                bounds
            );
        }
    }

    /// Verifies: REQ-QUIC-7. Technique: state-transition. Oracle: specification.
    ///
    /// When the server retires its IDs by `retire_prior_to`, first the one in
    /// use and then every one the client holds, the client moves on to the next
    /// it was given, and neither end closes with `CONNECTION_ID_LIMIT_ERROR`.
    #[test]
    fn a_client_moves_to_new_connection_ids_when_the_server_retires_the_old_ones() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        let now = pair.time;
        pair.server_connection(server_handle)
            .rotate_local_cid(1, now);
        pair.drive();
        assert!(!pair.client_connection(client_handle).is_closed());
        assert!(!pair.server_connection(server_handle).is_closed());
        assert_eq!(
            pair.client_connection(client_handle).active_rem_cid_seq(),
            1
        );

        let active = (CidQueue::LEN as u64).min(LOC_CID_COUNT);
        let next_retire_prior_to = active + 1;
        pair.client_connection(client_handle).ping();
        let now = pair.time;
        pair.server_connection(server_handle)
            .rotate_local_cid(next_retire_prior_to, now);
        pair.drive();
        assert!(!pair.client_connection(client_handle).is_closed());
        assert!(!pair.server_connection(server_handle).is_closed());
        assert_eq!(
            pair.client_connection(client_handle).active_rem_cid_seq(),
            next_retire_prior_to
        );
    }
}

/// The 1-RTT key update end to end (RFC 9001 section 6): data flows on
/// without loss across it, and packets under the old keys that arrive after
/// the new ones are still read.
mod key_update {
    use super::pair::Pair;
    use crate::{Dir, Event, StreamEvent};

    /// Verifies: REQ-QUIC-2, REQ-QUIC-14. Technique: state-transition. Oracle: specification.
    ///
    /// Stream data written before and after a key update the client forces
    /// arrives in order, and neither end loses a packet.
    #[test]
    fn data_keeps_flowing_without_loss_across_a_key_update() {
        const FIRST: &[u8] = b"hello1";
        const SECOND: &[u8] = b"hello2";
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Bi)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(FIRST)
            .expect("the stream takes the write");
        pair.drive();

        let event = pair.server_connection(server_handle).poll();
        assert!(
            matches!(
                event,
                Some(Event::Stream(StreamEvent::Opened { dir: Dir::Bi }))
            ),
            "{event:?}"
        );
        assert_eq!(
            pair.server_streams(server_handle).accept(Dir::Bi),
            Some(stream)
        );
        assert!(pair.server_connection(server_handle).poll().is_none());
        let mut receiving = pair.server_receive(server_handle, stream);
        let mut chunks = receiving.read(false).expect("the stream is readable");
        let chunk = chunks.next(usize::MAX);
        assert!(
            matches!(&chunk, Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == FIRST),
            "{chunk:?}"
        );
        let _ = chunks.release();

        pair.client_connection(client_handle).force_key_update();
        pair.client_send(client_handle, stream)
            .write(SECOND)
            .expect("the stream takes the write");
        pair.drive();

        let event = pair.server_connection(server_handle).poll();
        assert!(
            matches!(event, Some(Event::Stream(StreamEvent::Readable { id })) if id == stream),
            "{event:?}"
        );
        assert!(pair.server_connection(server_handle).poll().is_none());
        let mut receiving = pair.server_receive(server_handle, stream);
        let mut chunks = receiving.read(false).expect("the stream is readable");
        let chunk = chunks.next(usize::MAX);
        assert!(
            matches!(&chunk, Ok(Some(chunk)) if chunk.offset == 6 && chunk.bytes == SECOND),
            "{chunk:?}"
        );
        let _ = chunks.release();

        assert_eq!(
            pair.client_connection(client_handle)
                .stats()
                .path
                .lost_packets,
            0
        );
        assert_eq!(
            pair.server_connection(server_handle)
                .stats()
                .path
                .lost_packets,
            0
        );
    }

    /// Verifies: REQ-QUIC-2, REQ-QUIC-14. Technique: fault-injection. Oracle: specification.
    ///
    /// A packet under the old keys held back until after one under the new
    /// keys arrived is still read, and the stream's data comes in order.
    #[test]
    fn packets_under_the_old_keys_arriving_after_a_key_update_are_still_accepted() {
        const FIRST: &[u8] = b"1";
        const SECOND: &[u8] = b"two";
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Bi)
            .expect("a stream opens");
        pair.client_send(client_handle, stream)
            .write(FIRST)
            .expect("the stream takes the write");
        let (now, server_address) = (pair.time, pair.server.address);
        pair.client.drive(now, server_address);
        assert!(!pair.client.outbound.is_empty());
        pair.client.delay_outbound();

        pair.client_connection(client_handle).force_key_update();
        pair.client_send(client_handle, stream)
            .write(SECOND)
            .expect("the stream takes the write");
        pair.client.drive(now, server_address);
        pair.client.finish_delay();
        pair.drive();

        assert_eq!(
            pair.client_connection(client_handle)
                .stats()
                .path
                .lost_packets,
            0
        );
        let event = pair.server_connection(server_handle).poll();
        assert!(
            matches!(
                event,
                Some(Event::Stream(StreamEvent::Opened { dir: Dir::Bi }))
            ),
            "{event:?}"
        );
        assert_eq!(
            pair.server_streams(server_handle).accept(Dir::Bi),
            Some(stream)
        );
        let mut receiving = pair.server_receive(server_handle, stream);
        let mut chunks = receiving.read(true).expect("the stream is readable");
        // The assembler hands contiguous bytes out as one chunk where they
        // lie in one block, so the two writes are read as what they make.
        let mut read = Vec::new();
        while read.len() < FIRST.len() + SECOND.len() {
            let chunk = chunks
                .next(usize::MAX)
                .expect("both writes arrived")
                .expect("the stream is not finished");
            read.extend_from_slice(&chunk.bytes);
        }
        assert_eq!(read, [FIRST, SECOND].concat());
        let _ = chunks.release();

        assert_eq!(
            pair.client_connection(client_handle)
                .stats()
                .path
                .lost_packets,
            0
        );
        assert_eq!(
            pair.server_connection(server_handle)
                .stats()
                .path
                .lost_packets,
            0
        );
    }
}

/// Loss recovery and congestion control end to end (RFC 9002): the window
/// shrinks without acknowledgements and recovers, a lost tail is probed for
/// and repaired, and what is sent leaves in as few segmentation offload
/// batches as it fits.
mod recovery {
    use std::{mem, sync::Arc};

    use super::pair::{Pair, client_config, stream_chunks};
    use crate::{ConnectionHandle, Dir, StreamId, TransportConfig};

    /// The congestion window a test fills its sender below.
    const TARGET: u64 = 2048;

    /// Verifies: REQ-QUIC-6. Technique: scenario. Oracle: specification.
    ///
    /// A client that sends without acknowledgements coming back shrinks its
    /// congestion window below 2 KiB, and grows it back once they come.
    #[test]
    fn the_congestion_window_shrinks_without_acknowledgements_and_recovers_after_them() {
        let mut pair = Pair::default();
        let (client_handle, _) = pair.connect();
        assert!(pair.client_connection(client_handle).congestion_window() > TARGET);
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        while pair.client_connection(client_handle).congestion_window() > TARGET {
            let written = pair.client_send(client_handle, stream).write(&[42; 1024]);
            assert_eq!(written, Ok(1024));
            pair.drive_client();
        }
        pair.drive();
        assert!(pair.client_connection(client_handle).congestion_window() >= TARGET);
        pair.client_send(client_handle, stream)
            .write(&[42; 1024])
            .expect("the stream takes the write");
    }

    /// Verifies: REQ-QUIC-2, REQ-QUIC-6. Technique: fault-injection. Oracle: specification.
    ///
    /// A client whose full congestion window is lost at its tail recovers by
    /// its probes and retransmissions, its window above 2 KiB again.
    #[test]
    fn a_full_congestion_window_recovers_after_its_tail_is_lost() {
        let mut pair = Pair::default();
        let (client_handle, _) = pair.connect();
        assert!(pair.client_connection(client_handle).congestion_window() > TARGET);
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        while pair.client_connection(client_handle).congestion_window() > TARGET {
            let written = pair.client_send(client_handle, stream).write(&[42; 1024]);
            assert_eq!(written, Ok(1024));
            pair.drive_client();
        }
        assert!(!pair.server.inbound.is_empty());
        pair.server.inbound.clear();
        pair.drive();
        assert!(pair.client_connection(client_handle).congestion_window() > TARGET);
        pair.client_send(client_handle, stream)
            .write(&[42; 1024])
            .expect("the stream takes the write");
    }

    /// Below the initial MTU with a packet's overhead: what each write of
    /// [`stream_data_after_a_lost_ping`] holds.
    const WRITE_LENGTH: usize = 1000;
    /// Enough writes to make a batch.
    const WRITES: usize = 5;

    /// Loses the client's ping, lets its probe timer fire, then writes five
    /// times 1,000 bytes to a stream for the probe to carry and drives the
    /// pair until all is delivered; answers the stream.
    fn stream_data_after_a_lost_ping(pair: &mut Pair, client_handle: ConnectionHandle) -> StreamId {
        pair.client_connection(client_handle).ping();
        pair.drive_client();
        assert!(!pair.server.inbound.is_empty());
        pair.server.inbound.clear();
        // One step moves the clock to the probe timeout.
        pair.step();
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        for _ in 0..WRITES {
            pair.client_send(client_handle, stream)
                .write(&[0; WRITE_LENGTH])
                .expect("the stream takes the write");
        }
        pair.drive();
        stream
    }

    /// Verifies: REQ-QUIC-2, REQ-QUIC-6. Technique: fault-injection. Oracle: specification.
    ///
    /// Stream data written once a tail loss probe is due goes out with the
    /// probes and after them, and every byte arrives. After quinn's
    /// `tail_loss_respect_max_datagrams`. Adapted: the data is a stream's
    /// where upstream's was datagrams, `DATAGRAM` frames being gone.
    #[test]
    fn stream_data_written_when_a_tail_loss_probe_is_due_all_arrives() {
        let mut pair = Pair::default();
        let (client_handle, server_handle) = pair.connect();
        let stream = stream_data_after_a_lost_ping(&mut pair, client_handle);
        assert_eq!(
            stream_chunks(&mut pair.server_receive(server_handle, stream)),
            vec![0; WRITES * WRITE_LENGTH]
        );
    }

    /// Verifies: REQ-QUIC-6. Technique: fault-injection. Oracle: specification.
    ///
    /// With segmentation offload off, every send carries one datagram, a tail
    /// loss probe's too.
    #[test]
    fn a_tail_loss_probe_sends_one_datagram_per_call_when_segmentation_offload_is_off() {
        let mut config = client_config();
        let mut transport = TransportConfig::default();
        transport.enable_segmentation_offload(false);
        config.transport_config(Arc::new(transport));
        let mut pair = Pair::default();
        let (client_handle, _) = pair.connect_with(config);
        stream_data_after_a_lost_ping(&mut pair, client_handle);
        let sent = pair.client_connection(client_handle).stats().udp_tx;
        assert_eq!(sent.ios, sent.datagrams);
    }

    /// Verifies: REQ-QUIC-6. Technique: fault-injection. Oracle: specification.
    ///
    /// After a ping is lost, each of the two loss probes that follow, with
    /// nothing else to send, is a ping (RFC 9002 section 6.2.4). After
    /// quinn's `loss_probe_requests_immediate_ack`. Adapted: the probes
    /// carry a `PING` where upstream's carried an `IMMEDIATE_ACK`, the ACK
    /// frequency draft being gone.
    #[test]
    fn loss_probes_after_a_lost_ping_are_pings() {
        let mut pair = Pair::default();
        let (client_handle, _) = pair.connect();
        pair.drive();
        let before = pair.client_connection(client_handle).stats();

        let default_mtu = mem::replace(&mut pair.mtu, 0);
        pair.client_connection(client_handle).ping();
        pair.drive_client();
        pair.mtu = default_mtu;
        pair.drive();

        let after = pair.client_connection(client_handle).stats();
        assert_eq!(after.frame_tx.ping - before.frame_tx.ping, 3);
    }

    /// Verifies: REQ-QUIC-6. Technique: scenario. Oracle: specification.
    ///
    /// Twenty KiB of stream data leave in two segmentation offload batches of
    /// ten datagrams at most.
    #[test]
    fn twenty_kibibytes_of_stream_data_leave_in_two_segmentation_offload_batches() {
        let mut pair = Pair::default();
        let (client_handle, _) = pair.connect();
        let stream = pair
            .client_streams(client_handle)
            .open(Dir::Uni)
            .expect("a stream opens");
        let before = pair.client_connection(client_handle).stats().udp_tx.ios;
        for _ in 0..20 {
            pair.client_send(client_handle, stream)
                .write(&[0; 1024])
                .expect("the stream takes the write");
        }
        pair.client_send(client_handle, stream)
            .finish()
            .expect("the stream finishes");
        pair.drive();
        assert_eq!(
            pair.client_connection(client_handle).stats().udp_tx.ios - before,
            2
        );
    }
}

/// What the crate root's small modules hold, apart from the end-to-end
/// topics: a transport error and its code as a person reads them, the
/// wire's fixed-width values cut short and the variable-length integer's
/// bound, the ECN codepoint of a datagram's two bits, a connection ID shown,
/// and an endpoint told that a connection is gone.
mod errors_values_and_events {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::pair::Pair;
    use crate::{
        ConnectionId, EcnCodepoint, EndpointEvent, FrameType, TransportError, TransportErrorCode,
        coding::{Codec, UnexpectedEnd, WriteCoded},
    };

    /// `PROTOCOL_VIOLATION` by its name, its value and what RFC 9000
    /// section 20.1 says it means.
    const PROTOCOL_VIOLATION: &str =
        "PROTOCOL_VIOLATION (0x0a, the protocol was broken in a way no narrower code names)";

    /// How a code neither RFC 9000 nor RFC 9001 defines reads.
    fn undefined(value: u64) -> String {
        format!(
            "code {value:#x} (one RFC 9000 does not define, an extension's or a later version's)"
        )
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-16. Technique: partition. Oracle: specification.
    ///
    /// A transport error reads as its code by name and meaning (RFC 9000
    /// section 20.1), then the type of the frame that broke the protocol
    /// where one did, then the reason where there is one.
    #[test]
    fn a_transport_error_reads_as_its_code_its_frame_and_its_reason() {
        assert_eq!(
            TransportError::PROTOCOL_VIOLATION("").to_string(),
            PROTOCOL_VIOLATION
        );
        let reasoned = TransportError::PROTOCOL_VIOLATION("a frame of no packet");
        assert_eq!(
            reasoned.to_string(),
            format!("{PROTOCOL_VIOLATION}: a frame of no packet")
        );
        let mut framed = reasoned;
        framed.frame = Some(FrameType::PING);
        assert_eq!(
            framed.to_string(),
            format!("{PROTOCOL_VIOLATION} in a PING frame: a frame of no packet")
        );
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-8, REQ-QUIC-16. Technique: boundary. Oracle: specification.
    ///
    /// A code read off the wire shows as the name and reads as the name,
    /// the value and the meaning RFC 9000 section 20.1 gives it, where it
    /// is one of its codes; from 0x0100 to 0x01ff as `CRYPTO_ERROR` and the
    /// TLS alert of a failed handshake, its low byte (RFC 9001 section
    /// 4.8), by the alert's name and meaning where RFC 9846 section 6
    /// defines it and by its number otherwise; and any other by its value,
    /// as a code no RFC defines.
    #[test]
    fn a_code_reads_as_its_name_its_tls_alert_or_its_value() {
        let read = |value: u64| {
            let mut buffer = Vec::new();
            buffer.write_var(value);
            TransportErrorCode::decode(&mut buffer.as_slice()).expect("a code written reads")
        };
        for (value, shown, said) in [
            (0x0a, "PROTOCOL_VIOLATION", PROTOCOL_VIOLATION.to_owned()),
            (
                0x10,
                "NO_VIABLE_PATH",
                "NO_VIABLE_PATH (0x10, no network path carries the connection)".to_owned(),
            ),
            (0x11, "Code(0x11)", undefined(0x11)),
            (0xff, "Code(0xff)", undefined(0xff)),
            (
                0x100,
                "CRYPTO_ERROR(close_notify)",
                "CRYPTO_ERROR (0x100, the TLS handshake failed with alert close_notify: the sender closes the connection)".to_owned(),
            ),
            (
                0x128,
                "CRYPTO_ERROR(handshake_failure)",
                "CRYPTO_ERROR (0x128, the TLS handshake failed with alert handshake_failure: the two ends share no set of security parameters)".to_owned(),
            ),
            (
                0x101,
                "CRYPTO_ERROR(1)",
                "CRYPTO_ERROR (0x101, the TLS handshake failed with alert 1, which RFC 9846 does not define)".to_owned(),
            ),
            (
                0x1ff,
                "CRYPTO_ERROR(255)",
                "CRYPTO_ERROR (0x1ff, the TLS handshake failed with alert 255, which RFC 9846 does not define)".to_owned(),
            ),
            (0x200, "Code(0x200)", undefined(0x200)),
        ] {
            let code = read(value);
            assert_eq!(format!("{code:?}"), shown, "{value}");
            assert_eq!(code.to_string(), said, "{value}");
        }
        assert_eq!(read(0x128), TransportErrorCode::crypto(40));
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-16. Technique: partition. Oracle: specification.
    ///
    /// Every code RFC 9000 section 20.1 lists, 0x00 to 0x10, shows as the
    /// name the RFC gives it and reads as that name, its value and a
    /// meaning of its own.
    #[test]
    fn every_code_rfc_9000_lists_shows_its_name_and_reads_as_its_meaning() {
        const NAMES: [&str; 17] = [
            "NO_ERROR",
            "INTERNAL_ERROR",
            "CONNECTION_REFUSED",
            "FLOW_CONTROL_ERROR",
            "STREAM_LIMIT_ERROR",
            "STREAM_STATE_ERROR",
            "FINAL_SIZE_ERROR",
            "FRAME_ENCODING_ERROR",
            "TRANSPORT_PARAMETER_ERROR",
            "CONNECTION_ID_LIMIT_ERROR",
            "PROTOCOL_VIOLATION",
            "INVALID_TOKEN",
            "APPLICATION_ERROR",
            "CRYPTO_BUFFER_EXCEEDED",
            "KEY_UPDATE_ERROR",
            "AEAD_LIMIT_REACHED",
            "NO_VIABLE_PATH",
        ];
        let mut meanings = Vec::new();
        for (value, name) in (0_u64..).zip(NAMES) {
            let mut buffer = Vec::new();
            buffer.write_var(value);
            let code =
                TransportErrorCode::decode(&mut buffer.as_slice()).expect("a code written reads");
            assert_eq!(format!("{code:?}"), name);
            let meaning = code.to_string();
            assert!(
                meaning.starts_with(&format!("{name} ({value:#04x}, ")),
                "{meaning}"
            );
            assert!(!meanings.contains(&meaning), "{name}: {meaning}");
            meanings.push(meaning);
        }
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-16. Technique: partition. Oracle: specification.
    ///
    /// Every TLS alert RFC 9846 section 6 defines, carried in
    /// `CRYPTO_ERROR`, shows as its name and reads as its name and a
    /// meaning of its own, never as a bare number.
    #[test]
    fn every_tls_alert_rfc_8446_defines_reads_as_its_name_and_its_meaning() {
        const ALERTS: [(u8, &str); 27] = [
            (0, "close_notify"),
            (10, "unexpected_message"),
            (20, "bad_record_mac"),
            (22, "record_overflow"),
            (40, "handshake_failure"),
            (42, "bad_certificate"),
            (43, "unsupported_certificate"),
            (44, "certificate_revoked"),
            (45, "certificate_expired"),
            (46, "certificate_unknown"),
            (47, "illegal_parameter"),
            (48, "unknown_ca"),
            (49, "access_denied"),
            (50, "decode_error"),
            (51, "decrypt_error"),
            (70, "protocol_version"),
            (71, "insufficient_security"),
            (80, "internal_error"),
            (86, "inappropriate_fallback"),
            (90, "user_canceled"),
            (109, "missing_extension"),
            (110, "unsupported_extension"),
            (112, "unrecognized_name"),
            (113, "bad_certificate_status_response"),
            (115, "unknown_psk_identity"),
            (116, "certificate_required"),
            (120, "no_application_protocol"),
        ];
        let mut meanings = Vec::new();
        for alert in 0..=u8::MAX {
            let code = TransportErrorCode::crypto(alert);
            let said = code.to_string();
            if let Some((_, name)) = ALERTS.iter().find(|(value, _)| *value == alert) {
                assert_eq!(format!("{code:?}"), format!("CRYPTO_ERROR({name})"));
                let prefix = format!(
                    "CRYPTO_ERROR ({:#x}, the TLS handshake failed with alert {name}: ",
                    0x100 | u16::from(alert)
                );
                let meaning = said
                    .strip_prefix(&prefix)
                    .unwrap_or_else(|| panic!("{said}"));
                assert!(!meanings.contains(&meaning.to_owned()), "{said}");
                meanings.push(meaning.to_owned());
            } else {
                assert_eq!(format!("{code:?}"), format!("CRYPTO_ERROR({alert})"));
                assert!(said.ends_with("which RFC 9846 does not define)"), "{said}");
            }
        }
        assert_eq!(meanings.len(), ALERTS.len());
    }

    /// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
    ///
    /// A fixed-width value -- a 64-bit integer, an IPv4 and an IPv6 address,
    /// each in network byte order -- whose buffer ends one byte short is
    /// refused as cut short, and one of exactly its bytes reads.
    #[test]
    fn fixed_width_values_one_byte_short_are_refused_and_whole_ones_read() {
        let bytes: [u8; 16] = std::array::from_fn(|index| {
            u8::try_from(index + 1).expect("an index below 16 fits a byte")
        });
        assert_eq!(u64::decode(&mut &bytes[..7]), Err(UnexpectedEnd));
        assert_eq!(
            u64::decode(&mut &bytes[..8]),
            Ok(u64::from_be_bytes([1, 2, 3, 4, 5, 6, 7, 8]))
        );
        assert_eq!(Ipv4Addr::decode(&mut &bytes[..3]), Err(UnexpectedEnd));
        assert_eq!(
            Ipv4Addr::decode(&mut &bytes[..4]),
            Ok(Ipv4Addr::new(1, 2, 3, 4))
        );
        assert_eq!(Ipv6Addr::decode(&mut &bytes[..15]), Err(UnexpectedEnd));
        assert_eq!(Ipv6Addr::decode(&mut &bytes[..]), Ok(Ipv6Addr::from(bytes)));
    }

    /// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
    ///
    /// A long header's connection ID, as a Retry token carries one too, is
    /// read with its length first: 20 bytes read, 21 refused (RFC 9000
    /// section 17.2), and one whose bytes end before its length does
    /// refused.
    #[test]
    fn a_long_connection_id_of_twenty_bytes_reads_and_one_longer_or_cut_short_does_not() {
        let id = |length: u8, bytes: usize| {
            let mut buffer = vec![length];
            buffer.extend(std::iter::repeat_n(0xaa, bytes));
            ConnectionId::decode_long(&mut buffer.as_slice())
        };
        assert_eq!(id(20, 20), Some(ConnectionId::new(&[0xaa; 20])));
        assert_eq!(id(21, 21), None);
        assert_eq!(id(8, 7), None);
        assert_eq!(id(0, 0), Some(ConnectionId::new(&[])));
    }

    /// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
    ///
    /// 2^62 - 1, the largest variable-length integer, is written in eight
    /// bytes; writing 2^62, which none holds (RFC 9000 section 16), is a
    /// programming error the writer stops at.
    #[test]
    #[should_panic(expected = "a value written as a variable-length integer is below 2^62")]
    fn writing_two_to_the_sixty_two_as_a_variable_length_integer_is_a_programming_error() {
        let mut buffer = Vec::new();
        buffer.write_var((1 << 62) - 1);
        assert_eq!(buffer.len(), 8);
        buffer.write_var(1 << 62);
    }

    /// Verifies: REQ-QUIC-6. Technique: partition. Oracle: specification.
    ///
    /// The two low bits of a datagram's traffic class read as their ECN
    /// codepoint (RFC 3168 section 5): ECT(0), ECT(1), congestion
    /// experienced, and none for Not-ECT; the six bits above them, the
    /// DSCP's, change nothing.
    #[test]
    fn the_two_low_bits_of_the_traffic_class_read_as_their_ecn_codepoint() {
        for dscp in [0, 0b1011_1000] {
            assert_eq!(
                EcnCodepoint::from_bits(dscp | 0b10),
                Some(EcnCodepoint::Ect0)
            );
            assert_eq!(
                EcnCodepoint::from_bits(dscp | 0b01),
                Some(EcnCodepoint::Ect1)
            );
            assert_eq!(EcnCodepoint::from_bits(dscp | 0b11), Some(EcnCodepoint::Ce));
            assert_eq!(EcnCodepoint::from_bits(dscp), None);
        }
        assert!(EcnCodepoint::Ce.is_ce());
        assert!(!EcnCodepoint::Ect0.is_ce());
    }

    /// Verifies: REQ-QUIC-7. Technique: example. Oracle: reference.
    ///
    /// A connection ID shows as its bytes in hexadecimal, as a tool such as
    /// Wireshark shows it, and in a debug view as the list of its bytes.
    #[test]
    fn a_connection_id_shows_as_its_bytes_in_hexadecimal() {
        let bytes = [1, 171, 255];
        let id = ConnectionId::new(&bytes);
        assert_eq!(id.to_string(), atomos_hexadecimal::encode(bytes));
        assert_eq!(format!("{id:?}"), format!("{bytes:?}"));
    }

    /// Verifies: REQ-QUIC-5. Technique: state-transition. Oracle: specification.
    ///
    /// An endpoint told that a connection will hand it no more events -- as
    /// when its program dropped the connection -- frees the connection's
    /// state at once; told so again, it changes nothing.
    #[test]
    fn an_endpoint_told_a_connection_is_drained_frees_its_state() {
        let mut pair = Pair::default();
        let (client_handle, _) = pair.connect();
        assert_eq!(pair.client.open_connections(), 1);
        for _ in 0..2 {
            assert!(
                pair.client
                    .handle_event(client_handle, EndpointEvent::drained())
                    .is_none()
            );
            assert_eq!(pair.client.open_connections(), 0);
        }
    }
}
