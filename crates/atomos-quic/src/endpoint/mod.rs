// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/endpoint.rs`; the provider's cryptography,
//! connection IDs of one length with their MAC, the Retry token alone, every
//! key and draw refused out loud, without `ignore`, zero-length IDs or the
//! draft versions, `ConnectError`, `AcceptError` and `RetryError` named
//! `Unstarted`, `Unaccepted` and `Unretried`.
//!
//! The protocol's state of one socket: the connections it holds, by their
//! connection IDs, and what it answers by itself -- a Version Negotiation, a
//! Retry, a stateless reset, the close of an Initial it refuses.

use std::{
    collections::BTreeMap,
    fmt,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use atomos_cryptography::random;
use atomos_lookup::Lookup;
use atomos_syscall_process::random::Seeded;
use bytes::{BufMut, Bytes, BytesMut};
use slab::Slab;

use crate::{
    Duration, INITIAL_MTU, Instant, MAX_CID_SIZE, MIN_INITIAL_SIZE, RESET_TOKEN_SIZE, ResetToken,
    Side, Transmit, TransportConfig, TransportError,
    cid_generator::{ConnectionIdGenerator, Unmade},
    coding::WriteCoded,
    config::{ClientConfig, EndpointConfig, ServerConfig},
    connection::{Connection, Lost, SideArgs},
    crypto::{Keys, Session},
    frame,
    packet::{
        FixedLengthConnectionIdParser, Header, InitialHeader, InitialPacket, PacketNumber,
        PartialDecode, ProtectedInitialHeader, Undecoded,
    },
    shared::{
        ConnectionEvent, ConnectionEventInner, ConnectionId, DatagramConnectionEvent, EcnCodepoint,
        EndpointEvent, EndpointEventInner, IssuedCid,
    },
    token::RetryToken,
    transport_error::reason,
    transport_parameters::TransportParameters,
};

/// The protocol's state of one socket.
///
/// It does no input or output: it is handed each datagram that came
/// ([`Self::handle`]) and each event of its connections
/// ([`Self::handle_event`]), and answers what to do.
pub struct Endpoint {
    /// The numbers it draws where nothing needs to be unpredictable.
    rng: Seeded,
    /// Its connections by their connection IDs.
    index: ConnectionIndex,
    /// What it knows of each connection.
    connections: Slab<ConnectionMeta>,
    /// The generator of its own connection IDs.
    local_cid_generator: ConnectionIdGenerator,
    /// Its configuration.
    config: Arc<EndpointConfig>,
    /// The configuration of the connections it accepts, where it accepts
    /// any.
    server_config: Option<Arc<ServerConfig>>,
    /// Whether its socket promises not to fragment a datagram, which path
    /// MTU discovery needs.
    allow_mtud: bool,
    /// When it last sent a stateless reset.
    last_stateless_reset: Option<Instant>,
    /// The datagrams of each connection attempt that waits for the
    /// program.
    incoming_buffers: Slab<IncomingBuffer>,
    /// How many bytes they hold together.
    all_incoming_buffers_total_bytes: u64,
}

impl Endpoint {
    /// An endpoint configured by `config`, accepting connections where
    /// `server_config` is given; `allow_mtud` where its socket never
    /// fragments a datagram (`IP_PMTUDISC_PROBE` and its IPv6 twin), so
    /// that path MTU discovery may run where a connection asks for it.
    ///
    /// # Errors
    ///
    /// [`random::Unavailable`], where the machine produced no randomness
    /// for its seed.
    pub fn new(
        config: Arc<EndpointConfig>,
        server_config: Option<Arc<ServerConfig>>,
        allow_mtud: bool,
    ) -> Result<Self, random::Unavailable> {
        Ok(Self::seeded(
            config,
            server_config,
            allow_mtud,
            Self::drawn_seed()?,
        ))
    }

    /// A seed of the machine's randomness for an endpoint's draws.
    ///
    /// # Errors
    ///
    /// [`random::Unavailable`], where the machine produced none.
    pub(crate) fn drawn_seed() -> Result<u64, random::Unavailable> {
        Ok(u64::from_le_bytes(random::public_array()?))
    }

    /// [`Endpoint::new`] whose draws -- where nothing needs to be
    /// unpredictable -- are made from `seed`.
    pub(crate) fn seeded(
        config: Arc<EndpointConfig>,
        server_config: Option<Arc<ServerConfig>>,
        allow_mtud: bool,
        seed: u64,
    ) -> Self {
        Self {
            rng: Seeded::new(seed),
            index: ConnectionIndex::default(),
            connections: Slab::new(),
            local_cid_generator: ConnectionIdGenerator::new(
                config.cid_key.clone(),
                config.cid_lifetime,
            ),
            config,
            server_config,
            allow_mtud,
            last_stateless_reset: None,
            incoming_buffers: Slab::new(),
            all_incoming_buffers_total_bytes: 0,
        }
    }

    /// How long a Retry token of this end stays valid, where it answers
    /// attempts at all.
    pub(crate) fn retry_token_lifetime(&self) -> Option<Duration> {
        self.server_config
            .as_ref()
            .map(|config| config.retry_token_lifetime)
    }

    /// Replaces the configuration of the connections it accepts: the
    /// attempts that wait keep theirs.
    pub fn set_server_config(&mut self, server_config: Option<Arc<ServerConfig>>) {
        self.server_config = server_config;
    }

    /// Takes in an event of connection `ch`; answers the event the
    /// connection is to take in turn, where there is one.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the connection hands its event over, as it gives up every event it raises"
    )]
    pub fn handle_event(
        &mut self,
        ch: ConnectionHandle,
        event: EndpointEvent,
    ) -> Option<ConnectionEvent> {
        match event.0 {
            EndpointEventInner::NeedIdentifiers(now, count) => {
                return Some(self.send_new_identifiers(now, ch, count));
            }
            EndpointEventInner::ResetToken(remote, token) => {
                let meta = self.connections.get_mut(ch.0)?;
                if let Some(old) = meta.reset_token.replace((remote, token)) {
                    self.index.reset_tokens.remove(old.0, old.1);
                }
                self.index.reset_tokens.insert(remote, token, ch);
            }
            EndpointEventInner::RetireConnectionId(now, sequence, allow_more_cids) => {
                let meta = self.connections.get_mut(ch.0)?;
                if let Some(cid) = meta.loc_cids.remove(&sequence) {
                    self.index.retire(cid);
                    if allow_more_cids {
                        return Some(self.send_new_identifiers(now, ch, 1));
                    }
                }
            }
            EndpointEventInner::Drained => {
                // A connection drained twice was removed at the first.
                if let Some(meta) = self.connections.try_remove(ch.0) {
                    self.index.remove(&meta);
                }
            }
        }
        None
    }

    /// Whether `datagram`'s destination connection ID names a connection
    /// of this endpoint, or an attempt that waits for the program, in
    /// either role: what the link attestation's pre-filter hands on before
    /// it reads anything else (D-20261224-1337, section 4, step 0).
    #[must_use]
    pub fn routes(&self, remote: SocketAddr, local_ip: Option<IpAddr>, datagram: &[u8]) -> bool {
        let Ok((decode, _)) = PartialDecode::new(
            BytesMut::from(datagram),
            &FixedLengthConnectionIdParser::new(self.local_cid_generator.cid_len()),
            &self.config.supported_versions,
            self.config.grease_quic_bit,
        ) else {
            return false;
        };
        self.index
            .get(&FourTuple { remote, local_ip }, &decode)
            .is_some()
    }

    /// Takes in a UDP datagram `data` that came from `remote` to
    /// `local_ip`; answers what it means, a datagram to send back written
    /// into `buffer`.
    pub fn handle(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        ecn: Option<EcnCodepoint>,
        data: BytesMut,
        buffer: &mut Vec<u8>,
    ) -> Option<DatagramEvent> {
        let datagram_len = data.len();
        let event = match PartialDecode::new(
            data,
            &FixedLengthConnectionIdParser::new(self.local_cid_generator.cid_len()),
            &self.config.supported_versions,
            self.config.grease_quic_bit,
        ) {
            Ok((first_decode, remaining)) => DatagramConnectionEvent {
                now,
                remote,
                ecn,
                first_decode,
                remaining,
            },
            Err(Undecoded::UnsupportedVersion {
                src_cid,
                dst_cid,
                version,
            }) => {
                return self
                    .version_negotiation(datagram_len, src_cid, dst_cid, version, buffer)
                    .map(|size| {
                        DatagramEvent::Response(Transmit {
                            destination: remote,
                            ecn: None,
                            size,
                            segment_size: None,
                            src_ip: local_ip,
                        })
                    });
            }
            Err(Undecoded::InvalidHeader(_) | Undecoded::Short { .. }) => return None,
        };

        let addresses = FourTuple { remote, local_ip };
        let dst_cid = *event.first_decode.dst_cid();

        if let Some(route_to) = self.index.get(&addresses, &event.first_decode) {
            match route_to {
                RouteDatagramTo::Incoming(slot) => {
                    self.buffer_incoming(slot, event, datagram_len);
                    None
                }
                RouteDatagramTo::Connection(ch) => Some(DatagramEvent::ConnectionEvent(
                    ch,
                    ConnectionEvent(ConnectionEventInner::Datagram(event)),
                )),
            }
        } else if event.first_decode.initial_header().is_some() {
            self.handle_first_packet(datagram_len, event, addresses, buffer)
        } else if event.first_decode.has_long_header()
            || self.local_cid_generator.validate(&dst_cid).is_err()
        {
            // A long header of no connection, or an ID this endpoint never
            // issued: no reset, which would answer a forgery.
            None
        } else {
            // A short header for an ID this endpoint issued to a connection
            // it no longer has.
            self.stateless_reset(now, datagram_len, addresses, &dst_cid, buffer)
                .map(DatagramEvent::Response)
        }
    }

    /// Keeps a datagram of attempt `slot` that waits, within the
    /// attempt's and the endpoint's bounds; a datagram beyond them is
    /// dropped, as is one of an attempt the endpoint holds no longer
    /// (none: an attempt's route goes with its datagrams).
    fn buffer_incoming(
        &mut self,
        slot: usize,
        event: DatagramConnectionEvent,
        datagram_len: usize,
    ) {
        let length = datagram_len as u64;
        if let Some(incoming_buffer) = self.incoming_buffers.get_mut(slot)
            && incoming_buffer
                .total_bytes
                .checked_add(length)
                .is_some_and(|total| total <= incoming_buffer.server_config.incoming_buffer_size)
            && self
                .all_incoming_buffers_total_bytes
                .checked_add(length)
                .is_some_and(|total| {
                    total <= incoming_buffer.server_config.incoming_buffer_size_total
                })
        {
            incoming_buffer.datagrams.push(event);
            incoming_buffer.total_bytes += length;
            self.all_incoming_buffers_total_bytes += length;
        }
    }

    /// Writes a Version Negotiation into `buffer` for a datagram of
    /// `datagram_len` bytes in an unsupported `version`; answers its size,
    /// or nothing where this endpoint accepts no connection or the datagram
    /// is too short to be answered (RFC 9000 section 5.2.2: a reply larger
    /// than a forged datagram would amplify it).
    fn version_negotiation(
        &mut self,
        datagram_len: usize,
        src_cid: ConnectionId,
        dst_cid: ConnectionId,
        version: u32,
        buffer: &mut Vec<u8>,
    ) -> Option<usize> {
        self.server_config.as_ref()?;
        if datagram_len < usize::from(MIN_INITIAL_SIZE) {
            return None;
        }
        Header::VersionNegotiate {
            random: self.random_byte() | 0x40,
            src_cid: dst_cid,
            dst_cid: src_cid,
        }
        .encode(buffer);
        // A reserved version among them, so that a peer's handling of one
        // it does not know is exercised (RFC 9000 section 6.3).
        buffer.write::<u32>(match version {
            0x0a1a_2a3a => 0x0a1a_2a4a,
            _ => 0x0a1a_2a3a,
        });
        for &version in &self.config.supported_versions {
            buffer.write(version);
        }
        Some(buffer.len())
    }

    /// A byte of the endpoint's drawn numbers.
    fn random_byte(&mut self) -> u8 {
        self.rng.draw().to_le_bytes()[0]
    }

    /// Writes into `buffer` a stateless reset answering a datagram of
    /// `inciting_dgram_len` bytes to `dst_cid`, where the endpoint sends
    /// them, none was sent within its least interval, and the reset can be
    /// made shorter than the datagram; answers it.
    fn stateless_reset(
        &mut self,
        now: Instant,
        inciting_dgram_len: usize,
        addresses: FourTuple,
        dst_cid: &ConnectionId,
        buffer: &mut Vec<u8>,
    ) -> Option<Transmit> {
        /// The least padding that makes a reset look like a short header.
        const MIN_PADDING_LEN: usize = 5;
        /// With this much padding, a reset is no different from a packet.
        const IDEAL_MIN_PADDING_LEN: usize = MIN_PADDING_LEN + MAX_CID_SIZE;

        if !self.config.stateless_reset
            || self
                .last_stateless_reset
                .is_some_and(|last| last + self.config.min_reset_interval > now)
        {
            return None;
        }
        // At least a byte shorter than what incited it, so that no two
        // endpoints reset each other forever and none amplifies.
        let max_padding_len = match inciting_dgram_len.checked_sub(RESET_TOKEN_SIZE) {
            Some(headroom) if headroom > MIN_PADDING_LEN => headroom - 1,
            _ => return None,
        };
        let token = ResetToken::new(&self.config.reset_key, dst_cid).ok()?;
        let padding_len = if max_padding_len <= IDEAL_MIN_PADDING_LEN {
            max_padding_len
        } else {
            let span = (max_padding_len - IDEAL_MIN_PADDING_LEN - 1) as u64;
            IDEAL_MIN_PADDING_LEN + usize::try_from(self.rng.up_to(span)).unwrap_or(0)
        };
        // The first byte, drawn apart, reads as a short header's: its form
        // bit clear and its fixed bit set (RFC 9000 section 10.3).
        let [first] = random::public_array::<1>().ok()?;
        let mut padding = vec![0; padding_len - 1];
        random::public(&mut padding).ok()?;
        self.last_stateless_reset = Some(now);
        buffer.reserve(padding_len + RESET_TOKEN_SIZE);
        buffer.push(0b0100_0000 | (first >> 2));
        buffer.extend_from_slice(&padding);
        buffer.extend_from_slice(&token);
        Some(Transmit {
            destination: addresses.remote,
            ecn: None,
            size: buffer.len(),
            segment_size: None,
            src_ip: addresses.local_ip,
        })
    }

    /// Starts a connection to `remote` configured by `config`.
    ///
    /// # Errors
    ///
    /// [`Unstarted`]: an address no datagram can be sent to, a version
    /// the endpoint does not speak, no connection ID or key made, or a
    /// handshake OpenSSL would not start.
    pub fn connect(
        &mut self,
        now: Instant,
        config: ClientConfig,
        remote: SocketAddr,
    ) -> Result<(ConnectionHandle, Connection), Unstarted> {
        if remote.port() == 0 || remote.ip().is_unspecified() {
            return Err(Unstarted::InvalidRemoteAddress(remote));
        }
        if !self.config.supported_versions.contains(&config.version) {
            return Err(Unstarted::UnsupportedVersion);
        }
        let link = config
            .crypto
            .link(config.version)
            .ok_or(Unstarted::UnsupportedVersion)?
            .clone();

        // RFC 9000 section 7.2: unpredictable, at least 8 bytes.
        let remote_id = ConnectionId::new(
            &random::public_array::<MAX_CID_SIZE>().map_err(|_| Unstarted::Unrandom)?,
        );
        let ch = ConnectionHandle(self.connections.vacant_key());
        let loc_cid = self.new_cid()?;
        let params = TransportParameters::new(
            &config.transport,
            &self.config,
            loc_cid,
            None,
            &mut self.rng,
        );
        let session = Session::new(link, Side::Client, &params)?;
        let initial = session
            .initial_keys(&remote_id, Side::Client)
            .ok_or(TransportError::INTERNAL_ERROR(reason::NO_INITIAL_KEYS))?;
        let conn = self.add_connection(
            ch,
            config.version,
            remote_id,
            loc_cid,
            remote_id,
            FourTuple {
                remote,
                local_ip: None,
            },
            now,
            (session, initial),
            config.transport,
            SideArgs::Client,
        )?;
        Ok((ch, conn))
    }

    /// Issues `num` new connection IDs to connection `ch`, each with its
    /// reset token; one that cannot be made is not issued, nor any after
    /// it, and the connection asks again when it needs one. A connection
    /// the endpoint holds no longer is issued none.
    fn send_new_identifiers(
        &mut self,
        now: Instant,
        ch: ConnectionHandle,
        num: u64,
    ) -> ConnectionEvent {
        let made: Vec<_> = std::iter::repeat_with(|| self.identifier())
            .take(usize::try_from(num).unwrap_or(usize::MAX))
            .map_while(Result::ok)
            .collect();
        let ids = match self.connections.get_mut(ch.0) {
            Some(meta) => made
                .into_iter()
                .map(|(id, reset_token)| {
                    let sequence = meta.cids_issued;
                    meta.cids_issued += 1;
                    meta.loc_cids.insert(sequence, id);
                    self.index.identifiers.insert(id, ch);
                    IssuedCid {
                        sequence,
                        id,
                        reset_token,
                    }
                })
                .collect(),
            None => Vec::new(),
        };
        ConnectionEvent(ConnectionEventInner::NewIdentifiers(ids, now))
    }

    /// A new connection ID and its reset token.
    fn identifier(&self) -> Result<(ConnectionId, ResetToken), Unmade> {
        let id = self.new_cid()?;
        let reset_token = ResetToken::new(&self.config.reset_key, &id)?;
        Ok((id, reset_token))
    }

    /// A new connection ID, routed to nothing yet: a connection made routes
    /// its IDs ([`Self::add_connection`]), so that a connection never made
    /// leaves none behind.
    fn new_cid(&self) -> Result<ConnectionId, Unmade> {
        let cid = self.local_cid_generator.generate_cid()?;
        // An ID that meets one the endpoint routes -- one draw in 2^64 for
        // each -- is none of its: the draw fails, as one without randomness
        // does, rather than route two connections by one ID.
        (!self.index.identifiers.contains(&cid))
            .then_some(cid)
            .ok_or(Unmade::Taken)
    }

    /// Takes in the first Initial of no connection: answers an attempt for
    /// the program to accept, refuse or retry, or a close of an Initial it
    /// refuses at once, or nothing.
    fn handle_first_packet(
        &mut self,
        datagram_len: usize,
        event: DatagramConnectionEvent,
        addresses: FourTuple,
        buffer: &mut Vec<u8>,
    ) -> Option<DatagramEvent> {
        let server_config = self.server_config.clone()?;
        let header = event.first_decode.initial_header()?.clone();
        // A client pads its Initials to 1,200 bytes (RFC 9000 section
        // 14.1); a shorter one is no client's, and is not answered. Under
        // load nothing is answered either: refusing an Initial costs its
        // keys too.
        if datagram_len < usize::from(MIN_INITIAL_SIZE)
            || self.incoming_buffers.len() >= server_config.max_incoming
        {
            return None;
        }
        let crypto =
            server_config
                .crypto
                .initial_keys(header.version, &header.dst_cid, Side::Server)?;

        if let Err(reason) = Self::early_validate_first_packet(&header) {
            return Some(DatagramEvent::Response(self.initial_close(
                header.version,
                addresses,
                &crypto,
                &header.src_cid,
                reason,
                buffer,
            )?));
        }

        let packet = event
            .first_decode
            .finish(Some(&crypto.header.remote))
            .ok()?;
        // A packet whose reserved bits are set once its protection is off
        // is no client's (RFC 9000 section 17.2), and an Initial's partial
        // decode finishes as nothing but an Initial.
        let (true, Header::Initial(header)) = (packet.reserved_bits_valid(), packet.header) else {
            return None;
        };

        let token =
            IncomingToken::from_header(&header, &server_config, event.now, addresses.remote);

        let slot = self.incoming_buffers.insert(IncomingBuffer {
            server_config: server_config.clone(),
            datagrams: Vec::new(),
            total_bytes: 0,
        });
        self.index.insert_initial_incoming(header.dst_cid, slot);

        Some(DatagramEvent::NewConnection(Incoming {
            received_at: event.now,
            addresses,
            ecn: event.ecn,
            packet: InitialPacket {
                header,
                header_data: packet.header_data,
                payload: packet.payload,
            },
            rest: event.remaining,
            crypto,
            token,
            server_config,
            slot,
        }))
    }

    /// Accepts attempt `incoming`, with `server_config` in place of the one
    /// it came under where one is given; a close to send back is written
    /// into `buffer` where it is refused after all.
    ///
    /// # Errors
    ///
    /// [`Unaccepted`]: it waited past its idle timeout, its packet did not
    /// open, no connection ID or key could be made, or the handshake failed
    /// at its first packet.
    #[expect(
        clippy::too_many_lines,
        reason = "the attempt's steps in the order RFC 9000 takes them, each a guard of the next"
    )]
    pub fn accept(
        &mut self,
        mut incoming: Incoming,
        now: Instant,
        buffer: &mut Vec<u8>,
        server_config: Option<Arc<ServerConfig>>,
    ) -> Result<(ConnectionHandle, Connection), Box<Unaccepted>> {
        let remote_address_validated = incoming.remote_address_validated();
        let incoming_buffer = self.take_incoming(incoming.slot);
        let packet_number = incoming.packet.header.number.expand(0);
        let InitialHeader {
            src_cid,
            dst_cid,
            version,
            ..
        } = incoming.packet.header;
        // The attempt's route goes, whatever becomes of it: a connection
        // made is routed anew.
        self.index.remove_initial(dst_cid);
        let server_config = server_config.unwrap_or_else(|| incoming.server_config.clone());
        let refused = |cause: Lost| {
            Box::new(Unaccepted {
                cause,
                response: None,
            })
        };

        if server_config
            .transport
            .max_idle_timeout
            .is_some_and(|timeout| {
                incoming.received_at + Duration::from_millis(timeout.into()) <= now
            })
        {
            return Err(refused(Lost::TimedOut));
        }

        if incoming
            .crypto
            .packet
            .remote
            .decrypt(
                packet_number,
                &incoming.packet.header_data,
                &mut incoming.packet.payload,
            )
            .is_err()
        {
            return Err(refused(
                TransportError::PROTOCOL_VIOLATION(reason::INITIAL_UNOPENED).into(),
            ));
        }

        let ch = ConnectionHandle(self.connections.vacant_key());
        let (session, loc_cid) = match self.server_session(&incoming, &server_config) {
            Ok(started) => started,
            Err(why) => {
                let response = self.initial_close(
                    version,
                    incoming.addresses,
                    &incoming.crypto,
                    &src_cid,
                    TransportError::CONNECTION_REFUSED(""),
                    buffer,
                );
                return Err(Box::new(Unaccepted {
                    cause: TransportError::INTERNAL_ERROR(why.to_string()).into(),
                    response,
                }));
            }
        };

        let transport_config = server_config.transport.clone();
        let cryptography = server_config.crypto.clone();
        let mut conn = self
            .add_connection(
                ch,
                version,
                dst_cid,
                loc_cid,
                src_cid,
                incoming.addresses,
                incoming.received_at,
                (session, incoming.crypto),
                transport_config,
                SideArgs::Server {
                    server_config,
                    path_validated: remote_address_validated,
                },
            )
            .map_err(refused)?;
        self.index.insert_initial(dst_cid, ch);

        match conn.handle_first_packet(
            incoming.received_at,
            incoming.addresses.remote,
            incoming.ecn,
            packet_number,
            incoming.packet,
            incoming.rest,
        ) {
            Ok(()) => {
                for event in incoming_buffer
                    .into_iter()
                    .flat_map(|buffer| buffer.datagrams)
                {
                    conn.handle_event(ConnectionEvent(ConnectionEventInner::Datagram(event)));
                }
                Ok((ch, conn))
            }
            Err(cause) => {
                self.handle_event(ch, EndpointEvent(EndpointEventInner::Drained));
                let response = closing_error(&cause)
                    .zip(cryptography.initial_keys(version, &dst_cid, Side::Server))
                    .and_then(|(error, keys)| {
                        self.initial_close(
                            version,
                            incoming.addresses,
                            &keys,
                            &src_cid,
                            error,
                            buffer,
                        )
                    });
                Err(Box::new(Unaccepted { cause, response }))
            }
        }
    }

    /// The server's session of attempt `incoming`, with its first
    /// connection ID.
    fn server_session(
        &mut self,
        incoming: &Incoming,
        server_config: &ServerConfig,
    ) -> Result<(Session, ConnectionId), Unstarted> {
        let link = server_config
            .crypto
            .link(incoming.packet.header.version)
            .ok_or(Unstarted::UnsupportedVersion)?
            .clone();
        let (loc_cid, stateless_reset_token) = self.identifier()?;
        let mut params = TransportParameters::new(
            &server_config.transport,
            &self.config,
            loc_cid,
            Some(server_config),
            &mut self.rng,
        );
        params.stateless_reset_token = Some(stateless_reset_token);
        params.original_dst_cid = Some(incoming.token.orig_dst_cid);
        params.retry_src_cid = incoming.token.retry_src_cid;
        let session = Session::new(link, Side::Server, &params)?;
        Ok((session, loc_cid))
    }

    /// Refuses an Initial whose destination ID is shorter than RFC 9000
    /// section 7.2 allows: 8 bytes, which an ID of this endpoint's, as a
    /// Retry gives, is longer than (16).
    fn early_validate_first_packet(header: &ProtectedInitialHeader) -> Result<(), TransportError> {
        if header.dst_cid.len() < 8 {
            return Err(TransportError::PROTOCOL_VIOLATION(reason::SHORT_FIRST_ID));
        }
        Ok(())
    }

    /// Refuses attempt `incoming` with `CONNECTION_REFUSED`, written into
    /// `buffer`; nothing where no close could be protected.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the attempt is given up: its caller holds it no longer"
    )]
    pub fn refuse(&mut self, incoming: Incoming, buffer: &mut Vec<u8>) -> Option<Transmit> {
        self.clean_up_incoming(&incoming);
        self.initial_close(
            incoming.packet.header.version,
            incoming.addresses,
            &incoming.crypto,
            &incoming.packet.header.src_cid,
            TransportError::CONNECTION_REFUSED(""),
            buffer,
        )
    }

    /// Answers attempt `incoming` with a Retry (RFC 9000 section 8.1.2),
    /// written into `buffer`, so that its client proves it receives at its
    /// address before the server does any handshake work.
    ///
    /// # Errors
    ///
    /// [`Unretried::Retried`] where the attempt carries a Retry's token
    /// already ([`Incoming::may_retry`]); [`Unretried::Unmade`] where no
    /// connection ID or token could be made, nothing then sent and what
    /// the endpoint kept of the attempt gone.
    pub fn retry(
        &mut self,
        incoming: Incoming,
        buffer: &mut Vec<u8>,
    ) -> Result<Transmit, Unretried> {
        if !incoming.may_retry() {
            return Err(Unretried::Retried(Box::new(incoming)));
        }
        self.clean_up_incoming(&incoming);
        let server_config = &incoming.server_config;

        // What the client sends its next Initials to. Initials are routed
        // by their destination IDs apart from the IDs of connections, so
        // this one cannot meet one of theirs. What OpenSSL or the machine
        // would not make is a Retry not sent.
        let loc_cid = self.local_cid_generator.generate_cid();
        let loc_cid = loc_cid.ok().ok_or(Unretried::Unmade)?;
        let token = RetryToken {
            address: incoming.addresses.remote,
            orig_dst_cid: incoming.packet.header.dst_cid,
            issued: server_config.since_epoch(incoming.received_at),
        }
        .encode(&server_config.token_key);
        let token = token.ok().ok_or(Unretried::Unmade)?;

        let header = Header::Retry {
            src_cid: loc_cid,
            dst_cid: incoming.packet.header.src_cid,
            version: incoming.packet.header.version,
        };
        let encode = header.encode(buffer);
        buffer.put_slice(&token);
        let tag = server_config
            .crypto
            .retry_tag(
                incoming.packet.header.version,
                &incoming.packet.header.dst_cid,
                buffer,
            )
            .ok_or(Unretried::Unmade)?;
        buffer.extend_from_slice(&tag);
        let finished = encode.finish(buffer, &incoming.crypto.header.local, None);
        finished.ok().ok_or(Unretried::Unmade)?;

        Ok(Transmit {
            destination: incoming.addresses.remote,
            ecn: None,
            size: buffer.len(),
            segment_size: None,
            src_ip: incoming.addresses.local_ip,
        })
    }

    /// Removes what the endpoint kept of attempt `incoming`.
    fn clean_up_incoming(&mut self, incoming: &Incoming) {
        self.index.remove_initial(incoming.packet.header.dst_cid);
        self.take_incoming(incoming.slot);
    }

    /// Takes the datagrams kept of attempt `slot`.
    fn take_incoming(&mut self, slot: usize) -> Option<IncomingBuffer> {
        let buffer = self.incoming_buffers.try_remove(slot)?;
        self.all_incoming_buffers_total_bytes -= buffer.total_bytes;
        Some(buffer)
    }

    /// Makes connection `ch` and keeps what the endpoint knows of it.
    #[expect(
        clippy::too_many_arguments,
        reason = "a connection is made of all of them, as quinn-proto made it"
    )]
    fn add_connection(
        &mut self,
        ch: ConnectionHandle,
        version: u32,
        init_cid: ConnectionId,
        loc_cid: ConnectionId,
        rem_cid: ConnectionId,
        addresses: FourTuple,
        now: Instant,
        (session, initial): (Session, Keys),
        transport_config: Arc<TransportConfig>,
        side_args: SideArgs,
    ) -> Result<Connection, Lost> {
        let rng_seed = self.rng.draw();
        let side = side_args.side();
        let conn = Connection::new(
            self.config.clone(),
            transport_config,
            init_cid,
            loc_cid,
            rem_cid,
            addresses.remote,
            addresses.local_ip,
            (session, initial),
            &self.local_cid_generator,
            now,
            version,
            self.allow_mtud,
            rng_seed,
            side_args,
        )?;

        let loc_cids = BTreeMap::from([(0, loc_cid)]);
        let cids_issued = 1;
        self.index.identifiers.insert(loc_cid, ch);

        self.connections.insert(ConnectionMeta {
            init_cid,
            cids_issued,
            loc_cids,
            side,
            reset_token: None,
        });
        Ok(conn)
    }

    /// Writes into `buffer` an Initial that closes a connection attempt with
    /// `reason`, to `remote_id`, under `crypto`; answers it, or nothing
    /// where no ID could be made or its protection not laid.
    fn initial_close(
        &mut self,
        version: u32,
        addresses: FourTuple,
        crypto: &Keys,
        remote_id: &ConnectionId,
        reason: TransportError,
        buffer: &mut Vec<u8>,
    ) -> Option<Transmit> {
        // The peer answers no close, and an answer to one of an ID that
        // meets another's is dropped as unexpected: no ID needs routing.
        let local_id = self.local_cid_generator.generate_cid().ok()?;
        let number = PacketNumber::U8(0);
        let header = Header::Initial(InitialHeader {
            dst_cid: *remote_id,
            src_cid: local_id,
            number,
            token: Bytes::new(),
            version,
        });
        // Written apart, so that a close whose protection could not be laid
        // leaves nothing in `buffer`.
        let mut packet = Vec::new();
        let partial_encode = header.encode(&mut packet);
        let max_len =
            usize::from(INITIAL_MTU) - partial_encode.header_len - crypto.packet.local.tag_len();
        frame::Close::from(reason).encode(&mut packet, max_len);
        packet.resize(packet.len() + crypto.packet.local.tag_len(), 0);
        let finished = partial_encode.finish(
            &mut packet,
            &crypto.header.local,
            Some((0, &crypto.packet.local)),
        );
        finished.ok()?;
        buffer.extend_from_slice(&packet);
        Some(Transmit {
            destination: addresses.remote,
            ecn: None,
            size: buffer.len(),
            segment_size: None,
            src_ip: addresses.local_ip,
        })
    }

    /// Its configuration.
    #[must_use]
    pub fn config(&self) -> &EndpointConfig {
        &self.config
    }

    /// How many connections it holds.
    #[must_use]
    pub fn open_connections(&self) -> usize {
        self.connections.len()
    }

    /// How many connections it routes to by their first destination ID;
    /// the tests' view of its index.
    #[cfg(test)]
    pub(crate) fn known_connections(&self) -> usize {
        self.connections.len()
    }

    /// How many of its own connection IDs it routes by.
    #[cfg(test)]
    pub(crate) fn known_cids(&self) -> usize {
        self.index.identifiers.len()
    }
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Endpoint")
            .field("index", &self.index)
            .field("connections", &self.connections)
            .field("config", &self.config)
            .field("server_config", &self.server_config)
            .field("incoming_buffers.len", &self.incoming_buffers.len())
            .field(
                "all_incoming_buffers_total_bytes",
                &self.all_incoming_buffers_total_bytes,
            )
            .finish_non_exhaustive()
    }
}

/// What an attempt's Retry token, or its absence, says.
#[derive(Debug)]
pub(crate) struct IncomingToken {
    /// The Retry's source ID, where the attempt answers a Retry.
    pub(crate) retry_src_cid: Option<ConnectionId>,
    /// The destination ID of the client's first Initial.
    pub(crate) orig_dst_cid: ConnectionId,
    /// Whether the client proved it receives at its address.
    pub(crate) validated: bool,
}

impl IncomingToken {
    /// What the token of Initial `header`, which came from `remote` at
    /// `now`, says under `server_config`. A token that does not open, names
    /// another address or is no longer fresh validates nothing, and the
    /// attempt goes on as one without a token: RFC 9000 section 8.1.3 lets
    /// a server proceed so, "including potentially sending a Retry packet",
    /// where it would otherwise close with `INVALID_TOKEN` -- the link
    /// attestation answers a keyed Initial with a Retry and nothing else
    /// (D-20261224-1337, step 3), and a close would be a second kind of
    /// answer to a replayed Initial.
    pub(crate) fn from_header(
        header: &InitialHeader,
        server_config: &ServerConfig,
        now: Instant,
        remote: SocketAddr,
    ) -> Self {
        let unvalidated = Self {
            retry_src_cid: None,
            orig_dst_cid: header.dst_cid,
            validated: false,
        };
        let Some(token) = RetryToken::decode(&server_config.token_key, &header.token) else {
            return unvalidated;
        };
        if token.address != remote
            || !token.is_fresh(
                server_config.retry_token_lifetime,
                server_config.since_epoch(now),
            )
        {
            return unvalidated;
        }
        Self {
            retry_src_cid: Some(header.dst_cid),
            orig_dst_cid: token.orig_dst_cid,
            validated: true,
        }
    }
}

/// The datagrams of an attempt that waits for the program.
struct IncomingBuffer {
    /// The configuration it came under.
    server_config: Arc<ServerConfig>,
    /// Its datagrams after its first.
    datagrams: Vec<DatagramConnectionEvent>,
    /// How many bytes they hold.
    total_bytes: u64,
}

/// Where a datagram is routed.
#[derive(Debug, Clone, Copy)]
enum RouteDatagramTo {
    /// To an attempt that waits for the program.
    Incoming(usize),
    /// To a connection.
    Connection(ConnectionHandle),
}

/// The endpoint's connections, by what routes a datagram to them. Every
/// key a peer chooses is held in `atomos_lookup`'s [`Lookup`], std's keyed
/// hash, so that no peer can make its keys collide, and none is walked.
#[derive(Debug, Default)]
struct ConnectionIndex {
    /// The server's connections by the destination ID of their client's
    /// first Initial.
    initials: Lookup<ConnectionId, RouteDatagramTo>,
    /// Every connection by its own IDs.
    identifiers: Lookup<ConnectionId, ConnectionHandle>,
    /// Every connection by the reset token its peer gave for the ID it is
    /// sent to: a stateless reset carries no ID of the connection.
    reset_tokens: ResetTokenTable,
}

impl ConnectionIndex {
    /// Routes the client's first destination ID to an attempt.
    fn insert_initial_incoming(&mut self, dst_cid: ConnectionId, incoming_key: usize) {
        self.initials
            .insert(dst_cid, RouteDatagramTo::Incoming(incoming_key));
    }

    /// Routes the client's first destination ID nowhere any longer.
    fn remove_initial(&mut self, dst_cid: ConnectionId) {
        self.initials.remove(&dst_cid);
    }

    /// Routes the client's first destination ID to connection `connection`.
    fn insert_initial(&mut self, dst_cid: ConnectionId, connection: ConnectionHandle) {
        self.initials
            .insert(dst_cid, RouteDatagramTo::Connection(connection));
    }

    /// Routes one of the endpoint's IDs nowhere any longer.
    fn retire(&mut self, dst_cid: ConnectionId) {
        self.identifiers.remove(&dst_cid);
    }

    /// Routes nothing to connection `conn` any longer.
    fn remove(&mut self, conn: &ConnectionMeta) {
        if conn.side.is_server() {
            self.remove_initial(conn.init_cid);
        }
        for cid in conn.loc_cids.values() {
            self.identifiers.remove(cid);
        }
        if let Some((remote, token)) = conn.reset_token {
            self.reset_tokens.remove(remote, token);
        }
    }

    /// Where `datagram` from `addresses` is routed, where anywhere.
    fn get(&self, addresses: &FourTuple, datagram: &PartialDecode) -> Option<RouteDatagramTo> {
        if let Some(&ch) = self.identifiers.get(datagram.dst_cid()) {
            return Some(RouteDatagramTo::Connection(ch));
        }
        if datagram.is_initial()
            && let Some(&route) = self.initials.get(datagram.dst_cid())
        {
            return Some(route);
        }
        let data = datagram.data();
        let token = data.get(data.len().checked_sub(RESET_TOKEN_SIZE)?..)?;
        self.reset_tokens
            .get(addresses.remote, token)
            .copied()
            .map(RouteDatagramTo::Connection)
    }
}

/// What the endpoint knows of a connection.
#[derive(Debug)]
pub(crate) struct ConnectionMeta {
    /// The destination ID of the client's first Initial.
    init_cid: ConnectionId,
    /// How many of its own IDs were issued to it.
    cids_issued: u64,
    /// Its own IDs by their sequence numbers: this endpoint's own, a few.
    loc_cids: BTreeMap<u64, ConnectionId>,
    /// Its side.
    side: Side,
    /// The reset token its peer gave for the ID it is sent to, and the
    /// address it is sent to.
    reset_token: Option<(SocketAddr, ResetToken)>,
}

/// A connection's handle at its endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionHandle(pub usize);

/// What a datagram meant.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "an attempt moves on by value to be accepted, retried or refused; a box would be an allocation for every attempt"
)]
pub enum DatagramEvent {
    /// It is a connection's, to be handed to it.
    ConnectionEvent(ConnectionHandle, ConnectionEvent),
    /// It starts a connection attempt, for the program to accept, refuse
    /// or retry: each frees what the endpoint keeps of it.
    NewConnection(Incoming),
    /// The endpoint answered it by itself.
    Response(Transmit),
}

/// A connection attempt the server has not yet begun its handshake of.
pub struct Incoming {
    /// When its first datagram came.
    received_at: Instant,
    /// Its addresses.
    addresses: FourTuple,
    /// Its first datagram's ECN marks.
    ecn: Option<EcnCodepoint>,
    /// Its first Initial, its header protection removed.
    packet: InitialPacket,
    /// The rest of its first datagram.
    rest: Option<BytesMut>,
    /// Its Initial keys.
    crypto: Keys,
    /// What its token said.
    token: IncomingToken,
    /// The configuration it came under, which it keeps.
    server_config: Arc<ServerConfig>,
    /// Where its datagrams wait.
    slot: usize,
}

impl Incoming {
    /// Whether the client proved, by a Retry's token, that it receives at
    /// its address; where not, it may be retried.
    #[must_use]
    pub fn remote_address_validated(&self) -> bool {
        self.token.validated
    }

    /// Whether it may be answered with a Retry: not where it answers one.
    #[must_use]
    pub fn may_retry(&self) -> bool {
        self.token.retry_src_cid.is_none()
    }
}

impl fmt::Debug for Incoming {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Incoming")
            .field("addresses", &self.addresses)
            .field("ecn", &self.ecn)
            .field("token", &self.token)
            .field("slot", &self.slot)
            .finish_non_exhaustive()
    }
}

atomos_error::error! {
    /// Why a connection could not be started: a client's, or one a server
    /// accepts.
    #[derive(Debug)]
    pub enum Unstarted {
        /// No datagram can be sent to the address: port 0, or an unspecified
        /// address.
        #[error("no datagram can be sent to {0}: its port is 0 or its address unspecified")]
        InvalidRemoteAddress(SocketAddr),
        /// The endpoint, or the client's cryptography, does not speak the
        /// version asked for.
        #[error("the endpoint or its cryptography does not speak the QUIC version asked for")]
        UnsupportedVersion,
        /// The machine produced no randomness for the client's first
        /// destination ID or its connection.
        #[error("this machine produced no randomness for the connection")]
        Unrandom,
        /// No connection ID of the endpoint's could be made.
        #[error(transparent)]
        Unmade(#[from] Unmade),
        /// OpenSSL would not start the handshake, or make its Initial keys.
        #[error("the handshake could not be started")]
        Handshake(#[from] TransportError),
        /// The connection could not be made: no randomness for its packet
        /// numbers, or its first flight not written.
        #[error("the connection could not be made")]
        Connection(#[from] Lost),
    }
}

/// Why an attempt could not be accepted.
#[derive(Debug)]
pub struct Unaccepted {
    /// Why.
    pub cause: Lost,
    /// What to send back, where anything.
    pub response: Option<Transmit>,
}

atomos_error::error! {
    /// Why an attempt could not be retried.
    #[derive(Debug)]
    pub enum Unretried {
        /// It answers a Retry already; it is handed back.
        Retried(Box<Incoming>),
        /// No connection ID or token could be made, or the Retry's protection
        /// not laid; nothing is sent, and what the endpoint kept of the
        /// attempt is gone.
        Unmade,
    }
}

impl fmt::Display for Unretried {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Retried(..) => formatter.write_str("the attempt answers a Retry already, and a server sends one Retry at most; accept or refuse it"),
            Self::Unmade => formatter.write_str("no Retry could be made"),
        }
    }
}

impl Unretried {
    /// The attempt, where it was handed back.
    #[must_use]
    pub fn into_incoming(self) -> Option<Incoming> {
        match self {
            Self::Retried(incoming) => Some(*incoming),
            Self::Unmade => None,
        }
    }
}

/// The reset tokens peers gave, by the addresses they are sent to. Both are
/// the peer's, so `atomos_lookup`'s [`Lookup`], std's keyed hash, holds them;
/// a token, compared in constant time, has no order.
#[derive(Default)]
struct ResetTokenTable(Lookup<SocketAddr, Lookup<ResetToken, ConnectionHandle>>);

/// Each address, in order, with how many tokens it routes: the tokens
/// themselves are not written.
impl fmt::Debug for ResetTokenTable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_map()
            .entries(
                self.0
                    .sorted()
                    .into_iter()
                    .map(|(remote, tokens)| (remote, tokens.len())),
            )
            .finish()
    }
}

impl ResetTokenTable {
    /// Routes `token` from `remote` to connection `ch`.
    fn insert(&mut self, remote: SocketAddr, token: ResetToken, ch: ConnectionHandle) {
        self.0.entry(remote).or_default().insert(token, ch);
    }

    /// Routes `token` from `remote` nowhere any longer, and forgets
    /// `remote` once it routes no token.
    fn remove(&mut self, remote: SocketAddr, token: ResetToken) {
        let emptied = self.0.get_mut(&remote).is_some_and(|tokens| {
            tokens.remove(&token);
            tokens.is_empty()
        });
        if emptied {
            self.0.remove(&remote);
        }
    }

    /// The connection `token` from `remote` resets, where any.
    fn get(&self, remote: SocketAddr, token: &[u8]) -> Option<&ConnectionHandle> {
        let token = ResetToken::from(<[u8; RESET_TOKEN_SIZE]>::try_from(token).ok()?);
        self.0.get(&remote)?.get(&token)
    }
}

/// The transport error a server closes an attempt with whose first packet
/// ended it with `cause`; none where `cause` is no transport error, which
/// the client is not told of.
fn closing_error(cause: &Lost) -> Option<TransportError> {
    let Lost::TransportError(error) = cause else {
        return None;
    };
    Some(error.clone())
}

/// A connection's addresses: its peer's, and the local IP address where
/// the socket says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FourTuple {
    /// The peer's address.
    remote: SocketAddr,
    /// The local IP address; a socket listens on one port, which is not
    /// kept.
    local_ip: Option<IpAddr>,
}

#[cfg(test)]
mod tests;
