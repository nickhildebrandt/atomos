// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/transport_parameters.rs), under the MIT
// licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Adopted and changed for atomos as decision 0382 records.

//! QUIC's transport parameters (RFC 9000 section 18, RFC 9221, RFC 9287 and
//! the ACK frequency draft): what each end declares of itself in the
//! handshake, their reader and their writer.
//!
//! The parameters come from a peer before any proof of who it is: the
//! reader refuses every input outside RFC 9000 section 18's grammar with
//! `TRANSPORT_PARAMETER_ERROR` ([`enum@Error`]), a parameter given twice among
//! them, and panics on no input.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use atomos_syscall_process::random::Seeded;
use bytes::{Buf, BufMut};
use thiserror::Error;

use crate::{
    LOC_CID_COUNT, MAX_CID_SIZE, MAX_STREAM_COUNT, RESET_TOKEN_SIZE, ResetToken, Side,
    TIMER_GRANULARITY, TransportError, VarInt,
    cid_queue::CidQueue,
    coding::{ReadCoded, UnexpectedEnd, WriteCoded},
    config::{EndpointConfig, ServerConfig, TransportConfig},
    shared::ConnectionId,
};

/// Transport parameters used to negotiate connection-level preferences between peers
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportParameters {
    /// Milliseconds, disabled if zero
    pub(crate) max_idle_timeout: VarInt,
    /// Limits the size of UDP payloads that the endpoint is willing to receive
    pub(crate) max_udp_payload_size: VarInt,

    /// Initial value for the maximum amount of data that can be sent on the connection
    pub(crate) initial_max_data: VarInt,
    /// Initial flow control limit for locally-initiated bidirectional streams
    pub(crate) initial_max_stream_data_bidi_local: VarInt,
    /// Initial flow control limit for peer-initiated bidirectional streams
    pub(crate) initial_max_stream_data_bidi_remote: VarInt,
    /// Initial flow control limit for unidirectional streams
    pub(crate) initial_max_stream_data_uni: VarInt,

    /// Initial maximum number of bidirectional streams the peer may initiate
    pub(crate) initial_max_streams_bidi: VarInt,
    /// Initial maximum number of unidirectional streams the peer may initiate
    pub(crate) initial_max_streams_uni: VarInt,

    /// Exponent used to decode the ACK Delay field in the ACK frame
    pub(crate) ack_delay_exponent: VarInt,
    /// Maximum amount of time in milliseconds by which the endpoint will delay sending
    /// acknowledgments
    pub(crate) max_ack_delay: VarInt,
    /// Maximum number of connection IDs from the peer that an endpoint is willing to store
    pub(crate) active_connection_id_limit: VarInt,

    /// Does the endpoint support active connection migration
    pub(crate) disable_active_migration: bool,
    /// Maximum size for datagram frames
    pub(crate) max_datagram_frame_size: Option<VarInt>,
    /// The value that the endpoint included in the Source Connection ID field of the first
    /// Initial packet it sends for the connection
    pub(crate) initial_src_cid: Option<ConnectionId>,
    /// The endpoint is willing to receive QUIC packets containing any value for the fixed
    /// bit
    pub(crate) grease_quic_bit: bool,

    /// Minimum amount of time in microseconds by which the endpoint is able to delay
    /// sending acknowledgments
    ///
    /// If a value is provided, it implies that the endpoint supports QUIC Acknowledgement
    /// Frequency
    pub(crate) min_ack_delay: Option<VarInt>,

    // Server-only
    /// The value of the Destination Connection ID field from the first Initial packet sent
    /// by the client
    pub(crate) original_dst_cid: Option<ConnectionId>,
    /// The value that the server included in the Source Connection ID field of a Retry
    /// packet
    pub(crate) retry_src_cid: Option<ConnectionId>,
    /// Token used by the client to verify a stateless reset from the server
    pub(crate) stateless_reset_token: Option<ResetToken>,
    /// The server's preferred address for communication after handshake completion
    pub(crate) preferred_address: Option<PreferredAddress>,
    /// The randomly generated reserved transport parameter to sustain future extensibility
    /// of transport parameter extensions.
    /// When present, it is included during serialization but ignored during deserialization.
    pub(crate) grease_transport_parameter: Option<ReservedTransportParameter>,

    /// Defines the order in which transport parameters are serialized.
    ///
    /// This field is initialized only for outgoing `TransportParameters` instances and
    /// is set to `None` for `TransportParameters` received from a peer.
    pub(crate) write_order: Option<[TransportParameterId; TransportParameterId::SUPPORTED.len()]>,
}

/// `min_ack_delay`'s value: the timer's granularity, in microseconds.
const TIMER_GRANULARITY_MICROSECONDS: VarInt = VarInt(1_000);

// The granularity is a millisecond, as its microseconds say.
const _: () = assert!(TIMER_GRANULARITY.as_micros() == 1_000);

/// The order the parameters are written in, shuffled by `rng` (Fisher and
/// Yates), so that no observer reads an implementation off it.
fn shuffled_order(
    rng: &mut Seeded,
) -> [TransportParameterId; TransportParameterId::SUPPORTED.len()] {
    let mut order = TransportParameterId::SUPPORTED;
    for last in (1..order.len()).rev() {
        let other = usize::try_from(rng.up_to(last as u64)).unwrap_or(last);
        order.swap(last, other);
    }
    order
}

impl TransportParameters {
    /// The defaults RFC 9000 section 18.2 gives a parameter an end does not
    /// send.
    ///
    /// It is no `Default`, which would be public: only the reader makes
    /// parameters beyond the crate, from a peer's.
    pub(crate) fn default() -> Self {
        Self {
            max_idle_timeout: VarInt(0),
            max_udp_payload_size: VarInt(65_527),
            initial_max_data: VarInt(0),
            initial_max_stream_data_bidi_local: VarInt(0),
            initial_max_stream_data_bidi_remote: VarInt(0),
            initial_max_stream_data_uni: VarInt(0),
            initial_max_streams_bidi: VarInt(0),
            initial_max_streams_uni: VarInt(0),
            ack_delay_exponent: VarInt(3),
            max_ack_delay: VarInt(25),
            active_connection_id_limit: VarInt(2),

            disable_active_migration: false,
            max_datagram_frame_size: None,
            initial_src_cid: None,
            grease_quic_bit: false,
            min_ack_delay: None,

            original_dst_cid: None,
            retry_src_cid: None,
            stateless_reset_token: None,
            preferred_address: None,
            grease_transport_parameter: None,
            write_order: None,
        }
    }

    /// The parameters this end sends: its transport's `config`, its
    /// endpoint's `endpoint_config` and, for a server, `server_config`, its
    /// first source ID `initial_src_cid`, and a reserved parameter and an
    /// order of writing drawn from `rng`.
    pub(crate) fn new(
        config: &TransportConfig,
        endpoint_config: &EndpointConfig,
        initial_src_cid: ConnectionId,
        server_config: Option<&ServerConfig>,
        rng: &mut Seeded,
    ) -> Self {
        Self {
            initial_src_cid: Some(initial_src_cid),
            initial_max_streams_bidi: config.max_concurrent_bidi_streams,
            initial_max_streams_uni: config.max_concurrent_uni_streams,
            initial_max_data: config.receive_window,
            initial_max_stream_data_bidi_local: config.stream_receive_window,
            initial_max_stream_data_bidi_remote: config.stream_receive_window,
            initial_max_stream_data_uni: config.stream_receive_window,
            max_udp_payload_size: endpoint_config.max_udp_payload_size,
            max_idle_timeout: config.max_idle_timeout.unwrap_or(VarInt(0)),
            disable_active_migration: server_config.is_some_and(|server| !server.migration),
            active_connection_id_limit: VarInt::try_from(CidQueue::LEN).unwrap_or(VarInt::MAX),
            max_datagram_frame_size: config
                .datagram_receive_buffer_size
                .map(|size| VarInt::from(u16::try_from(size).unwrap_or(u16::MAX))),
            grease_quic_bit: endpoint_config.grease_quic_bit,
            min_ack_delay: Some(TIMER_GRANULARITY_MICROSECONDS),
            grease_transport_parameter: Some(ReservedTransportParameter::random(rng)),
            write_order: Some(shuffled_order(rng)),
            ..Self::default()
        }
    }

    /// Maximum number of CIDs to issue to this peer
    ///
    /// Consider both a) the `active_connection_id_limit` from the other end; and
    /// b) `LOC_CID_COUNT` used locally
    pub(crate) fn issue_cids_limit(&self) -> u64 {
        self.active_connection_id_limit.0.min(LOC_CID_COUNT)
    }

    /// The parameter `id` names, where it is one RFC 9000 section 18.2
    /// writes as a variable-length integer alone: the one table of those.
    fn integer(&mut self, id: TransportParameterId) -> Option<&mut VarInt> {
        Some(match id {
            TransportParameterId::MaxIdleTimeout => &mut self.max_idle_timeout,
            TransportParameterId::MaxUdpPayloadSize => &mut self.max_udp_payload_size,
            TransportParameterId::InitialMaxData => &mut self.initial_max_data,
            TransportParameterId::InitialMaxStreamDataBidiLocal => {
                &mut self.initial_max_stream_data_bidi_local
            }
            TransportParameterId::InitialMaxStreamDataBidiRemote => {
                &mut self.initial_max_stream_data_bidi_remote
            }
            TransportParameterId::InitialMaxStreamDataUni => &mut self.initial_max_stream_data_uni,
            TransportParameterId::InitialMaxStreamsBidi => &mut self.initial_max_streams_bidi,
            TransportParameterId::InitialMaxStreamsUni => &mut self.initial_max_streams_uni,
            TransportParameterId::AckDelayExponent => &mut self.ack_delay_exponent,
            TransportParameterId::MaxAckDelay => &mut self.max_ack_delay,
            TransportParameterId::ActiveConnectionIdLimit => &mut self.active_connection_id_limit,
            TransportParameterId::OriginalDestinationConnectionId
            | TransportParameterId::StatelessResetToken
            | TransportParameterId::DisableActiveMigration
            | TransportParameterId::PreferredAddress
            | TransportParameterId::InitialSourceConnectionId
            | TransportParameterId::RetrySourceConnectionId
            | TransportParameterId::ReservedTransportParameter
            | TransportParameterId::MaxDatagramFrameSize
            | TransportParameterId::GreaseQuicBit
            | TransportParameterId::MinAckDelayDraft07 => return None,
        })
    }
}

/// A server's preferred address
///
/// This is communicated as a transport parameter during TLS session establishment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PreferredAddress {
    pub(crate) address_v4: Option<SocketAddrV4>,
    pub(crate) address_v6: Option<SocketAddrV6>,
    pub(crate) connection_id: ConnectionId,
    pub(crate) stateless_reset_token: ResetToken,
}

impl PreferredAddress {
    /// The bytes the address takes on the wire (RFC 9000 section 18.2).
    fn wire_size(&self) -> usize {
        4 + 2 + 16 + 2 + 1 + self.connection_id.len() + RESET_TOKEN_SIZE
    }

    /// Writes the address at the end of `w`.
    fn write<W: BufMut>(&self, w: &mut W) {
        w.write(self.address_v4.map_or(Ipv4Addr::UNSPECIFIED, |x| *x.ip()));
        w.write::<u16>(self.address_v4.map_or(0, |x| x.port()));
        w.write(self.address_v6.map_or(Ipv6Addr::UNSPECIFIED, |x| *x.ip()));
        w.write::<u16>(self.address_v6.map_or(0, |x| x.port()));
        self.connection_id.encode_long(w);
        w.put_slice(&self.stateless_reset_token);
    }

    /// Reads an address from the front of `r`.
    fn read<R: Buf>(r: &mut R) -> Result<Self, Error> {
        let ip_v4 = r.get::<Ipv4Addr>()?;
        let port_v4 = r.get::<u16>()?;
        let ip_v6 = r.get::<Ipv6Addr>()?;
        let port_v6 = r.get::<u16>()?;
        let cid = ConnectionId::decode_long(r).ok_or(Error::Malformed)?;
        if r.remaining() < RESET_TOKEN_SIZE {
            return Err(Error::Malformed);
        }
        let mut token = [0; RESET_TOKEN_SIZE];
        r.copy_to_slice(&mut token);
        let address_v4 = if ip_v4.is_unspecified() && port_v4 == 0 {
            None
        } else {
            Some(SocketAddrV4::new(ip_v4, port_v4))
        };
        let address_v6 = if ip_v6.is_unspecified() && port_v6 == 0 {
            None
        } else {
            Some(SocketAddrV6::new(ip_v6, port_v6, 0, 0))
        };
        if address_v4.is_none() && address_v6.is_none() {
            return Err(Error::IllegalValue);
        }
        Ok(Self {
            address_v4,
            address_v6,
            connection_id: cid,
            stateless_reset_token: token.into(),
        })
    }
}

/// Errors encountered while decoding `TransportParameters`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Error {
    /// Parameters that are semantically invalid
    #[error("parameter had illegal value")]
    IllegalValue,
    /// Catch-all error for problems while decoding transport parameters
    #[error("parameters were malformed")]
    Malformed,
}

impl From<Error> for TransportError {
    fn from(error: Error) -> Self {
        match error {
            Error::IllegalValue => Self::TRANSPORT_PARAMETER_ERROR("illegal value"),
            Error::Malformed => Self::TRANSPORT_PARAMETER_ERROR("malformed"),
        }
    }
}

impl From<UnexpectedEnd> for Error {
    fn from(_: UnexpectedEnd) -> Self {
        Self::Malformed
    }
}

impl TransportParameters {
    /// Writes the parameters at the end of `w`, in their order of writing:
    /// each that differs from its default, and the reserved one.
    pub fn write<W: BufMut>(&self, w: &mut W) {
        // The integers are read through the one table of them, which hands
        // out their fields to be set: copies of these to read from.
        let mut integers = *self;
        let mut defaults = Self::default();
        for &id in self
            .write_order
            .as_ref()
            .unwrap_or(&TransportParameterId::SUPPORTED)
        {
            match id {
                TransportParameterId::ReservedTransportParameter => {
                    if let Some(param) = self.grease_transport_parameter {
                        param.write(w);
                    }
                }
                TransportParameterId::StatelessResetToken => {
                    if let Some(ref x) = self.stateless_reset_token {
                        w.write_var(id as u64);
                        w.write_var(RESET_TOKEN_SIZE as u64);
                        w.put_slice(x);
                    }
                }
                TransportParameterId::DisableActiveMigration => {
                    if self.disable_active_migration {
                        w.write_var(id as u64);
                        w.write_var(0);
                    }
                }
                TransportParameterId::MaxDatagramFrameSize => {
                    if let Some(x) = self.max_datagram_frame_size {
                        w.write_var(id as u64);
                        w.write_var(x.size() as u64);
                        w.write(x);
                    }
                }
                TransportParameterId::PreferredAddress => {
                    if let Some(ref x) = self.preferred_address {
                        w.write_var(id as u64);
                        w.write_var(x.wire_size() as u64);
                        x.write(w);
                    }
                }
                TransportParameterId::OriginalDestinationConnectionId => {
                    write_cid(id, self.original_dst_cid.as_ref(), w);
                }
                TransportParameterId::InitialSourceConnectionId => {
                    write_cid(id, self.initial_src_cid.as_ref(), w);
                }
                TransportParameterId::RetrySourceConnectionId => {
                    write_cid(id, self.retry_src_cid.as_ref(), w);
                }
                TransportParameterId::GreaseQuicBit => {
                    if self.grease_quic_bit {
                        w.write_var(id as u64);
                        w.write_var(0);
                    }
                }
                TransportParameterId::MinAckDelayDraft07 => {
                    if let Some(x) = self.min_ack_delay {
                        w.write_var(id as u64);
                        w.write_var(x.size() as u64);
                        w.write(x);
                    }
                }
                id => {
                    if let (Some(value), Some(default)) =
                        (integers.integer(id), defaults.integer(id))
                        && value != default
                    {
                        w.write_var(id as u64);
                        w.write_var(value.size() as u64);
                        w.write(*value);
                    }
                }
            }
        }
    }

    /// Reads a peer's parameters from `r`, the whole of it; `side` is this
    /// end's, whose peer may not send what only an end of `side` sends.
    ///
    /// An unknown parameter is skipped, as RFC 9000 section 18.1 asks; a
    /// value need not be written in its fewest bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] where a parameter runs past the end, a value
    /// does not fill its length or a parameter comes twice, and
    /// [`Error::IllegalValue`] where a value is one RFC 9000 section 18.2
    /// forbids, or `side`'s peer may not send it.
    pub fn read<R: Buf>(side: Side, r: &mut R) -> Result<Self, Error> {
        // Initialize to protocol-specified defaults
        let mut params = Self::default();
        // The parameters read, a bit each, by their place among those
        // supported: none may come twice (RFC 9000 section 7.4).
        let mut seen = 0_u32;

        while r.has_remaining() {
            let id = r.get_var()?;
            let len = usize::try_from(r.get_var()?).map_err(|_| Error::Malformed)?;
            if r.remaining() < len {
                return Err(Error::Malformed);
            }
            let Some(id) = TransportParameterId::of(id)
                .filter(|id| *id != TransportParameterId::ReservedTransportParameter)
            else {
                // unknown transport parameters are ignored
                r.advance(len);
                continue;
            };
            if seen & id.bit() != 0 {
                return Err(Error::Malformed);
            }
            seen |= id.bit();

            // The value is read within its length alone, and must fill it.
            let mut value = Buf::take(&mut *r, len);
            params.read_value(id, &mut value)?;
            if value.has_remaining() {
                return Err(Error::Malformed);
            }
        }

        params.validate(side)?;
        Ok(params)
    }

    /// Reads the value of the parameter `id` from `value`, which holds it
    /// alone.
    fn read_value(&mut self, id: TransportParameterId, value: &mut impl Buf) -> Result<(), Error> {
        match id {
            TransportParameterId::OriginalDestinationConnectionId => {
                self.original_dst_cid = Some(read_cid(value)?);
            }
            TransportParameterId::InitialSourceConnectionId => {
                self.initial_src_cid = Some(read_cid(value)?);
            }
            TransportParameterId::RetrySourceConnectionId => {
                self.retry_src_cid = Some(read_cid(value)?);
            }
            TransportParameterId::StatelessResetToken => {
                if value.remaining() != RESET_TOKEN_SIZE {
                    return Err(Error::Malformed);
                }
                let mut token = [0; RESET_TOKEN_SIZE];
                value.copy_to_slice(&mut token);
                self.stateless_reset_token = Some(token.into());
            }
            TransportParameterId::DisableActiveMigration => self.disable_active_migration = true,
            TransportParameterId::PreferredAddress => {
                self.preferred_address = Some(PreferredAddress::read(value)?);
            }
            TransportParameterId::MaxDatagramFrameSize => {
                self.max_datagram_frame_size = Some(value.get()?);
            }
            TransportParameterId::GreaseQuicBit => self.grease_quic_bit = true,
            TransportParameterId::MinAckDelayDraft07 => self.min_ack_delay = Some(value.get()?),
            // The integers, through their one table. The reserved
            // parameter never comes here: `read` skips it as unknown.
            id => *self.integer(id).ok_or(Error::Malformed)? = value.get()?,
        }
        Ok(())
    }

    /// Refuses values RFC 9000 section 18.2 forbids, and what the peer of
    /// an end of `side` may not send.
    fn validate(&self, side: Side) -> Result<(), Error> {
        // https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2-4.26.1
        if self.ack_delay_exponent.0 > 20
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2-4.28.1
            || self.max_ack_delay.0 >= 1 << 14
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2-6.2.1
            || self.active_connection_id_limit.0 < 2
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2-4.10.1
            || self.max_udp_payload_size.0 < 1200
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-4.6-2
            || self.initial_max_streams_bidi.0 > MAX_STREAM_COUNT
            || self.initial_max_streams_uni.0 > MAX_STREAM_COUNT
            // https://www.ietf.org/archive/id/draft-ietf-quic-ack-frequency-08.html#section-3-4
            || self.min_ack_delay.is_some_and(|min_ack_delay| {
                // min_ack_delay uses microseconds, whereas max_ack_delay uses milliseconds
                min_ack_delay.0 > self.max_ack_delay.0.saturating_mul(1_000)
            })
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2-8
            || (side.is_server()
                && (self.original_dst_cid.is_some()
                    || self.preferred_address.is_some()
                    || self.retry_src_cid.is_some()
                    || self.stateless_reset_token.is_some()))
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2-4.38.1
            || self
                .preferred_address
                .is_some_and(|x| x.connection_id.is_empty())
        {
            return Err(Error::IllegalValue);
        }
        Ok(())
    }
}

/// Writes the connection ID parameter `id` of `cid`, where there is one.
fn write_cid(id: TransportParameterId, cid: Option<&ConnectionId>, w: &mut impl BufMut) {
    if let Some(cid) = cid {
        w.write_var(id as u64);
        w.write_var(cid.len() as u64);
        w.put_slice(cid);
    }
}

/// Reads a connection ID parameter's value, the whole of `value`: 20 bytes
/// at most.
fn read_cid(value: &mut impl Buf) -> Result<ConnectionId, Error> {
    let len = value.remaining();
    if len > MAX_CID_SIZE {
        return Err(Error::Malformed);
    }
    Ok(ConnectionId::from_buffer(value, len))
}

/// A reserved transport parameter.
///
/// It has an identifier of the form 31 * N + 27 for the integer value of N.
/// Such identifiers are reserved to exercise the requirement that unknown transport parameters be ignored.
/// The reserved transport parameter has no semantics and can carry arbitrary values.
/// It may be included in transport parameters sent to the peer, and should be ignored when received.
///
/// See spec: <https://www.rfc-editor.org/rfc/rfc9000.html#section-18.1>
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReservedTransportParameter {
    /// The reserved identifier of the transport parameter
    id: VarInt,

    /// Buffer to store the parameter payload
    payload: [u8; Self::MAX_PAYLOAD_LEN],

    /// The number of bytes to include in the wire format from the `payload` buffer
    payload_len: usize,
}

impl ReservedTransportParameter {
    /// Generates a transport parameter with a random payload and a reserved ID.
    ///
    /// The implementation is inspired by quic-go and quiche:
    /// 1. <https://github.com/quic-go/quic-go/blob/3e0a67b2476e1819752f04d75968de042b197b56/internal/wire/transport_parameters.go#L338-L344>
    /// 2. <https://github.com/google/quiche/blob/cb1090b20c40e2f0815107857324e99acf6ec567/quiche/quic/core/crypto/transport_parameters.cc#L843-L860>
    fn random(rng: &mut Seeded) -> Self {
        let id = Self::generate_reserved_id(rng);
        let payload_len = usize::try_from(rng.up_to(Self::MAX_PAYLOAD_LEN as u64 - 1)).unwrap_or(0);
        let mut payload = [0u8; Self::MAX_PAYLOAD_LEN];
        for byte in payload.iter_mut().take(payload_len) {
            *byte = rng.draw().to_le_bytes()[0];
        }

        Self {
            id,
            payload,
            payload_len,
        }
    }

    /// Writes the parameter at the end of `w`.
    fn write(&self, w: &mut impl BufMut) {
        w.write_var(self.id.0);
        w.write_var(self.payload_len as u64);
        w.put_slice(self.payload.get(..self.payload_len).unwrap_or_default());
    }

    /// Generates a random reserved identifier of the form `31 * N + 27`, as required by RFC 9000.
    /// Reserved transport parameter identifiers are used to test compliance with the requirement
    /// that unknown transport parameters must be ignored by peers.
    /// See: <https://www.rfc-editor.org/rfc/rfc9000.html#section-18.1> and <https://www.rfc-editor.org/rfc/rfc9000.html#section-22.3>
    fn generate_reserved_id(rng: &mut Seeded) -> VarInt {
        // The largest N with 31 * N + 27 below 2^62.
        const LARGEST_N: u64 = ((1 << 62) - 28) / 31;
        VarInt(31 * rng.up_to(LARGEST_N) + 27)
    }

    /// The maximum length of the payload to include as the parameter payload.
    /// This value is not a specification-imposed limit but is chosen to match
    /// the limit used by other implementations of QUIC, e.g., quic-go and quiche.
    const MAX_PAYLOAD_LEN: usize = 16;
}

/// The identifier of a transport parameter atomos reads (RFC 9000 section
/// 18.2 and the registry of section 22.3).
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransportParameterId {
    // https://www.rfc-editor.org/rfc/rfc9000.html#iana-tp-table
    OriginalDestinationConnectionId = 0x00,
    MaxIdleTimeout = 0x01,
    StatelessResetToken = 0x02,
    MaxUdpPayloadSize = 0x03,
    InitialMaxData = 0x04,
    InitialMaxStreamDataBidiLocal = 0x05,
    InitialMaxStreamDataBidiRemote = 0x06,
    InitialMaxStreamDataUni = 0x07,
    InitialMaxStreamsBidi = 0x08,
    InitialMaxStreamsUni = 0x09,
    AckDelayExponent = 0x0A,
    MaxAckDelay = 0x0B,
    DisableActiveMigration = 0x0C,
    PreferredAddress = 0x0D,
    ActiveConnectionIdLimit = 0x0E,
    InitialSourceConnectionId = 0x0F,
    RetrySourceConnectionId = 0x10,

    // Smallest possible ID of reserved transport parameter https://datatracker.ietf.org/doc/html/rfc9000#section-22.3
    ReservedTransportParameter = 0x1B,

    // https://www.rfc-editor.org/rfc/rfc9221.html#section-3
    MaxDatagramFrameSize = 0x20,

    // https://www.rfc-editor.org/rfc/rfc9287.html#section-3
    GreaseQuicBit = 0x2AB2,

    // https://datatracker.ietf.org/doc/html/draft-ietf-quic-ack-frequency#section-10.1
    MinAckDelayDraft07 = 0xFF04_DE1B,
}

impl TransportParameterId {
    /// Array with all supported transport parameter IDs
    const SUPPORTED: [Self; 21] = [
        Self::MaxIdleTimeout,
        Self::MaxUdpPayloadSize,
        Self::InitialMaxData,
        Self::InitialMaxStreamDataBidiLocal,
        Self::InitialMaxStreamDataBidiRemote,
        Self::InitialMaxStreamDataUni,
        Self::InitialMaxStreamsBidi,
        Self::InitialMaxStreamsUni,
        Self::AckDelayExponent,
        Self::MaxAckDelay,
        Self::ActiveConnectionIdLimit,
        Self::ReservedTransportParameter,
        Self::StatelessResetToken,
        Self::DisableActiveMigration,
        Self::MaxDatagramFrameSize,
        Self::PreferredAddress,
        Self::OriginalDestinationConnectionId,
        Self::InitialSourceConnectionId,
        Self::RetrySourceConnectionId,
        Self::GreaseQuicBit,
        Self::MinAckDelayDraft07,
    ];

    /// The parameter the identifier `value` names, where it is one atomos
    /// reads.
    fn of(value: u64) -> Option<Self> {
        Self::SUPPORTED.into_iter().find(|id| *id as u64 == value)
    }

    /// The parameter's bit among those of the parameters a reader has
    /// read: its place among [`Self::SUPPORTED`].
    fn bit(self) -> u32 {
        Self::SUPPORTED
            .iter()
            .position(|id| *id == self)
            .map_or(0, |place| 1 << place)
    }
}

#[cfg(test)]
mod tests;
