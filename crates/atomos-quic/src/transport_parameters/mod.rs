// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/transport_parameters.rs`; the parameters
//! declared plainly in place of the `apply_params` macro, every parameter read
//! a bit of one integer (`TransportParameterId::bit`), and the skipped
//! `preferred_address` a flag of its own, in place of upstream's flags of
//! `read`'s `ParamState` for the integer parameters and its tests of a value
//! already set for most others, so that a `grease_quic_bit` given twice, which
//! upstream takes, is refused too, randomness `atomos-cryptography`'s,
//! `validate_resumption_from`, `min_ack_delay`, `max_datagram_frame_size` and
//! the preferred address gone.
//!
//! QUIC's transport parameters (RFC 9000 section 18 and RFC 9287): what
//! each end declares of itself in the handshake, their reader and their
//! writer.
//!
//! A server's preferred address (RFC 9000 section 9.6) is one no end of
//! atomos offers or takes: a client skips it, as a client may, and a server
//! refuses it from a client, which may not send it (section 18.2).
//!
//! The parameters come from a peer before any proof of who it is: the
//! reader refuses every input outside RFC 9000 section 18's grammar with
//! `TRANSPORT_PARAMETER_ERROR` ([`enum@Error`]), a parameter given twice among
//! them, and panics on no input.

use atomos_syscall_process::random::Seeded;
use bytes::{Buf, BufMut};
use thiserror::Error;

use crate::{
    LOC_CID_COUNT, MAX_CID_SIZE, MAX_STREAM_COUNT, RESET_TOKEN_SIZE, ResetToken, Side,
    TransportError, VarInt,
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
    /// The value that the endpoint included in the Source Connection ID field of the first
    /// Initial packet it sends for the connection
    pub(crate) initial_src_cid: Option<ConnectionId>,
    /// The endpoint is willing to receive QUIC packets containing any value for the fixed
    /// bit
    pub(crate) grease_quic_bit: bool,

    // Server-only
    /// The value of the Destination Connection ID field from the first Initial packet sent
    /// by the client
    pub(crate) original_dst_cid: Option<ConnectionId>,
    /// The value that the server included in the Source Connection ID field of a Retry
    /// packet
    pub(crate) retry_src_cid: Option<ConnectionId>,
    /// Token used by the client to verify a stateless reset from the server
    pub(crate) stateless_reset_token: Option<ResetToken>,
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

/// `max_ack_delay`'s default, in milliseconds (RFC 9000 section 18.2):
/// this end's own delay, which it therefore never sends.
pub(crate) const DEFAULT_MAX_ACK_DELAY: VarInt = VarInt(25);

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
            max_ack_delay: DEFAULT_MAX_ACK_DELAY,
            active_connection_id_limit: VarInt(2),

            disable_active_migration: false,
            initial_src_cid: None,
            grease_quic_bit: false,

            original_dst_cid: None,
            retry_src_cid: None,
            stateless_reset_token: None,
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
            grease_quic_bit: endpoint_config.grease_quic_bit,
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
            | TransportParameterId::InitialSourceConnectionId
            | TransportParameterId::RetrySourceConnectionId
            | TransportParameterId::ReservedTransportParameter
            | TransportParameterId::GreaseQuicBit => return None,
        })
    }
}

/// Why a peer's transport parameters were refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Error {
    /// A value RFC 9000 section 18.2 forbids, or a parameter the peer's
    /// side may not send.
    #[error(
        "a transport parameter holds a value RFC 9000 section 18.2 forbids, or is one the peer's side may not send"
    )]
    IllegalValue,
    /// A value that does not fill its length or is no value of its
    /// parameter, or a parameter that comes twice.
    #[error(
        "a transport parameter breaks RFC 9000 section 18: its value does not fill its length or is none the parameter takes, or the parameter comes twice"
    )]
    Malformed,
    /// The parameters end before what is being read.
    #[error("the transport parameters end at byte {at}, inside {what}")]
    Short {
        /// Where they end: their length.
        at: usize,
        /// What was being read.
        what: &'static str,
    },
    /// An integer parameter's value, its length given, ends before the
    /// variable-length integer it holds.
    #[error(
        "a transport parameter's value ends at byte {at}, as its length says, inside the integer it holds"
    )]
    ShortValue {
        /// Where the value ends, by its length.
        at: usize,
    },
}

impl From<Error> for TransportError {
    fn from(error: Error) -> Self {
        Self::TRANSPORT_PARAMETER_ERROR(error.to_string())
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
    /// An unknown parameter is skipped, as RFC 9000 section 18.1 asks, and
    /// so is a server's preferred address; a value need not be written in
    /// its fewest bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Short`] where a parameter runs past the end,
    /// [`Error::Malformed`] where a value does not fill its length or a
    /// parameter comes twice, and
    /// [`Error::IllegalValue`] where a value is one RFC 9000 section 18.2
    /// forbids, or `side`'s peer may not send it.
    pub fn read<R: Buf>(side: Side, r: &mut R) -> Result<Self, Error> {
        // Initialize to protocol-specified defaults
        let mut params = Self::default();
        // The parameters read, a bit each, by their place among those
        // supported: none may come twice (RFC 9000 section 7.4).
        let mut seen = 0_u32;
        // `preferred_address`, which no bit stands for, as it is skipped.
        let mut preferred_address_seen = false;
        // Where the parameters end, which one cut short is refused at.
        let length = r.remaining();
        let short = |what| move |_: UnexpectedEnd| Error::Short { at: length, what };

        while r.has_remaining() {
            let id = r.get_var().map_err(short("a parameter's identifier"))?;
            let len = r.get_var().map_err(short("a parameter's length"))?;
            let len = usize::try_from(len)
                .ok()
                .filter(|len| *len <= r.remaining())
                .ok_or(Error::Short {
                    at: length,
                    what: "a parameter's value",
                })?;
            if id == PREFERRED_ADDRESS {
                if side.is_server() {
                    return Err(Error::IllegalValue);
                }
                if preferred_address_seen {
                    return Err(Error::Malformed);
                }
                preferred_address_seen = true;
                r.advance(len);
                continue;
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
            let end = length - r.remaining() + len;
            let mut value = Buf::take(&mut *r, len);
            params.read_value(id, &mut value, end)?;
            if value.has_remaining() {
                return Err(Error::Malformed);
            }
        }

        params.validate(side)?;
        Ok(params)
    }

    /// Reads the value of the parameter `id` from `value`, which holds it
    /// alone and ends at byte `end` of the parameters.
    fn read_value(
        &mut self,
        id: TransportParameterId,
        value: &mut impl Buf,
        end: usize,
    ) -> Result<(), Error> {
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
            TransportParameterId::GreaseQuicBit => self.grease_quic_bit = true,
            // The integers, through their one table. The reserved
            // parameter never comes here: `read` skips it as unknown.
            id => {
                *self.integer(id).ok_or(Error::Malformed)? = value
                    .get()
                    .map_err(|_: UnexpectedEnd| Error::ShortValue { at: end })?;
            }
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
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2-8
            || (side.is_server()
                && (self.original_dst_cid.is_some()
                    || self.retry_src_cid.is_some()
                    || self.stateless_reset_token.is_some()))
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
    ActiveConnectionIdLimit = 0x0E,
    InitialSourceConnectionId = 0x0F,
    RetrySourceConnectionId = 0x10,

    // Smallest possible ID of reserved transport parameter https://datatracker.ietf.org/doc/html/rfc9000#section-22.3
    ReservedTransportParameter = 0x1B,

    // https://www.rfc-editor.org/rfc/rfc9287.html#section-3
    GreaseQuicBit = 0x2AB2,
}

/// The identifier of `preferred_address` (RFC 9000 section 18.2), which a
/// server alone sends and no end of atomos takes.
const PREFERRED_ADDRESS: u64 = 0x0D;

impl TransportParameterId {
    /// Array with all supported transport parameter IDs
    const SUPPORTED: [Self; 18] = [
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
        Self::OriginalDestinationConnectionId,
        Self::InitialSourceConnectionId,
        Self::RetrySourceConnectionId,
        Self::GreaseQuicBit,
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
