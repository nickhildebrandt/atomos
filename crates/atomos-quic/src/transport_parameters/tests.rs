// SPDX-License-Identifier: Apache-2.0
//
// After quinn-proto 0.11.19's tests of src/transport_parameters.rs (the
// parameters written and read back, the reserved parameter, the values
// refused and the lengths that do not hold), with atomos's own.

//! The transport parameters' reader held to RFC 9000 section 18: any
//! parameters written read back equal, in any order; each value the RFC
//! forbids refused at its bound and the one before it read; a value that
//! does not fill its length, a parameter given twice, one running past
//! the end and a server's parameter sent to a server refused; an unknown
//! or reserved parameter skipped; and any bytes read without a panic.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use atomos_syscall_process::random::Seeded;
use proptest::prelude::*;

use super::{
    Error, PreferredAddress, ReservedTransportParameter, TransportParameterId, TransportParameters,
    shuffled_order,
};
use crate::{
    MAX_STREAM_COUNT, RESET_TOKEN_SIZE, Side, VarInt, coding::WriteCoded, shared::ConnectionId,
};

/// The parameters `buffer` holds, read by an end of `side`.
fn read(side: Side, buffer: &[u8]) -> Result<TransportParameters, Error> {
    TransportParameters::read(side, &mut &buffer[..])
}

/// `parameters` as the writer writes them.
fn written(parameters: &TransportParameters) -> Vec<u8> {
    let mut buffer = Vec::new();
    parameters.write(&mut buffer);
    buffer
}

/// The parameter `id` with the value `value`, as the wire has it.
fn parameter(id: u64, value: &[u8]) -> Vec<u8> {
    let mut buffer = Vec::new();
    buffer.write_var(id);
    buffer.write_var(value.len() as u64);
    buffer.extend_from_slice(value);
    buffer
}

/// The variable-length integer `value`, as the writer writes it.
fn integer(value: u64) -> Vec<u8> {
    let mut buffer = Vec::new();
    buffer.write_var(value);
    buffer
}

/// A preferred address of the IPv4 loopback, with the ID `id`.
fn preferred_address(id: &[u8]) -> PreferredAddress {
    PreferredAddress {
        address_v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42)),
        address_v6: None,
        connection_id: ConnectionId::new(id),
        stateless_reset_token: [0xab; RESET_TOKEN_SIZE].into(),
    }
}

/// Verifies: REQ-QUIC-1. Technique: scenario. Oracle: relation.
///
/// After quinn-proto's `coding`: a server's parameters of every kind are
/// read back by a client as they were written.
#[test]
fn a_server_s_parameters_are_read_back_by_a_client_as_written() {
    let params = TransportParameters {
        initial_src_cid: Some(ConnectionId::new(&[])),
        original_dst_cid: Some(ConnectionId::new(&[])),
        initial_max_streams_bidi: 16u32.into(),
        initial_max_streams_uni: 16u32.into(),
        ack_delay_exponent: 2u32.into(),
        max_udp_payload_size: 1200u32.into(),
        preferred_address: Some(PreferredAddress {
            address_v6: Some(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 24, 0, 0)),
            ..preferred_address(&[0x42])
        }),
        grease_quic_bit: true,
        min_ack_delay: Some(2_000u32.into()),
        max_idle_timeout: 30_000u32.into(),
        disable_active_migration: true,
        max_datagram_frame_size: Some(1_200u32.into()),
        retry_src_cid: Some(ConnectionId::new(&[7; 16])),
        stateless_reset_token: Some([0xcd; RESET_TOKEN_SIZE].into()),
        ..TransportParameters::default()
    };
    assert_eq!(read(Side::Client, &written(&params)), Ok(params));
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// After quinn-proto's `reserved_transport_parameter_ignored_when_read`:
/// RFC 9000 section 18.1 asks an end to skip a reserved parameter, which
/// leaves the defaults.
#[test]
fn a_reserved_parameter_is_skipped_when_read() {
    let mut buffer = Vec::new();
    let reserved = ReservedTransportParameter::random(&mut Seeded::new(7));
    assert!(reserved.payload_len < ReservedTransportParameter::MAX_PAYLOAD_LEN);
    reserved.write(&mut buffer);
    // Its identifier and its length at least.
    assert!(buffer.len() >= 2);
    assert_eq!(
        read(Side::Server, &buffer),
        Ok(TransportParameters::default())
    );
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9000 section 18.1: a parameter of an identifier atomos does not
/// know is skipped, whatever its value.
#[test]
fn an_unknown_parameter_is_skipped_whatever_its_value() {
    let mut buffer = parameter(0x21, b"anything");
    buffer.extend(parameter(0x3fff_ffff, &[]));
    buffer.extend(parameter(0x04, &integer(7)));
    let params = read(Side::Server, &buffer).expect("unknown parameters are skipped");
    assert_eq!(params.initial_max_data, VarInt(7));
}

/// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
///
/// RFC 9000 section 18.2's bounds, each read at its limit and refused
/// beyond it: `ack_delay_exponent` 20, `max_ack_delay` below 2^14,
/// `active_connection_id_limit` 2 at least, `max_udp_payload_size` 1200 at
/// least, the stream limits 2^60 at most (section 4.6), and
/// `min_ack_delay` no more than `max_ack_delay` (the ACK frequency draft).
#[test]
fn each_bounded_value_is_read_at_its_bound_and_illegal_beyond_it() {
    type Change = fn(&mut TransportParameters, u64);
    let bounds: [(&str, Change, u64, u64); 7] = [
        (
            "ack_delay_exponent",
            |p, v| p.ack_delay_exponent = VarInt(v),
            20,
            21,
        ),
        (
            "max_ack_delay",
            |p, v| p.max_ack_delay = VarInt(v),
            (1 << 14) - 1,
            1 << 14,
        ),
        (
            "active_connection_id_limit",
            |p, v| p.active_connection_id_limit = VarInt(v),
            2,
            1,
        ),
        (
            "max_udp_payload_size",
            |p, v| p.max_udp_payload_size = VarInt(v),
            1200,
            1199,
        ),
        (
            "initial_max_streams_bidi",
            |p, v| p.initial_max_streams_bidi = VarInt(v),
            MAX_STREAM_COUNT,
            MAX_STREAM_COUNT + 1,
        ),
        (
            "initial_max_streams_uni",
            |p, v| p.initial_max_streams_uni = VarInt(v),
            MAX_STREAM_COUNT,
            MAX_STREAM_COUNT + 1,
        ),
        (
            "min_ack_delay",
            |p, v| p.min_ack_delay = Some(VarInt(v)),
            25_000,
            25_001,
        ),
    ];
    for (name, change, bound, beyond) in bounds {
        let mut params = TransportParameters::default();
        change(&mut params, bound);
        assert_eq!(
            read(Side::Server, &written(&params)),
            Ok(params),
            "{name} at {bound}"
        );
        change(&mut params, beyond);
        assert_eq!(
            read(Side::Server, &written(&params)),
            Err(Error::IllegalValue),
            "{name} at {beyond}"
        );
    }
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// After quinn-proto's `read_semantic_validation`: RFC 9000 section 18.2
/// lets a server alone send `original_destination_connection_id`,
/// `preferred_address`, `retry_source_connection_id` and
/// `stateless_reset_token`; a server refuses each from a client, and a
/// client reads it. A preferred address with an empty ID is illegal
/// either way.
#[test]
fn a_server_s_parameter_from_a_client_is_illegal() {
    type Change = fn(&mut TransportParameters);
    let server_only: [Change; 4] = [
        |p| p.original_dst_cid = Some(ConnectionId::new(&[1])),
        |p| p.preferred_address = Some(preferred_address(&[0x42])),
        |p| p.retry_src_cid = Some(ConnectionId::new(&[1])),
        |p| p.stateless_reset_token = Some([0xab; RESET_TOKEN_SIZE].into()),
    ];
    for change in server_only {
        let mut params = TransportParameters::default();
        change(&mut params);
        let buffer = written(&params);
        assert_eq!(read(Side::Server, &buffer), Err(Error::IllegalValue));
        assert_eq!(read(Side::Client, &buffer), Ok(params));
    }
    let params = TransportParameters {
        preferred_address: Some(preferred_address(&[])),
        ..TransportParameters::default()
    };
    assert_eq!(
        read(Side::Client, &written(&params)),
        Err(Error::IllegalValue)
    );
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9000 section 7.4: a parameter given twice is a
/// `TRANSPORT_PARAMETER_ERROR` -- an integer, a flag, an ID and the draft's
/// `min_ack_delay` alike.
#[test]
fn a_parameter_given_twice_is_malformed() {
    let twice: [Vec<u8>; 4] = [
        parameter(0x04, &integer(1)),
        parameter(0x0c, &[]),
        parameter(0x0f, &[1, 2]),
        parameter(0xff04_de1b, &integer(1)),
    ];
    for once in twice {
        assert!(read(Side::Server, &once).is_ok());
        let both = [once.clone(), once].concat();
        assert_eq!(read(Side::Server, &both), Err(Error::Malformed));
    }
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9000 section 16: a value need not take the fewest bytes, and is
/// read in any of the four lengths.
#[test]
fn an_integer_in_more_bytes_than_it_needs_is_read() {
    for value in ["07", "4007", "80000007", "c000000000000007"] {
        let buffer = parameter(0x04, &hex::decode(value).expect("hexadecimal"));
        let params = read(Side::Server, &buffer).expect("a longer encoding is read");
        assert_eq!(params.initial_max_data, VarInt(7), "{value}");
    }
}

/// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
///
/// A parameter whose length runs one byte past the end is malformed, as
/// is one cut inside its identifier or length.
#[test]
fn a_parameter_running_past_the_end_is_malformed() {
    let fitting = parameter(0x04, &integer(7));
    assert!(read(Side::Server, &fitting).is_ok());
    for cut in 1..fitting.len() {
        assert_eq!(
            read(Side::Server, &fitting[..cut]),
            Err(Error::Malformed),
            "cut at {cut}"
        );
    }
    let mut longer = Vec::new();
    longer.write_var(0x21);
    longer.write_var(3);
    longer.extend_from_slice(b"ab");
    assert_eq!(read(Side::Server, &longer), Err(Error::Malformed));
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// After quinn-proto's `read_length_mismatch`: `max_datagram_frame_size`
/// claims three bytes but its value takes one, so the rest of its length
/// is no value.
#[test]
fn a_value_shorter_than_its_length_is_malformed() {
    let mut buffer = Vec::new();
    buffer.write_var(TransportParameterId::MaxDatagramFrameSize as u64);
    buffer.write_var(3);
    buffer.write(VarInt::from_u32(0));
    buffer.write_var(TransportParameterId::DisableActiveMigration as u64);
    buffer.write_var(0);
    assert_eq!(read(Side::Server, &buffer), Err(Error::Malformed));
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// After quinn-proto's `read_min_ack_delay_length_mismatch`:
/// `min_ack_delay` claims no value at all, so its value would start on
/// the parameter after it.
#[test]
fn a_value_longer_than_its_length_is_malformed() {
    let mut buffer = Vec::new();
    buffer.write_var(TransportParameterId::MinAckDelayDraft07 as u64);
    buffer.write_var(0);
    buffer.write_var(TransportParameterId::InitialMaxData as u64);
    buffer.write_var(1);
    buffer.write(VarInt::from_u32(7));
    assert_eq!(read(Side::Server, &buffer), Err(Error::Malformed));
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// After quinn-proto's `read_preferred_address_length_mismatch`: a
/// preferred address has a size of its own, and what its length holds
/// beyond it is no part of it.
#[test]
fn a_preferred_address_with_bytes_beyond_it_is_malformed() {
    let mut value = Vec::new();
    preferred_address(&[0x42]).write(&mut value);
    value.write_var(TransportParameterId::DisableActiveMigration as u64);
    value.write_var(0);
    assert_eq!(
        read(Side::Client, &parameter(0x0d, &value)),
        Err(Error::Malformed)
    );
}

/// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
///
/// RFC 9000 section 18.2: a preferred address ends in a stateless reset
/// token of 16 bytes; one cut a byte short of it is malformed.
#[test]
fn a_preferred_address_cut_short_of_its_reset_token_is_malformed() {
    let mut value = Vec::new();
    preferred_address(&[0x42]).write(&mut value);
    value.pop();
    assert_eq!(
        read(Side::Client, &parameter(0x0d, &value)),
        Err(Error::Malformed)
    );
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9000 section 18.2: a preferred address names an IPv4 address, an
/// IPv6 address or both; one whose two are unspecified, port 0, names
/// none, and is illegal.
#[test]
fn a_preferred_address_naming_no_address_is_illegal() {
    let none = PreferredAddress {
        address_v4: None,
        address_v6: None,
        ..preferred_address(&[0x42])
    };
    let mut value = Vec::new();
    none.write(&mut value);
    assert_eq!(
        read(Side::Client, &parameter(0x0d, &value)),
        Err(Error::IllegalValue)
    );
}

/// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
///
/// RFC 9000 section 18.2: `stateless_reset_token` is 16 bytes, no fewer
/// and no more.
#[test]
fn a_stateless_reset_token_of_other_than_sixteen_bytes_is_malformed() {
    assert!(read(Side::Client, &parameter(0x02, &[0xab; 16])).is_ok());
    for length in [15, 17] {
        assert_eq!(
            read(Side::Client, &parameter(0x02, &vec![0xab; length])),
            Err(Error::Malformed),
            "{length} bytes"
        );
    }
}

/// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
///
/// RFC 9000 section 17.2: a connection ID is 20 bytes at most, in a
/// parameter as in a header; one of 21 is malformed.
#[test]
fn a_connection_id_parameter_of_twenty_one_bytes_is_malformed() {
    for id in [0x00, 0x0f, 0x10] {
        assert!(read(Side::Client, &parameter(id, &[1; 20])).is_ok());
        assert_eq!(
            read(Side::Client, &parameter(id, &[1; 21])),
            Err(Error::Malformed),
            "parameter {id:#x}"
        );
    }
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9000 section 7.4: parameters that are malformed or illegal close
/// the connection with `TRANSPORT_PARAMETER_ERROR`.
#[test]
fn a_refused_parameter_closes_with_transport_parameter_error() {
    for (error, reason) in [
        (Error::Malformed, "malformed"),
        (Error::IllegalValue, "illegal value"),
    ] {
        let closed = crate::TransportError::from(error);
        assert_eq!(
            closed.code,
            crate::TransportErrorCode::TRANSPORT_PARAMETER_ERROR
        );
        assert_eq!(closed.reason, reason);
    }
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9000 section 18.2 writes eleven parameters as a variable-length
/// integer alone; those, and no other, are read and written through the
/// one table of integers.
#[test]
fn the_table_of_integers_holds_the_integer_parameters_alone() {
    let integers = [
        TransportParameterId::MaxIdleTimeout,
        TransportParameterId::MaxUdpPayloadSize,
        TransportParameterId::InitialMaxData,
        TransportParameterId::InitialMaxStreamDataBidiLocal,
        TransportParameterId::InitialMaxStreamDataBidiRemote,
        TransportParameterId::InitialMaxStreamDataUni,
        TransportParameterId::InitialMaxStreamsBidi,
        TransportParameterId::InitialMaxStreamsUni,
        TransportParameterId::AckDelayExponent,
        TransportParameterId::MaxAckDelay,
        TransportParameterId::ActiveConnectionIdLimit,
    ];
    let mut params = TransportParameters::default();
    for id in TransportParameterId::SUPPORTED {
        assert_eq!(
            params.integer(id).is_some(),
            integers.contains(&id),
            "{id:?}"
        );
    }
}

/// A connection ID of up to 20 bytes.
fn id() -> impl Strategy<Value = ConnectionId> {
    proptest::collection::vec(any::<u8>(), 0..=20).prop_map(|id| ConnectionId::new(&id))
}

/// A value of each of the four lengths of a variable-length integer.
fn value() -> impl Strategy<Value = VarInt> {
    prop_oneof![
        0..1_u64 << 6,
        1_u64 << 6..1 << 14,
        1_u64 << 14..1 << 30,
        1_u64 << 30..=VarInt::MAX.into_inner(),
    ]
    .prop_map(VarInt)
}

/// A preferred address of either family or both, with an ID of 1 to 20
/// bytes.
fn any_preferred_address() -> impl Strategy<Value = PreferredAddress> {
    (
        0..3_u8,
        any::<[u8; 4]>(),
        any::<[u8; 16]>(),
        1..=u16::MAX,
        proptest::collection::vec(any::<u8>(), 1..=20),
        any::<[u8; RESET_TOKEN_SIZE]>(),
    )
        .prop_map(|(families, v4, v6, port, id, token)| PreferredAddress {
            address_v4: (families != 1).then(|| SocketAddrV4::new(v4.into(), port)),
            address_v6: (families != 0).then(|| SocketAddrV6::new(v6.into(), port, 0, 0)),
            connection_id: ConnectionId::new(&id),
            stateless_reset_token: token.into(),
        })
}

/// Any parameters a server may send that RFC 9000 section 18.2 allows,
/// written in any order, with a reserved parameter or none.
fn any_parameters() -> impl Strategy<Value = TransportParameters> {
    (
        (
            value(),
            1200..=VarInt::MAX.into_inner(),
            value(),
            value(),
            value(),
            value(),
        ),
        (
            0..=MAX_STREAM_COUNT,
            0..=MAX_STREAM_COUNT,
            0..=20_u64,
            0..1_u64 << 14,
        ),
        (
            2..=VarInt::MAX.into_inner(),
            any::<bool>(),
            proptest::option::of(value()),
        ),
        (
            proptest::option::of(id()),
            any::<bool>(),
            proptest::option::of(any::<u64>()),
        ),
        (proptest::option::of(id()), proptest::option::of(id())),
        (
            proptest::option::of(any::<[u8; RESET_TOKEN_SIZE]>()),
            proptest::option::of(any_preferred_address()),
        ),
        (
            proptest::option::of(any::<u64>()),
            proptest::option::of(any::<u64>()),
        ),
    )
        .prop_map(
            |(
                (idle, payload, data, bidi_local, bidi_remote, uni),
                (streams_bidi, streams_uni, exponent, max_ack_delay),
                (id_limit, migration, datagram),
                (initial_src_cid, grease_quic_bit, min_ack_delay),
                (original_dst_cid, retry_src_cid),
                (reset_token, preferred_address),
                (reserved, order),
            )| TransportParameters {
                max_idle_timeout: idle,
                max_udp_payload_size: VarInt(payload),
                initial_max_data: data,
                initial_max_stream_data_bidi_local: bidi_local,
                initial_max_stream_data_bidi_remote: bidi_remote,
                initial_max_stream_data_uni: uni,
                initial_max_streams_bidi: VarInt(streams_bidi),
                initial_max_streams_uni: VarInt(streams_uni),
                ack_delay_exponent: VarInt(exponent),
                max_ack_delay: VarInt(max_ack_delay),
                active_connection_id_limit: VarInt(id_limit),
                disable_active_migration: migration,
                max_datagram_frame_size: datagram,
                initial_src_cid,
                grease_quic_bit,
                min_ack_delay: min_ack_delay
                    .map(|delay| VarInt(delay % (max_ack_delay * 1_000 + 1))),
                original_dst_cid,
                retry_src_cid,
                stateless_reset_token: reset_token.map(Into::into),
                preferred_address,
                grease_transport_parameter: reserved
                    .map(|seed| ReservedTransportParameter::random(&mut Seeded::new(seed))),
                write_order: order.map(|seed| shuffled_order(&mut Seeded::new(seed))),
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-QUIC-1. Technique: property. Oracle: relation.
    ///
    /// Any parameters a server may send, written in any order, are read
    /// back by a client equal, but for the reserved parameter and the
    /// order, which a reader does not keep.
    #[test]
    fn any_parameters_written_in_any_order_read_back_equal(params in any_parameters()) {
        let expected = TransportParameters {
            grease_transport_parameter: None,
            write_order: None,
            ..params
        };
        prop_assert_eq!(read(Side::Client, &written(&params)), Ok(expected));
    }

    /// Verifies: REQ-QUIC-1. Technique: property. Oracle: invariant.
    ///
    /// After quinn-proto's `reserved_transport_parameter_generate_reserved_id`:
    /// a reserved identifier is 31 * N + 27 below 2^62 (RFC 9000 section
    /// 18.1), from any seed.
    #[test]
    fn a_reserved_identifier_is_thirty_one_n_plus_twenty_seven(seed in any::<u64>()) {
        let id = ReservedTransportParameter::generate_reserved_id(&mut Seeded::new(seed));
        prop_assert_eq!(id.0 % 31, 27);
        prop_assert!(id <= VarInt::MAX);
    }

    /// Verifies: REQ-QUIC-1. Technique: property. Oracle: invariant.
    ///
    /// Any bytes are read as parameters or refused, by either end, and
    /// never with a panic.
    #[test]
    fn any_bytes_are_read_as_parameters_or_refused_without_a_panic(
        input in proptest::collection::vec(any::<u8>(), 0..128),
        server in any::<bool>(),
    ) {
        let side = if server { Side::Server } else { Side::Client };
        let _ = read(side, &input);
    }

    /// Verifies: REQ-QUIC-1. Technique: property. Oracle: invariant.
    ///
    /// Written parameters with one byte changed are read or refused
    /// without a panic, as any bytes are.
    #[test]
    fn written_parameters_with_a_byte_changed_are_read_without_a_panic(
        params in any_parameters(),
        at in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut buffer = written(&params);
        prop_assume!(!buffer.is_empty());
        let at = at.index(buffer.len());
        buffer[at] = byte;
        let _ = read(Side::Client, &buffer);
    }
}
