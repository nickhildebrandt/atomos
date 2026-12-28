// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The tests of the configurations: the bounds an endpoint's are held to,
//! what each shows of itself and keeps to itself, and each setting a link's
//! service configures the transport by, held by the connection it shapes.

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::Arc,
};

use bytes::Bytes;

use crate::tests::pair::{
    Pair, client_config, earliest, endpoint_config, next_client_port, server_config, version,
};
use crate::{
    AckFrequencyConfig, Datagram, Dir, Duration, IdleTimeout, Misconfigured, ServerConfig,
    TransportConfig, Unsent, Unwritten, VarInt, VarIntBoundsExceeded, frame::FrameStruct,
};

/// A server's configuration on the link of the tests' contact key, its
/// transport `transport`.
fn server_config_of(transport: TransportConfig) -> ServerConfig {
    let mut config = server_config();
    config.transport_config(Arc::new(transport));
    config
}

/// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
///
/// An endpoint takes as the largest UDP payload it receives 1,200 bytes, the
/// least RFC 9000 section 14 lets a path carry, up to 65,527, the most a UDP
/// datagram holds; a size one byte beyond either bound is refused and leaves
/// the size it had, 1,472 by default.
#[test]
fn an_endpoint_takes_udp_payload_sizes_from_1200_to_65527_bytes_alone() {
    let mut config = endpoint_config();
    for refused in [1_199, 65_528] {
        assert!(
            matches!(
                config.max_udp_payload_size(refused),
                Err(Misconfigured::OutOfBounds)
            ),
            "{refused}"
        );
        assert_eq!(config.get_max_udp_payload_size(), 1_472);
    }
    for taken in [1_200, 65_527] {
        assert!(config.max_udp_payload_size(taken).is_ok(), "{taken}");
        assert_eq!(config.get_max_udp_payload_size(), u64::from(taken));
    }
}

/// Verifies: REQ-QUIC-7, REQ-QUIC-9, REQ-QUIC-10. Technique: partition. Oracle: invariant.
///
/// Each configuration -- an endpoint's, a server's and a client's -- shows
/// its settings, the transport's among them, and none of its keys: the MAC
/// keys of the connection IDs and of the reset tokens, and the Retry
/// tokens' key, stay out of every log a configuration is written to.
#[test]
fn every_configuration_shows_its_settings_and_none_of_its_keys() {
    let endpoint = format!("{:?}", endpoint_config());
    for setting in [
        "EndpointConfig {",
        "cid_lifetime: None",
        "max_udp_payload_size: 1472",
        "grease_quic_bit: true",
        "stateless_reset: true",
        "min_reset_interval: 20ms",
    ] {
        assert!(endpoint.contains(setting), "{setting} in {endpoint}");
    }
    assert!(
        endpoint.contains(&format!("supported_versions: [{}", version())),
        "{endpoint}"
    );

    let server = format!("{:?}", server_config());
    for setting in [
        "ServerConfig {",
        "retry_token_lifetime: 15s",
        "migration: true",
        "preferred_address_v4: None",
        "preferred_address_v6: None",
        "max_incoming: 65536",
        "incoming_buffer_size: 10485760",
        "incoming_buffer_size_total: 104857600",
    ] {
        assert!(server.contains(setting), "{setting} in {server}");
    }

    let client = format!("{:?}", client_config());
    assert!(client.starts_with("ClientConfig {"), "{client}");
    assert!(
        client.contains(&format!("version: {}", version())),
        "{client}"
    );

    for shown in [&server, &client] {
        for setting in [
            "transport: TransportConfig {",
            "max_concurrent_bidi_streams: 100",
            "max_idle_timeout: Some(30000)",
            "send_window: 10000000",
            "packet_threshold: 3",
            "initial_rtt: 333ms",
            "keep_alive_interval: None",
            "datagram_receive_buffer_size: Some(1250000)",
            "enable_segmentation_offload: true",
            "crypto: ",
        ] {
            assert!(shown.contains(setting), "{setting} in {shown}");
        }
    }
    for shown in [&endpoint, &server, &client] {
        for key in ["reset_key", "cid_key", "token_key"] {
            assert!(!shown.contains(key), "{key} in {shown}");
        }
    }
}

/// Verifies: REQ-QUIC-14. Technique: scenario. Oracle: specification.
///
/// A server that forbids migration drops a client's datagram from another
/// address unread and stays on the client's first address (RFC 9000 section
/// 9), where one that allows it follows the client.
#[test]
fn a_server_that_forbids_migration_drops_a_moved_client_s_datagram_unread() {
    let mut config = server_config();
    config.migration(false);
    let mut pair = Pair::new(Arc::new(endpoint_config()), config);
    let (client_handle, server_handle) = pair.connect();
    pair.drive();
    let first = pair.client.address;
    let before = pair.server_connection(server_handle).stats();
    let pings = pair.client_connection(client_handle).stats().frame_tx.ping;

    pair.client.address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), next_client_port());
    pair.client_connection(client_handle).ping();
    pair.drive_client();
    pair.drive_server();

    assert_eq!(
        pair.client_connection(client_handle).stats().frame_tx.ping - pings,
        1
    );
    let server = pair.server_connection(server_handle);
    let after = server.stats();
    assert_eq!(after.udp_rx.datagrams, before.udp_rx.datagrams);
    assert_eq!(after.frame_rx.ping, before.frame_rx.ping);
    assert_eq!(server.remote_address(), first);
}

/// Verifies: REQ-QUIC-14. Technique: decision-table. Oracle: specification.
///
/// A server asks its clients to move where it has a preferred address of
/// either family, or both (RFC 9000 section 9.6), and not where it has none.
#[test]
fn a_server_offers_a_preferred_address_where_it_has_one_of_either_family() {
    let v4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 4433);
    let v6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 4433, 0, 0);
    for (address_v4, address_v6, offered) in [
        (None, None, false),
        (Some(v4), None, true),
        (None, Some(v6), true),
        (Some(v4), Some(v6), true),
    ] {
        let mut config = server_config();
        config
            .preferred_address_v4(address_v4)
            .preferred_address_v6(address_v6);
        assert_eq!(
            config.has_preferred_address(),
            offered,
            "{address_v4:?} {address_v6:?}"
        );
    }
}

/// Verifies: REQ-QUIC-3. Technique: boundary. Oracle: specification.
///
/// The send window a server's transport is configured with bounds what its
/// connections' streams take from the program: a write beyond it is taken
/// up to the window, and the next is blocked.
#[test]
fn a_configured_send_window_bounds_what_a_connection_s_streams_take() {
    let mut transport = TransportConfig::default();
    transport.send_window(5);
    let mut pair = Pair::new(Arc::new(endpoint_config()), server_config_of(transport));
    let (_, server_handle) = pair.connect();
    let stream = pair
        .server_streams(server_handle)
        .open(Dir::Uni)
        .expect("a stream opens");
    assert_eq!(
        pair.server_send(server_handle, stream).write(b"0123456789"),
        Ok(5)
    );
    assert_eq!(
        pair.server_send(server_handle, stream).write(b"x"),
        Err(Unwritten::Blocked)
    );
}

/// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
///
/// The datagram receive buffer a server's transport is configured with is
/// what its peer may send it, less a frame's bound (RFC 9221 section 3); with
/// none, the peer learns the server takes no datagram and sends none.
#[test]
fn a_configured_datagram_receive_buffer_is_what_the_peer_may_send() {
    const BUFFER: usize = 200;
    for (buffer, largest) in [
        (Some(BUFFER), Some(BUFFER - Datagram::SIZE_BOUND)),
        (None, None),
    ] {
        let mut transport = TransportConfig::default();
        transport.datagram_receive_buffer_size(buffer);
        let mut pair = Pair::new(Arc::new(endpoint_config()), server_config_of(transport));
        let (client_handle, _) = pair.connect();
        assert_eq!(
            pair.client_datagrams(client_handle).max_size(),
            largest,
            "{buffer:?}"
        );
        if largest.is_none() {
            assert_eq!(
                pair.client_datagrams(client_handle)
                    .send(Bytes::new(), true),
                Err(Unsent::UnsupportedByPeer)
            );
        }
    }
}

/// Verifies: REQ-QUIC-5. Technique: scenario. Oracle: specification.
///
/// Keep-alives at half the idle timeout, both set in a server's transport
/// configuration, hold an otherwise idle connection open at both ends for
/// twenty idle timeouts.
#[test]
fn configured_keep_alives_hold_a_connection_open_beyond_its_idle_timeout() {
    const IDLE_TIMEOUT: u32 = 10;
    let mut transport = TransportConfig::default();
    transport
        .keep_alive_interval(Some(Duration::from_millis(u64::from(IDLE_TIMEOUT / 2))))
        .max_idle_timeout(Some(IdleTimeout::from(VarInt::from_u32(IDLE_TIMEOUT))));
    let mut pair = Pair::new(Arc::new(endpoint_config()), server_config_of(transport));
    let (client_handle, server_handle) = pair.connect();
    let pings = pair.server_connection(server_handle).stats().frame_tx.ping;
    let end = pair.time + Duration::from_millis(u64::from(20 * IDLE_TIMEOUT));
    while pair.time < end {
        if !pair.step()
            && let Some(time) = earliest(pair.client.next_wakeup(), pair.server.next_wakeup())
        {
            pair.time = time;
        }
        assert!(!pair.client_connection(client_handle).is_closed());
        assert!(!pair.server_connection(server_handle).is_closed());
    }
    assert!(pair.server_connection(server_handle).stats().frame_tx.ping > pings);
}

/// Verifies: REQ-QUIC-5. Technique: boundary. Oracle: specification.
///
/// An idle timeout is counted in milliseconds, as the `max_idle_timeout`
/// transport parameter is (RFC 9000 section 18.2): one made of a duration is
/// the one made of its milliseconds, up to 2^62 - 1 of them, and a duration
/// one millisecond longer is refused. It shows as its milliseconds.
#[test]
fn an_idle_timeout_is_counted_in_milliseconds_below_two_to_the_sixty_two() {
    let ten_seconds = IdleTimeout::try_from(Duration::from_secs(10));
    assert_eq!(ten_seconds, Ok(IdleTimeout::from(VarInt::from_u32(10_000))));
    assert_eq!(
        format!("{:?}", IdleTimeout::from(VarInt::from_u32(10_000))),
        "10000"
    );

    let longest = Duration::from_millis(VarInt::MAX.into_inner());
    assert_eq!(
        IdleTimeout::try_from(longest),
        Ok(IdleTimeout::from(VarInt::MAX))
    );
    assert_eq!(
        IdleTimeout::try_from(longest + Duration::from_millis(1)),
        Err(VarIntBoundsExceeded)
    );
}

/// Verifies: REQ-QUIC-6. Technique: example. Oracle: specification.
///
/// The acknowledgement frequency a connection asks of its peer has a
/// reordering threshold of 2 -- loss detection's packet threshold of 3 (RFC
/// 9002 section 6.1.1) less one -- unless another is set.
#[test]
fn an_acknowledgement_frequency_asks_for_a_reordering_threshold_of_two_unless_set() {
    let mut config = AckFrequencyConfig::default();
    assert_eq!(config.reordering_threshold, VarInt(2));
    assert_eq!(
        TransportConfig::default().packet_threshold - 1,
        2,
        "the default is the packet threshold less one"
    );
    config.reordering_threshold(VarInt(0));
    assert_eq!(config.reordering_threshold, VarInt(0));
}
