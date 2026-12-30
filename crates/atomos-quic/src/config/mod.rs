// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/config/mod.rs`; the keys drawn from
//! `atomos-cryptography`, the provider's cryptography in place of rustls, no
//! token store, no clock of the wall and none of the settings nothing sets,
//! `ConfigError` named `Misconfigured`.
//!
//! What an endpoint, the connections it accepts and those it starts are
//! configured with.

mod transport;

use std::{
    fmt,
    net::{SocketAddrV4, SocketAddrV6},
    sync::Arc,
};

use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::{mac, random};
use atomos_secret::Key;
use thiserror::Error;

use crate::{Duration, Instant, VarInt, crypto::Cryptography};

pub use transport::{AckFrequencyConfig, IdleTimeout, MtuDiscoveryConfig, TransportConfig};

/// A MAC key of the register's `kind`, drawn by its one generator.
fn drawn_mac_key(kind: KeyKind) -> Result<mac::Key, Misconfigured> {
    let drawn = random::key(kind)?;
    Ok(mac::Key::new(&atomos_secret::bytes(drawn.expose_secret()))?)
}

/// What an endpoint is configured with, for every connection it holds.
#[derive(Clone)]
pub struct EndpointConfig {
    /// The key of the stateless reset tokens' MAC, drawn for the endpoint.
    pub(crate) reset_key: Arc<mac::Key>,
    /// The key of the MAC in its own connection IDs, drawn for the
    /// endpoint.
    pub(crate) cid_key: Arc<mac::Key>,
    /// How long one of its connection IDs lives before it is retired.
    pub(crate) cid_lifetime: Option<Duration>,
    /// The largest UDP payload it takes from a peer.
    pub(crate) max_udp_payload_size: VarInt,
    /// The QUIC versions it speaks, the first the one it prefers.
    pub(crate) supported_versions: Vec<u32>,
    /// Whether it takes packets whose fixed bit is clear (RFC 9287).
    pub(crate) grease_quic_bit: bool,
    /// Whether it answers a packet of no connection it knows with a
    /// stateless reset (RFC 9000 section 10.3, a MAY).
    pub(crate) stateless_reset: bool,
    /// The least time between two stateless resets it sends.
    pub(crate) min_reset_interval: Duration,
}

impl EndpointConfig {
    /// The configuration of an endpoint that speaks `versions`, the first
    /// the one it prefers, with keys drawn for it.
    ///
    /// # Errors
    ///
    /// [`Misconfigured::Unmade`] or [`Misconfigured::Unkeyed`], where its
    /// keys could not be made.
    pub fn new(versions: Vec<u32>) -> Result<Self, Misconfigured> {
        Ok(Self {
            reset_key: Arc::new(drawn_mac_key(KeyKind::QuicReset)?),
            cid_key: Arc::new(drawn_mac_key(KeyKind::QuicConnectionId)?),
            cid_lifetime: None,
            // Ethernet's MTU less the IP and UDP headers.
            max_udp_payload_size: (1500u32 - 28).into(),
            supported_versions: versions,
            grease_quic_bit: true,
            stateless_reset: true,
            min_reset_interval: Duration::from_millis(20),
        })
    }

    /// How long one of its own connection IDs lives before the connection
    /// that holds it retires it; never, by default.
    pub fn cid_lifetime(&mut self, lifetime: Option<Duration>) -> &mut Self {
        self.cid_lifetime = lifetime;
        self
    }

    /// The largest UDP payload it takes from a peer, without the UDP and
    /// IP headers: at least 1,200 bytes (RFC 9000 section 14).
    ///
    /// 1,472 by default, the largest an Ethernet frame of 1,500 bytes
    /// carries; a larger one costs a larger buffer for every datagram
    /// received.
    ///
    /// # Errors
    ///
    /// [`Misconfigured::OutOfBounds`] outside 1,200 to 65,527.
    pub fn max_udp_payload_size(&mut self, value: u16) -> Result<&mut Self, Misconfigured> {
        if !(1200..=65_527).contains(&value) {
            return Err(Misconfigured::OutOfBounds);
        }
        self.max_udp_payload_size = value.into();
        Ok(self)
    }

    /// The largest UDP payload it takes from a peer, which a receive buffer
    /// is sized by.
    #[must_use]
    pub fn get_max_udp_payload_size(&self) -> u64 {
        self.max_udp_payload_size.into()
    }

    /// Whether it answers a short header of no connection it knows with a
    /// stateless reset; on by default. The link attestation's endpoints
    /// send none (D-20261224-1337, section 4, the pre-filter's step 5): a peer
    /// that lost its state waits out its idle timeout.
    pub fn stateless_reset(&mut self, value: bool) -> &mut Self {
        self.stateless_reset = value;
        self
    }
}

impl fmt::Debug for EndpointConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EndpointConfig")
            .field("cid_lifetime", &self.cid_lifetime)
            .field("max_udp_payload_size", &self.max_udp_payload_size)
            .field("supported_versions", &self.supported_versions)
            .field("grease_quic_bit", &self.grease_quic_bit)
            .field("stateless_reset", &self.stateless_reset)
            .field("min_reset_interval", &self.min_reset_interval)
            .finish_non_exhaustive()
    }
}

/// What the connections an endpoint accepts are configured with.
#[derive(Clone)]
pub struct ServerConfig {
    /// The transport's configuration of every connection it accepts.
    pub(crate) transport: Arc<TransportConfig>,
    /// Their cryptography: the links whose versions it answers.
    pub(crate) crypto: Cryptography,
    /// The key its Retry tokens are sealed under, drawn for it.
    pub(crate) token_key: Arc<Key>,
    /// When it was made: what a Retry token's time is counted from.
    pub(crate) epoch: Instant,
    /// How long a Retry token is taken after it was issued.
    pub(crate) retry_token_lifetime: Duration,
    /// Whether a client may move to another address.
    pub(crate) migration: bool,
    /// The IPv4 address it asks its clients to move to, where it has one.
    pub(crate) preferred_address_v4: Option<SocketAddrV4>,
    /// The IPv6 address it asks its clients to move to, where it has one.
    pub(crate) preferred_address_v6: Option<SocketAddrV6>,
    /// How many connection attempts may wait for the program at once.
    pub(crate) max_incoming: usize,
    /// How many bytes are kept for one attempt while it waits.
    pub(crate) incoming_buffer_size: u64,
    /// How many bytes are kept for every attempt that waits, together.
    pub(crate) incoming_buffer_size_total: u64,
}

impl ServerConfig {
    /// The configuration of connections accepted with `crypto`, its Retry
    /// tokens' key drawn for it, its epoch `now`.
    ///
    /// # Errors
    ///
    /// [`Misconfigured::Unmade`], where the key could not be drawn.
    pub fn new(crypto: Cryptography, now: Instant) -> Result<Self, Misconfigured> {
        let token_key = random::key(KeyKind::QuicRetryToken)?;
        Ok(Self {
            transport: Arc::new(TransportConfig::default()),
            crypto,
            token_key: Arc::new(token_key),
            epoch: now,
            retry_token_lifetime: Duration::from_secs(15),
            migration: true,
            preferred_address_v4: None,
            preferred_address_v6: None,
            max_incoming: 1 << 16,
            incoming_buffer_size: 10 << 20,
            incoming_buffer_size_total: 100 << 20,
        })
    }

    /// The transport's configuration of every connection it accepts.
    pub fn transport_config(&mut self, transport: Arc<TransportConfig>) -> &mut Self {
        self.transport = transport;
        self
    }

    /// How long a Retry token is taken after it was issued; 15 seconds by
    /// default.
    pub fn retry_token_lifetime(&mut self, value: Duration) -> &mut Self {
        self.retry_token_lifetime = value;
        self
    }

    /// Whether a client may move to another address (RFC 9000 section 9),
    /// as one that changes networks or whose NAT changes its mapping does;
    /// allowed by default.
    pub fn migration(&mut self, value: bool) -> &mut Self {
        self.migration = value;
        self
    }

    /// The IPv4 address it asks its clients to move to once connected (RFC
    /// 9000 section 9.6).
    pub fn preferred_address_v4(&mut self, address: Option<SocketAddrV4>) -> &mut Self {
        self.preferred_address_v4 = address;
        self
    }

    /// The IPv6 address it asks its clients to move to once connected.
    pub fn preferred_address_v6(&mut self, address: Option<SocketAddrV6>) -> &mut Self {
        self.preferred_address_v6 = address;
        self
    }

    /// How many connection attempts ([`crate::Incoming`]) may wait for the
    /// program at once; another is refused while as many wait. 65,536 by
    /// default: with datagrams of 1,500 bytes, under 100 MiB.
    pub fn max_incoming(&mut self, max_incoming: usize) -> &mut Self {
        self.max_incoming = max_incoming;
        self
    }

    /// Whether it asks its clients to move to an address of its own.
    pub(crate) fn has_preferred_address(&self) -> bool {
        self.preferred_address_v4.is_some() || self.preferred_address_v6.is_some()
    }

    /// How long after its epoch `now` is; nought before it.
    pub(crate) fn since_epoch(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.epoch)
    }
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerConfig")
            .field("transport", &self.transport)
            .field("crypto", &self.crypto)
            .field("retry_token_lifetime", &self.retry_token_lifetime)
            .field("migration", &self.migration)
            .field("preferred_address_v4", &self.preferred_address_v4)
            .field("preferred_address_v6", &self.preferred_address_v6)
            .field("max_incoming", &self.max_incoming)
            .field("incoming_buffer_size", &self.incoming_buffer_size)
            .field(
                "incoming_buffer_size_total",
                &self.incoming_buffer_size_total,
            )
            .finish_non_exhaustive()
    }
}

/// What a connection an endpoint starts is configured with.
#[derive(Clone)]
pub struct ClientConfig {
    /// The transport's configuration.
    pub(crate) transport: Arc<TransportConfig>,
    /// The cryptography: the link it starts on.
    pub(crate) crypto: Cryptography,
    /// The QUIC version it starts with.
    pub(crate) version: u32,
}

impl ClientConfig {
    /// The configuration of a connection started with `crypto`, in the
    /// version of the link it starts with.
    #[must_use]
    pub fn new(crypto: Cryptography) -> Self {
        let version = crypto.starting().version().number();
        Self {
            transport: Arc::new(TransportConfig::default()),
            crypto,
            version,
        }
    }

    /// The transport's configuration.
    pub fn transport_config(&mut self, transport: Arc<TransportConfig>) -> &mut Self {
        self.transport = transport;
        self
    }

    /// The QUIC version it starts with.
    pub fn version(&mut self, version: u32) -> &mut Self {
        self.version = version;
        self
    }
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientConfig")
            .field("transport", &self.transport)
            .field("crypto", &self.crypto)
            .field("version", &self.version)
            .finish()
    }
}

/// A configuration refused, or its keys not made.
#[derive(Debug, Error)]
pub enum Misconfigured {
    /// A value outside the bounds the protocol or the implementation keeps.
    #[error("value exceeds supported bounds")]
    OutOfBounds,
    /// No key of the register's kind drawn.
    #[error(transparent)]
    Unmade(#[from] random::Unmade),
    /// OpenSSL would not hold a MAC's key.
    #[error(transparent)]
    Unkeyed(#[from] mac::Refused),
}

#[cfg(test)]
mod tests;
