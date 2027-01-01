// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/crypto.rs`; the traits replaced by concrete
//! types over `atomos-cryptography`'s QUIC provider, `CryptoError` and
//! `ExportKeyingMaterialError` named `Unprotected` and `Unexported`.
//!
//! The transport's cryptography, the QUIC provider of `atomos-cryptography`
//! alone ([`atomos_cryptography::quic`]; decisions 0074 and 0261): the
//! TLS 1.3 handshake inside QUIC by OpenSSL, RFC 9001's packet and header
//! protection and its key update, and a version's Initial keys and Retry
//! integrity tag.
//!
//! quinn-proto took its cryptography through traits that any provider
//! could implement. atomos has one provider, so the traits are types over
//! it: no second cryptography can be handed to an endpoint, by
//! construction.

use std::sync::Arc;

use atomos_cryptography::quic::{self as provider, Handshake, Level, Link, Side as Role};
use bytes::BytesMut;

use crate::{ConnectionId, Side, TransportError, transport_parameters::TransportParameters};

/// A key of each direction: what this end sends with and what it receives
/// with.
#[derive(Debug)]
pub(crate) struct KeyPair<T> {
    /// This end's, for what it sends.
    pub(crate) local: T,
    /// The peer's, for what this end receives.
    pub(crate) remote: T,
}

/// The keys of a packet number space, both ways: its headers' and its
/// packets'.
#[derive(Debug)]
pub(crate) struct Keys {
    /// The header protection keys.
    pub(crate) header: KeyPair<HeaderKey>,
    /// The packet protection keys.
    pub(crate) packet: KeyPair<PacketKey>,
}

impl From<provider::Keys> for Keys {
    fn from(keys: provider::Keys) -> Self {
        Self {
            header: KeyPair {
                local: HeaderKey(keys.local.header),
                remote: HeaderKey(keys.remote.header),
            },
            packet: KeyPair {
                local: PacketKey(keys.local.packet),
                remote: PacketKey(keys.remote.packet),
            },
        }
    }
}

atomos_error::error! {
    /// A packet whose protection did not open, or could not be laid: it is
    /// dropped as if it never came, or never went.
    #[error("the packet's protection did not open")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Unprotected;
}

/// A packet protection key (RFC 9001 section 5.3).
#[derive(Debug)]
pub(crate) struct PacketKey(provider::PacketKey);

impl PacketKey {
    /// Protects the packet `buffer` holds in place, as packet number
    /// `number`: its first `header_length` bytes are the header, then the
    /// payload, then room for the tag, which is written there.
    pub(crate) fn encrypt(
        &self,
        number: u64,
        buffer: &mut [u8],
        header_length: usize,
    ) -> Result<(), Unprotected> {
        let tag_at = buffer
            .len()
            .checked_sub(provider::TAG_LENGTH)
            .filter(|at| *at >= header_length)
            .ok_or(Unprotected)?;
        let (header, rest) = buffer.split_at_mut(header_length);
        let (payload, tag_room) = rest.split_at_mut(tag_at - header_length);
        // A seal OpenSSL refuses is a packet that is not sent.
        let sealed = self.0.seal(number, header, payload);
        let tag = sealed.ok().ok_or(Unprotected)?;
        tag_room.copy_from_slice(&tag);
        Ok(())
    }

    /// Opens `payload` in place, packet number `number` under `header`;
    /// the tag is cut off the payload once it checks.
    pub(crate) fn decrypt(
        &self,
        number: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), Unprotected> {
        let length = self
            .0
            .open(number, header, payload)
            .map_err(|_| Unprotected)?;
        payload.truncate(length);
        Ok(())
    }

    /// The length of the tag a protected packet carries.
    #[expect(
        clippy::unused_self,
        reason = "the tag's length is the key's to say, asked of the key a packet is protected under"
    )]
    pub(crate) fn tag_len(&self) -> usize {
        provider::TAG_LENGTH
    }

    /// How many packets may be protected under the key (RFC 9001 section
    /// 6.6).
    pub(crate) fn confidentiality_limit(&self) -> u64 {
        self.0.suite().confidentiality_limit()
    }

    /// How many packets may fail to open under the key before the
    /// connection ends (RFC 9001 section 6.6).
    pub(crate) fn integrity_limit(&self) -> u64 {
        self.0.suite().integrity_limit()
    }
}

/// A header protection key (RFC 9001 section 5.4).
#[derive(Debug)]
pub(crate) struct HeaderKey(provider::HeaderKey);

impl HeaderKey {
    /// Removes the header protection of `packet`, whose packet number
    /// begins at `number_at`; answers its first byte, unprotected, which
    /// says the packet number's length. A packet too short to hold the
    /// sample four bytes after `number_at` is refused (RFC 9001 section
    /// 5.4.2).
    pub(crate) fn decrypt(&self, number_at: usize, packet: &mut [u8]) -> Result<u8, Unprotected> {
        self.0
            .unprotect(number_at, packet)
            .map_err(|_| Unprotected)?;
        // The provider refuses an empty packet: there is a first byte.
        packet.first().copied().ok_or(Unprotected)
    }

    /// Protects the header of `packet`, whose packet number begins at
    /// `number_at`.
    pub(crate) fn encrypt(&self, number_at: usize, packet: &mut [u8]) -> Result<(), Unprotected> {
        self.0.protect(number_at, packet).map_err(|_| Unprotected)
    }

    /// The length of the sample header protection takes.
    pub(crate) fn sample_size(&self) -> usize {
        self.0.sample_length()
    }
}

/// The cryptography of the link between two atomos devices that an end
/// runs: the project's links, one for each contact key it answers, the
/// first the one it starts connections with (D-20261224-1337, section 4: both
/// keys of a transition are answered).
#[derive(Debug, Clone)]
pub struct Cryptography {
    /// The link connections start with.
    starting: Arc<Link>,
    /// The others the project's transition still answers.
    others: Vec<Arc<Link>>,
}

impl Cryptography {
    /// The cryptography of `link`, and of each of `others` the project's
    /// transition still answers.
    #[must_use]
    pub fn new(link: Arc<Link>, others: Vec<Arc<Link>>) -> Self {
        Self {
            starting: link,
            others,
        }
    }

    /// Every link it answers, the starting one first.
    fn links(&self) -> impl Iterator<Item = &Arc<Link>> {
        std::iter::once(&self.starting).chain(&self.others)
    }

    /// The version numbers its links speak, the first the one connections
    /// start with.
    #[must_use]
    pub fn versions(&self) -> Vec<u32> {
        self.links().map(|link| link.version().number()).collect()
    }

    /// The link that speaks `version`.
    pub(crate) fn link(&self, version: u32) -> Option<&Arc<Link>> {
        self.links().find(|link| link.version().number() == version)
    }

    /// The link connections start with.
    pub(crate) fn starting(&self) -> &Arc<Link> {
        &self.starting
    }

    /// The Initial keys of a connection of `version` whose client chose
    /// the destination ID `destination`, as `side` uses them.
    pub(crate) fn initial_keys(
        &self,
        version: u32,
        destination: &ConnectionId,
        side: Side,
    ) -> Option<Keys> {
        let link = self.link(version)?;
        link.version()
            .initial_keys(destination, role(side))
            .ok()
            .map(Keys::from)
    }

    /// The Retry integrity tag of the Retry packet `packet` of `version`,
    /// answering a client whose first destination ID was `original`.
    pub(crate) fn retry_tag(
        &self,
        version: u32,
        original: &ConnectionId,
        packet: &[u8],
    ) -> Option<[u8; 16]> {
        self.link(version)?
            .version()
            .retry_tag(original, packet)
            .ok()
    }
}

/// The provider's side of `side`.
fn role(side: Side) -> Role {
    match side {
        Side::Client => Role::Client,
        Side::Server => Role::Server,
    }
}

/// The TLS session of a connection: its handshake, the link it runs on,
/// and the 1-RTT secrets its next generations of keys are made from.
pub(crate) struct Session {
    /// The handshake, by OpenSSL.
    handshake: Handshake,
    /// The link it runs on.
    link: Arc<Link>,
    /// Which end it is.
    side: Side,
    /// The current generation of 1-RTT secrets, once the handshake made
    /// them.
    generation: Option<provider::Generation>,
    /// The level this end writes the handshake at.
    writing: Level,
    /// The handshake's bytes of a later level, waiting for the keys of
    /// that level to be taken first.
    waiting: Option<(Level, Vec<u8>)>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("side", &self.side)
            .field("handshake", &self.handshake)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// The session of `side` on `link`, sending `parameters`.
    pub(crate) fn new(
        link: Arc<Link>,
        side: Side,
        parameters: &TransportParameters,
    ) -> Result<Self, TransportError> {
        let mut encoded = Vec::new();
        parameters.write(&mut encoded);
        let handshake = Handshake::new(&link, role(side), encoded)?;
        Ok(Self {
            handshake,
            link,
            side,
            generation: None,
            writing: Level::Initial,
            waiting: None,
        })
    }

    /// The Initial keys under destination ID `destination`, as `side` uses
    /// them: after a Retry, a client's new ones.
    pub(crate) fn initial_keys(&self, destination: &ConnectionId, side: Side) -> Option<Keys> {
        self.link
            .version()
            .initial_keys(destination, role(side))
            .ok()
            .map(Keys::from)
    }

    /// Whether the handshake still runs.
    pub(crate) fn is_handshaking(&self) -> bool {
        !self.handshake.is_complete()
    }

    /// Runs the handshake on the peer's CRYPTO bytes; answers whether the
    /// peer's transport parameters came with them for the first time.
    pub(crate) fn read_handshake(&mut self, bytes: &[u8]) -> Result<bool, TransportError> {
        let had = self.handshake.peer_parameters().is_some();
        self.handshake.read(bytes)?;
        Ok(!had && self.handshake.peer_parameters().is_some())
    }

    /// The peer's transport parameters, once they came.
    pub(crate) fn transport_parameters(
        &self,
    ) -> Result<Option<TransportParameters>, TransportError> {
        let Some(mut bytes) = self.handshake.peer_parameters() else {
            return Ok(None);
        };
        TransportParameters::read(self.side, &mut bytes)
            .map(Some)
            .map_err(Into::into)
    }

    /// Appends to `buffer` the handshake's bytes of the level this end
    /// writes at; answers the keys of the next level once both of its
    /// secrets came, after which the bytes written are that level's.
    pub(crate) fn write_handshake(&mut self, buffer: &mut Vec<u8>) -> Option<Keys> {
        loop {
            let next = self.waiting.take().or_else(|| self.handshake.outgoing());
            match next {
                Some((level, bytes)) if level == self.writing => buffer.extend_from_slice(&bytes),
                Some(later) => {
                    self.waiting = Some(later);
                    break;
                }
                None => break,
            }
        }
        if !buffer.is_empty() {
            return None;
        }
        match self.writing {
            Level::Initial => {
                let keys = self.handshake.handshake_keys().ok().flatten()?;
                self.writing = Level::Handshake;
                Some(Keys::from(keys))
            }
            Level::Handshake => {
                let (keys, generation) = self.handshake.application_keys().ok().flatten()?;
                self.generation = Some(generation);
                self.writing = Level::Application;
                Some(Keys::from(keys))
            }
            Level::Application => None,
        }
    }

    /// The packet keys of the next 1-RTT generation (RFC 9001 section 6).
    pub(crate) fn next_1rtt_keys(&mut self) -> Option<KeyPair<PacketKey>> {
        let (write, read, next) = self.generation.as_ref()?.next().ok()?;
        self.generation = Some(next);
        Some(KeyPair {
            local: PacketKey(write),
            remote: PacketKey(read),
        })
    }

    /// Whether the Retry packet `header` and `payload` make, tag last, was
    /// made for a client whose first destination ID was `original`.
    pub(crate) fn is_valid_retry(
        &self,
        original: &ConnectionId,
        header: &[u8],
        payload: &[u8],
    ) -> bool {
        let mut packet = header.to_vec();
        packet.extend_from_slice(payload);
        self.link.version().retry_is_valid(original, &packet)
    }

    /// Fills `output` with keying material exported under `label` and
    /// `context` (RFC 9846 section 7.5), once the handshake is complete.
    pub(crate) fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &str,
        context: &[u8],
    ) -> Result<(), Unexported> {
        self.handshake
            .export(label, context, output)
            .map_err(|_| Unexported)
    }
}

/// The error a failed handshake closes its connection with: TLS's alert
/// as a `CRYPTO_ERROR` (RFC 9001 section 4.8), or `handshake_failure` where
/// it had none.
impl From<provider::Failed> for TransportError {
    fn from(failed: provider::Failed) -> Self {
        /// TLS's `handshake_failure` alert (RFC 9846 section 6.2).
        const HANDSHAKE_FAILURE: u8 = 40;
        Self {
            code: crate::TransportErrorCode::crypto(failed.alert().unwrap_or(HANDSHAKE_FAILURE)),
            frame: None,
            reason: crate::transport_error::reason::LINK_HANDSHAKE_FAILED.into(),
        }
    }
}

atomos_error::error! {
    /// Keying material asked for before the handshake was complete.
    #[error("keying material asked for before the handshake was complete")]
    #[derive(Debug, PartialEq, Eq)]
    pub struct Unexported;
}

#[cfg(test)]
mod tests;
