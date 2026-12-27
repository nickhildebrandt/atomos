// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/token.rs), under the MIT licence or the
// Apache License 2.0; its notice is in this crate's ATTRIBUTION.md. atomos's
// own: the Retry token alone, sealed by atomos's one seal; the stateless
// reset token by atomos's one MAC.

//! The Retry token (RFC 9000 section 8.1.2) -- what a server's Retry hands
//! a client, sealed under the server's key, so that the client's next
//! Initial proves it receives at the address it sends from -- and the
//! stateless reset token (section 10.3).
//!
//! A Retry token holds the client's address and port, the destination ID
//! of its first Initial and the millisecond it was issued at, sealed by
//! [`atomos_cryptography::seal`] (AES-256-GCM-SIV under a random nonce),
//! bound to what it is. `NEW_TOKEN`'s tokens, which let a client skip the
//! Retry on its next connection, are not taken (this crate's
//! ATTRIBUTION.md, "Not taken"): an atomos server validates an address by
//! its Retry.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
};

use atomos_cryptography::{mac, seal, secret};
use atomos_secret::Key;
use bytes::{Buf, BufMut};

use crate::{
    Duration, RESET_TOKEN_SIZE,
    coding::{ReadCoded, WriteCoded},
    shared::ConnectionId,
};

/// What every Retry token is sealed bound to: what it is, so that no other
/// sealing under the same key opens as one.
const ABOUT: &[u8] = b"atomos-quic retry token";

/// What a Retry token holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RetryToken {
    /// The client's address and port.
    pub(crate) address: SocketAddr,
    /// The destination ID of the client's first Initial.
    pub(crate) orig_dst_cid: ConnectionId,
    /// When it was issued, to the millisecond: how long after its server's
    /// configuration was made ([`crate::ServerConfig`]), whose key alone
    /// opens it.
    pub(crate) issued: Duration,
}

/// A Retry token that could not be sealed: no nonce, or a cipher that
/// refused.
#[derive(Debug, thiserror::Error)]
#[error("the Retry token could not be sealed")]
pub(crate) struct Unsealed(#[from] seal::Error);

impl RetryToken {
    /// The token sealed under `key`.
    pub(crate) fn encode(&self, key: &Key) -> Result<Vec<u8>, Unsealed> {
        let mut plain = Vec::new();
        encode_address(&mut plain, self.address);
        self.orig_dst_cid.encode_long(&mut plain);
        encode_milliseconds(&mut plain, self.issued);
        Ok(seal::seal(key, &plain, ABOUT)?)
    }

    /// The token `sealed` holds, where it opens under `key` and reads
    /// whole.
    pub(crate) fn decode(key: &Key, sealed: &[u8]) -> Option<Self> {
        let plain = seal::unseal(key, sealed, ABOUT).ok()?;
        let mut reader = plain.expose_secret().as_slice();
        let token = Self {
            address: decode_address(&mut reader)?,
            orig_dst_cid: ConnectionId::decode_long(&mut reader)?,
            issued: decode_milliseconds(&mut reader)?,
        };
        // Bytes left over are no token of this server's making.
        reader.is_empty().then_some(token)
    }

    /// Whether it was issued at most `lifetime` before `now`.
    pub(crate) fn is_fresh(&self, lifetime: Duration, now: Duration) -> bool {
        self.issued <= now
            && self
                .issued
                .checked_add(lifetime)
                .is_some_and(|expires| now <= expires)
    }
}

/// Writes `address`: its IP address, then its port.
fn encode_address(buffer: &mut Vec<u8>, address: SocketAddr) {
    match address.ip() {
        IpAddr::V4(ip) => {
            buffer.put_u8(0);
            buffer.put_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            buffer.put_u8(1);
            buffer.put_slice(&ip.octets());
        }
    }
    buffer.put_u16(address.port());
}

/// Reads what [`encode_address`] wrote.
fn decode_address<B: Buf>(buffer: &mut B) -> Option<SocketAddr> {
    let ip = match buffer.get::<u8>().ok()? {
        0 => IpAddr::V4(buffer.get().ok()?),
        1 => IpAddr::V6(buffer.get().ok()?),
        _ => return None,
    };
    let port = buffer.get().ok()?;
    Some(SocketAddr::new(ip, port))
}

/// Writes `time` as whole milliseconds; a time beyond 2^64 of them as the
/// most.
fn encode_milliseconds(buffer: &mut Vec<u8>, time: Duration) {
    buffer.write::<u64>(u64::try_from(time.as_millis()).unwrap_or(u64::MAX));
}

/// Reads what [`encode_milliseconds`] wrote.
fn decode_milliseconds<B: Buf>(buffer: &mut B) -> Option<Duration> {
    Some(Duration::from_millis(buffer.get::<u64>().ok()?))
}

/// A stateless reset token (RFC 9000 section 10.3): what lets an end that
/// lost a connection's state tell its peer so, the MAC of the connection
/// ID under the endpoint's reset key, truncated.
#[derive(Clone, Copy, Hash)]
#[expect(
    clippy::derived_hash_with_manual_eq,
    reason = "the manual PartialEq compares in constant time what the derived Hash hashes"
)]
pub(crate) struct ResetToken([u8; RESET_TOKEN_SIZE]);

// The MAC is at least as long as a token.
const _: () = assert!(mac::LENGTH >= RESET_TOKEN_SIZE);

impl ResetToken {
    /// The token of `id` under `key`.
    pub(crate) fn new(key: &mac::Key, id: &ConnectionId) -> Result<Self, mac::Refused> {
        let signature = key.sign(id)?;
        let mut token = [0; RESET_TOKEN_SIZE];
        for (slot, byte) in token.iter_mut().zip(&signature) {
            *slot = *byte;
        }
        Ok(Self(token))
    }
}

impl PartialEq for ResetToken {
    fn eq(&self, other: &Self) -> bool {
        secret::equal(&self.0, &other.0)
    }
}

impl Eq for ResetToken {}

impl From<[u8; RESET_TOKEN_SIZE]> for ResetToken {
    fn from(token: [u8; RESET_TOKEN_SIZE]) -> Self {
        Self(token)
    }
}

impl std::ops::Deref for ResetToken {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

/// Withholds the token: whoever holds it can end the connection it names.
impl fmt::Debug for ResetToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ResetToken(..)")
    }
}

#[cfg(test)]
mod tests;
