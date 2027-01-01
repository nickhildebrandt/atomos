// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/cid_generator.rs`; one generator, eight random
//! bytes and the first eight of their HMAC-SHA-256 under the endpoint's key,
//! in place of the random one and the one keyed by a hash that is no MAC.
//!
//! The connection IDs an endpoint issues for its own end: each a random
//! nonce followed by the nonce's HMAC under the endpoint's key, truncated
//! ([`atomos_cryptography::mac`]), so that the endpoint knows an ID it
//! issued from one it did not without a table, and nobody without the key
//! can make one it would take for its own.

use std::sync::Arc;

use atomos_cryptography::{mac, random};

use crate::Duration;
use crate::shared::ConnectionId;

/// The length of the random part of an ID, in bytes.
const NONCE: usize = 8;

/// The length of the MAC's part of an ID, in bytes: 64 bits, so that an
/// ID guessed is taken for this endpoint's one time in 2^64.
const TAG: usize = 8;

// The MAC is at least as long as its truncation.
const _: () = assert!(mac::LENGTH >= TAG);

/// The length of every ID the generator issues.
pub(crate) const LENGTH: usize = NONCE + TAG;

atomos_error::error! {
    /// The connection ID was not issued by this endpoint.
    #[error("the connection ID was not issued by this endpoint")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct InvalidCid;
}

atomos_error::error! {
    /// No connection ID could be made: the machine produced no randomness,
    /// OpenSSL would not compute the MAC, or the ID drawn is one the endpoint
    /// routes already.
    #[derive(Debug)]
    pub enum Unmade {
        /// No randomness.
        #[error(transparent)]
        Unrandom(#[from] random::Unavailable),
        /// No MAC.
        #[error(transparent)]
        Unsigned(#[from] mac::Refused),
        /// The ID drawn is one the endpoint routes already.
        #[error("the connection ID drawn is one the endpoint routes already")]
        Taken,
    }
}

/// The generator of an endpoint's own connection IDs.
pub(crate) struct ConnectionIdGenerator {
    /// The key of the IDs' MAC, the endpoint's configuration's.
    key: Arc<mac::Key>,
    /// How long an ID lives before the connection retires it, where it
    /// does.
    lifetime: Option<Duration>,
}

impl std::fmt::Debug for ConnectionIdGenerator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ConnectionIdGenerator")
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

impl ConnectionIdGenerator {
    /// A generator under `key`, its IDs living `lifetime` where one is
    /// given.
    pub(crate) fn new(key: Arc<mac::Key>, lifetime: Option<Duration>) -> Self {
        Self { key, lifetime }
    }

    /// A new ID.
    pub(crate) fn generate_cid(&self) -> Result<ConnectionId, Unmade> {
        let nonce = random::public_array::<NONCE>()?;
        let tag: [u8; TAG] = self.key.sign_truncated(&nonce)?;
        let mut id = [0; LENGTH];
        let (front, back) = id.split_at_mut(NONCE);
        front.copy_from_slice(&nonce);
        back.copy_from_slice(&tag);
        Ok(ConnectionId::new(&id))
    }

    /// Whether `id` is one this endpoint issued: its tag the first
    /// [`TAG`] bytes of its nonce's MAC, compared in constant time. An ID
    /// of another length is refused before any MAC is made.
    pub(crate) fn validate(&self, id: &ConnectionId) -> Result<(), InvalidCid> {
        let (nonce, tag) = id.split_at_checked(NONCE).ok_or(InvalidCid)?;
        if tag.len() != TAG {
            return Err(InvalidCid);
        }
        match self.key.verify_truncated::<TAG>(nonce, tag) {
            Ok(true) => Ok(()),
            Ok(false) | Err(_) => Err(InvalidCid),
        }
    }

    /// The length of its IDs.
    #[expect(
        clippy::unused_self,
        reason = "the length is the generator's to say: an endpoint asks its generator, never a constant beside it"
    )]
    pub(crate) fn cid_len(&self) -> usize {
        LENGTH
    }

    /// How long an ID lives, where it is retired.
    pub(crate) fn cid_lifetime(&self) -> Option<Duration> {
        self.lifetime
    }
}

#[cfg(test)]
mod tests;
