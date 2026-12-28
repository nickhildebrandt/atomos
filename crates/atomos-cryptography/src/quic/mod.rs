// SPDX-License-Identifier: Apache-2.0

//! QUIC's cryptography for the link attestation between two atomos devices
//! (roadmap M4.189; the owner, 2026-12-24, D-20261224-1337): the
//! layer between the QUIC transport and OpenSSL's TLS that RFC 9001 asks of
//! every QUIC stack, over OpenSSL -- and the one layer of cryptographic code
//! that is atomos's own, by the owner's grant (CONTRIBUTING section 4, "never
//! home-made"), as every QUIC stack on OpenSSL writes it for itself (nginx,
//! `HAProxy`, ngtcp2's `crypto_ossl`). It negotiates nothing, and its packet
//! protection is RFC 9001's, held to RFC 9001 appendix A's vectors. The
//! project's keyed version ([`ContactKey::version`]) is not an RFC's: its
//! number, Initial salt and Retry key and nonce derived from the contact key
//! are the contactproof study's own construction (section 4.3), used as RFC
//! 9001 uses version 1's constants; its argument waits for the formal model
//! of the link attestation.
//!
//! - [`Handshake`]: the TLS 1.3 handshake inside QUIC, run by OpenSSL through
//!   its interface for third-party QUIC stacks, in the link's profile alone
//!   ([`crate::policy::LINK`]): an external pre-shared key from the
//!   project's contact key with a fresh hybrid key exchange (`psk_dhe_ke`,
//!   `SecP384r1MLKEM1024`), `TLS_AES_256_GCM_SHA384`, no certificate, no
//!   early data, no tickets; it answers the packet keys of each level it
//!   reaches.
//! - [`TrafficSecret`], [`PacketKey`], [`HeaderKey`]: the packet protection
//!   of a level (RFC 9001 section 5), its key update (section 6).
//! - [`Version`]: a QUIC version's Initial keys and Retry integrity tag;
//!   [`ContactKey::version`], the project's, whose constants are secret, so
//!   that a datagram nobody with the key made does not open (contactproof
//!   section 4.2).
//! - `harness`, behind the feature of its name, which no build root of the
//!   main workspace turns on (`fuzzing-only`, C-CRYPTO-3): the binder a
//!   keyholder writes into its `ClientHello`, the fuzz targets' way past
//!   it.
//!
//! No type of OpenSSL's leaves the module (decisions 0074 and 0261).

mod contact;
mod handshake;
#[cfg(feature = "harness")]
pub mod harness;
mod protection;
mod version;

pub use contact::{ContactKey, LENGTH as CONTACT_KEY_LENGTH};
pub use handshake::{Failed, Generation, Handshake, Level, Link};
pub use protection::{
    HeaderKey, Keys, PacketKey, Protection, SAMPLE_LENGTH, Suite, TAG_LENGTH, TrafficSecret,
    Unopened,
};
pub use version::Version;

/// The side of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The end that starts it.
    Client,
    /// The end that answers.
    Server,
}
