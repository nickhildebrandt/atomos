// SPDX-License-Identifier: Apache-2.0

//! The fuzz targets' way past the binder of the link's pre-shared key
//! (CONTRIBUTING §7, "A reader behind an outer layer is fuzzed past it"):
//! the binder a starting end holding a contact key writes into its
//! `ClientHello` (RFC 8446 section 4.2.11.2), made for any `ClientHello`, so
//! that a target holding a contact key of its own binds what the fuzzer
//! made and the answering end reads it behind the binder. The key stays
//! inside this crate: what leaves is the binder, which anybody holding the
//! contact key can make. Behind the feature `harness`, which the crate's
//! manifest names `fuzzing-only` and no build root of the main workspace
//! turns on (C-CRYPTO-3, the `deps` stage's), the fuzz targets' alone.
//!
//! The binder's HMAC is OpenSSL's, called here, and not the crate's
//! [`crate::mac::Key`]: that key is pinned to [`policy::MAC`], SHA-256,
//! while the binder is the HMAC of the link's suite's hash, SHA-384, as
//! TLS 1.3 makes it.

use atomos_openssl::hash::hash;
use atomos_openssl::kdf;
use atomos_openssl::pkey::PKey;
use atomos_openssl::sign::Signer;
use atomos_secret::Bytes;

use super::ContactKey;
use crate::Refused;
use crate::policy;

/// The identity the link's pre-shared key is named by, which a
/// `ClientHello` offers with the binder [`binder`] makes: the answering end
/// checks the binder of this identity. A hello that offers no identity it
/// knows may be refused with the alert a binder that does not hold is
/// refused with, as OpenSSL 3.5's source does (RFC 9846 appendix F.6), so
/// that only a hello offering this one tells the binder's refusal apart.
pub const IDENTITY: &[u8] = super::handshake::IDENTITY;

/// The binder of the link of `contact` over `truncated`: a `ClientHello`'s
/// handshake message, its type and length first, up to the end of its
/// pre-shared key extension's identities -- its binders left out, its
/// lengths counting them (RFC 8446 section 4.2.11.2). It is the HMAC,
/// under the finished key of the external binder key the link's
/// pre-shared key makes, of the transcript's hash, by the hash of the
/// link's suite (RFC 8446 section 7.1): as long as that hash.
///
/// # Errors
///
/// Where OpenSSL refuses a derivation.
pub fn binder(contact: &ContactKey, truncated: &[u8]) -> Result<Vec<u8>, Refused> {
    let digest = policy::QUIC_PACKETS.link.digest();
    let length = digest.length();
    let psk = contact.psk()?;
    let mut early = Bytes::new(vec![0; length].into_boxed_slice());
    kdf::hkdf_extract(
        digest.md(),
        &vec![0; length],
        psk.expose_secret(),
        early.expose_secret_mut(),
    )?;
    let nothing = hash(digest.message_digest(), &[])?;
    let mut binder_key = Bytes::new(vec![0; length].into_boxed_slice());
    kdf::tls13_expand_label(
        digest.md(),
        early.expose_secret(),
        b"ext binder",
        &nothing,
        binder_key.expose_secret_mut(),
    )?;
    let mut finished = Bytes::new(vec![0; length].into_boxed_slice());
    kdf::tls13_expand_label(
        digest.md(),
        binder_key.expose_secret(),
        b"finished",
        &[],
        finished.expose_secret_mut(),
    )?;
    let transcript = hash(digest.message_digest(), truncated)?;
    let key = PKey::hmac(finished.expose_secret())?;
    let mut signer = Signer::new(digest.message_digest(), &key)?;
    signer.update(&transcript)?;
    Ok(signer.sign_to_vec()?)
}

#[cfg(test)]
mod tests {
    use atomos_secret::SecretBox;

    use super::{IDENTITY, binder};
    use crate::quic::{ContactKey, Handshake, Level, Link, Side};

    /// The contact key of `byte`s.
    fn contact(byte: u8) -> ContactKey {
        ContactKey::new(SecretBox::new(Box::new([byte; 32])))
    }

    /// The `ClientHello` a starting end of `contact`'s link sends first, and
    /// where its one binder begins: the message ends in the binders' length
    /// (two bytes), the binder's (one) and the binder.
    fn hello(contact: &ContactKey) -> (Vec<u8>, usize) {
        let link = Link::new(contact).expect("a link");
        let mut client = Handshake::new(&link, Side::Client, b"client".to_vec()).expect("a client");
        let (level, hello) = client.outgoing().expect("a first flight");
        assert_eq!(level, Level::Initial);
        assert_eq!(hello[0], 1, "a ClientHello");
        let length =
            usize::from(hello[1]) << 16 | usize::from(hello[2]) << 8 | usize::from(hello[3]);
        assert_eq!(hello.len(), 4 + length, "the message whole");
        let at = hello.len() - 48;
        assert_eq!(
            &hello[at - 3..at],
            &[0x00, 0x31, 0x30],
            "one binder of 48 bytes, last"
        );
        (hello, at)
    }

    /// Verifies: the fuzz targets' way past the binder. Technique:
    /// differential, against OpenSSL's own starting end. Oracle: the
    /// binder OpenSSL wrote into its `ClientHello` under the same contact
    /// key is the one made here over the message up to its binders.
    #[test]
    fn the_binder_is_the_one_the_link_s_starting_end_writes() {
        let key = contact(7);
        let (hello, at) = hello(&key);
        let made = binder(&key, &hello[..at - 3]).expect("a binder");
        assert_eq!(made, &hello[at..]);
    }

    /// Verifies: what the binder lets through. Technique: equivalence
    /// partitioning -- a `ClientHello` changed, then bound anew or not, and
    /// bound anew under another contact key. Oracle: the link's answering
    /// end (OpenSSL's), which answers the one bound anew under its own key
    /// with its `ServerHello` and refuses the others.
    #[test]
    fn a_changed_client_hello_bound_anew_is_answered_and_unbound_is_refused() {
        let key = contact(7);
        let link = Link::new(&key).expect("a link");
        let (mut hello, at) = hello(&key);
        // A byte of the client's random.
        hello[10] ^= 0x01;
        let mut unbound =
            Handshake::new(&link, Side::Server, b"server".to_vec()).expect("a server");
        assert!(unbound.read(&hello).is_err(), "a binder that does not hold");
        let foreign = binder(&contact(8), &hello[..at - 3]).expect("a binder");
        hello[at..].copy_from_slice(&foreign);
        let mut other = Handshake::new(&link, Side::Server, b"server".to_vec()).expect("a server");
        assert!(other.read(&hello).is_err(), "a binder under another key");
        let made = binder(&key, &hello[..at - 3]).expect("a binder");
        hello[at..].copy_from_slice(&made);
        let mut bound = Handshake::new(&link, Side::Server, b"server".to_vec()).expect("a server");
        assert_eq!(bound.read(&hello).ok(), Some(false));
        assert_eq!(
            bound.outgoing().map(|(level, _)| level),
            Some(Level::Initial),
            "its ServerHello"
        );
        assert!(bound.handshake_keys().expect("derived").is_some());
    }

    /// Verifies: what `read_quic_handshake` holds a bound `ClientHello` to.
    /// Technique: differential, against OpenSSL's starting and answering
    /// ends. Oracle: the identity OpenSSL's starting end offers before its
    /// one binder is [`IDENTITY`], and its answering end refuses a binder
    /// that does not hold with `decrypt_error` (RFC 8446 section 6.2, 51).
    #[test]
    fn the_link_offers_the_identity_named_and_a_binder_not_held_is_a_decrypt_error() {
        let key = contact(7);
        let (mut hello, at) = hello(&key);
        // Before the binders' length (two bytes) and the binder's (one):
        // the identity's obfuscated age (four), after the identity.
        let offered = at - 3 - 4;
        assert_eq!(&hello[offered - IDENTITY.len()..offered], IDENTITY);
        let length = u16::try_from(IDENTITY.len()).expect("a short identity");
        assert_eq!(
            &hello[offered - IDENTITY.len() - 2..offered - IDENTITY.len()],
            &length.to_be_bytes()
        );
        hello[at] ^= 0x01;
        let link = Link::new(&key).expect("a link");
        let mut server = Handshake::new(&link, Side::Server, b"server".to_vec()).expect("a server");
        let failed = server
            .read(&hello)
            .expect_err("a binder that does not hold");
        assert_eq!(failed.alert(), Some(51));
    }
}
