// SPDX-License-Identifier: Apache-2.0

//! The link's TLS handshake as its answering end reads a starter's CRYPTO
//! bytes (§7: every parser boundary; roadmap M4.189): what a
//! keyholder's Initial carries, down to OpenSSL's reading of a ClientHello
//! through atomos-openssl's QUIC callbacks, in pieces as long as the
//! input's first byte says. The handshake reads on or fails, and a failure
//! holds; it never completes, as no input made before the run's own key
//! exchange can carry its Finished; what it writes comes at its levels in
//! order across the run.
//!
//! Checksums: the binder of the ClientHello's pre-shared key, an HMAC under
//! a key derived from the contact key, which OpenSSL checks before it
//! answers, applied by `bound` under the target's own contact key: each
//! input is read as it came, and again with every binder of its first
//! ClientHello written as a keyholder writes it. A ClientHello so bound
//! that offers the link's identity among the first 16, as many as OpenSSL
//! reads, is never refused with the alert OpenSSL
//! refuses a binder with, `decrypt_error`, while the handshake has read no
//! byte past it: were the binder's derivation to part from the link's, the
//! seeds bound anew would fail, not pass the layer by no more. (A hello of
//! no identity the answering end knows is refused with that alert too, as
//! if its binder had failed, RFC 9846 appendix F.6: it is not held so.)
//! The AEAD tag of the
//! Initial packet that carries the CRYPTO bytes is passed: the target hands
//! the handshake those bytes itself.

use std::sync::OnceLock;

use atomos_cryptography::quic::harness::{IDENTITY, binder};
use atomos_cryptography::quic::{ContactKey, Handshake, Link, Side};
use atomos_secret::SecretBox;

/// A handshake message's type of a ClientHello (RFC 9846 section 4).
const CLIENT_HELLO: u8 = 1;

/// The alert OpenSSL ends a handshake with whose binder does not hold (RFC
/// 9846 sections 4.3.11 and 6.2): of a ClientHello that offers an identity
/// the answering end knows, the binder's alone.
const DECRYPT_ERROR: u8 = 51;

/// How many of a ClientHello's pre-shared keys' identities OpenSSL reads
/// before it gives up looking for one it knows (`MAX_PRE_SHARED_KEYS` of
/// its `ssl/statem/extensions_srvr.c`): the link's identity offered after
/// them is not found.
const IDENTITIES_READ: usize = 16;

/// The extension that carries the pre-shared key and its binders (RFC 9846
/// section 4.3.11).
const PRE_SHARED_KEY: u16 = 41;

/// The target's contact key.
fn contact() -> &'static ContactKey {
    static CONTACT: OnceLock<ContactKey> = OnceLock::new();
    CONTACT.get_or_init(|| ContactKey::new(SecretBox::new(Box::new([0x5a; 32]))))
}

/// The link of the target's contact key.
fn link() -> &'static Link {
    static LINK: OnceLock<Link> = OnceLock::new();
    LINK.get_or_init(|| Link::new(contact()).expect("the link"))
}

/// The bytes of `message` from `at`, a length of `width` bytes and what it
/// counts: the place after them, where they are all there.
fn skip(message: &[u8], at: usize, width: usize) -> Option<usize> {
    let length = message
        .get(at..at.checked_add(width)?)?
        .iter()
        .fold(0_usize, |length, byte| length << 8 | usize::from(*byte));
    let end = at.checked_add(width)?.checked_add(length)?;
    (end <= message.len()).then_some(end)
}

/// `bytes` with every binder of the ClientHello they begin with written as
/// the link of the target's contact key binds it (RFC 9846 section
/// 4.3.11.2), its other bytes as they came: where they begin with a whole
/// ClientHello whose extensions are laid out as the format says and one of
/// them carries binders of the hash's length.
fn bound(bytes: &[u8]) -> Option<Bound> {
    if bytes.first() != Some(&CLIENT_HELLO) {
        return None;
    }
    let end = skip(bytes, 1, 3)?;
    // The version and the random, then the session's ID, the suites and
    // the compressions.
    let at = skip(bytes, 4 + 2 + 32, 1)?;
    let at = skip(bytes, at, 2)?;
    let at = skip(bytes, at, 1)?;
    let extensions = skip(bytes, at, 2)?.min(end);
    let mut at = at + 2;
    while at < extensions {
        let kind = u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]);
        let next = skip(bytes, at + 2, 2)?;
        if kind == PRE_SHARED_KEY {
            // The identities, each a length of two bytes, the identity and
            // its obfuscated age of four; then the binders, each a byte's
            // length.
            let identities = skip(bytes, at + 4, 2)?;
            let mut offers_the_link = false;
            let mut place = at + 6;
            let mut index = 0;
            while place < identities {
                let identity = skip(bytes, place, 2)?;
                offers_the_link |=
                    index < IDENTITIES_READ && bytes.get(place + 2..identity) == Some(IDENTITY);
                place = identity.checked_add(4)?;
                index += 1;
            }
            let binders = skip(bytes, identities, 2)?;
            let made = binder(contact(), &bytes[..identities]).ok()?;
            let mut written = bytes.to_vec();
            let mut place = identities + 2;
            while place < binders {
                let following = skip(bytes, place, 1)?;
                if following - place - 1 == made.len() {
                    written[place + 1..following].copy_from_slice(&made);
                }
                place = following;
            }
            return Some(Bound {
                written,
                hello: end,
                offers_the_link,
            });
        }
        at = next;
    }
    None
}

/// A ClientHello bound by [`bound`].
struct Bound {
    /// The bytes, every binder written.
    written: Vec<u8>,
    /// Where the ClientHello ends.
    hello: usize,
    /// Whether it offers the identity of the link's pre-shared key among
    /// the identities OpenSSL reads.
    offers_the_link: bool,
}

/// How a read failed: the end of the piece it failed in, and the alert.
struct Failure {
    /// Where the piece the handshake failed in ends.
    through: usize,
    /// The alert the handshake ended with.
    alert: Option<u8>,
}

/// `bytes` read by a new answering end in pieces of `piece`: how it
/// failed, where it did.
fn read(piece: u8, bytes: &[u8]) -> Option<Failure> {
    let mut server =
        Handshake::new(link(), Side::Server, b"parameters".to_vec()).expect("an answering end");
    let mut last = None;
    let mut through = 0;
    for chunk in bytes.chunks(usize::from(piece).max(1)) {
        through += chunk.len();
        let read = server.read(chunk);
        // A Finished is made from this run's own key exchange: bytes made
        // before it cannot complete the handshake.
        assert!(!server.is_complete(), "complete without a Finished");
        if let Err(failed) = read {
            let again = server.read(chunk);
            assert!(again.is_err(), "a failed handshake reads nothing more");
            return Some(Failure {
                through,
                alert: failed.alert(),
            });
        }
        // Across the whole run: never a level below one written before.
        while let Some((level, _)) = server.outgoing() {
            assert!(last.is_none_or(|last| last <= level), "the levels in order");
            last = Some(level);
        }
    }
    None
}

/// One run: the bytes as what a starter sent, after the length of the
/// pieces it came in -- as they came, then bound anew where that changes
/// them. A bound ClientHello that offers the link's identity passes its
/// binder: the handshake does not end with `decrypt_error` in a piece that
/// ends within it.
fn exercise(data: &[u8]) {
    let Some((&piece, bytes)) = data.split_first() else {
        return;
    };
    let failure = read(piece, bytes);
    if let Some(Bound {
        written,
        hello,
        offers_the_link,
    }) = bound(bytes)
    {
        let failure = if written == bytes {
            failure
        } else {
            read(piece, &written)
        };
        if offers_the_link && let Some(Failure { through, alert }) = failure {
            assert!(
                through > hello || alert != Some(DECRYPT_ERROR),
                "a ClientHello bound by the link's key passes its binder"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
