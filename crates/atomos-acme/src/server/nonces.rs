// SPDX-License-Identifier: Apache-2.0

//! The server's nonces (RFC 8555 section 6.5), which carry their own
//! validity: sixteen bytes the store draws, the second the nonce was handed
//! out, and an HMAC-SHA-256 over both by a key of the server's alone. A
//! nonce handed out is kept nowhere, so that no number of requests for one
//! makes the store keep anything; a nonce is good for the settings' lifetime
//! from its second, and the store keeps the ones spent until their lifetime
//! ends, when their time refuses them anyway.

use atomos_cryptography::base64::decode_url;
use atomos_cryptography::mac;
use jiff::{SignedDuration, Timestamp};

use crate::nonce::Nonce;

/// What the MAC is taken over before a nonce's bytes, so that no other MAC
/// by the same key is a nonce's.
const DOMAIN: &[u8] = b"atomos-acme nonce v1\0";

/// The bytes a nonce's draw has.
pub(super) const UNIQUE: usize = 16;

/// The bytes of a nonce's second: an `i64`, big-endian.
const SECOND: usize = 8;

/// The bytes of its MAC: HMAC-SHA-256's, the policy's.
const MAC: usize = mac::LENGTH;

/// A nonce read and found good: its draw, and when it runs out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Good {
    /// The bytes the store drew for it.
    pub(super) unique: [u8; UNIQUE],
    /// When it stops being good.
    pub(super) expires: Timestamp,
}

/// The nonce of the draw `unique`, handed out at `now`, its MAC by `key`.
///
/// # Errors
///
/// [`mac::Refused`], where OpenSSL would not MAC.
pub(super) fn mint(
    key: &mac::Key,
    unique: [u8; UNIQUE],
    now: Timestamp,
) -> Result<Nonce, mac::Refused> {
    let mut bytes = [0; UNIQUE + SECOND + MAC];
    let (signed, tag) = bytes.split_at_mut(UNIQUE + SECOND);
    let (draw, second) = signed.split_at_mut(UNIQUE);
    draw.copy_from_slice(&unique);
    second.copy_from_slice(&now.as_second().to_be_bytes());
    let mut message = key.message()?;
    message.update(DOMAIN)?;
    message.update(signed)?;
    tag.copy_from_slice(&message.finish::<MAC>()?);
    Ok(Nonce::new(&bytes))
}

/// `nonce`, where it is one `key` made and still good at `now` -- handed out
/// no later than `now` and no longer than `lifetime` before it.
#[must_use]
pub(super) fn good(
    key: &mac::Key,
    nonce: &Nonce,
    now: Timestamp,
    lifetime: SignedDuration,
) -> Option<Good> {
    let bytes = decode_url(nonce.as_str()).ok()?;
    if bytes.len() != UNIQUE + SECOND + MAC {
        return None;
    }
    let (signed, tag) = bytes.split_at(UNIQUE + SECOND);
    let held = key.message().and_then(|mut message| {
        message.update(DOMAIN)?;
        message.update(signed)?;
        message.verify::<MAC>(tag)
    });
    if !held.unwrap_or(false) {
        return None;
    }
    let (unique, second) = signed.split_at(UNIQUE);
    let issued = Timestamp::from_second(i64::from_be_bytes(second.try_into().ok()?)).ok()?;
    let expires = issued.checked_add(lifetime).ok()?;
    (issued <= now && now < expires).then_some(Good {
        unique: unique.try_into().ok()?,
        expires,
    })
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::base64::decode_url;
    use atomos_cryptography::mac;
    use jiff::{SignedDuration, Timestamp};

    use super::{Good, good, mint};
    use crate::nonce::Nonce;

    fn key(byte: u8) -> mac::Key {
        mac::Key::new(&atomos_secret::SecretBox::new(Box::new([byte; 32]))).expect("a key")
    }

    fn at(second: i64) -> Timestamp {
        Timestamp::from_second(second).expect("an instant")
    }

    /// Verifies: REQ-ACME-6. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_nonce_is_good_from_its_second_for_its_lifetime_and_by_its_key_alone() {
        let lifetime = SignedDuration::from_secs(60);
        let nonce = mint(&key(1), [7; 16], at(1_000)).expect("minted");
        let expected = Some(Good {
            unique: [7; 16],
            expires: at(1_060),
        });
        assert_eq!(good(&key(1), &nonce, at(1_000), lifetime), expected);
        assert_eq!(good(&key(1), &nonce, at(1_059), lifetime), expected);
        // Its lifetime's end, a second before its own, and another key's.
        assert_eq!(good(&key(1), &nonce, at(1_060), lifetime), None);
        assert_eq!(good(&key(1), &nonce, at(999), lifetime), None);
        assert_eq!(good(&key(2), &nonce, at(1_000), lifetime), None);
        // Any one byte changed, and a nonce of another length.
        let bytes = decode_url(nonce.as_str()).expect("base64url");
        for index in 0..bytes.len() {
            let mut changed = bytes.clone();
            changed[index] ^= 1;
            let changed = Nonce::new(&changed);
            assert_eq!(
                good(&key(1), &changed, at(1_000), lifetime),
                None,
                "{index}"
            );
        }
        let short = Nonce::new(&bytes[..bytes.len() - 1]);
        assert_eq!(good(&key(1), &short, at(1_000), lifetime), None);
        let unread = Nonce::read("AAAA").expect("a nonce");
        assert_eq!(good(&key(1), &unread, at(1_000), lifetime), None);
    }
}
