// SPDX-License-Identifier: Apache-2.0

//! Secrets in memory: the key every seal and derivation of this crate takes,
//! and a secret of any length -- a MAC's key, a key read from base64 --
//! each kept in a box that wipes it and prints nothing of it, and the one
//! comparison of secret bytes, in constant time (the standard's section
//! 3.7).

use secrecy::SecretBox;

/// How long a key is, in bytes: 256 bits, the one size every seal and
/// derivation of atomos's own uses.
pub const KEY: usize = 32;

/// A key of [`KEY`] bytes, wiped when it goes and never printed.
pub type Key = SecretBox<[u8; KEY]>;

/// Secret bytes of any length, wiped when they go and never printed.
pub type Bytes = SecretBox<[u8]>;

/// `bytes`, copied into [`Bytes`]: for a secret a test or a protocol hands
/// over as it is. Where the bytes are this crate's to make, it makes them
/// in the box.
#[must_use]
pub fn bytes(bytes: &[u8]) -> Bytes {
    SecretBox::from(Box::<[u8]>::from(bytes))
}

/// Whether `one` and `other` are the same bytes, in a time that depends on
/// their length alone: the comparison of a MAC, a tag or a secret, which a
/// comparison that stops at the first difference would tell an attacker
/// byte by byte. Bytes of two lengths are not the same, said at once: a
/// length is no secret.
#[must_use]
pub fn equal(one: &[u8], other: &[u8]) -> bool {
    one.len() == other.len() && openssl::memcmp::eq(one, other)
}

#[cfg(test)]
mod tests {
    use secrecy::{ExposeSecret as _, SecretBox};

    use super::{KEY, Key, bytes, equal};

    #[test]
    fn the_same_bytes_are_equal_and_any_other_bytes_are_not() {
        assert!(equal(b"", b""));
        assert!(equal(b"a tag", b"a tag"));
        assert!(!equal(b"a tag", b"a tab"));
        // Of two lengths, whatever the shorter is a prefix of.
        assert!(!equal(b"a tag", b"a ta"));
        assert!(!equal(b"", b"a"));
    }

    #[test]
    fn a_key_says_nothing_of_itself_when_it_is_printed() {
        let key: Key = SecretBox::new(Box::new([7; KEY]));
        assert_eq!(key.expose_secret().len(), 32);
        let printed = format!("{key:?}");
        assert!(!printed.contains('7'), "{printed}");
        let copied = bytes(b"shared secret");
        assert_eq!(copied.expose_secret(), b"shared secret");
        let printed = format!("{copied:?}");
        assert!(!printed.contains("shared"), "{printed}");
    }
}
