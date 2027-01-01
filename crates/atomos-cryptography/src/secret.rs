// SPDX-License-Identifier: Apache-2.0

//! The one comparison of secret bytes, in constant time (the standard's
//! section 3.7): of bytes ([`equal`]), and of two secrets as they are held
//! ([`equal_held`]), which a caller hands over whole rather than reading
//! them out to compare. The secrets themselves -- the box, the key, secret
//! bytes, a secret text and the buffer one is written into -- are
//! `atomos_secret`'s (decision 0156, amended 2026-12-22): a leaf on
//! `zeroize` alone, which crates that link no OpenSSL hold their secrets in
//! as well. This crate names them in its API and re-exports none of them
//! (§5d rule 11). An exposed secret compared by `==`, `!=`, `eq`, `ne` or
//! an assertion of equality is refused by rule C-SECRET-2 (CONTRIBUTING
//! §5d rule 55).

use atomos_secret::{Buffer, Form, SecretBox};

/// Whether `one` and `other` are the same bytes, in a time that depends on
/// their length alone: the comparison of a MAC, a tag or a secret, which a
/// comparison that stops at the first difference would tell an attacker
/// byte by byte. Bytes of two lengths are not the same, said at once: a
/// length is no secret.
#[must_use]
pub fn equal(one: &[u8], other: &[u8]) -> bool {
    one.len() == other.len() && atomos_openssl::memcmp::eq(one, other)
}

/// A secret as `atomos_secret` holds it, of bytes: a [`SecretBox`] of
/// bytes, of an array of bytes or of text -- `Bytes`, `Key`,
/// `SecretString` -- or a [`Buffer`]. Implemented here alone, for those:
/// its bytes are read inside this module, by `expose_secret`, and handed to
/// [`equal`].
pub trait Held: sealed::Exposed {}

impl<S: Form + AsRef<[u8]> + ?Sized> Held for SecretBox<S> {}

impl Held for Buffer {}

/// The reading [`Held`] is sealed by: a trait no other crate can name,
/// whose one method asks for a proof no other crate can make ([`Only`]),
/// so that no caller reads a secret's bytes but by `expose_secret` -- not
/// even through a generic bound on [`Held`], which would let it call the
/// method of a trait it cannot name.
mod sealed {
    use atomos_secret::{Buffer, Form, SecretBox};

    /// The proof that a reading of [`Exposed`] is this crate's own: its
    /// field is the parent module's alone, so no other crate makes one.
    #[derive(Debug)]
    pub struct Only(pub(super) ());

    /// A secret's bytes, read for [`super::equal`].
    pub trait Exposed {
        /// The secret's bytes: a text's are its UTF-8.
        fn exposed_bytes(&self, only: Only) -> &[u8];
    }

    impl<S: Form + AsRef<[u8]> + ?Sized> Exposed for SecretBox<S> {
        fn exposed_bytes(&self, _: Only) -> &[u8] {
            self.expose_secret().as_ref()
        }
    }

    impl Exposed for Buffer {
        fn exposed_bytes(&self, _: Only) -> &[u8] {
            self.expose_secret()
        }
    }
}

/// Whether the secrets `one` and `other` hold the same bytes, compared by
/// [`equal`] in a time that depends on their length alone: two secrets are
/// compared so, handed over as they are held -- a passphrase typed twice,
/// a code read back, a credential against the one kept -- and never read
/// out to be compared by `==`.
#[must_use]
pub fn equal_held(one: &impl Held, other: &impl Held) -> bool {
    equal(
        one.exposed_bytes(sealed::Only(())),
        other.exposed_bytes(sealed::Only(())),
    )
}

#[cfg(test)]
mod tests {
    use atomos_secret::{Buffer, Bytes, Key, SecretBox, SecretString};

    use super::{equal, equal_held};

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
    fn two_held_secrets_are_equal_where_their_bytes_are_and_of_any_holder() {
        let key = |byte: u8| Key::init_with_mut(|key| key.fill(byte));
        assert!(equal_held(&key(7), &key(7)));
        assert!(!equal_held(&key(7), &key(8)));
        let text = |text: &str| SecretString::from(text);
        assert!(equal_held(&text("hunter2"), &text("hunter2")));
        assert!(!equal_held(&text("hunter2"), &text("hunter3")));
        // Of two lengths, the shorter a prefix of the longer, and empty.
        assert!(!equal_held(&text("hunter2"), &text("hunter")));
        assert!(!equal_held(&text(""), &text("h")));
        assert!(equal_held(&text(""), &text("")));
        // Bytes against a buffer and a text: the same bytes, held each its
        // own way, and a text's bytes are its UTF-8.
        let bytes: Bytes = atomos_secret::bytes(b"hunter2");
        let buffer = Buffer::from(&b"hunter2"[..]);
        assert!(equal_held(&bytes, &buffer));
        assert!(equal_held(&buffer, &text("hunter2")));
        assert!(!equal_held(&Buffer::from(&b"hunter"[..]), &bytes));
        let array: SecretBox<[u8; 2]> = SecretBox::copied(&[0x68, 0x75]);
        assert!(equal_held(&array, &text("hu")));
        assert!(!equal_held(&array, &text("hv")));
    }
}
