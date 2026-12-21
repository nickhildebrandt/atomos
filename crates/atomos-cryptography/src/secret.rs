// SPDX-License-Identifier: Apache-2.0

//! Secrets in memory: the box every secret of atomos's own is kept in, the
//! key every seal and derivation of this crate takes, a secret of any length
//! -- a MAC's key, a key read from base64 -- and a secret text, each wiped
//! when it goes and never printed, and the one comparison of secret bytes,
//! in constant time (the standard's section 3.7).
//!
//! [`SecretBox`] is atomos's own (decision 0156, in place of the `secrecy`
//! crate): a box on the heap, so that a secret is never moved and copied
//! about by value, wiped by `zeroize`'s volatile writes when it goes, and
//! read only by naming [`SecretBox::expose_secret`], which a review finds by
//! that word. It has no `Clone` but for a text, no `Display`, and a `Debug`
//! that says the type and nothing of the value.

use std::fmt;

use zeroize::Zeroize;

/// How long a key is, in bytes: 256 bits, the one size every seal and
/// derivation of atomos's own uses.
pub const KEY: usize = 32;

/// A secret, kept on the heap, wiped when it goes and never printed.
pub struct SecretBox<S: Zeroize + ?Sized> {
    secret: Box<S>,
}

/// A key of [`KEY`] bytes, wiped when it goes and never printed.
pub type Key = SecretBox<[u8; KEY]>;

/// Secret bytes of any length, wiped when they go and never printed.
pub type Bytes = SecretBox<[u8]>;

/// A secret text -- a passphrase, a password, a token -- wiped when it goes
/// and never printed.
pub type SecretString = SecretBox<str>;

impl<S: Zeroize + ?Sized> SecretBox<S> {
    /// `secret`, kept: the box it is already in becomes the secret's.
    #[must_use]
    pub fn new(secret: Box<S>) -> Self {
        Self { secret }
    }

    /// The secret, to be read: the one way to it, named so that every read
    /// is found by its word.
    #[must_use]
    pub fn expose_secret(&self) -> &S {
        &self.secret
    }

    /// The secret, to be written in place: where it is made inside its box,
    /// so that no copy of it is left outside.
    #[must_use]
    pub fn expose_secret_mut(&mut self) -> &mut S {
        &mut self.secret
    }
}

impl<S: Zeroize + Default> SecretBox<S> {
    /// A secret made in its box: `write` writes it into a value that is
    /// already the box's, so that it never exists outside.
    #[must_use]
    pub fn init_with_mut(write: impl FnOnce(&mut S)) -> Self {
        let mut secret = Self::default();
        write(secret.expose_secret_mut());
        secret
    }
}

impl<S: Zeroize + Default> Default for SecretBox<S> {
    fn default() -> Self {
        Self::new(Box::default())
    }
}

impl<S: Zeroize + ?Sized> From<Box<S>> for SecretBox<S> {
    fn from(secret: Box<S>) -> Self {
        Self::new(secret)
    }
}

impl From<String> for SecretString {
    /// The text's own buffer, where it holds the text exactly. A buffer
    /// with room to spare would be shrunk, which the allocator may do by
    /// moving the bytes and freeing the old place unwiped; the text is
    /// copied into a box of its size instead, and the buffer wiped whole.
    fn from(mut text: String) -> Self {
        if text.len() == text.capacity() {
            return Self::new(text.into_boxed_str());
        }
        let kept = Self::from(text.as_str());
        text.zeroize();
        kept
    }
}

impl From<&str> for SecretString {
    fn from(text: &str) -> Self {
        Self::new(Box::from(text))
    }
}

impl Clone for SecretString {
    fn clone(&self) -> Self {
        Self::from(self.expose_secret())
    }
}

impl<S: Zeroize + ?Sized> Drop for SecretBox<S> {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl<S: Zeroize + ?Sized> fmt::Debug for SecretBox<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SecretBox<{}>(withheld)",
            std::any::type_name::<S>()
        )
    }
}

/// `bytes`, copied into [`Bytes`]: for a secret a test or a protocol hands
/// over as it is. Where the bytes are this crate's to make, it makes them
/// in the box.
#[must_use]
pub fn bytes(bytes: &[u8]) -> Bytes {
    SecretBox::new(Box::from(bytes))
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
    use zeroize::Zeroize;

    use super::{Bytes, KEY, Key, SecretBox, SecretString, bytes, equal};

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
    fn a_secret_says_nothing_of_itself_when_it_is_printed() {
        let key: Key = SecretBox::new(Box::new([7; KEY]));
        assert_eq!(key.expose_secret().len(), 32);
        let printed = format!("{key:?}");
        assert_eq!(printed, "SecretBox<[u8; 32]>(withheld)");
        let copied = bytes(b"shared secret");
        assert_eq!(copied.expose_secret(), b"shared secret");
        let printed = format!("{copied:?}");
        assert!(!printed.contains("shared"), "{printed}");
        let text = SecretString::from("a passphrase");
        let printed = format!("{text:?}");
        assert_eq!(printed, "SecretBox<str>(withheld)");
    }

    #[test]
    fn a_secret_is_made_and_changed_inside_its_box() {
        let mut key = Key::init_with_mut(|key| key[0] = 1);
        assert_eq!(key.expose_secret()[..2], [1, 0]);
        key.expose_secret_mut()[1] = 2;
        assert_eq!(key.expose_secret()[..2], [1, 2]);
        assert_eq!(Key::default().expose_secret(), &[0; KEY]);
        let boxed: Bytes = SecretBox::from(Box::<[u8]>::from(&b"abc"[..]));
        assert_eq!(boxed.expose_secret(), b"abc");
    }

    #[test]
    fn a_text_is_kept_whichever_way_it_comes_and_a_copy_is_its_own() {
        let exact = "typed".to_owned();
        assert_eq!(exact.len(), exact.capacity());
        let owned = SecretString::from(exact);
        let borrowed = SecretString::from("typed");
        assert_eq!(owned.expose_secret(), borrowed.expose_secret());
        // A buffer with room to spare: copied out, never shrunk in place.
        let mut roomy = String::with_capacity(64);
        roomy.push_str("typed");
        assert!(roomy.capacity() > roomy.len());
        let copied = SecretString::from(roomy);
        assert_eq!(copied.expose_secret(), "typed");
        let copy = owned.clone();
        drop(owned);
        assert_eq!(copy.expose_secret(), "typed");
    }

    /// A secret whose wiping is seen: the flag it sets when it is wiped,
    /// held outside it.
    struct Watched<'a>(&'a std::cell::Cell<bool>);

    impl Zeroize for Watched<'_> {
        fn zeroize(&mut self) {
            self.0.set(true);
        }
    }

    #[test]
    fn a_secret_is_wiped_when_it_goes_and_not_before() {
        let wiped = std::cell::Cell::new(false);
        let secret = SecretBox::new(Box::new(Watched(&wiped)));
        assert!(!wiped.get());
        drop(secret);
        assert!(wiped.get());
    }
}
