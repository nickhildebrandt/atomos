// SPDX-License-Identifier: Apache-2.0

//! A secret in memory, the one way: the box every secret of atomos's own is
//! held in ([`SecretBox`], decision 0156), the key every seal and derivation
//! takes ([`Key`]), a secret of any length ([`Bytes`]), a secret text
//! ([`SecretString`]) and secret bytes read in place up to a bound
//! ([`Bounded`]) -- each wiped when it goes and never printed (decision
//! 0074) -- and the one reader of a credential systemd hands a service
//! ([`credential`]).
//!
//! [`SecretBox`] is a box on the heap, so that a secret is never moved and
//! copied about by value, wiped by `zeroize`'s volatile writes when it goes,
//! and read only by naming [`SecretBox::expose_secret`], which a review finds
//! by that word. It has no `Clone` but for a text, no `Display`, no
//! `PartialEq` -- secrets are compared in constant time, by
//! `atomos_cryptography::secret::equal` -- and a `Debug` that says the type
//! and nothing of the value.
//!
//! This crate is a leaf on `zeroize` and `thiserror` alone -- nothing of
//! this project and no OpenSSL -- so that every crate holds its
//! secrets in the same type: PID 1's system calls, the login daemon and the
//! polkit agent, which link no OpenSSL, as much as the vault. It is the one
//! crate that depends on `zeroize` (`deny.toml`): no other can hold a secret
//! in `Zeroizing`, so every secret is one of these types by construction,
//! and a buffer is wiped in place through [`Zeroize`].

#![forbid(unsafe_code)]

pub mod credential;

use std::fmt;

/// The trait a secret's type wipes itself by, which [`SecretBox`] holds its
/// value to and which a buffer is wiped in place with (`buffer.zeroize()`):
/// zeroize's own, re-exported because this crate is the one that depends on
/// zeroize (decision 0156; `deny.toml`), so that no other crate names its
/// `Zeroizing`, a second secret type.
pub use zeroize::Zeroize;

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

impl From<Vec<u8>> for Bytes {
    /// The bytes' own buffer, where it holds them exactly; otherwise copied
    /// into a box of their size and the buffer wiped whole, as a text is.
    fn from(mut bytes: Vec<u8>) -> Self {
        if bytes.len() == bytes.capacity() {
            return Self::new(bytes.into_boxed_slice());
        }
        let kept = crate::bytes(&bytes);
        bytes.zeroize();
        kept
    }
}

impl From<SecretString> for Bytes {
    /// The text's bytes, in the box they are already in: nothing copied,
    /// and the text's box left holding nothing.
    fn from(mut text: SecretString) -> Self {
        let taken = std::mem::replace(&mut text.secret, Box::from(""));
        Self::new(taken.into_boxed_bytes())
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
/// over as it is. Where the bytes are the caller's to make, it makes them
/// in the box.
#[must_use]
pub fn bytes(bytes: &[u8]) -> Bytes {
    SecretBox::new(Box::from(bytes))
}

/// Everything `reader` gives until its end, at most `longest` bytes, read
/// into a [`Bounded`] buffer and copied into [`Bytes`] of its exact length.
/// A read interrupted by a signal is made again.
///
/// # Errors
///
/// What `reader` failed with; [`std::io::ErrorKind::FileTooLarge`] where it
/// gives more than `longest` bytes, which are not read further.
pub fn whole(reader: &mut impl std::io::Read, longest: usize) -> Result<Bytes, std::io::Error> {
    let mut buffer = Bounded::new(longest);
    loop {
        let room = buffer.room();
        if room.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                format!("more than {longest} bytes"),
            ));
        }
        match reader.read(room) {
            Ok(0) => break,
            Ok(count) => buffer.filled(count),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(bytes(buffer.expose_secret()))
}

/// Standard input read [`whole`], at most `longest` bytes, through a
/// descriptor of its own -- never through the standard library's `stdin`,
/// which keeps a buffer of its own for as long as the program runs, whose
/// last contents would be the secret, unwiped. The one way a secret is
/// read from standard input: `atomos_tui::Secret` for `-`, and the login
/// helper for the password PAM hands it.
///
/// # Errors
///
/// As [`whole`]; where standard input's descriptor cannot be copied, what
/// the kernel said.
pub fn standard_input(longest: usize) -> Result<Bytes, std::io::Error> {
    use std::os::fd::AsFd as _;

    let mut input = std::fs::File::from(std::io::stdin().as_fd().try_clone_to_owned()?);
    whole(&mut input, longest)
}

/// The most of a [`Bounded`] buffer handed to a reader at once.
pub const CHUNK: usize = 64 * 1024;

/// Secret bytes read in place up to a bound, `longest` bytes and one more:
/// handed to a reader [`CHUNK`] bytes at a time ([`Bounded::room`]), in a
/// buffer that grows as it is read into, doubling up to the bound -- so
/// that what it costs is what was read, not the bound -- and every place
/// it leaves wiped before it is freed, as the last is wiped, as far as it
/// was handed -- all a reader may have written --, when it goes. A buffer
/// that grows otherwise is moved and its old place freed unwiped. What was
/// read is kept where it was last read into, never copied out
/// ([`Bounded::expose_secret`]); never printed.
pub struct Bounded {
    buffer: Box<[u8]>,
    bound: usize,
    handed: usize,
    filled: usize,
}

impl Bounded {
    /// A buffer for `longest` bytes and one more, nothing read into it and
    /// nothing taken for it yet.
    #[must_use]
    pub fn new(longest: usize) -> Self {
        Self {
            buffer: Box::default(),
            bound: longest.saturating_add(1),
            handed: 0,
            filled: 0,
        }
    }

    /// Where the next bytes are read into: at most [`CHUNK`] bytes after
    /// those read, none once more than the bound was read.
    pub fn room(&mut self) -> &mut [u8] {
        let end = self.bound.min(self.filled.saturating_add(CHUNK));
        if end > self.buffer.len() {
            self.grow(end);
        }
        self.handed = self.handed.max(end);
        &mut self.buffer[self.filled..end]
    }

    /// `count` bytes of the room read into: at most as many as it was.
    pub fn filled(&mut self, count: usize) {
        self.filled = self.filled.saturating_add(count).min(self.handed);
    }

    /// Whether more than the bound was read.
    #[must_use]
    pub fn is_past(&self) -> bool {
        self.filled == self.bound
    }

    /// The bytes read, to be read: the one way to them, named so that every
    /// read is found by its word.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.buffer[..self.filled]
    }

    /// The buffer made to hold `end` bytes at least, twice as many as it
    /// held where the bound leaves room: what was read moved over, and the
    /// place it leaves wiped before it is freed.
    fn grow(&mut self, end: usize) {
        let length = end.max(self.buffer.len().saturating_mul(2)).min(self.bound);
        let mut larger = vec![0; length].into_boxed_slice();
        larger[..self.filled].copy_from_slice(&self.buffer[..self.filled]);
        self.wipe();
        self.buffer = larger;
    }

    /// The buffer wiped as far as it was handed.
    fn wipe(&mut self) {
        let handed = self.handed.min(self.buffer.len());
        self.buffer[..handed].zeroize();
    }
}

impl Drop for Bounded {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl fmt::Debug for Bounded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Bounded({} bytes, withheld)", self.filled)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use zeroize::Zeroize;

    use super::{Bounded, Bytes, CHUNK, KEY, Key, SecretBox, SecretString, bytes};

    /// Decision 0074: a secret is never printed. The oracle is the secret
    /// itself, which no debugging form of its box may contain.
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

    #[test]
    fn bytes_are_kept_whichever_way_they_come() {
        let exact = b"typed".to_vec();
        assert_eq!(exact.len(), exact.capacity());
        let kept = exact.as_ptr();
        let owned = Bytes::from(exact);
        assert_eq!(owned.expose_secret(), b"typed");
        assert_eq!(owned.expose_secret().as_ptr(), kept, "its own buffer");
        // A buffer with room to spare: copied out, never shrunk in place.
        let mut roomy = Vec::with_capacity(64);
        roomy.extend_from_slice(b"typed");
        let copied = Bytes::from(roomy);
        assert_eq!(copied.expose_secret(), b"typed");
    }

    /// A text handed on as bytes keeps its place: the bytes' box is the
    /// text's own (the oracle is the address the text was kept at).
    #[test]
    fn a_text_becomes_its_bytes_without_a_copy() {
        let text = SecretString::from("a password");
        let kept = text.expose_secret().as_ptr();
        let bytes = Bytes::from(text);
        assert_eq!(bytes.expose_secret(), b"a password");
        assert_eq!(bytes.expose_secret().as_ptr(), kept);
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

    /// A reader that gives its parts one read each, a signal's
    /// interruption before each, and then fails with what it is given.
    struct Parts<'a> {
        waiting: std::collections::VecDeque<&'a [u8]>,
        interrupted: bool,
        failure: Option<std::io::ErrorKind>,
    }

    impl std::io::Read for Parts<'_> {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            self.interrupted = !self.interrupted;
            if self.interrupted {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            match self.waiting.pop_front() {
                Some(part) => {
                    let count = part.len().min(into.len());
                    into[..count].copy_from_slice(&part[..count]);
                    Ok(count)
                }
                None => self.failure.map_or(Ok(0), |kind| Err(kind.into())),
            }
        }
    }

    fn parts<'a>(parts: &[&'a [u8]], failure: Option<std::io::ErrorKind>) -> Parts<'a> {
        Parts {
            waiting: parts.iter().copied().collect(),
            interrupted: false,
            failure,
        }
    }

    /// The bound's boundary values: as many bytes as the bound is read, one
    /// more is refused; an interrupted read is made again, any other
    /// failure is the reader's (the oracle is the bytes given).
    #[test]
    fn a_whole_is_read_to_its_bound_and_refused_past_it() {
        let read = super::whole(&mut parts(&[b"pass", b"word"], None), 8).expect("read");
        assert_eq!(read.expose_secret(), b"password");
        let none = super::whole(&mut parts(&[], None), 0).expect("read");
        assert_eq!(none.expose_secret(), b"");
        let past = super::whole(&mut parts(&[b"pass", b"words"], None), 8).expect_err("refused");
        assert_eq!(past.kind(), std::io::ErrorKind::FileTooLarge);
        assert_eq!(past.to_string(), "more than 8 bytes");
        let failed = super::whole(
            &mut parts(&[b"pass"], Some(std::io::ErrorKind::ConnectionReset)),
            8,
        )
        .expect_err("failed");
        assert_eq!(failed.kind(), std::io::ErrorKind::ConnectionReset);
    }

    /// A reader is handed the buffer a chunk at a time, however large the
    /// bound: what is given across several chunks is read whole, and the
    /// reader never sees more than a chunk (boundary values around
    /// `CHUNK`; the oracle is the bytes given and the largest slice seen).
    #[test]
    fn a_whole_is_handed_out_a_chunk_at_a_time() {
        /// A reader of `left` bytes of 7 that notes the largest slice it was
        /// handed.
        struct Sevens {
            left: usize,
            widest: usize,
        }
        impl std::io::Read for Sevens {
            fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
                self.widest = self.widest.max(into.len());
                let count = self.left.min(into.len());
                into[..count].fill(7);
                self.left -= count;
                Ok(count)
            }
        }
        let given = 2 * super::CHUNK + 5;
        let mut reader = Sevens {
            left: given,
            widest: 0,
        };
        let read = super::whole(&mut reader, 16 << 20).expect("read");
        assert_eq!(read.expose_secret().len(), given);
        assert!(read.expose_secret().iter().all(|byte| *byte == 7));
        assert_eq!(reader.widest, super::CHUNK);
    }

    /// A bounded buffer is handed out a chunk at a time and keeps what was
    /// read in place, says it is past its bound once one byte more was
    /// read, takes no count beyond its room, and prints nothing of itself
    /// (boundary values around the bound and `CHUNK`; the oracle is the
    /// bytes written into it).
    #[test]
    fn a_bounded_buffer_is_read_in_place_up_to_its_bound() {
        let mut buffer = Bounded::new(4);
        let room = buffer.room();
        assert_eq!(room.len(), 5);
        room[..4].copy_from_slice(b"pass");
        let kept = buffer.expose_secret().as_ptr();
        buffer.filled(4);
        assert_eq!(buffer.expose_secret(), b"pass");
        assert_eq!(buffer.expose_secret().as_ptr(), kept, "read in place");
        assert!(!buffer.is_past());
        assert_eq!(format!("{buffer:?}"), "Bounded(4 bytes, withheld)");
        buffer.room()[0] = b'!';
        buffer.filled(9);
        assert_eq!(buffer.expose_secret(), b"pass!");
        assert!(buffer.is_past());
        assert_eq!(buffer.room(), &mut [0_u8; 0]);
        // Grown as it is read into, what was read moved over whole.
        let mut large = Bounded::new(3 * CHUNK);
        assert_eq!(large.buffer.len(), 0, "nothing taken before a read");
        large.room().fill(7);
        large.filled(CHUNK);
        assert_eq!(large.buffer.len(), CHUNK);
        assert_eq!(large.room().len(), CHUNK);
        assert_eq!(large.buffer.len(), 2 * CHUNK);
        large.filled(1);
        assert_eq!(large.expose_secret().len(), CHUNK + 1);
        assert!(large.expose_secret()[..CHUNK].iter().all(|byte| *byte == 7));
        // Doubled no further than the bound.
        large.filled(CHUNK - 1);
        let _ = large.room();
        assert_eq!(large.buffer.len(), 3 * CHUNK + 1);
    }

    /// A bounded buffer is wiped as far as it was handed to a reader when it
    /// goes (the oracle is the buffer itself, read once wiped).
    #[test]
    fn a_bounded_buffer_is_wiped_as_far_as_it_was_handed() {
        let mut buffer = Bounded::new(2 * CHUNK);
        buffer.room().fill(7);
        buffer.filled(3);
        buffer.wipe();
        assert!(buffer.buffer[..CHUNK].iter().all(|byte| *byte == 0));
        assert_eq!(buffer.handed, CHUNK);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Any text, of any length and capacity, is kept as it was given
        /// and printed as nothing of it (a property test; the oracle is the
        /// text handed in).
        #[test]
        fn any_text_is_kept_whole_and_printed_as_nothing_of_it(
            text in "\\PC{1,64}",
            spare in 0usize..64,
        ) {
            let mut given = String::with_capacity(text.len() + spare);
            given.push_str(&text);
            let kept = SecretString::from(given);
            prop_assert_eq!(kept.expose_secret(), text.as_str());
            prop_assert_eq!(format!("{kept:?}"), "SecretBox<str>(withheld)");
        }
    }
}
