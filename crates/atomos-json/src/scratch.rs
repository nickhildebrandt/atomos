// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The room a reader copies what it reads into before it hands it on -- a
//! string of a stream, a string with escapes, a number's digits -- wiped
//! before it is written again, where it outgrows its room, and when it
//! goes: a document may carry a secret, a password a person typed, and
//! what the reader copied of it is no copy left in memory given back. The
//! wipe is `atomos-secret`'s (decision 0156), whose `Zeroize` writes the
//! bytes so that the compiler keeps the writes.
//!
//! Only the bytes written are wiped when the room is written again: the
//! room past them holds nothing, wiped when it was last written or never
//! written by the reader, so that a short string after a long one costs
//! its own length alone.

use std::ops::Deref;

use atomos_secret::Zeroize as _;

/// Bytes a reader copies what it reads into: a room of [`Vec<u8>`] whose
/// every byte is in it, those after the bytes written all zero, grown by
/// copying into room twice as large and wiping the old before it goes,
/// and wiped when emptied and when dropped. A byte written is stored in
/// place of a zero, so that the byte a stream's string copies costs one
/// comparison and one store, as [`Vec::push`] costs.
#[derive(Debug, Default)]
pub struct Bytes {
    /// The bytes written, and after them zeros to the room's end.
    room: Vec<u8>,
    /// How many bytes were written.
    length: usize,
}

impl Bytes {
    /// Room for `needed` bytes in all, as [`Bytes::grow`] makes it.
    #[inline]
    fn reserve(&mut self, needed: usize) {
        if needed > self.room.len() {
            self.grow(needed);
        }
    }

    /// Room for `needed` bytes in all: the bytes written copied into room
    /// twice as large, or as large as they need, zeros after them, and the
    /// old room wiped before it is given back.
    #[cold]
    #[inline(never)]
    fn grow(&mut self, needed: usize) {
        let mut larger = Vec::with_capacity(needed.max(self.room.len() * 2).max(16));
        larger.extend_from_slice(self);
        larger.resize(larger.capacity(), 0);
        self.room.zeroize();
        self.room = larger;
    }

    /// `byte`, written after what was written: in place of the zero after
    /// the bytes written, or past the room's end, which grows it.
    #[inline]
    pub(crate) fn push(&mut self, byte: u8) {
        match self.room.get_mut(self.length) {
            Some(zero) => *zero = byte,
            None => self.pushed_past(byte),
        }
        self.length += 1;
    }

    /// `byte` written at the room's end, the room grown first, so that it
    /// holds the byte.
    #[cold]
    #[inline(never)]
    fn pushed_past(&mut self, byte: u8) {
        self.grow(self.length + 1);
        self.room[self.length] = byte;
    }

    /// `bytes`, written after what was written, in room reserved for them.
    #[inline]
    pub(crate) fn extend_from_slice(&mut self, bytes: &[u8]) {
        let end = self.length + bytes.len();
        self.reserve(end);
        self.room[self.length..end].copy_from_slice(bytes);
        self.length = end;
    }

    /// `count` times `byte`, written after what was written, in room
    /// reserved for them.
    pub(crate) fn extend_repeated(&mut self, byte: u8, count: usize) {
        let end = self.length + count;
        self.reserve(end);
        self.room[self.length..end].fill(byte);
        self.length = end;
    }

    /// Everything written wiped, the room kept: nothing done where nothing
    /// was written, as before each string a reader reads.
    #[inline]
    pub(crate) fn clear(&mut self) {
        if self.length != 0 {
            self.wipe();
        }
    }

    /// What was written wiped. A call of its own, never inlined: the wipe's
    /// barrier, which keeps the compiler from leaving the writes out, holds
    /// everything the reader keeps in registers to memory where it stands,
    /// and inlined into each string's reading it made reading a `&str` half
    /// as fast (the block jsonstreamplace's measurement, 2027-01-01).
    #[cold]
    #[inline(never)]
    fn wipe(&mut self) {
        self.room[..self.length].zeroize();
        self.length = 0;
    }

    /// The whole room: the bytes written and the zeros after them, for the
    /// tests that hold what is wiped.
    #[cfg(test)]
    pub(crate) fn room(&self) -> &[u8] {
        &self.room
    }
}

impl Deref for Bytes {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        &self.room[..self.length]
    }
}

impl Drop for Bytes {
    fn drop(&mut self) {
        self.room.zeroize();
    }
}

/// Text a reader decodes what it reads into, as [`Bytes`] keeps bytes:
/// [`String`]'s room, grown by copying and wiping the old, and wiped when
/// emptied and when dropped.
#[derive(Debug, Default)]
pub(crate) struct Text(String);

impl Text {
    /// Room for `additional` bytes more, as [`Bytes`] makes it.
    #[inline]
    fn reserve(&mut self, additional: usize) {
        let needed = self.0.len() + additional;
        if needed > self.0.capacity() {
            self.grow(needed);
        }
    }

    /// Room for `needed` bytes in all, the old room wiped.
    #[cold]
    fn grow(&mut self, needed: usize) {
        let mut larger = String::with_capacity(needed.max(self.0.capacity() * 2).max(16));
        larger.push_str(&self.0);
        self.0.zeroize();
        self.0 = larger;
    }

    /// `character`, written after what was written.
    #[inline]
    pub(crate) fn push(&mut self, character: char) {
        self.reserve(character.len_utf8());
        self.0.push(character);
    }

    /// `text`, written after what was written.
    #[inline]
    pub(crate) fn push_str(&mut self, text: &str) {
        self.reserve(text.len());
        self.0.push_str(text);
    }

    /// Everything written wiped, the room kept, as [`Bytes::clear`] wipes
    /// it.
    #[inline]
    pub(crate) fn clear(&mut self) {
        if !self.0.is_empty() {
            self.wipe();
        }
    }

    /// What was written wiped, as [`Bytes::wipe`] wipes it.
    #[cold]
    #[inline(never)]
    fn wipe(&mut self) {
        self.0.as_mut_str().zeroize();
        self.0.clear();
    }
}

impl Deref for Text {
    type Target = str;

    #[inline]
    fn deref(&self) -> &str {
        &self.0
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::{Bytes, Text};

    /// Requirement: forgottenjoin J0858 (B7-42) and M3.104 -- the bytes
    /// written are kept whole as the room grows, and wiped when it is
    /// emptied, the room kept; a shorter write after a longer one leaves
    /// zeros after it. Technique: example per operation, the room read
    /// whole. Oracle: the bytes written, counted by hand, and zeros where
    /// they stood.
    #[test]
    fn bytes_are_kept_whole_as_they_grow_and_wiped_when_emptied() {
        let mut bytes = Bytes::default();
        for byte in *b"a secret, longer than sixteen bytes" {
            bytes.push(byte);
        }
        bytes.extend_from_slice(b"; more");
        bytes.extend_repeated(b'0', 3);
        assert_eq!(&*bytes, b"a secret, longer than sixteen bytes; more000");
        let room = bytes.room.capacity();
        bytes.clear();
        assert!(bytes.is_empty());
        assert_eq!(bytes.room.capacity(), room, "the room is kept");
        assert!(bytes.room.iter().all(|byte| *byte == 0), "{:?}", bytes.room);
        bytes.extend_from_slice(b"ab");
        bytes.push(b'c');
        assert_eq!(&*bytes, b"abc");
        bytes.clear();
        assert!(bytes.room.iter().all(|byte| *byte == 0), "{:?}", bytes.room);
        bytes.extend_repeated(b'1', 2);
        assert_eq!(&*bytes, b"11");
        assert!(bytes.room[2..].iter().all(|byte| *byte == 0));
    }

    /// Requirement: forgottenjoin J0858 (B7-42) and M3.104 -- text is kept
    /// whole as its room grows and emptied by a wipe. Technique: example
    /// per operation. Oracle: the text written.
    #[test]
    fn text_is_kept_whole_as_it_grows_and_emptied_when_cleared() {
        let mut text = Text::default();
        text.push_str("a secret: ");
        for character in "\u{e9}\u{1f600} and on, past sixteen bytes".chars() {
            text.push(character);
        }
        assert_eq!(
            &*text,
            "a secret: \u{e9}\u{1f600} and on, past sixteen bytes"
        );
        text.clear();
        assert_eq!(&*text, "");
        text.push('x');
        assert_eq!(&*text, "x");
    }
}
