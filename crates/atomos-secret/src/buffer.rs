// SPDX-License-Identifier: MIT OR Apache-2.0

//! A secret that grows as it is written: [`Buffer`], in secret memory as
//! every secret is, for what is made a piece at a time -- a frame, a file,
//! a cipher's output.

use std::fmt;

use atomos_syscall_process::memory::{self, Secret};

use crate::{Zeroize as _, kept};

/// Secret bytes written a piece at a time, in secret memory: where they
/// outgrow their room, they are copied into secret memory twice as large
/// and the room they leave is wiped, so that no copy of them is left in
/// ordinary memory or unwiped. Read only by naming
/// [`Buffer::expose_secret`]; wiped whole when it goes; never printed.
pub struct Buffer {
    /// The room, the bytes written at its start.
    memory: Secret,
    /// How many bytes were written.
    length: usize,
}

impl Buffer {
    /// An empty buffer, with no room until it is written.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(0)
    }

    /// An empty buffer with room for `capacity` bytes, made at once: what a
    /// writer that knows its length asks for, so that nothing is copied.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        kept(Self::made(capacity))
    }

    /// An empty buffer with room for `capacity` bytes, or why secret memory
    /// could not be had.
    pub(crate) fn made(capacity: usize) -> Result<Self, memory::Error> {
        Ok(Self {
            memory: Secret::new(capacity)?,
            length: 0,
        })
    }

    /// The bytes written, to be read: the one way to them.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.memory.bytes()[..self.length]
    }

    /// The bytes written, to be changed in place.
    #[must_use]
    pub fn expose_secret_mut(&mut self) -> &mut [u8] {
        &mut self.memory.bytes_mut()[..self.length]
    }

    /// How many bytes were written.
    #[must_use]
    pub fn len(&self) -> usize {
        self.length
    }

    /// Whether nothing was written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// How many bytes it has room for before it is copied.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.memory.len()
    }

    /// Room for `additional` bytes more: where there is less, the bytes are
    /// copied into secret memory of twice the room, or of what they need
    /// where that is more, and the old room is wiped.
    pub fn reserve(&mut self, additional: usize) {
        let needed = self.length.saturating_add(additional);
        if needed <= self.capacity() {
            return;
        }
        let mut larger = kept(Secret::new(needed.max(self.capacity().saturating_mul(2))));
        larger.bytes_mut()[..self.length].copy_from_slice(self.expose_secret());
        self.memory.bytes_mut().zeroize();
        self.memory = larger;
    }

    /// `bytes`, written after what was written.
    pub fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.reserve(bytes.len());
        let end = self.length + bytes.len();
        self.memory.bytes_mut()[self.length..end].copy_from_slice(bytes);
        self.length = end;
    }

    /// `length` bytes long: grown with zero bytes, or cut and the rest
    /// wiped -- room a writer that takes a slice writes into, to be cut to
    /// what it wrote.
    pub fn resize(&mut self, length: usize) {
        if length <= self.length {
            self.truncate(length);
            return;
        }
        self.reserve(length - self.length);
        // The room past the bytes is all zero: secret memory is zero when
        // made, and every byte cut off is wiped.
        self.length = length;
    }

    /// `byte`, written after what was written.
    pub fn push(&mut self, byte: u8) {
        self.extend_from_slice(&[byte]);
    }

    /// The first `length` bytes kept and the rest wiped; nothing where it
    /// holds no more.
    pub fn truncate(&mut self, length: usize) {
        if length < self.length {
            self.memory.bytes_mut()[length..self.length].zeroize();
            self.length = length;
        }
    }

    /// Everything wiped, the room kept.
    pub fn clear(&mut self) {
        self.truncate(0);
    }

    /// What `reader` gives in one read, at most `most` bytes, written after
    /// what was written: the count read, nought at its end.
    ///
    /// # Errors
    ///
    /// What `reader` failed with, nothing written.
    pub fn fill_from(
        &mut self,
        reader: &mut impl std::io::Read,
        most: usize,
    ) -> Result<usize, std::io::Error> {
        self.reserve(most);
        let start = self.length;
        let room = &mut self.memory.bytes_mut()[start..start + most];
        let read = reader.read(room);
        // What a reader wrote past the count it gave -- or wrote before it
        // failed -- is no part of the bytes: wiped, so that the room past
        // them stays all zero.
        let kept = *read.as_ref().unwrap_or(&0).min(&most);
        room[kept..].zeroize();
        self.length += kept;
        read
    }
}

impl From<&[u8]> for Buffer {
    /// The bytes, copied into a buffer with room for them alone.
    fn from(bytes: &[u8]) -> Self {
        let mut buffer = Self::with_capacity(bytes.len());
        buffer.extend_from_slice(bytes);
        buffer
    }
}

impl From<Vec<u8>> for Buffer {
    /// The bytes, copied into secret memory, and their vector wiped whole
    /// as it goes.
    fn from(mut bytes: Vec<u8>) -> Self {
        let buffer = Self::from(bytes.as_slice());
        crate::Zeroize::zeroize(&mut bytes);
        buffer
    }
}

impl Default for Buffer {
    fn default() -> Self {
        Self::new()
    }
}

impl std::io::Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        self.memory.bytes_mut().zeroize();
    }
}

impl fmt::Debug for Buffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Buffer(withheld)")
    }
}
