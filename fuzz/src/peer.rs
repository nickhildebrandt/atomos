// SPDX-License-Identifier: Apache-2.0

//! The far end of a stream whose every byte is the fuzzer's: what a raw
//! target (§7, "Every outermost reader is fuzzed raw", C-FUZZ-2) hands an
//! outermost reader in place of a socket. A read takes as much of the
//! input as it asks for and the input has left, as a socket hands over
//! what has come, and 0 once all of it was read, as a peer that closed
//! its end; a write is taken whole and heard by nobody, as by a peer that
//! sends what it was always going to send whatever it is told.

use std::io::{Read, Write};

/// A peer that says `said`, in the order it was given, and hears nothing.
#[derive(Debug)]
pub struct Peer {
    /// What it says.
    said: Vec<u8>,
    /// How much of it was read.
    read: usize,
}

impl Peer {
    /// A peer that will say `said`.
    #[must_use]
    pub fn saying(said: &[u8]) -> Self {
        Self {
            said: said.to_vec(),
            read: 0,
        }
    }
}

impl Read for Peer {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let left = self.said.get(self.read..).unwrap_or_default();
        let came = left.len().min(buffer.len());
        buffer[..came].copy_from_slice(&left[..came]);
        self.read += came;
        Ok(came)
    }
}

impl Write for Peer {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
