// SPDX-License-Identifier: Apache-2.0
//
// `getrandom` follows rustix 1.1.6's `rand` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md); `fill` is
// atomos's own.

//! The kernel's randomness, for what is not secret: an identifier, a
//! name, the keys of a table's hashes, as std's `RandomState` draws
//! them. What stays secret is drawn from `atomos-cryptography`'s generator
//! (decision 0074), as `ci/cryptography-crates.tsv` says of the kernel's
//! randomness through the `getrandom` crate. Moved here from
//! atomos-syscall, where the one replacement names its files (decision
//! 0200, its amendment of 2026-12-24).

use crate::{Errno, raw};

/// `buffer` filled to its last byte from the kernel's randomness
/// (`getrandom(2)` without flags): waits, at a machine's start, until the
/// kernel's pool is ready, and is made again where the kernel gave fewer
/// bytes or a signal interrupted it.
///
/// # Errors
///
/// What the kernel answered otherwise.
pub fn fill(buffer: &mut [u8]) -> Result<(), Errno> {
    let mut filled = 0;
    while filled < buffer.len() {
        filled += retried(|| raw::random::getrandom(&mut buffer[filled..]))?;
    }
    Ok(())
}

/// The kernel's randomness as a reader of bytes, for what takes its
/// randomness as [`std::io::Read`]: every read is a [`fill`] of the whole
/// buffer, and none ends the stream.
#[derive(Debug, Clone, Copy, Default)]
pub struct Source;

impl std::io::Read for Source {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        fill(buffer)?;
        Ok(buffer.len())
    }
}

/// `call` made again for as long as a signal interrupts it.
fn retried<T>(mut call: impl FnMut() -> Result<T, Errno>) -> Result<T, Errno> {
    loop {
        match call() {
            Err(Errno::INTR) => {}
            answered => return answered,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::Errno;

    /// A call a signal interrupted is made again; any other answer is the
    /// caller's.
    #[test]
    fn a_call_a_signal_interrupted_is_made_again() {
        let mut answers = vec![Ok(3), Err(Errno::INTR), Err(Errno::INTR)];
        assert_eq!(super::retried(|| answers.pop().expect("an answer")), Ok(3));
        assert_eq!(super::retried(|| Err::<(), _>(Errno::IO)), Err(Errno::IO));
    }

    /// A buffer is filled to its last byte and never past it: the kernel
    /// is told the length of what is left of it, and what it answers is
    /// counted within that length, so that the bytes after a slice stay as
    /// they were.
    ///
    /// Verifies: SC-3
    #[test]
    fn a_buffer_is_filled_to_its_last_byte_and_never_twice_the_same() {
        // More than the kernel gives in one call (`getrandom(2)`: 32 MiB
        // less one byte at most), so that the call is made again.
        let mut large = vec![0_u8; 33 * 1024 * 1024];
        super::fill(&mut large).expect("filled");
        assert!(large[large.len() - 64..].iter().any(|byte| *byte != 0));
        let (mut one, mut two) = ([0_u8; 16], [0_u8; 16]);
        super::fill(&mut one).expect("filled");
        super::fill(&mut two).expect("filled");
        assert_ne!(one, two);
        super::fill(&mut []).expect("nothing to fill");
        let mut guarded = [0_u8; 48];
        super::fill(&mut guarded[..16]).expect("filled");
        assert!(guarded[16..].iter().all(|byte| *byte == 0));
    }

    /// The reader gives a buffer whole at every read, and the same bytes
    /// never twice: it is the kernel's randomness, whose stream has no end.
    #[test]
    fn the_source_reads_every_buffer_whole_and_never_ends() {
        use std::io::Read as _;
        let mut source = super::Source;
        let (mut one, mut two) = ([0_u8; 16], [0_u8; 16]);
        assert_eq!(source.read(&mut one).expect("read"), 16);
        source.read_exact(&mut two).expect("read");
        assert_ne!(one, two);
        assert_eq!(source.read(&mut []).expect("nothing to read"), 0);
    }
}
