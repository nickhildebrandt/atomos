// SPDX-License-Identifier: Apache-2.0
//
// `getrandom` follows rustix 1.1.6's `rand` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md); `fill` is
// atomos's own.

//! The kernel's randomness, for what is not secret: an identifier, a
//! name. What stays secret is drawn from `atomos-cryptography`'s generator
//! (decision 0074), as `ci/cryptography-crates.tsv` says of the kernel's
//! randomness through the `getrandom` crate.

use atomos_syscall_process::Errno;

use crate::{io, raw};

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
        filled += io::retry_on_intr(|| raw::random::getrandom(&mut buffer[filled..]))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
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
    }
}
