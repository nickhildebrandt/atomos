// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Random bytes from OpenSSL's DRBGs: the public one, for values others
//! see (a nonce, a serial number), and the private one, for secrets.
//!
//! ```
//! use atomos_openssl::rand::rand_priv_bytes;
//!
//! let mut key = [0; 32];
//! rand_priv_bytes(&mut key).expect("random bytes");
//! ```

use std::ffi::c_int;

use crate::cvt;
use crate::error::ErrorStack;
use crate::raw::sys as ffi;

/// The most bytes one call asks OpenSSL for: a buffer of any length is
/// filled piece by piece, each a C `int`'s count (OpenSSL itself draws at
/// most 64 KiB per request from its DRBG).
const PIECE: usize = 1 << 20;

/// The type of `RAND_bytes` and `RAND_priv_bytes`.
// SAFETY: OS-1: the type their header declares them by; each call through
// it is an `unsafe` block of its own, with its own comment.
type Draw = unsafe extern "C" fn(*mut u8, c_int) -> c_int;

/// Fills `buffer` piece by piece with `draw`, one of OpenSSL's two.
fn filled(buffer: &mut [u8], draw: Draw) -> Result<(), ErrorStack> {
    ffi::init();
    for piece in buffer.chunks_mut(PIECE) {
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_possible_wrap,
            reason = "a piece is at most PIECE bytes, which a C int counts"
        )]
        let length = piece.len() as c_int;
        // SAFETY: OS-2: initialised above. OS-6: OpenSSL writes `length`
        // bytes, the piece's own.
        cvt(unsafe { draw(piece.as_mut_ptr(), length) })?;
    }
    Ok(())
}

/// `RAND_bytes()` (`openssl/rand.h`): fills `buffer` with random bytes of
/// OpenSSL's public DRBG, for values that are not secret.
///
/// # Errors
///
/// Where OpenSSL's DRBG cannot draw, as when it has no entropy.
#[doc(alias = "RAND_bytes")]
pub fn rand_bytes(buffer: &mut [u8]) -> Result<(), ErrorStack> {
    filled(buffer, ffi::RAND_bytes)
}

/// `RAND_priv_bytes()` (`openssl/rand.h`): fills `buffer` with random bytes of
/// OpenSSL's private DRBG, for secrets: kept apart from the public one, so that
/// no value it gives away is a neighbour of a secret.
///
/// # Errors
///
/// Where OpenSSL's DRBG cannot draw, as when it has no entropy.
#[doc(alias = "RAND_priv_bytes")]
pub fn rand_priv_bytes(buffer: &mut [u8]) -> Result<(), ErrorStack> {
    filled(buffer, ffi::RAND_priv_bytes)
}

#[cfg(test)]
mod tests {
    use super::{PIECE, rand_bytes, rand_priv_bytes};

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: invariant.
    #[test]
    fn two_draws_differ_and_fill_their_buffers() {
        for draw in [rand_bytes, rand_priv_bytes] {
            let (mut one, mut other) = ([0_u8; 32], [0_u8; 32]);
            draw(&mut one).expect("random bytes");
            draw(&mut other).expect("random bytes");
            assert_ne!(one, other);
            assert_ne!(one, [0; 32]);
        }
    }

    /// Verifies: OS-6, REQ-CRYPTO-268. Technique: boundary. Oracle: invariant.
    #[test]
    fn a_buffer_of_several_pieces_is_filled_to_its_end() {
        let mut buffer = vec![0_u8; PIECE + 64];
        rand_bytes(&mut buffer).expect("random bytes");
        assert_ne!(&buffer[PIECE..], &[0; 64][..], "the last piece drawn too");
    }

    /// Verifies: OS-6. Technique: boundary. Oracle: specification.
    #[test]
    fn an_empty_buffer_is_filled_by_drawing_nothing() {
        rand_priv_bytes(&mut []).expect("nothing to draw");
    }
}
