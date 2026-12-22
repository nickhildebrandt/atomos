// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Comparison of secrets in a time independent of their contents
//! (`CRYPTO_memcmp`), so that how long it takes tells nothing of where two
//! values differ.
//!
//! ```
//! use atomos_openssl::memcmp::eq;
//!
//! assert!(eq(b"a tag", b"a tag"));
//! assert!(!eq(b"a tag", b"a taG"));
//! ```

use crate::raw::sys as ffi;

/// Whether `a` and `b` hold the same bytes, in a time that depends on
/// their length alone. Values of two lengths are not equal; that answer
/// tells their lengths apart, which are no secret.
#[must_use]
pub fn eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    // SAFETY: OS-6: OpenSSL reads `a.len()` bytes of each, which each
    // holds (their lengths are equal, checked above).
    let difference = unsafe { ffi::CRYPTO_memcmp(a.as_ptr().cast(), b.as_ptr().cast(), a.len()) };
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::eq;

    #[test]
    fn the_same_bytes_are_equal_and_any_other_bytes_are_not() {
        assert!(eq(&[], &[]));
        assert!(eq(&[1], &[1]));
        assert!(!eq(&[1, 2, 3], &[1, 2, 4]));
        assert!(!eq(&[1, 2, 3], &[0, 2, 3]));
    }

    #[test]
    fn values_of_two_lengths_are_not_equal() {
        assert!(!eq(&[], &[1]));
        assert!(!eq(&[1, 2], &[1]));
    }
}
