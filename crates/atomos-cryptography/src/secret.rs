// SPDX-License-Identifier: Apache-2.0

//! The one comparison of secret bytes, in constant time (the standard's
//! section 3.7). The secrets themselves -- the box, the key, secret bytes
//! and a secret text -- are `atomos_secret`'s (decision 0156, amended
//! 2026-12-22): a leaf on `zeroize` alone, which crates that link no
//! OpenSSL hold their secrets in as well. This crate names them in its
//! API and re-exports none of them (§5d rule 11).

/// Whether `one` and `other` are the same bytes, in a time that depends on
/// their length alone: the comparison of a MAC, a tag or a secret, which a
/// comparison that stops at the first difference would tell an attacker
/// byte by byte. Bytes of two lengths are not the same, said at once: a
/// length is no secret.
#[must_use]
pub fn equal(one: &[u8], other: &[u8]) -> bool {
    one.len() == other.len() && atomos_openssl::memcmp::eq(one, other)
}

#[cfg(test)]
mod tests {
    use super::equal;

    #[test]
    fn the_same_bytes_are_equal_and_any_other_bytes_are_not() {
        assert!(equal(b"", b""));
        assert!(equal(b"a tag", b"a tag"));
        assert!(!equal(b"a tag", b"a tab"));
        // Of two lengths, whatever the shorter is a prefix of.
        assert!(!equal(b"a tag", b"a ta"));
        assert!(!equal(b"", b"a"));
    }
}
