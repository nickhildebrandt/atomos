// SPDX-License-Identifier: Apache-2.0

//! A SHA-256 as Debian's index and release files write one: 64
//! hexadecimal digits. The readers check its form only; what it is the hash
//! of is the caller's to compute (decision 0074).

/// Whether `text` is a SHA-256 in hexadecimal: 64 digits, of either case.
pub(crate) fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::is_sha256;

    // Technique: boundary values of the length and of the digits; oracle:
    // a SHA-256's 32 bytes, two hexadecimal digits each.

    #[test]
    fn a_sha256_is_sixty_four_hexadecimal_digits() {
        assert!(is_sha256(&"a".repeat(64)));
        assert!(is_sha256(&"09aFAf".repeat(11)[..64]));
        for refused in [
            "a".repeat(63),
            "a".repeat(65),
            format!("{}g", "a".repeat(63)),
            String::new(),
        ] {
            assert!(!is_sha256(&refused), "{refused:?}");
        }
    }
}
