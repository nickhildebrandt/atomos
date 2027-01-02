// SPDX-License-Identifier: Apache-2.0

//! The characters OAuth 2.0's values are written in (RFC 6749 appendix A),
//! each a test over a whole text: what a parameter may hold once the form
//! encoding is taken off it.

/// `VSCHAR`, `%x20-7E`: a client's identifier, a state, a code, a token.
pub(crate) fn visible(text: &str) -> bool {
    text.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// `NQCHAR`, `%x21 / %x23-5B / %x5D-7E`: a scope's token.
pub(crate) fn unquoted(byte: u8) -> bool {
    byte == 0x21 || (0x23..=0x5b).contains(&byte) || (0x5d..=0x7e).contains(&byte)
}

/// `NQSCHAR`, `%x20-21 / %x23-5B / %x5D-7E`: an error's description.
pub(crate) fn described(text: &str) -> bool {
    text.bytes().all(|byte| byte == 0x20 || unquoted(byte))
}

/// `unreserved` of RFC 3986 section 2.3: ASCII's letters and digits, `-`,
/// `.`, `_` and `~`; a PKCE verifier's characters (RFC 7636 section 4.1).
pub(crate) fn unreserved(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

#[cfg(test)]
mod tests {
    use super::{described, unquoted, unreserved, visible};

    /// Verifies: REQ-IDENTITY-195. Technique: boundary. Oracle: specification.
    /// Each edge of each range of RFC 6749 appendix A.
    #[test]
    fn each_class_holds_its_ranges_and_no_byte_beside_them() {
        assert!(visible(" ~"));
        assert!(!visible("\u{1f}") && !visible("\u{7f}") && !visible("\u{e9}"));
        for byte in 0..=u8::MAX {
            let expected = matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e);
            assert_eq!(unquoted(byte), expected, "{byte}");
        }
        assert!(described("a b!#[]~"));
        assert!(!described("\"") && !described("\\") && !described("\t"));
        assert!(unreserved("Az09-._~"));
        assert!(!unreserved("+") && !unreserved("/") && !unreserved("="));
    }
}
