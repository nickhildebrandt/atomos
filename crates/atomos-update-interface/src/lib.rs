// SPDX-License-Identifier: Apache-2.0

//! The grammar an update's manifest is written in (decisions 0067 and
//! 0098), between the updater on the machine, `atomos-update`, and the
//! rollout on the administrator's side, `atomos-rollout`: a version as a
//! build writes one ([`is_version`]) and a SHA-256 in hexadecimal
//! ([`sha256`]) -- held once, so that neither links the other's library and
//! the two cannot read a manifest two ways (CONTRIBUTING §5d rule 4). A
//! name of the project's is DNS's one name rule's, `atomos_dns::name::
//! is_name`, which both read it by (decision 0271).
//!
//! ```
//! use atomos_update_interface::{is_version, sha256};
//!
//! assert!(is_version("20261213t1200z"));
//! assert_eq!(sha256(&"ab".repeat(32)), Some([0xab; 32]));
//! ```

#![forbid(unsafe_code)]

/// Whether `text` is a version as a build writes one, in small letters:
/// `20261213t1200z`.
#[must_use]
pub fn is_version(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 14
        && bytes[..8].iter().all(u8::is_ascii_digit)
        && bytes[8] == b't'
        && bytes[9..13].iter().all(u8::is_ascii_digit)
        && bytes[13] == b'z'
}

/// A SHA-256 as 64 lowercase hexadecimal digits.
#[must_use]
pub fn sha256(text: &str) -> Option<[u8; 32]> {
    let lowercase = text
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    lowercase.then(|| hex::decode(text).ok()?.try_into().ok())?
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{is_version, sha256};

    /// Verifies: REQ-UPDATE-151. Technique: boundary -- each position of
    /// the form, a capital letter. Oracle: specification (`20261213t1200z`).
    #[test]
    fn a_version_is_a_day_a_t_a_time_and_a_z() {
        assert!(is_version("20261213t1200z"));
        for text in [
            "",
            "20261213t1200",
            "20261213t1200zx",
            "20261213T1200z",
            "2026121xt1200z",
            "20261213t120xz",
            "20261213t1200Z",
            "20261213T1200Z",
        ] {
            assert!(!is_version(text), "{text}");
        }
    }

    /// Verifies: REQ-UPDATE-151. Technique: boundary -- 64 digits, one
    /// fewer and one more, an uppercase one. Oracle: specification.
    #[test]
    fn a_digest_is_sixty_four_lowercase_hexadecimal_digits() {
        assert_eq!(sha256(&"0f".repeat(32)), Some([0x0f; 32]));
        for text in [
            "0f".repeat(32)[1..].to_owned(),
            format!("{}0", "0f".repeat(32)),
            "0F".repeat(32),
        ] {
            assert_eq!(sha256(&text), None, "{text}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-UPDATE-151. Technique: property. Oracle: what is
        /// read is written back as itself, and no text panics.
        #[test]
        fn any_text_is_read_or_refused_and_what_is_read_is_itself(text in ".{0,80}") {
            let _ = is_version(&text);
            if let Some(digest) = sha256(&text) {
                prop_assert_eq!(hex::encode(digest), text);
            }
        }
    }
}
