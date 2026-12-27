// SPDX-License-Identifier: Apache-2.0

//! The grammar an update's manifest is written in (decisions 0067 and
//! 0098), between the updater on the machine, `atomos-update`, and the
//! rollout on the administrator's side, `atomos-rollout`: a name of the
//! project's ([`well_named`]), a version as a build writes one
//! ([`is_version`]) and a SHA-256 in hexadecimal ([`sha256`]) -- held
//! once, so that neither links the other's library and the two cannot read
//! a manifest two ways (CONTRIBUTING §5d rule 4).
//!
//! ```
//! use atomos_update_interface::{is_version, sha256, well_named};
//!
//! assert_eq!(well_named("gw01").as_deref(), Some("gw01"));
//! assert!(is_version("20261213t1200z"));
//! assert_eq!(sha256(&"ab".repeat(32)), Some([0xab; 32]));
//! ```

#![forbid(unsafe_code)]

/// `name`, where it is a name of the project's -- lowercase letters, digits
/// and hyphens, a letter first, no hyphen last, 63 at most.
#[must_use]
pub fn well_named(name: &str) -> Option<String> {
    let well_formed = name
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_lowercase())
        && name.len() <= 63
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    well_formed.then(|| name.to_owned())
}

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

    use super::{is_version, sha256, well_named};

    /// Verifies: REQ-UPDATE-151. Technique: boundary -- 63 and 64 bytes, a
    /// first byte a letter or not, a hyphen last or not. Oracle:
    /// specification (the doc comment's grammar).
    #[test]
    fn a_name_is_lowercase_letters_digits_and_hyphens_a_letter_first() {
        for name in ["gw01", "a", "a-b", &"a".repeat(63)] {
            assert_eq!(well_named(name).as_deref(), Some(name), "{name}");
        }
        for name in ["", "1gw", "gw-", "Gw", "g_w", "gw.01", &"a".repeat(64)] {
            assert_eq!(well_named(name), None, "{name}");
        }
    }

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
            if let Some(name) = well_named(&text) {
                prop_assert_eq!(name, text.clone());
            }
            let _ = is_version(&text);
            if let Some(digest) = sha256(&text) {
                prop_assert_eq!(hex::encode(digest), text);
            }
        }
    }
}
