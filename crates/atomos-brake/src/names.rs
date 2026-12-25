// SPDX-License-Identifier: Apache-2.0

//! What the ledger and an approval both write a name and a digest as: the
//! one way each is read.

/// Whether `name` can stand in a line as a name of the project's does:
/// lowercase letters, digits and hyphens, one at least.
pub(crate) fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Whether `name` can stand among the signers of an approval in the
/// ledger: a name of the project's, or the recovery key's
/// ([`crate::ledger::RECOVERY`]).
pub(crate) fn is_signer(name: &str) -> bool {
    is_token(name) || name == crate::ledger::RECOVERY
}

/// Whether `object` can stand among an act's objects: printable ASCII with
/// no space and no comma, and not the dash that says there are none -- a
/// name, a version, a class and its scope.
pub(crate) fn is_object(object: &str) -> bool {
    !object.is_empty()
        && object != "-"
        && object
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b',')
}

/// A SHA-256 as 64 lowercase hexadecimal digits.
pub(crate) fn digest(written: &str) -> Option<[u8; 32]> {
    lowercase_hex(written)
}

/// `N` bytes as `2N` lowercase hexadecimal digits: a digest, a boot's
/// identifier.
pub(crate) fn lowercase_hex<const N: usize>(written: &str) -> Option<[u8; N]> {
    let lowercase = written
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    lowercase.then(|| hex::decode(written).ok()?.try_into().ok())?
}

#[cfg(test)]
mod tests {
    use super::{digest, is_object, is_signer, is_token};

    /// Verifies: REQ-UPDATE-99, REQ-UPDATE-101. Technique: partition. Oracle: specification.
    #[test]
    fn a_name_is_lowercase_letters_digits_and_hyphens() {
        assert!(is_token("nick-2"));
        assert!(!is_token(""));
        assert!(!is_token("Nick"));
        assert!(!is_token("anna,ben"));
        assert!(is_signer("nick") && is_signer("+recovery"));
        assert!(!is_signer("+other") && !is_signer(""));
    }

    /// Verifies: REQ-UPDATE-99, REQ-UPDATE-101. Technique: partition. Oracle: specification.
    #[test]
    fn an_object_is_printable_with_no_space_no_comma_and_no_lone_dash() {
        for object in [
            "anna",
            "20261216T0100Z",
            "deletions:actor",
            "+recovery",
            "-x",
        ] {
            assert!(is_object(object), "{object}");
        }
        for object in ["", "-", "a b", "a,b", "\u{e9}"] {
            assert!(!is_object(object), "{object:?}");
        }
    }

    /// Verifies: REQ-UPDATE-99, REQ-UPDATE-101. Technique: partition, boundary. Oracle:
    /// specification.
    #[test]
    fn a_digest_is_sixty_four_lowercase_hexadecimal_digits() {
        assert_eq!(digest(&"ab".repeat(32)), Some([0xab; 32]));
        assert_eq!(digest(&"AB".repeat(32)), None);
        assert_eq!(digest(&"ab".repeat(31)), None);
        assert_eq!(digest("xy"), None);
    }
}
