// SPDX-License-Identifier: Apache-2.0

//! A package's name, as Debian Policy 5.6.1 has one: lower-case letters,
//! digits, plus, hyphen and full stop, starting with a letter or a digit
//! -- a virtual package's name too (Policy 7.5) -- and at least two
//! characters long.
//!
//! The readers here hold every name to the characters ([`readable`]); the
//! length binds a name atomos itself is asked for ([`allowed`]). dpkg reads
//! a name of one character, and so does every reader of what it wrote.
//! In the characters the readers are what Policy allows, stricter than
//! dpkg, whose `pkg_name_is_illegal` takes upper-case letters and `_` as
//! well: such a name dpkg installed is refused here, by Policy.

/// Whether `name` is of the characters Policy 5.6.1 allows a package's
/// name, in their places, whatever its length but none.
#[must_use]
pub fn readable(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'+' | b'-' | b'.')
        })
}

/// Whether `name` is a package's name as Policy 5.6.1 allows one: of its
/// characters, and at least two of them.
#[must_use]
pub fn allowed(name: &str) -> bool {
    name.len() >= 2 && readable(name)
}

#[cfg(test)]
mod tests {
    use super::{allowed, readable};

    // Technique: boundary values of Policy 5.6.1's length and its classes
    // of characters; oracle: the policy's sentence.

    #[test]
    fn a_name_is_allowed_as_policy_says() {
        for name in ["ab", "0a", "libc6", "g++", "lib-dev.1", "a+-."] {
            assert!(allowed(name), "{name}");
            assert!(readable(name), "{name}");
        }
        for name in [
            "", "-ab", "+ab", ".ab", "Ab", "a_b", "a b", "a:b", "\u{e4}b",
        ] {
            assert!(!allowed(name), "{name}");
            assert!(!readable(name), "{name}");
        }
    }

    #[test]
    fn a_name_of_one_character_reads_and_is_not_allowed() {
        assert!(readable("a"));
        assert!(!allowed("a"));
    }
}
