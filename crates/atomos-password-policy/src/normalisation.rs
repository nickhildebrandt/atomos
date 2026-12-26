// SPDX-License-Identifier: Apache-2.0

//! A password's one form: Unicode's Normalization Form KC (UAX #15), as
//! NIST SP 800-63B-4 (3.1.1.2) asks of a verifier that takes every
//! character of Unicode. The same password typed on another keyboard, by
//! an input method in its full-width mode or pasted with a ligature,
//! decomposed or composed, is one password: `"\u{FF21}"` and `"A"`,
//! `"\u{FB01}"` and `"fi"`, `"e\u{301}"` and `"\u{E9}"` are judged, stored
//! and compared as the same characters.
//!
//! Only the form is changed, never the case or an accent: NFKC keeps
//! every distinction a person sees, so a password is no easier to guess for
//! being normalised. Its length is counted in characters, Unicode's code
//! points, after normalisation: what a person sees as one letter with its
//! accent is one character once composed.

use atomos_secret::SecretString;
use unicode_normalization::UnicodeNormalization as _;

/// `password` in its one form, NFKC, wiped when it goes -- and made at
/// its size from the start, as a compatibility form can grow many times
/// over (U+FDFA's three bytes become thirty-three), so that no copy is
/// left behind where a string that grew was moved, and the secret's box
/// takes the very buffer it was made in.
#[must_use]
pub fn normalised(password: &str) -> SecretString {
    let size = password.nfkc().map(char::len_utf8).sum();
    let mut normal = String::with_capacity(size);
    normal.extend(password.nfkc());
    SecretString::from(normal)
}

/// How many characters `password` has, in its form as given: the length
/// the policy judges, of a password [`normalised`] first.
#[must_use]
pub fn length(password: &str) -> usize {
    password.chars().count()
}

#[cfg(test)]
mod tests {
    use super::{length, normalised};

    /// Verifies: REQ-LOGIN-2. Technique: partition. Oracle: specification (UAX #15's NFKC).
    #[test]
    fn compatibility_forms_and_compositions_become_one_password() {
        // Full-width letters and digits, as an input method writes them.
        assert_eq!(normalised("\u{FF21}\u{FF11}").expose_secret(), "A1");
        // A ligature, and a letter with its accent decomposed.
        assert_eq!(normalised("\u{FB01}le").expose_secret(), "file");
        assert_eq!(
            normalised("e\u{301}t\u{E9}").expose_secret(),
            "\u{E9}t\u{E9}"
        );
        // Case and accents stay: nothing a person sees is lost.
        assert_eq!(normalised("Stra\u{DF}e").expose_secret(), "Stra\u{DF}e");
        // Grown many times over.
        assert_eq!(normalised("\u{FDFA}").expose_secret().len(), 33);
    }

    /// Verifies: REQ-LOGIN-2. Technique: partition. Oracle: specification.
    #[test]
    fn the_length_is_counted_in_characters_after_normalisation() {
        assert_eq!(length(normalised("e\u{301}t\u{E9}").expose_secret()), 3);
        assert_eq!(length("\u{1F511}\u{1F511}"), 2);
        assert_eq!(length(""), 0);
    }
}
