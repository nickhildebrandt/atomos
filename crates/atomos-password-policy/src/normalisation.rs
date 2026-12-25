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

/// `password` in its one form, NFKC, kept in secret memory and wiped when
/// it goes. The form is written first into a string made at its size, as
/// a compatibility form can grow many times over (U+FDFA's three bytes
/// become thirty-three), so that the string is never moved, which would
/// leave what it held where it was; the string is wiped whole once its
/// text is copied into secret memory. The normaliser's own room is not
/// ours: where a character decomposes into more than four, or more than
/// four combining marks stand in a row, it moves its pending characters
/// to the heap, and from there on every character it reads passes
/// through that room, which it leaves unwiped.
#[must_use]
pub fn normalised(password: &str) -> SecretString {
    SecretString::from(normal_form(password))
}

/// `password` in its one form, written into a string made at the form's
/// size, which it fills: never grown, so never moved.
fn normal_form(password: &str) -> String {
    let size = password.nfkc().map(char::len_utf8).sum();
    let mut normal = String::with_capacity(size);
    normal.extend(password.nfkc());
    normal
}

/// How many characters `password` has, in its form as given: the length
/// the policy judges, of a password [`normalised`] first.
#[must_use]
pub fn length(password: &str) -> usize {
    password.chars().count()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{length, normal_form, normalised};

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

    /// Requirement: the normal form is written into room made at its size
    /// from the start, so that the string is never moved while it grows --
    /// a string that moved would leave the part it held unwiped in the
    /// memory it left. The login daemon's answered path goes through it,
    /// and its scan `a_password_s_frame_leaves_no_copy_outside_secret_memory`
    /// alone cannot hold this: there glibc grows such a string in place,
    /// moving it only while it holds 16 bytes, which the allocator's own
    /// words then cover.
    /// Technique: boundary values -- the empty password, one shorter than
    /// the eight bytes a growing string first makes room for and one just
    /// past them, one that grows many times over, one of every kind of
    /// form -- and a property over any text. Oracle: the string's capacity
    /// is its length, which a string grown by doubling has at no length
    /// but zero and the powers of two from eight up: at none of these but
    /// the empty one.
    #[test]
    fn the_normal_form_is_written_into_room_made_at_its_size() {
        for password in [
            "",
            "A1",
            "abcdefghi",
            "\u{FDFA}",
            "\u{FF21}bc\u{FB01}e\u{301}",
        ] {
            let normal = normal_form(password);
            assert_eq!(normal.capacity(), normal.len(), "{} bytes", normal.len());
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: as above, the normal form of any password written
        /// into room made at its size. Technique: property. Oracle: its
        /// capacity is its length.
        #[test]
        fn any_normal_form_fills_its_room(password in any::<String>()) {
            let normal = normal_form(&password);
            prop_assert_eq!(normal.capacity(), normal.len());
        }
    }
}
