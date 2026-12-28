// SPDX-License-Identifier: Apache-2.0

//! The three power profiles, named as freedesktop's power-profiles-daemon
//! names them -- `power-saver`, `balanced`, `performance` -- so that a
//! person who knows GNOME's quick settings knows atomos's (decision 0202).
//!
//! The profile a person chose last is kept in a file of its own for the
//! next start: its word and one line break, written by
//! [`Profile::remembered`] and read by [`read`] alone
//! (C-TECHNOLOGIES-1), a pure function fuzzed as `read_power_profile`.

use std::fmt;
use std::str::FromStr;

/// A power profile: what a person chooses, a program holds, or a low
/// battery imposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Profile {
    /// Less speed for less power: the battery lasts longer and the machine
    /// runs cooler and quieter.
    PowerSaver,
    /// The machine's own balance, leaning towards saving on battery.
    Balanced,
    /// Speed first, at the cost of power and heat.
    Performance,
}

impl Profile {
    /// Every profile, from the least power to the most.
    pub const ALL: [Self; 3] = [Self::PowerSaver, Self::Balanced, Self::Performance];

    /// The word the interface and the state file write it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::PowerSaver => "power-saver",
            Self::Balanced => "balanced",
            Self::Performance => "performance",
        }
    }

    /// The text of the file that keeps this profile as the one chosen last:
    /// its word and one line break, which [`read`] reads back.
    #[must_use]
    pub fn remembered(self) -> String {
        format!("{}\n", self.word())
    }
}

/// Why the text of the file that keeps the profile chosen last names none.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unremembered {
    /// No line break ends it, or more than one does.
    #[error("it is not a word and one line break")]
    Unended,
    /// What stands before the line break is no profile's word.
    #[error(transparent)]
    Unknown(Unknown),
}

/// The profile the text of the file that keeps the one chosen last names:
/// exactly a profile's word and one line break, as
/// [`Profile::remembered`] writes it -- the file is only ever replaced
/// whole, so a text of any other form is none of the writer's. A pure
/// function, the one reader of the file.
///
/// # Errors
///
/// [`Unremembered::Unended`] where the text does not end in one line
/// break -- none, or two -- and [`Unremembered::Unknown`] where what
/// stands before it is no profile's word, said with what is no UTF-8
/// replaced.
pub fn read(text: &[u8]) -> Result<Profile, Unremembered> {
    let Some(word) = text.strip_suffix(b"\n") else {
        return Err(Unremembered::Unended);
    };
    if word.ends_with(b"\n") {
        return Err(Unremembered::Unended);
    }
    Profile::ALL
        .into_iter()
        .find(|profile| profile.word().as_bytes() == word)
        .ok_or_else(|| Unremembered::Unknown(Unknown(String::from_utf8_lossy(word).into_owned())))
}

impl fmt::Display for Profile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A word that names no profile.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("\"{0}\" is no power profile: power-saver, balanced or performance")]
pub struct Unknown(pub String);

impl FromStr for Profile {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|profile| profile.word() == word)
            .ok_or_else(|| Unknown(word.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_testkit::golden;

    use super::{Profile, Unknown, Unremembered, read};

    #[test]
    fn every_profile_is_read_back_from_its_word() {
        for profile in Profile::ALL {
            assert_eq!(profile.word().parse::<Profile>(), Ok(profile));
            assert_eq!(profile.to_string(), profile.word());
        }
    }

    #[test]
    fn a_word_of_no_profile_is_refused_with_the_three_named() {
        let refused = "turbo".parse::<Profile>();
        assert_eq!(refused, Err(Unknown("turbo".to_owned())));
        assert_eq!(
            Unknown("turbo".to_owned()).to_string(),
            "\"turbo\" is no power profile: power-saver, balanced or performance"
        );
    }

    #[test]
    fn the_profiles_are_ordered_from_the_least_power_to_the_most() {
        assert!(Profile::PowerSaver < Profile::Balanced);
        assert!(Profile::Balanced < Profile::Performance);
    }

    /// Technique: equivalence partitioning and boundary value -- every
    /// profile as it is written, its word without the line break, with
    /// two, with spaces, of another case, no word, and bytes of no UTF-8.
    /// Oracle: specification -- a word and one line break, nothing else.
    #[test]
    fn the_remembered_profile_is_its_word_and_one_line_break_and_nothing_else() {
        for profile in Profile::ALL {
            assert_eq!(profile.remembered(), format!("{}\n", profile.word()));
            assert_eq!(read(profile.remembered().as_bytes()), Ok(profile));
        }
        let unknown = |word: &str| -> Result<Profile, Unremembered> {
            Err(Unremembered::Unknown(Unknown(word.to_owned())))
        };
        for (text, refused) in [
            (&b"balanced"[..], Err(Unremembered::Unended)),
            (&b"balanced\n\n"[..], Err(Unremembered::Unended)),
            (&b""[..], Err(Unremembered::Unended)),
            (&b"\n"[..], unknown("")),
            (&b" balanced\n"[..], unknown(" balanced")),
            (&b"balanced \n"[..], unknown("balanced ")),
            (&b"balanced\r\n"[..], unknown("balanced\r")),
            (&b"Balanced\n"[..], unknown("Balanced")),
            (&b"turbo\n"[..], unknown("turbo")),
            (&b"\xffbalanced\n"[..], unknown("\u{fffd}balanced")),
        ] {
            assert_eq!(read(text), refused, "{text:?}");
        }
        assert_eq!(
            Unremembered::Unended.to_string(),
            "it is not a word and one line break"
        );
    }

    /// Technique: exhaustive -- every proper prefix of every profile's
    /// text. Oracle: specification -- a text cut short names no profile:
    /// no prefix of one profile's text is another's.
    #[test]
    fn no_cut_of_a_remembered_profile_names_one() {
        for profile in Profile::ALL {
            let text = profile.remembered();
            for end in 0..text.len() {
                assert!(read(&text.as_bytes()[..end]).is_err(), "{profile}: {end}");
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property -- any profile's text, any bytes, and any
        /// of them after a profile's word. Oracle: the writer: a profile's
        /// text reads back as it, and what reads is a profile whose text is
        /// the input byte for byte -- a strict reader reads nothing but
        /// what the writer writes.
        #[test]
        fn a_text_read_as_a_profile_is_that_profile_s_text_byte_for_byte(
            word in proptest::sample::select(Profile::ALL.to_vec()),
            after in proptest::collection::vec(proptest::num::u8::ANY, 0..4),
            bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..16),
        ) {
            proptest::prop_assert_eq!(read(word.remembered().as_bytes()), Ok(word));
            let mut near = word.word().as_bytes().to_vec();
            near.extend(&after);
            for text in [near, bytes] {
                if let Ok(profile) = read(&text) {
                    let written = profile.remembered();
                    proptest::prop_assert_eq!(written.as_bytes(), text.as_slice());
                }
            }
        }
    }

    /// The seeds of the fuzz target `read_power_profile`, each held to its
    /// file of the corpus; `ATOMOS_BLESS=1` writes them again. Technique:
    /// golden -- the corpus's files. Oracle: the writer,
    /// [`Profile::remembered`] -- each profile's text, and the longest
    /// cut short before its line break.
    #[test]
    fn the_remembered_profile_s_seeds_are_what_its_writer_writes() {
        let corpus =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/read_power_profile");
        for profile in Profile::ALL {
            golden::held(corpus.join(profile.word()), profile.remembered());
        }
        let performance = Profile::Performance.remembered();
        golden::held(
            corpus.join("cut-performance"),
            &performance[..performance.len() - 1],
        );
    }
}
