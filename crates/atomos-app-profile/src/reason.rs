// SPDX-License-Identifier: Apache-2.0

//! Why a right is granted (rulebook R22.14: every declared right with its
//! reason): the one field type every section's right carries its reason
//! in, so that no section writes or reads a reason of its own form.

use std::fmt;
use std::str::FromStr;

use serde::Deserialize;
use serde::de::{Deserializer, Error as _};

/// Why an app is granted a right: one line of text a person reads beside
/// the right -- not empty, with no space at either end, and with no
/// character a line of text does not hold: no control character, a line
/// break and a tab among them, no line or paragraph separator (U+2028,
/// U+2029), and none that atomos's YAML holds only escaped
/// ([`atomos_yaml::events::holds`]: the byte order mark U+FEFF and the
/// noncharacters U+FFFE and U+FFFF besides the controls). Made only by
/// [`FromStr`] and by reading, so that no right carries a reason that is
/// none, and every reason [`Reason::written`] writes reads back as itself.
///
/// ```
/// use atomos_app_profile::Reason;
///
/// let reason: Reason = "The archive a person opens is extracted where they pick".parse()?;
/// assert_eq!(reason.to_string(), "The archive a person opens is extracted where they pick");
/// assert!("".parse::<Reason>().is_err());
/// # Ok::<(), atomos_app_profile::Unreasoned>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Reason(String);

atomos_error::error! {
    /// Why a text is no [`Reason`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unreasoned {
        /// Nothing is said.
        #[error("a right's reason says nothing: say in one line why the app is granted it")]
        Empty,
        /// White space before or after what is said: a space, or any other
        /// character of Unicode's `White_Space` that `str::trim` takes off, a
        /// tab and a line break excepted -- refused before as a [`Character`]
        /// a line of text does not hold.
        ///
        /// [`Character`]: Unreasoned::Character
        #[error("a right's reason begins or ends with a space: write it without")]
        Padded,
        /// A character a line of text does not hold, by its code point: a
        /// control character, a line break among them, a line or paragraph
        /// separator, or one atomos's YAML holds only escaped.
        #[error(
            "a right's reason holds U+{0:04X}, which a line of text does not: a reason is one line, \
             with no line break, no control character and no noncharacter"
        )]
        Character(u32),
    }
}

impl FromStr for Reason {
    type Err = Unreasoned;

    /// The reason `text` says.
    ///
    /// # Errors
    ///
    /// [`Unreasoned`]: where `text` is empty, begins or ends with white
    /// space, or holds a character a line of text does not.
    fn from_str(text: &str) -> Result<Self, Unreasoned> {
        if let Some(character) = text.chars().find(|&character| {
            character.is_control()
                || !atomos_yaml::events::holds(character)
                || matches!(character, '\u{2028}' | '\u{2029}')
        }) {
            return Err(Unreasoned::Character(u32::from(character)));
        }
        if text.is_empty() {
            return Err(Unreasoned::Empty);
        }
        if text.trim() != text {
            return Err(Unreasoned::Padded);
        }
        Ok(Self(text.to_owned()))
    }
}

impl fmt::Display for Reason {
    /// What it says.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Reason {
    /// It as a profile writes it: a YAML scalar in double quotes, each `"`
    /// and `\` escaped, which reads back as the same reason whatever it
    /// says -- a word YAML would read as another kind among them.
    #[must_use]
    pub fn written(&self) -> String {
        let mut written = String::with_capacity(self.0.len() + 2);
        written.push('"');
        for character in self.0.chars() {
            if matches!(character, '"' | '\\') {
                written.push('\\');
            }
            written.push(character);
        }
        written.push('"');
        written
    }
}

impl<'de> Deserialize<'de> for Reason {
    /// A reason read from its text, refused at its value where the text is
    /// none.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::{Reason, Unreasoned};

    /// Verifies: REQ-PERM-272. Technique: partition, boundary. Oracle:
    /// specification.
    ///
    /// A reason is one line that says something: the empty text, one
    /// padded at either end, and one with a line break, a tab, another
    /// control character, a line or paragraph separator, the byte order
    /// mark or a noncharacter YAML holds only escaped are refused, saying
    /// why; a line of one character, one with spaces inside, one of
    /// another script and the replacement character next to the
    /// noncharacters are reasons.
    #[test]
    fn a_reason_is_one_line_that_says_something() {
        for (text, refused) in [
            ("", Unreasoned::Empty),
            (" Plays sound", Unreasoned::Padded),
            ("Plays sound ", Unreasoned::Padded),
            ("\u{a0}Plays sound", Unreasoned::Padded),
            ("Plays sound\u{3000}", Unreasoned::Padded),
            ("Plays\nsound", Unreasoned::Character(0x0A)),
            ("Plays\tsound", Unreasoned::Character(0x09)),
            ("\u{7f}", Unreasoned::Character(0x7F)),
            ("Plays sound\u{85}", Unreasoned::Character(0x85)),
            ("Plays\u{2028}sound", Unreasoned::Character(0x2028)),
            ("Plays\u{2029}sound", Unreasoned::Character(0x2029)),
            ("Plays \u{fffe}", Unreasoned::Character(0xFFFE)),
            ("Plays \u{ffff}", Unreasoned::Character(0xFFFF)),
            ("Plays\u{feff}sound", Unreasoned::Character(0xFEFF)),
            ("\u{feff}Plays sound", Unreasoned::Character(0xFEFF)),
        ] {
            assert_eq!(text.parse::<Reason>(), Err(refused), "{text:?}");
        }
        for text in [
            "A",
            "Plays the sound a person records",
            "Spielt T\u{f6}ne ab",
            "\u{fffd}",
        ] {
            assert_eq!(
                text.parse::<Reason>().map(|reason| reason.to_string()),
                Ok(text.to_owned())
            );
        }
        assert_eq!(
            Unreasoned::Empty.to_string(),
            "a right's reason says nothing: say in one line why the app is granted it"
        );
        assert_eq!(
            Unreasoned::Padded.to_string(),
            "a right's reason begins or ends with a space: write it without"
        );
        assert_eq!(
            Unreasoned::Character(0x0A).to_string(),
            "a right's reason holds U+000A, which a line of text does not: a reason is one line, \
             with no line break, no control character and no noncharacter"
        );
    }

    /// Verifies: REQ-PERM-272. Technique: partition. Oracle: specification.
    ///
    /// A reason read from a profile is the text written, and one that is
    /// none is refused at its value, saying why.
    #[test]
    fn a_reason_read_is_refused_at_its_value_where_it_is_none() {
        assert_eq!(
            atomos_yaml::read::<Reason>("Plays sound").map(|reason| reason.to_string()),
            Ok("Plays sound".to_owned())
        );
        let refusal = atomos_yaml::read::<Reason>("\" Plays sound\"").expect_err("padded");
        assert_eq!(
            refusal.to_string(),
            "line 1, column 1: a right's reason begins or ends with a space: write it without"
        );
    }

    /// Verifies: REQ-PERM-272. Technique: partition. Oracle: specification.
    ///
    /// A reason written in a profile is a double-quoted YAML scalar, its
    /// quotes and backslashes escaped and nothing else changed.
    #[test]
    fn a_reason_is_written_in_double_quotes_with_its_quotes_escaped() {
        for (text, written) in [
            ("Plays sound", "\"Plays sound\""),
            ("yes", "\"yes\""),
            ("Says \"hello\"", "\"Says \\\"hello\\\"\""),
            ("C:\\path", "\"C:\\\\path\""),
        ] {
            let reason: Reason = text.parse().expect("a reason");
            assert_eq!(reason.written(), written);
        }
    }
}
