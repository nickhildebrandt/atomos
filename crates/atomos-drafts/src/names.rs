// SPDX-License-Identifier: Apache-2.0

//! The names of the store: the app a store is its own, a draft in it, a
//! part's label, and a part's number, which is its file's name.
//!
//! Every name is a word of lower-case ASCII letters, digits and hyphens,
//! beginning and ending with a letter or a digit: no path separator, no
//! `.`, no `..`, nothing a file system or a shell reads in a sense of its
//! own. So an app's drafts lie beneath its own directory alone and no
//! draft's name reaches out of the store (the module's property tests,
//! `tests/store.rs`). A draft's name is the app's own -- the Text Editor's
//! drafts are named by their UUID, the Document Scanner keeps one,
//! `document` -- and a part's number is the store's, given once and never
//! again in its draft.

use std::fmt;
use std::num::NonZeroU64;
use std::str::FromStr;

/// The longest name of an app or a draft, in bytes.
pub const LONGEST_NAME: usize = 64;

/// The longest label of a part, in bytes.
pub const LONGEST_LABEL: usize = 32;

/// What a name was given for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Naming {
    /// An app's.
    App,
    /// A draft's.
    Draft,
    /// A part's label.
    Label,
    /// A part's number.
    Part,
}

impl fmt::Display for Naming {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::App => "an app's name",
            Self::Draft => "a draft's name",
            Self::Label => "a part's label",
            Self::Part => "a part's number",
        })
    }
}

atomos_error::error! {
    /// A text refused as a name.
    #[error("{text:?} is not {what}, which is a word of lower-case letters, digits and hyphens")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unnamed {
        /// What it was given as.
        pub what: Naming,
        /// The text.
        pub text: String,
    }
}

/// Whether `text` is a word of at most `longest` bytes: lower-case ASCII
/// letters, digits and hyphens, beginning and ending with a letter or a
/// digit.
fn is_word(text: &str, longest: usize) -> bool {
    let bytes = text.as_bytes();
    let edge = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    !bytes.is_empty()
        && bytes.len() <= longest
        && bytes.first().is_some_and(edge)
        && bytes.last().is_some_and(edge)
        && bytes.iter().all(|byte| edge(byte) || *byte == b'-')
}

/// `text` as a word given for `what`, at most `longest` bytes.
fn word(text: &str, what: Naming, longest: usize) -> Result<String, Unnamed> {
    if is_word(text, longest) {
        Ok(text.to_owned())
    } else {
        Err(Unnamed {
            what,
            text: text.to_owned(),
        })
    }
}

/// An app, by its own name without the project's: `text-editor`,
/// `document-scanner`. Its drafts lie in a directory of their own.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct App(String);

impl App {
    /// The app installed under `domain`, its translation domain and the
    /// name it says with its version (`atomos-text-editor`; the desktop's
    /// rulebook, R9.1): the domain without the project's prefix.
    ///
    /// # Errors
    ///
    /// [`Unnamed`] where `domain` is no `atomos-` and a word.
    pub fn of_domain(domain: &str) -> Result<Self, Unnamed> {
        domain
            .strip_prefix("atomos-")
            .ok_or_else(|| Unnamed {
                what: Naming::App,
                text: domain.to_owned(),
            })?
            .parse()
    }

    /// The name, as its directory is named.
    #[must_use]
    pub fn word(&self) -> &str {
        &self.0
    }
}

impl FromStr for App {
    type Err = Unnamed;

    fn from_str(text: &str) -> Result<Self, Unnamed> {
        word(text, Naming::App, LONGEST_NAME).map(Self)
    }
}

impl fmt::Display for App {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A draft of an app, by the name its app gives it: its directory's.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DraftName(String);

impl DraftName {
    /// The name, as its directory is named.
    #[must_use]
    pub fn word(&self) -> &str {
        &self.0
    }
}

impl FromStr for DraftName {
    type Err = Unnamed;

    fn from_str(text: &str) -> Result<Self, Unnamed> {
        word(text, Naming::Draft, LONGEST_NAME).map(Self)
    }
}

impl fmt::Display for DraftName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// What a part of a draft is to its app: `text`, `page`, `record`. Labels
/// may repeat -- a page each -- and the index keeps them in the app's
/// order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label(String);

impl Label {
    /// The label, as the index writes it.
    #[must_use]
    pub fn word(&self) -> &str {
        &self.0
    }
}

impl FromStr for Label {
    type Err = Unnamed;

    fn from_str(text: &str) -> Result<Self, Unnamed> {
        word(text, Naming::Label, LONGEST_LABEL).map(Self)
    }
}

impl fmt::Display for Label {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A part of a draft, by the number the store gave it when it was first
/// written: its file's name, in decimal. A number is given once in its
/// draft and never again, so a part an index names is never written over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Part(NonZeroU64);

impl Part {
    /// The first number of a draft.
    pub const FIRST: Self = Self(NonZeroU64::MIN);

    /// The part numbered `number`, where it is one.
    #[must_use]
    pub const fn numbered(number: u64) -> Option<Self> {
        match NonZeroU64::new(number) {
            Some(number) => Some(Self(number)),
            None => None,
        }
    }

    /// The number.
    #[must_use]
    pub const fn number(self) -> u64 {
        self.0.get()
    }

    /// The number after this one, where there is one.
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

impl FromStr for Part {
    type Err = Unnamed;

    /// A file's name read as a part's: decimal digits without a leading
    /// zero, at most `u64::MAX`.
    fn from_str(text: &str) -> Result<Self, Unnamed> {
        let refused = || Unnamed {
            what: Naming::Part,
            text: text.to_owned(),
        };
        if text.starts_with('0') || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(refused());
        }
        text.parse::<u64>()
            .ok()
            .and_then(Self::numbered)
            .ok_or_else(refused)
    }
}

impl fmt::Display for Part {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    //! The names' grammar: each kind's words taken and refused at their
    //! edges, a part's number read as its file is named.

    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{App, DraftName, LONGEST_LABEL, LONGEST_NAME, Label, Naming, Part, Unnamed};

    /// Verifies: R22.13 (a draft stays in its app's directory).
    /// Technique: equivalence partitioning and boundary values -- a word,
    /// an empty one, one of the longest and one longer, a separator, a
    /// dot, an upper-case letter, a hyphen at either edge. Oracle:
    /// specification -- the module's grammar.
    #[test]
    fn a_name_is_a_word_of_lower_case_letters_digits_and_hyphens() {
        for taken in [
            "text-editor",
            "a",
            "0",
            "4f9ae3c2-8d1b-4e63-a0f5-0c2b7d1e9a44",
        ] {
            assert_eq!(
                taken
                    .parse::<DraftName>()
                    .map(|name| name.word().to_owned()),
                Ok(taken.to_owned())
            );
        }
        let longest = "a".repeat(LONGEST_NAME);
        assert!(longest.parse::<App>().is_ok(), "the longest is a name");
        let longer = "a".repeat(LONGEST_NAME + 1);
        for refused in [
            "",
            "-a",
            "a-",
            "A",
            "a/b",
            "..",
            ".lock",
            "a.gone",
            "a b",
            "\u{e4}",
            longer.as_str(),
        ] {
            assert_eq!(
                refused.parse::<DraftName>(),
                Err(Unnamed {
                    what: Naming::Draft,
                    text: refused.to_owned()
                }),
                "{refused:?}"
            );
        }
        assert!("a".repeat(LONGEST_LABEL).parse::<Label>().is_ok());
        assert!("a".repeat(LONGEST_LABEL + 1).parse::<Label>().is_err());
        assert_eq!(
            "page".parse::<Label>().map(|label| label.to_string()),
            Ok("page".to_owned())
        );
    }

    /// Verifies: R22.13. Technique: equivalence partitioning -- the
    /// project's domain, another's, a bare word. Oracle: specification --
    /// the app is its domain without `atomos-`.
    #[test]
    fn an_app_is_named_by_its_domain_without_the_project_s_prefix() {
        assert_eq!(
            App::of_domain("atomos-text-editor").map(|app| app.to_string()),
            Ok("text-editor".to_owned())
        );
        for refused in ["text-editor", "gnome-text-editor", "atomos-", "atomos-Text"] {
            assert_eq!(
                App::of_domain(refused).map_err(|refusal| refusal.what),
                Err(Naming::App),
                "{refused}"
            );
        }
        assert_eq!(
            Unnamed {
                what: Naming::App,
                text: "x/".to_owned()
            }
            .to_string(),
            "\"x/\" is not an app's name, which is a word of lower-case letters, digits and hyphens"
        );
    }

    /// Verifies: R22.13 (a part is never written over). Technique:
    /// boundary values -- zero, one, the largest number, one past it, a
    /// leading zero, a sign. Oracle: specification -- decimal without a
    /// leading zero, from 1 to `u64::MAX`.
    #[test]
    fn a_part_s_number_is_its_file_s_decimal_name() {
        assert_eq!("1".parse::<Part>(), Ok(Part::FIRST));
        assert_eq!(
            u64::MAX.to_string().parse::<Part>().map(Part::number),
            Ok(u64::MAX)
        );
        for refused in ["0", "01", "+1", "-1", "", "18446744073709551616", "1a"] {
            assert_eq!(
                refused.parse::<Part>().map_err(|refusal| refusal.what),
                Err(Naming::Part),
                "{refused}"
            );
        }
        assert_eq!(Part::FIRST.next().map(Part::number), Some(2));
        assert_eq!(Part::numbered(u64::MAX).and_then(Part::next), None);
        assert_eq!(Part::numbered(0), None);
        let said = [Naming::App, Naming::Draft, Naming::Label, Naming::Part]
            .map(|naming| naming.to_string());
        assert_eq!(
            said,
            [
                "an app's name",
                "a draft's name",
                "a part's label",
                "a part's number"
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R22.13. Technique: property -- every number.
        /// Oracle: invariant -- a part read from the name it is written
        /// under is itself.
        #[test]
        fn a_part_reads_back_from_its_file_s_name(number in 1_u64..) {
            let part = Part::numbered(number).expect("not zero");
            prop_assert_eq!(part.to_string().parse::<Part>(), Ok(part));
        }

        /// Verifies: R22.13. Technique: property -- any text, and text of
        /// the grammar's bytes alone. Oracle: invariant -- a name taken
        /// holds no separator, no dot and nothing but its grammar's bytes.
        #[test]
        fn a_name_taken_holds_nothing_a_path_reads(text in "[a-z0-9-]{0,70}|\\PC{0,70}") {
            if let Ok(name) = text.parse::<DraftName>() {
                prop_assert!(name.word().bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'));
                prop_assert!(name.word().len() <= LONGEST_NAME);
            }
        }
    }
}
