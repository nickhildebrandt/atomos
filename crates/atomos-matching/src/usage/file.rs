// SPDX-License-Identifier: Apache-2.0

//! A person's store as its file holds it: a text, read whole or refused.
//!
//! The first line names the format, [`FORMAT`]; each line after it is a
//! record of fields parted by a tab (`<TAB>` below), every line ended by a
//! line feed:
//!
//! ```text
//! atomos-search-usage
//! used<TAB>1798000000<TAB>org.gnome.Calculator.desktop
//! latched<TAB>1798000000<TAB>word-prefix<TAB>org.gnome.Calculator.desktop<TAB>c
//! ```
//!
//! - `used`, an item's frecency: its horizon, seconds since the Unix epoch
//!   (`Frecency`), and the item's identifier;
//! - `latched`, a latch: the moment it was chosen, the kind it matched as
//!   (`MatchKind::word`), the item's identifier and the folded terms of
//!   the text, one field each.
//!
//! No identifier holds a control character (`Item`), and no term a tab or
//! a line feed: white space parts what was typed into terms before they
//! are folded, and folding makes neither (a term may hold a space:
//! `\u{A8}` folds to one). An item has one `used`
//! line at most and a text one `latched` line; there are at most
//! `MOST_ITEMS` and `MOST_LATCHES` of them. The writer writes the items
//! and the texts in their order. The file is a person's own, replaced
//! whole by the program that keeps it; one that cannot be read is
//! refused whole, and the program starts with a store of nothing used.

use std::fmt;

use crate::usage::{Frecency, LONGEST_ITEM, LONGEST_LATCH, Latch, MOST_ITEMS, MOST_LATCHES, Usage};
use crate::{MOST_TERMS, MatchKind};

/// The format's name, the file's first line.
pub const FORMAT: &str = "atomos-search-usage";

/// The most bytes a file of the format holds: more than its most items and
/// latches take, each at its longest.
pub const LONGEST_FILE: usize = 2 * 1024 * 1024;

atomos_error::error! {
    /// Why a text is no store.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The text is longer than [`LONGEST_FILE`] bytes.
        #[error("the search's usage is {bytes} bytes long, more than the {LONGEST_FILE} it can be")]
        Long {
            /// How long it is.
            bytes: usize,
        },
        /// A line of the text is no line of the format.
        #[error("line {line} of the search's usage is not of its format: {defect}")]
        Line {
            /// The line, counted from 1.
            line: usize,
            /// What is wrong with it.
            defect: Defect,
        },
    }
}

/// What is wrong with a line of a store's file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Defect {
    /// The first line is not the format's name.
    Unnamed,
    /// The text's last line has no line feed.
    Unended,
    /// The line is no `used` or `latched` record of its fields.
    Unrecorded,
    /// A moment is no whole number of seconds as the writer writes one:
    /// decimal digits, a minus before a negative number, no leading zero.
    Moment,
    /// An identifier names no item.
    Item,
    /// A kind is no word of a kind.
    Kind,
    /// The terms are none, an empty one, more than a pattern has, or more
    /// characters than a latch is made for.
    Terms,
    /// The item or the text was recorded on a line before.
    Repeated,
    /// There are more records of the kind than a store keeps.
    Full,
}

impl fmt::Display for Defect {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unnamed => "the first line is not the format's name",
            Self::Unended => "the last line has no line feed",
            Self::Unrecorded => "it is no `used` or `latched` record of its fields",
            Self::Moment => "a moment is no whole number of seconds",
            Self::Item => "an identifier names no item",
            Self::Kind => "a kind is no word of a kind",
            Self::Terms => "the terms are none, an empty one, too many or too long",
            Self::Repeated => "its item or its text is recorded twice",
            Self::Full => "there are more records of its kind than a store keeps",
        })
    }
}

/// The kinds, as [`MatchKind::word`] writes them.
const KINDS: [MatchKind; 3] = [
    MatchKind::Subsequence,
    MatchKind::Substring,
    MatchKind::WordPrefix,
];

/// The store `text` holds.
///
/// # Errors
///
/// [`Error`], where the text is not of the format: too long, or a line
/// that is none of it, with the line and its [`Defect`].
pub fn read(text: &str) -> Result<Usage, Error> {
    if text.len() > LONGEST_FILE {
        return Err(Error::Long { bytes: text.len() });
    }
    let mut usage = Usage::new();
    let mut lines = 0;
    for (index, piece) in text.split_inclusive('\n').enumerate() {
        let failed = |defect| Error::Line {
            line: index + 1,
            defect,
        };
        lines = index + 1;
        let (line, ended) = piece
            .strip_suffix('\n')
            .map_or((piece, false), |line| (line, true));
        if index == 0 {
            if line != FORMAT {
                return Err(failed(Defect::Unnamed));
            }
        } else {
            record(&mut usage, line).map_err(failed)?;
        }
        if !ended {
            return Err(failed(Defect::Unended));
        }
    }
    if lines == 0 {
        return Err(Error::Line {
            line: 1,
            defect: Defect::Unnamed,
        });
    }
    Ok(usage)
}

/// The record `line` adds to `usage`.
fn record(usage: &mut Usage, line: &str) -> Result<(), Defect> {
    // A record has at most its four fields and a pattern's terms: what
    // comes after them is one more field, refused, however many tabs it
    // holds.
    let fields: Vec<&str> = line.splitn(4 + MOST_TERMS + 1, '\t').collect();
    match fields.as_slice() {
        ["used", horizon, identifier] => {
            let horizon = moment(horizon)?;
            let item = identifier.parse().map_err(|_| Defect::Item)?;
            if usage.frecencies.contains_key(&item) {
                return Err(Defect::Repeated);
            }
            if usage.frecencies.len() == MOST_ITEMS {
                return Err(Defect::Full);
            }
            usage.frecencies.insert(item, Frecency::of_horizon(horizon));
            Ok(())
        }
        ["latched", chosen, kind, identifier, terms @ ..] => {
            let moment = moment(chosen)?;
            let kind = KINDS
                .into_iter()
                .find(|known| known.word() == *kind)
                .ok_or(Defect::Kind)?;
            let item = identifier.parse().map_err(|_| Defect::Item)?;
            let characters: usize = terms.iter().map(|term| term.chars().count()).sum();
            if terms.is_empty()
                || terms.len() > MOST_TERMS
                || terms.iter().any(|term| term.is_empty())
                || characters > LONGEST_LATCH
            {
                return Err(Defect::Terms);
            }
            let key = terms.join("\t");
            if usage.latches.contains_key(&key) {
                return Err(Defect::Repeated);
            }
            if usage.latches.len() == MOST_LATCHES {
                return Err(Defect::Full);
            }
            usage.latches.insert(key, Latch { item, kind, moment });
            Ok(())
        }
        _ => Err(Defect::Unrecorded),
    }
}

/// The moment `field` writes: a whole number of seconds, written as the
/// writer writes it.
fn moment(field: &str) -> Result<i64, Defect> {
    field
        .parse::<i64>()
        .ok()
        .filter(|moment| moment.to_string() == field)
        .ok_or(Defect::Moment)
}

impl Usage {
    /// The store as its file holds it, which [`read`] reads back as it.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = String::with_capacity(FORMAT.len() + 1);
        text.push_str(FORMAT);
        text.push('\n');
        for (item, frecency) in &self.frecencies {
            for field in ["used", &frecency.horizon().to_string(), item.identifier()] {
                text.push_str(field);
                text.push('\t');
            }
            text.pop();
            text.push('\n');
        }
        for (key, latch) in &self.latches {
            for field in [
                "latched",
                &latch.moment.to_string(),
                latch.kind.word(),
                latch.item.identifier(),
                key,
            ] {
                text.push_str(field);
                text.push('\t');
            }
            text.pop();
            text.push('\n');
        }
        text
    }
}

/// The bytes of the longest word of a kind.
const fn longest_kind() -> usize {
    let mut longest = 0;
    let mut index = 0;
    while index < KINDS.len() {
        let length = KINDS[index].word().len();
        if length > longest {
            longest = length;
        }
        index += 1;
    }
    longest
}

/// The written length of the longest store, which [`LONGEST_FILE`] is
/// above: every item and latch at its longest, every moment of the most
/// digits.
const fn longest_written() -> usize {
    let moment = "-9223372036854775808".len();
    let used = "used".len() + 1 + moment + 1 + LONGEST_ITEM + 1;
    // A character of a term is at most four bytes; the terms' tabs.
    let latched = "latched".len()
        + 1
        + moment
        + 1
        + longest_kind()
        + 1
        + LONGEST_ITEM
        + MOST_TERMS
        + 4 * LONGEST_LATCH
        + 1;
    FORMAT.len() + 1 + MOST_ITEMS * used + MOST_LATCHES * latched
}

const _: () = assert!(longest_written() <= LONGEST_FILE);

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop, proptest};

    use super::{Defect, Error, FORMAT, LONGEST_FILE, read};
    use crate::usage::tests::shown_as;
    use crate::usage::{
        HALF_LIFE, Item, LONGEST_ITEM, LONGEST_LATCH, MOST_ITEMS, MOST_LATCHES, Usage,
    };
    use crate::{Candidate, MatchKind, Pattern};

    /// A moment of 2026, seconds since the Unix epoch.
    const NOW: i64 = 1_798_000_000;

    /// The item `name` names.
    fn item(name: &str) -> Item {
        name.parse().expect("an identifier")
    }

    /// The defect `text` is refused for, at its line.
    fn refused(text: &str) -> (usize, Defect) {
        match read(text) {
            Err(Error::Line { line, defect }) => (line, defect),
            other => panic!("{text:?} read as {other:?}"),
        }
    }

    /// Verifies: R21.8. Technique: partition. Oracle: specification.
    #[test]
    fn a_store_is_written_as_its_format_says_and_read_back_as_itself() {
        let mut usage = Usage::new();
        assert_eq!(usage.written(), format!("{FORMAT}\n"));
        assert_eq!(read(&usage.written()), Ok(Usage::new()));
        usage.used(&item("org.gnome.Calculator.desktop"), NOW - HALF_LIFE);
        let pattern = Pattern::new("Gro\u{DF} T").expect("terms");
        let shown = shown_as(
            &usage,
            &pattern,
            &item("Gro\u{DF}e Tabelle"),
            "Gro\u{DF}e Tabelle",
            NOW,
        );
        assert_eq!(shown.kind(), MatchKind::WordPrefix);
        usage.chosen(&pattern, &item("Gro\u{DF}e Tabelle"), &shown, NOW);
        let written = usage.written();
        assert_eq!(
            written,
            format!(
                "{FORMAT}\n\
                 used\t{NOW}\tGro\u{DF}e Tabelle\n\
                 used\t{}\torg.gnome.Calculator.desktop\n\
                 latched\t{NOW}\tword-prefix\tGro\u{DF}e Tabelle\tgross\tt\n",
                NOW - HALF_LIFE
            )
        );
        assert_eq!(read(&written), Ok(usage));
    }

    /// Verifies: R21.8. Technique: partition. Oracle: specification.
    #[test]
    fn a_text_not_of_the_format_is_refused_at_its_line() {
        let named = |lines: &str| format!("{FORMAT}\n{lines}");
        assert_eq!(refused(""), (1, Defect::Unnamed));
        assert_eq!(refused("atomos-search-usage 1\n"), (1, Defect::Unnamed));
        assert_eq!(refused(FORMAT), (1, Defect::Unended));
        assert_eq!(refused(&named("used\t1\tx")), (2, Defect::Unended));
        // What is wrong with a line is said before that the text ends
        // without a line feed after it.
        assert_eq!(refused("wrong\nused\t1\tx"), (1, Defect::Unnamed));
        assert_eq!(refused("wrong"), (1, Defect::Unnamed));
        assert_eq!(refused(&named("bad\nused\t1\tx")), (2, Defect::Unrecorded));
        assert_eq!(refused(&named("used\t1\t")), (2, Defect::Item));
        for (line, defect) in [
            ("", Defect::Unrecorded),
            ("used\t1", Defect::Unrecorded),
            ("used\t1\tx\ty", Defect::Unrecorded),
            ("kept\t1\tx", Defect::Unrecorded),
            ("latched\t1\tword-prefix", Defect::Unrecorded),
            ("used\tone\tx", Defect::Moment),
            ("used\t+1\tx", Defect::Moment),
            ("used\t007\tx", Defect::Moment),
            ("used\t-0\tx", Defect::Moment),
            ("used\t1.5\tx", Defect::Moment),
            ("used\t9223372036854775808\tx", Defect::Moment),
            ("latched\t\tword-prefix\tx\tc", Defect::Moment),
            ("used\t1\t", Defect::Item),
            ("used\t1\ta\u{1}b", Defect::Item),
            ("latched\t1\tword-prefix\t\tc", Defect::Item),
            ("latched\t1\tWord-prefix\tx\tc", Defect::Kind),
            ("latched\t1\tprefix\tx\tc", Defect::Kind),
            ("latched\t1\tword-prefix\tx", Defect::Terms),
            ("latched\t1\tword-prefix\tx\t", Defect::Terms),
            ("latched\t1\tword-prefix\tx\ta\t\tb", Defect::Terms),
            (
                "latched\t1\tword-prefix\tx\ta\ta\ta\ta\ta\ta\ta\ta\ta\ta\t\t\t",
                Defect::Terms,
            ),
        ] {
            assert_eq!(
                refused(&named(&format!("{line}\n"))),
                (2, defect),
                "{line:?}"
            );
        }
        let longest = "x".repeat(LONGEST_ITEM);
        assert!(read(&named(&format!("used\t-9223372036854775808\t{longest}\n"))).is_ok());
        assert_eq!(
            refused(&named(&format!("used\t1\t{longest}x\n"))),
            (2, Defect::Item)
        );
        let terms = ["c"; crate::MOST_TERMS];
        assert!(
            read(&named(&format!(
                "latched\t1\tword-prefix\tx\t{}\n",
                terms.join("\t")
            )))
            .is_ok()
        );
        assert_eq!(
            refused(&named(&format!(
                "latched\t1\tword-prefix\tx\t{}\tc\n",
                terms.join("\t")
            ))),
            (2, Defect::Terms)
        );
        // The longest text, in characters of four bytes each.
        let text = "\u{1F600}".repeat(LONGEST_LATCH);
        assert!(read(&named(&format!("latched\t1\tsubstring\tx\t{text}\n"))).is_ok());
        assert_eq!(
            refused(&named(&format!(
                "latched\t1\tsubstring\tx\t{text}\u{1F600}\n"
            ))),
            (2, Defect::Terms)
        );
        assert_eq!(
            refused(&named("used\t1\tx\nused\t2\tx\n")),
            (3, Defect::Repeated)
        );
        assert_eq!(
            refused(&named(
                "latched\t1\tword-prefix\tx\tc\nlatched\t2\tword-prefix\ty\tc\n"
            )),
            (3, Defect::Repeated)
        );
    }

    /// Verifies: R21.8. Technique: partition. Oracle: specification.
    #[test]
    fn every_defect_says_what_is_wrong_with_its_line() {
        for (defect, said) in [
            (Defect::Unnamed, "the first line is not the format's name"),
            (Defect::Unended, "the last line has no line feed"),
            (
                Defect::Unrecorded,
                "it is no `used` or `latched` record of its fields",
            ),
            (Defect::Moment, "a moment is no whole number of seconds"),
            (Defect::Item, "an identifier names no item"),
            (Defect::Kind, "a kind is no word of a kind"),
            (
                Defect::Terms,
                "the terms are none, an empty one, too many or too long",
            ),
            (Defect::Repeated, "its item or its text is recorded twice"),
            (
                Defect::Full,
                "there are more records of its kind than a store keeps",
            ),
        ] {
            assert_eq!(defect.to_string(), said);
        }
    }

    /// Verifies: R21.8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_store_holds_its_most_records_and_its_file_its_most_bytes() {
        let lines: String = (0..MOST_ITEMS)
            .map(|index| format!("used\t{index}\titem {index}\n"))
            .chain(
                (0..MOST_LATCHES)
                    .map(|index| format!("latched\t{index}\tword-prefix\tx\tterm {index}\n")),
            )
            .collect();
        let full = format!("{FORMAT}\n{lines}");
        let usage = read(&full).expect("a full store");
        assert_eq!(usage.written().len(), full.len());
        assert_eq!(read(&usage.written()), Ok(usage));
        let more_items = format!("{FORMAT}\n{lines}used\t1\tone more\n");
        assert_eq!(
            refused(&more_items),
            (2 + MOST_ITEMS + MOST_LATCHES, Defect::Full)
        );
        let more_latches = format!("{FORMAT}\n{lines}latched\t1\tword-prefix\tx\tone more\n");
        assert_eq!(
            refused(&more_latches),
            (2 + MOST_ITEMS + MOST_LATCHES, Defect::Full)
        );
        // A text of the most bytes is read as a text of the format -- this
        // one refused at its second line -- and one byte more is too long.
        let longest = format!("{FORMAT}\n{}", "x".repeat(LONGEST_FILE - FORMAT.len() - 1));
        assert_eq!(longest.len(), LONGEST_FILE);
        assert_eq!(refused(&longest), (2, Defect::Unrecorded));
        let long = format!("{longest}x");
        assert_eq!(read(&long), Err(Error::Long { bytes: long.len() }));
        assert_eq!(
            Error::Long { bytes: 3 }.to_string(),
            format!("the search's usage is 3 bytes long, more than the {LONGEST_FILE} it can be")
        );
        assert_eq!(
            Error::Line {
                line: 2,
                defect: Defect::Full
            }
            .to_string(),
            "line 2 of the search's usage is not of its format: there are more records of its kind than a store keeps"
        );
    }

    /// Verifies: R21.8. Technique: boundary. Oracle: specification.
    #[test]
    fn the_largest_store_a_person_can_make_is_written_within_the_most_bytes_and_read_back() {
        // Every item and latch at its longest: identifiers of the most
        // bytes, texts of the most terms and characters.
        let mut usage = Usage::new();
        let identifier = |index: usize| format!("{index:04}{}", "x".repeat(LONGEST_ITEM - 4));
        for index in 0..MOST_ITEMS.max(MOST_LATCHES) {
            let term = format!("{index:04}").replace('0', "\u{1F600}");
            let terms =
                format!("{term}\u{1F600}\u{1F600}\u{1F600}\u{1F600} ").repeat(crate::MOST_TERMS);
            let pattern = Pattern::new(&terms).expect("terms");
            assert_eq!(pattern.characters(), LONGEST_LATCH);
            assert_eq!(pattern.terms().count(), crate::MOST_TERMS);
            let shown = shown_as(&usage, &pattern, &item(&identifier(index)), &terms, -NOW);
            usage.chosen(&pattern, &item(&identifier(index)), &shown, -NOW);
        }
        assert_eq!(usage.frecencies.len(), MOST_ITEMS);
        assert_eq!(usage.latches.len(), MOST_LATCHES);
        let written = usage.written();
        assert!(written.len() <= super::longest_written());
        assert!(super::longest_written() <= LONGEST_FILE);
        assert_eq!(super::longest_kind(), "subsequence".len());
        assert_eq!(read(&written), Ok(usage));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R21.8. Technique: property. Oracle: relation.
        #[test]
        fn any_store_a_person_makes_is_read_back_from_its_file_as_itself(
            events in prop::collection::vec(
                ("[a-cA-C\u{DF}\u{E9}\u{A8}\u{1} ]{1,6}", "[ -~\u{E9}\u{1F600}]{1,12}", 0_i64..(20 * HALF_LIFE), proptest::bool::ANY),
                0..24,
            ),
        ) {
            let mut usage = Usage::new();
            for (typed, name, at, chose) in events {
                let Ok(item) = name.parse::<Item>() else { continue };
                match (chose, Pattern::new(&typed)) {
                    (true, Some(pattern)) => {
                        if let Some(found) = pattern.fuzzy(&Candidate::new(&name)) {
                            let shown = usage.ranking(&pattern, NOW + at).relevance(&item, &found);
                            usage.chosen(&pattern, &item, &shown, NOW + at);
                        }
                    }
                    _ => usage.used(&item, NOW + at),
                }
            }
            let written = usage.written();
            assert_eq!(read(&written), Ok(usage));
        }

        /// Verifies: R21.8. Technique: property. Oracle: invariant.
        #[test]
        fn any_text_is_read_or_refused_and_what_reads_is_written_to_read_the_same(text in "(atomos-search-usage\n)?((used|latched)\t[-0-9]{1,3}\t(word-prefix\t)?[a-z\u{1}]{0,3}(\t[a-c]{0,2}){0,2}\n){0,4}") {
            if let Ok(usage) = read(&text) {
                assert_eq!(read(&usage.written()), Ok(usage));
            }
        }
    }
}
