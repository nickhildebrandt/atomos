// SPDX-License-Identifier: Apache-2.0

//! Follows `quick-xml`: `src/escape.rs`, `src/events/attributes.rs`; one pass
//! over the value, its runs copied whole, and an element's attributes told
//! apart by an ordered set once they are many, are atomos's own.
//!
//! An attribute's value as XML 1.0 normalises it (section 3.3.3), every
//! attribute being of type CDATA where no document type declares one: each
//! line end, a carriage return and a line feed together among them, and
//! each tab and line feed a space; each reference the character it stands
//! for, a whitespace character among them kept as itself. And the names an
//! element's attributes are given, told apart ([`Distinct`]), since none
//! may be given twice.

use std::borrow::Cow;
use std::collections::BTreeSet;

use crate::error::{Malformed, Refused};
use crate::read::references::reference;

/// The value `written` normalises to: borrowed where nothing in it
/// changes.
///
/// # Errors
///
/// The refusal of a reference in it, as [`reference`] refuses one; one the
/// value ends inside is not written as XML writes one, for the value ends
/// at its quotation mark and the document goes on.
pub(crate) fn normalised(written: &str) -> Result<Cow<'_, str>, Refused> {
    let bytes = written.as_bytes();
    let Some(first) = bytes
        .iter()
        .position(|byte| matches!(byte, b'\t' | b'\n' | b'\r' | b'&'))
    else {
        return Ok(Cow::Borrowed(written));
    };
    let mut value = String::with_capacity(written.len());
    value.push_str(&written[..first]);
    let mut at = first;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'\r' => {
                value.push(' ');
                at += if bytes.get(at + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                };
            }
            b'\t' | b'\n' => {
                value.push(' ');
                at += 1;
            }
            b'&' => {
                let (character, length) =
                    reference(&written[at..]).map_err(|error| match error {
                        Refused::Malformed(Malformed::Unclosed(construct)) => {
                            Refused::Malformed(Malformed::Written(construct))
                        }
                        error => error,
                    })?;
                value.push(character);
                at += length;
            }
            _ => {
                let run = bytes[at..]
                    .iter()
                    .position(|byte| matches!(byte, b'\t' | b'\n' | b'\r' | b'&'))
                    .unwrap_or(bytes.len() - at);
                value.push_str(&written[at..at + run]);
                at += run;
            }
        }
    }
    Ok(Cow::Owned(value))
}

/// The value `normalised` as XML normalises that of an attribute declared
/// of a type other than CDATA further (XML 1.0, section 3.3.3): its
/// leading and trailing spaces dropped and each run of spaces made one.
pub(crate) fn tokenised(normalised: Cow<'_, str>) -> Cow<'_, str> {
    if !normalised.starts_with(' ') && !normalised.ends_with(' ') && !normalised.contains("  ") {
        return normalised;
    }
    Cow::Owned(
        normalised
            .split(' ')
            .filter(|token| !token.is_empty())
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// How many names [`Distinct`] tells apart by a search of those before:
/// an element of at most this many attributes -- nearly every element --
/// costs no set, and one of more costs a comparison of each name with
/// the logarithm of the count of those before, never with each.
const FEW: usize = 16;

/// The names met so far, each once, of which a new one is told apart: by a
/// search of those before while they are few, by an ordered set once they
/// are more than [`FEW`]. Telling `n` names apart so costs in proportion to
/// `n log n` comparisons, never `n` squared, whatever bound a caller sets
/// on an element's attributes -- XMP's is 4,096.
pub(crate) struct Distinct<T> {
    /// The names, while they are few.
    few: Vec<T>,
    /// The names, once they are many.
    many: BTreeSet<T>,
}

impl<T: Ord + Copy> Distinct<T> {
    /// No name met yet.
    pub(crate) const fn new() -> Self {
        Self {
            few: Vec::new(),
            many: BTreeSet::new(),
        }
    }

    /// Whether `name` was met.
    pub(crate) fn contains(&self, name: &T) -> bool {
        self.few.contains(name) || self.many.contains(name)
    }

    /// Whether `name` is met for the first time: entered where it is.
    pub(crate) fn entered(&mut self, name: T) -> bool {
        if self.many.is_empty() {
            if self.few.contains(&name) {
                return false;
            }
            if self.few.len() < FEW {
                self.few.push(name);
                return true;
            }
            self.many.extend(self.few.drain(..));
        }
        self.many.insert(name)
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::cell::Cell;
    use std::cmp::Ordering;

    use super::{Distinct, FEW, normalised, tokenised};
    use crate::error::{Construct, Malformed, Refused, Unread};

    #[test]
    fn white_space_written_is_a_space_and_referred_to_is_itself() {
        assert!(matches!(normalised("plain"), Ok(Cow::Borrowed("plain"))));
        for (written, value) in [
            ("a\tb\nc\rd\r\ne", "a b c d e"),
            ("\r\r\n", "  "),
            ("x&#9;&#10;&#13;y", "x\t\n\ry"),
            ("&lt;&amp;&#x20AC;", "<&\u{20ac}"),
            ("\u{e9}&amp;\u{e9}", "\u{e9}&\u{e9}"),
        ] {
            assert_eq!(
                normalised(written).ok().as_deref(),
                Some(value),
                "{written:?}"
            );
        }
        assert!(
            matches!(normalised("a&b;"), Err(Refused::Unread(Unread::Entity(name))) if name == "b")
        );
        assert!(matches!(
            normalised("a&#0;"),
            Err(Refused::Malformed(Malformed::Character))
        ));
        assert!(matches!(
            normalised("a&amp"),
            Err(Refused::Malformed(Malformed::Written(Construct::Reference)))
        ));
    }

    /// Verifies: XML 1.0 section 3.3.3, the further normalisation of a
    /// value whose attribute is declared of a type other than CDATA.
    /// Technique: equivalence classes of where spaces stand. Oracle: the
    /// specification's rule.
    #[test]
    fn a_tokenised_value_loses_its_outer_spaces_and_its_runs_of_them() {
        assert!(matches!(
            tokenised(Cow::Borrowed("a b")),
            Cow::Borrowed("a b")
        ));
        for (value, further) in [
            (" urn:xyzzy ", "urn:xyzzy"),
            ("a  b   c", "a b c"),
            ("   ", ""),
            ("\ta\t", "\ta\t"),
        ] {
            assert_eq!(tokenised(Cow::Borrowed(value)), further, "{value:?}");
        }
    }

    /// A name whose comparisons are counted.
    #[derive(Clone, Copy)]
    struct Counted<'c> {
        /// The name.
        name: usize,
        /// The count of comparisons made.
        comparisons: &'c Cell<usize>,
    }

    impl PartialEq for Counted<'_> {
        fn eq(&self, other: &Self) -> bool {
            self.cmp(other) == Ordering::Equal
        }
    }

    impl Eq for Counted<'_> {}

    impl PartialOrd for Counted<'_> {
        fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
            Some(self.cmp(other))
        }
    }

    impl Ord for Counted<'_> {
        fn cmp(&self, other: &Self) -> Ordering {
            self.comparisons.set(self.comparisons.get() + 1);
            self.name.cmp(&other.name)
        }
    }

    /// The comparisons `Distinct` makes to tell `count` distinct names
    /// apart and to find the first of them again.
    fn comparisons(count: usize) -> usize {
        let comparisons = Cell::new(0);
        let mut distinct = Distinct::new();
        for name in 0..count {
            assert!(distinct.entered(Counted {
                name,
                comparisons: &comparisons,
            }));
        }
        assert!(!distinct.entered(Counted {
            name: 0,
            comparisons: &comparisons,
        }));
        comparisons.get()
    }

    /// Verifies: REQ-FORMAT-73. Technique: a cost model, the comparisons counted (no clock), at XMP's bound of 4,096 attributes an element and twice it. Oracle: `n log n` -- twice the names cost twice the comparisons and at most a level of the set more, where a search of all those before costs four times; and a name met twice is told.
    /// After archreview-r174 R174-4 (a), the duplicate-attribute check's cost.
    #[test]
    fn telling_an_element_s_attributes_apart_costs_n_log_n_comparisons() {
        let (single, double) = (comparisons(4096), comparisons(8192));
        let ratio = f64::from(u32::try_from(double).expect("small"))
            / f64::from(u32::try_from(single).expect("small"));
        assert!(
            (1.9..2.6).contains(&ratio),
            "{single} then {double}: {ratio}"
        );
        // 4,096 names by a search of those before: 8,386,560 comparisons.
        assert!(single < 4096 * 4095 / 2 / 20, "{single}");
        let few = comparisons(FEW);
        assert_eq!(few, FEW * (FEW - 1) / 2 + 1, "a search of those before");
        // Every way of comparing two names is counted, the partial one too.
        let counted = Cell::new(0);
        let (first, second) = (
            Counted {
                name: 1,
                comparisons: &counted,
            },
            Counted {
                name: 2,
                comparisons: &counted,
            },
        );
        assert_eq!(
            (first.partial_cmp(&second), first == second, counted.get()),
            (Some(Ordering::Less), false, 2)
        );
    }

    /// Verifies: REQ-FORMAT-73. Technique: boundary, one name, as many as the list holds, one more and many. Oracle: XML 1.0's "Unique Att Spec".
    /// Each name is entered once and told again after, among few names
    /// and among many, and a name not met before is entered.
    #[test]
    fn a_name_met_again_is_told_among_few_names_and_among_many() {
        for count in [1, FEW, FEW + 1, 100] {
            let mut distinct = Distinct::new();
            for name in 0..count {
                assert!(distinct.entered(name), "{name} of {count}");
            }
            for name in 0..count {
                assert!(!distinct.entered(name), "{name} of {count}");
            }
            assert!(distinct.entered(count));
        }
    }
}
