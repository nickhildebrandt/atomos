// SPDX-License-Identifier: Apache-2.0

//! A file of counts merged number by number: where both sides changed a
//! line only in its numbers -- each added its own to a count -- the line
//! becomes ours plus what theirs added, `ours + (theirs - base)`, number
//! for number.
//!
//! A line is keyed by its skeleton, its text with every run of digits one
//! placeholder, so that a line whose count changed on both sides is one
//! element of all three versions ([`super::merge`]). Everything else is the
//! three-way merge's: a line one side changed takes that side's, and lines
//! both changed apart in their words are a conflict. There is no blind
//! spot: a deleted line is no element of its side, and a chunk both sides
//! changed apart is never resolved here.
//!
//! The arithmetic is only right for a count, and a date both sides changed
//! is no count: every line merged by it is said, so that it is read.

use std::collections::HashMap;

use super::merge::{Conflict, Element, Piece, Resolver, Unresolved};

/// What the key of a line is prefixed with where its skeleton names it.
const SKELETAL: char = '\u{1}';
/// What the key of every other line is prefixed with.
const WHOLE: char = '\u{2}';

/// The elements of three versions, each a line: keyed by its skeleton
/// where no version holds that skeleton twice, so that a line both sides
/// changed in its numbers stays one; by its whole text otherwise, so that
/// two lines alike but for their numbers are never taken for each other.
#[must_use]
pub fn elements(versions: [&[String]; 3]) -> [Vec<Element>; 3] {
    let mut twice: HashMap<String, bool> = HashMap::new();
    for version in versions {
        let mut counted: HashMap<String, usize> = HashMap::new();
        for line in version {
            *counted.entry(skeleton(line)).or_default() += 1;
        }
        for (skeleton, count) in counted {
            *twice.entry(skeleton).or_default() |= count > 1;
        }
    }
    versions.map(|version| {
        version
            .iter()
            .map(|line| {
                let skeleton = skeleton(line);
                let key = if twice.get(&skeleton) == Some(&false) {
                    format!("{SKELETAL}{skeleton}")
                } else {
                    format!("{WHOLE}{line}")
                };
                Element {
                    key,
                    text: line.clone(),
                }
            })
            .collect()
    })
}

/// `line` with every run of digits a `#`.
fn skeleton(line: &str) -> String {
    let mut skeleton = String::with_capacity(line.len());
    let mut in_digits = false;
    for character in line.chars() {
        if character.is_ascii_digit() {
            if !in_digits {
                skeleton.push('#');
            }
            in_digits = true;
        } else {
            skeleton.push(character);
            in_digits = false;
        }
    }
    skeleton
}

/// The runs of digits of `line`, each with where it starts and ends.
fn numbers(line: &str) -> Vec<(usize, usize)> {
    let mut runs = Vec::new();
    let mut start = None;
    for (at, character) in line.char_indices() {
        match (character.is_ascii_digit(), start) {
            (true, None) => start = Some(at),
            (false, Some(from)) => {
                runs.push((from, at));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(from) = start {
        runs.push((from, line.len()));
    }
    runs
}

/// The resolver of a file of counts.
#[derive(Debug, Clone, Copy)]
pub struct Numbers;

impl Resolver for Numbers {
    fn alike_twice(&self) -> bool {
        true
    }

    fn element(&self, base: &str, ours: &str, theirs: &str) -> Result<String, Unresolved> {
        let (base_runs, our_runs, their_runs) = (numbers(base), numbers(ours), numbers(theirs));
        let mut merged = String::with_capacity(ours.len());
        let mut from = 0;
        for ((base_run, our_run), their_run) in base_runs.iter().zip(&our_runs).zip(&their_runs) {
            let digits = |text: &'_ str, run: &(usize, usize)| text[run.0..run.1].to_owned();
            let (b, o, t) = (
                digits(base, base_run),
                digits(ours, our_run),
                digits(theirs, their_run),
            );
            let value = |text: &str| text.parse::<u128>().ok();
            let sum = value(&o)
                .zip(value(&t))
                .and_then(|(o, t)| o.checked_add(t))
                .zip(value(&b))
                .and_then(|(sum, b)| sum.checked_sub(b))
                .ok_or_else(|| Unresolved::Count {
                    line: ours.to_owned(),
                    base: b.clone(),
                    ours: o.clone(),
                    theirs: t.clone(),
                })?;
            let padded = if o.len() > 1 && o.starts_with('0') {
                format!("{sum:0width$}", width = o.len())
            } else {
                sum.to_string()
            };
            merged.push_str(&ours[from..our_run.0]);
            merged.push_str(&padded);
            from = our_run.1;
        }
        merged.push_str(&ours[from..]);
        Ok(merged)
    }

    fn chunk(&self, base: &[Element], ours: &[Element], theirs: &[Element]) -> Vec<Piece> {
        let texts = |side: &[Element]| side.iter().map(|element| element.text.clone()).collect();
        vec![Piece::Conflict(Conflict {
            base: Vec::new(),
            ours: texts(ours),
            theirs: texts(theirs),
            why: format!(
                "both sides changed the lines from \"{}\" in more than their numbers",
                base.first().map_or("", |element| element.text.as_str())
            ),
        })]
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Numbers, Unresolved, elements, numbers, skeleton};
    use crate::fold::merge::{self, Resolver as _};

    fn merged(base: &str, ours: &str, theirs: &str) -> (String, Vec<String>) {
        let lines = |text: &str| merge::Lines::of(text).lines;
        let [base, ours, theirs] = [lines(base), lines(ours), lines(theirs)];
        let [base, ours, theirs] = elements([&base, &ours, &theirs]);
        let pieces = merge::merged(&base, &ours, &theirs, &Numbers);
        let why = merge::conflicts(&pieces)
            .into_iter()
            .map(str::to_owned)
            .collect();
        (merge::written(&pieces, true), why)
    }

    /// Verifies: REQ-CI-510. Technique: partition. Oracle: specification.
    #[test]
    fn a_count_both_sides_raised_is_raised_by_both() {
        let (got, why) = merged(
            "# The 120 crates\nExpectations 7\nfixed\n",
            "# The 121 crates\nExpectations 9\nfixed\n",
            "# The 122 crates\nExpectations 7\nfixed, and more\n",
        );
        assert_eq!(got, "# The 123 crates\nExpectations 9\nfixed, and more\n");
        assert_eq!(why, Vec::<String>::new());
    }

    /// Verifies: REQ-CI-510. Technique: partition. Oracle: specification.
    #[test]
    fn a_count_both_sides_raised_alike_is_raised_twice() {
        let (got, why) = merged(
            "The 120 crates.\n",
            "The 121 crates.\n",
            "The 121 crates.\n",
        );
        assert_eq!(got, "The 122 crates.\n");
        assert_eq!(why, Vec::<String>::new());
    }

    /// Verifies: REQ-CI-510. Technique: partition. Oracle: specification.
    #[test]
    fn lines_alike_but_for_their_numbers_are_never_taken_for_each_other() {
        // Ours deleted "a 1", theirs made it "a 3": a conflict, and "a 2"
        // kept as it was -- not "a 1" aligned with "a 2" and summed.
        let (got, why) = merged("a 1\na 2\n", "a 2\n", "a 3\na 2\n");
        assert_eq!(
            why,
            ["both sides changed the lines from \"a 1\" in more than their numbers"]
        );
        assert!(got.ends_with(">>>>>>> theirs\na 2\n"), "{got}");
        assert_eq!(
            elements([
                &["x 1".to_owned()],
                &[],
                &["x 2".to_owned(), "x 3".to_owned()]
            ])
            .map(|side| side
                .into_iter()
                .map(|element| element.key)
                .collect::<Vec<_>>()),
            [
                vec!["\u{2}x 1".to_owned()],
                Vec::new(),
                vec!["\u{2}x 2".to_owned(), "\u{2}x 3".to_owned()]
            ]
        );
    }

    /// Verifies: REQ-CI-510. Technique: partition. Oracle: specification.
    #[test]
    fn a_line_both_changed_in_its_words_is_a_conflict() {
        let (got, why) = merged("a 1\nb\n", "a 2\nb ours\n", "a 3\nb theirs\n");
        assert_eq!(
            why,
            ["both sides changed the lines from \"b\" in more than their numbers"]
        );
        assert!(got.starts_with("a 4\n<<<<<<< ours\n"), "{got}");
    }

    #[test]
    fn a_count_that_would_fall_below_nought_is_refused() {
        assert_eq!(
            Numbers.element("5", "0", "1"),
            Err(Unresolved::Count {
                line: "0".to_owned(),
                base: "5".to_owned(),
                ours: "0".to_owned(),
                theirs: "1".to_owned(),
            })
        );
        let (_, why) = merged("total 5\n", "total 0\n", "total 1\n");
        assert_eq!(
            why,
            ["\"total 0\": 0 + 1 - 5 is no count of nought or more"]
        );
    }

    #[test]
    fn a_number_written_with_its_zeros_keeps_their_width() {
        assert_eq!(
            Numbers.element("0007", "0008", "0009"),
            Ok("0010".to_owned())
        );
        assert_eq!(Numbers.element("7", "8", "9"), Ok("10".to_owned()));
    }

    /// Verifies: REQ-CI-510. Technique: partition. Oracle: specification.
    #[test]
    fn a_line_s_skeleton_and_numbers_are_read() {
        assert_eq!(skeleton("M0.117 has 12 rows"), "M#.# has # rows");
        assert_eq!(numbers("a12b3"), [(1, 3), (4, 5)]);
        assert_eq!(numbers("12"), [(0, 2)]);
        assert_eq!(numbers("none"), Vec::<(usize, usize)>::new());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-510. Technique: property. Oracle: specification.
        #[test]
        fn every_count_is_ours_and_what_theirs_added(
            base in proptest::collection::vec(0_u64..1_000, 1..6),
            ours_added in proptest::collection::vec(0_u64..1_000, 6),
            theirs_added in proptest::collection::vec(0_u64..1_000, 6),
        ) {
            let line = |counts: &[u64]| counts.iter().map(|count| format!("n {count}")).collect::<Vec<_>>().join("; ");
            let ours: Vec<u64> = base.iter().zip(&ours_added).map(|(b, a)| b + a).collect();
            let theirs: Vec<u64> = base.iter().zip(&theirs_added).map(|(b, a)| b + a).collect();
            let want: Vec<u64> = base.iter().zip(&ours_added).zip(&theirs_added).map(|((b, o), t)| b + o + t).collect();
            let (got, why) = merged(&format!("{}\n", line(&base)), &format!("{}\n", line(&ours)), &format!("{}\n", line(&theirs)));
            prop_assert_eq!(why, Vec::<String>::new());
            prop_assert_eq!(got, format!("{}\n", line(&want)));
        }
    }
}
