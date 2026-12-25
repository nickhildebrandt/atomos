// SPDX-License-Identifier: Apache-2.0

//! The three-way merge of whole files every fold makes: the base, ours and
//! theirs, each a sequence of elements, aligned by what each element is
//! keyed by, and every difference of a side from the base taken as that
//! side's change.
//!
//! It is diff3's (S. Khanna, K. Kunal and B. C. Pierce, "A Formal
//! Investigation of Diff3", FSTTCS 2007): the base matched to either side
//! by a longest common subsequence of their keys (`atomos_diff::matched`), and the
//! three walked together. Where the base, ours and theirs are aligned at
//! once, the place is stable; between two stable places is a chunk. A
//! chunk -- or a stable element -- one side left as the base had it takes
//! the other side's; one both changed alike takes it once; one both
//! changed apart goes to the kind of file's [`Resolver`], which resolves it
//! or says why it cannot.
//!
//! Alignment by key, rather than by text, is what lets a table's row
//! changed on one side and left on the other be one row: its key -- the
//! row's first cell -- is the same in all three, so the row is a stable
//! place whose text one side changed. A row deleted on one side is no
//! element of that side, and the chunk it was in tells a deletion from a
//! change: the side that kept it either left it as the base had it, or
//! changed it.

/// An element of a side: the key it is aligned by, and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    /// What it is aligned by: the same key in two sides is the same
    /// element.
    pub key: String,
    /// What it says.
    pub text: String,
}

impl Element {
    /// An element keyed by its own text.
    #[must_use]
    pub fn plain(text: &str) -> Self {
        Self {
            key: text.to_owned(),
            text: text.to_owned(),
        }
    }
}

/// What a merge made of one place: text, or a conflict left to a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    /// Resolved: these texts, in order.
    Taken(Vec<String>),
    /// Not resolved.
    Conflict(Conflict),
}

/// A place both sides changed apart, and why it could not be resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    /// What the base held there, where a person needs it to tell the two
    /// sides' changes apart -- a row both replaced at its place
    /// ([`super::rows`]); empty elsewhere, and then not written.
    pub base: Vec<String>,
    /// What ours holds there.
    pub ours: Vec<String>,
    /// What theirs holds there.
    pub theirs: Vec<String>,
    /// Why it is not resolved, as a sentence.
    pub why: String,
}

/// Why both sides' versions of one element cannot be made one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unresolved {
    /// A row both sides changed, its cells not as many in each.
    #[error("the row {key}: both sides changed it, and its cells differ in number")]
    Cells {
        /// The row's key.
        key: String,
    },
    /// Units of a cell -- sentences, or the items of a list -- both sides
    /// changed apart ([`super::cell`]).
    #[error(
        "the row {key}: both sides changed the same {units} of a cell, ours to \"{ours}\" and theirs to \"{theirs}\""
    )]
    Units {
        /// The row's key.
        key: String,
        /// What the cell is made of: sentences, or items.
        units: &'static str,
        /// Ours' units there.
        ours: String,
        /// Theirs' units there.
        theirs: String,
    },
    /// Units of a cell the merge put side by side that would read as one
    /// sentence no side wrote.
    #[error(
        "the row {key}: merged, the cell would read \"{sentence}\" as one sentence, which no side wrote"
    )]
    Joined {
        /// The row's key.
        key: String,
        /// The sentence the merged cell would read.
        sentence: String,
    },
    /// A unit of a cell each side inserted at a place of its own.
    #[error(
        "the row {key}: both sides inserted \"{unit}\" into a cell, each at a place of its own"
    )]
    Twice {
        /// The row's key.
        key: String,
        /// The unit.
        unit: String,
    },
    /// A count both sides changed that would fall below nought.
    #[error("\"{line}\": {ours} + {theirs} - {base} is no count of nought or more")]
    Count {
        /// The line, as ours has it.
        line: String,
        /// The count as the base has it.
        base: String,
        /// The count as ours has it.
        ours: String,
        /// The count as theirs has it.
        theirs: String,
    },
}

/// How a kind of file resolves what both sides changed apart.
pub trait Resolver {
    /// One element both sides changed, each its own way, aligned in all
    /// three by its key: its text.
    ///
    /// # Errors
    ///
    /// Why the three texts cannot be made one.
    fn element(&self, base: &str, ours: &str, theirs: &str) -> Result<String, Unresolved>;

    /// Whether an element both sides changed alike is changed twice, and
    /// so handed to [`Resolver::element`]: a count both raised by one is
    /// raised by two. Otherwise it is taken once.
    fn alike_twice(&self) -> bool {
        false
    }

    /// A chunk both sides changed, each its own way: what it becomes.
    fn chunk(&self, base: &[Element], ours: &[Element], theirs: &[Element]) -> Vec<Piece>;
}

/// The one of three versions a merge takes without asking a resolver: the
/// other side's, where one side left the base as it was; either, where
/// both made it the same. `None` where both changed it apart.
pub fn settled<'a, T: PartialEq + ?Sized>(
    base: &'a T,
    ours: &'a T,
    theirs: &'a T,
) -> Option<&'a T> {
    if ours == base || ours == theirs {
        Some(theirs)
    } else if theirs == base {
        Some(ours)
    } else {
        None
    }
}

/// The merge of `ours` and `theirs`, both changed from `base`, as
/// `resolver` resolves what both changed apart: the pieces in order, the
/// text of neighbouring resolved pieces joined.
#[must_use]
pub fn merged(
    base: &[Element],
    ours: &[Element],
    theirs: &[Element],
    resolver: &dyn Resolver,
) -> Vec<Piece> {
    let symbols = Symbols::of([base, ours, theirs]);
    let to_ours = aligned(&symbols.of_side(base), &symbols.of_side(ours), base.len());
    let to_theirs = aligned(&symbols.of_side(base), &symbols.of_side(theirs), base.len());
    let mut pieces = Vec::new();
    let (mut b, mut o, mut t) = (0, 0, 0);
    loop {
        if b < base.len() && to_ours[b] == Some(o) && to_theirs[b] == Some(t) {
            let (was, our, their) = (&base[b].text, &ours[o].text, &theirs[t].text);
            let twice = resolver.alike_twice() && our == their && our != was;
            pieces.push(match settled(was, our, their).filter(|_| !twice) {
                Some(text) => Piece::Taken(vec![text.clone()]),
                None => resolver
                    .element(&base[b].text, &ours[o].text, &theirs[t].text)
                    .map_or_else(
                        |why| {
                            Piece::Conflict(Conflict {
                                base: Vec::new(),
                                ours: vec![ours[o].text.clone()],
                                theirs: vec![theirs[t].text.clone()],
                                why: why.to_string(),
                            })
                        },
                        |text| Piece::Taken(vec![text]),
                    ),
            });
            (b, o, t) = (b + 1, o + 1, t + 1);
            continue;
        }
        // The next place the base is aligned with both sides: the chunk
        // runs to it. The alignments only increase, so it lies at or after
        // the places reached on each side.
        let next = (b..base.len()).find_map(|place| {
            to_ours[place]
                .zip(to_theirs[place])
                .map(|(at_ours, at_theirs)| (place, at_ours, at_theirs))
        });
        let (end_b, end_o, end_t) = next.unwrap_or((base.len(), ours.len(), theirs.len()));
        if (end_b, end_o, end_t) != (b, o, t) {
            pieces.extend(chunk(
                &base[b..end_b],
                &ours[o..end_o],
                &theirs[t..end_t],
                resolver,
            ));
        }
        if next.is_none() {
            break;
        }
        (b, o, t) = (end_b, end_o, end_t);
    }
    joined(pieces)
}

/// What a chunk becomes: settled where it can be, its resolver's
/// otherwise.
fn chunk(
    base: &[Element],
    ours: &[Element],
    theirs: &[Element],
    resolver: &dyn Resolver,
) -> Vec<Piece> {
    let texts = |side: &[Element]| side.iter().map(|element| element.text.clone()).collect();
    let (base_texts, our_texts, their_texts): (Vec<String>, Vec<String>, Vec<String>) =
        (texts(base), texts(ours), texts(theirs));
    match settled(&base_texts, &our_texts, &their_texts) {
        Some(texts) => vec![Piece::Taken(texts.clone())],
        None => resolver.chunk(base, ours, theirs),
    }
}

/// `pieces` with neighbouring resolved ones joined and empty ones left out.
fn joined(pieces: Vec<Piece>) -> Vec<Piece> {
    let mut joined: Vec<Piece> = Vec::with_capacity(pieces.len());
    for piece in pieces {
        match (joined.last_mut(), piece) {
            (_, Piece::Taken(texts)) if texts.is_empty() => {}
            (Some(Piece::Taken(before)), Piece::Taken(texts)) => before.extend(texts),
            (_, piece) => joined.push(piece),
        }
    }
    joined
}

/// For each element of the base, the place of the element of `side` it is
/// aligned with, if any.
fn aligned(base: &[u32], side: &[u32], length: usize) -> Vec<Option<usize>> {
    let mut to_side = vec![None; length];
    for (at_base, at_side) in atomos_diff::matched(base, side) {
        to_side[at_base] = Some(at_side);
    }
    to_side
}

/// The keys of three sides, each a number: the same key, the same number.
struct Symbols {
    numbers: std::collections::HashMap<String, u32>,
}

impl Symbols {
    /// The numbers of every key of `sides`.
    fn of(sides: [&[Element]; 3]) -> Self {
        let mut numbers = std::collections::HashMap::new();
        for element in sides.into_iter().flatten() {
            let next = u32::try_from(numbers.len()).unwrap_or(u32::MAX);
            numbers.entry(element.key.clone()).or_insert(next);
        }
        Self { numbers }
    }

    /// The numbers of a side's keys, in order.
    fn of_side(&self, side: &[Element]) -> Vec<u32> {
        side.iter()
            .map(|element| self.numbers.get(&element.key).copied().unwrap_or(u32::MAX))
            .collect()
    }
}

/// The lines of a file, and whether its last ends with a line feed: an
/// empty file has no line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lines {
    /// Each line, without its line feed.
    pub lines: Vec<String>,
    /// Whether the file ends with a line feed.
    pub terminated: bool,
}

impl Lines {
    /// The lines of `text`.
    #[must_use]
    pub fn of(text: &str) -> Self {
        let terminated = text.ends_with('\n');
        let body = text.strip_suffix('\n').unwrap_or(text);
        let lines = if text.is_empty() {
            Vec::new()
        } else {
            body.split('\n').map(str::to_owned).collect()
        };
        Self { lines, terminated }
    }
}

/// The first line of a conflict's marker, as Git writes it.
pub const OURS_MARKER: &str = "<<<<<<< ours";
/// The line before the base's version, where a conflict carries one, as
/// Git writes it in its `diff3` style.
pub const BASE_MARKER: &str = "||||||| base";
/// The line between a conflict's two sides.
pub const BETWEEN_MARKER: &str = "=======";
/// The last line of a conflict's marker.
pub const THEIRS_MARKER: &str = ">>>>>>> theirs";

/// The text of `pieces`, each conflict between Git's markers -- the base's
/// version after ours' where it carries one, as Git's `diff3` style writes
/// it --, ending with a line feed where `terminated`, or where a conflict
/// is the last piece, whose marker is a line of its own.
#[must_use]
pub fn written(pieces: &[Piece], terminated: bool) -> String {
    let mut lines: Vec<&str> = Vec::new();
    for piece in pieces {
        match piece {
            Piece::Taken(texts) => lines.extend(texts.iter().map(String::as_str)),
            Piece::Conflict(conflict) => {
                lines.push(OURS_MARKER);
                lines.extend(conflict.ours.iter().map(String::as_str));
                if !conflict.base.is_empty() {
                    lines.push(BASE_MARKER);
                    lines.extend(conflict.base.iter().map(String::as_str));
                }
                lines.push(BETWEEN_MARKER);
                lines.extend(conflict.theirs.iter().map(String::as_str));
                lines.push(THEIRS_MARKER);
            }
        }
    }
    let mut text = lines.join("\n");
    let conflicted_last = matches!(pieces.last(), Some(Piece::Conflict(_)));
    if !lines.is_empty() && (terminated || conflicted_last) {
        text.push('\n');
    }
    text
}

/// Why every conflict of `pieces` is one, in order.
#[must_use]
pub fn conflicts(pieces: &[Piece]) -> Vec<&str> {
    pieces
        .iter()
        .filter_map(|piece| match piece {
            Piece::Conflict(conflict) => Some(conflict.why.as_str()),
            Piece::Taken(_) => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Conflict, Element, Lines, Piece, Resolver, Unresolved, conflicts, merged, settled, written,
    };

    /// A resolver that resolves nothing, saying what it was asked.
    struct Refusing;

    impl Resolver for Refusing {
        fn element(&self, base: &str, ours: &str, theirs: &str) -> Result<String, Unresolved> {
            Err(Unresolved::Units {
                key: base.to_owned(),
                units: "sentences",
                ours: ours.to_owned(),
                theirs: theirs.to_owned(),
            })
        }

        fn chunk(&self, _: &[Element], ours: &[Element], theirs: &[Element]) -> Vec<Piece> {
            vec![Piece::Conflict(Conflict {
                base: Vec::new(),
                ours: ours.iter().map(|element| element.text.clone()).collect(),
                theirs: theirs.iter().map(|element| element.text.clone()).collect(),
                why: "both changed".to_owned(),
            })]
        }
    }

    fn plain(texts: &[&str]) -> Vec<Element> {
        texts.iter().map(|text| Element::plain(text)).collect()
    }

    /// Elements keyed by what is before their `=`.
    fn keyed(texts: &[&str]) -> Vec<Element> {
        texts
            .iter()
            .map(|text| Element {
                key: text.split('=').next().unwrap_or_default().to_owned(),
                text: (*text).to_owned(),
            })
            .collect()
    }

    fn taken(texts: &[&str]) -> Vec<Piece> {
        vec![Piece::Taken(
            texts.iter().map(|text| (*text).to_owned()).collect(),
        )]
    }

    /// Verifies: REQ-CI-509. Technique: decision-table. Oracle: specification.
    #[test]
    fn what_one_side_changed_is_taken_and_what_both_changed_alike_once() {
        assert_eq!(settled("a", "a", "b"), Some("b"));
        assert_eq!(settled("a", "b", "a"), Some("b"));
        assert_eq!(settled("a", "b", "b"), Some("b"));
        assert_eq!(settled("a", "b", "c"), None);
        let base = plain(&["1", "2", "3", "4", "5"]);
        let ours = plain(&["1", "two", "3", "4", "5", "6"]);
        let theirs = plain(&["0", "1", "2", "3", "5"]);
        assert_eq!(
            merged(&base, &ours, &theirs, &Refusing),
            taken(&["0", "1", "two", "3", "5", "6"])
        );
        let both = plain(&["1", "2", "x", "4", "5"]);
        assert_eq!(
            merged(&base, &both, &both, &Refusing),
            taken(&["1", "2", "x", "4", "5"])
        );
        assert_eq!(merged(&[], &[], &[], &Refusing), []);
    }

    /// Verifies: REQ-CI-508. Technique: partition. Oracle: specification.
    #[test]
    fn a_chunk_both_changed_apart_goes_to_the_resolver() {
        let base = plain(&["1", "2", "3"]);
        let ours = plain(&["1", "ours", "3"]);
        let theirs = plain(&["1", "theirs", "3"]);
        let pieces = merged(&base, &ours, &theirs, &Refusing);
        assert_eq!(
            pieces,
            [
                Piece::Taken(vec!["1".to_owned()]),
                Piece::Conflict(Conflict {
                    base: Vec::new(),
                    ours: vec!["ours".to_owned()],
                    theirs: vec!["theirs".to_owned()],
                    why: "both changed".to_owned(),
                }),
                Piece::Taken(vec!["3".to_owned()]),
            ]
        );
        assert_eq!(conflicts(&pieces), ["both changed"]);
        assert_eq!(
            written(&pieces, true),
            "1\n<<<<<<< ours\nours\n=======\ntheirs\n>>>>>>> theirs\n3\n"
        );
    }

    /// Verifies: REQ-CI-509. Technique: partition. Oracle: specification.
    #[test]
    fn an_element_keyed_alike_in_all_three_is_merged_in_its_place() {
        let base = keyed(&["a=1", "b=1", "c=1"]);
        let ours = keyed(&["a=1", "b=2", "c=1"]);
        let theirs = keyed(&["a=1", "b=1", "c=3"]);
        assert_eq!(
            merged(&base, &ours, &theirs, &Refusing),
            taken(&["a=1", "b=2", "c=3"])
        );
        let theirs = keyed(&["a=1", "b=3", "c=1"]);
        let pieces = merged(&base, &ours, &theirs, &Refusing);
        assert_eq!(
            conflicts(&pieces),
            [
                "the row b=1: both sides changed the same sentences of a cell, ours to \"b=2\" and theirs to \"b=3\""
            ]
        );
    }

    #[test]
    fn a_file_s_lines_and_its_last_line_feed_are_kept() {
        assert_eq!(
            Lines::of("a\nb\n"),
            Lines {
                lines: vec!["a".to_owned(), "b".to_owned()],
                terminated: true
            }
        );
        assert_eq!(
            Lines::of("a"),
            Lines {
                lines: vec!["a".to_owned()],
                terminated: false
            }
        );
        assert_eq!(
            Lines::of(""),
            Lines {
                lines: Vec::new(),
                terminated: false
            }
        );
        assert_eq!(Lines::of("\n").lines, [""]);
        assert_eq!(written(&taken(&["a", "b"]), false), "a\nb");
        assert_eq!(written(&[], true), "");
        let last = [Piece::Conflict(Conflict {
            base: Vec::new(),
            ours: Vec::new(),
            theirs: vec!["x".to_owned()],
            why: String::new(),
        })];
        assert_eq!(
            written(&last, false),
            "<<<<<<< ours\n=======\nx\n>>>>>>> theirs\n"
        );
        // A conflict that carries the base's version writes it after ours',
        // as Git's diff3 style does.
        let three = [Piece::Conflict(Conflict {
            base: vec!["b".to_owned()],
            ours: vec!["o".to_owned()],
            theirs: vec!["t".to_owned()],
            why: String::new(),
        })];
        assert_eq!(
            written(&three, true),
            "<<<<<<< ours\no\n||||||| base\nb\n=======\nt\n>>>>>>> theirs\n"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-509. Technique: property. Oracle: specification.
        #[test]
        fn a_side_left_as_the_base_takes_the_other_whole(
            base in proptest::collection::vec("[a-d]", 0..30),
            other in proptest::collection::vec("[a-d]", 0..30),
        ) {
            let base: Vec<Element> = base.iter().map(|text| Element::plain(text)).collect();
            let other: Vec<Element> = other.iter().map(|text| Element::plain(text)).collect();
            let want: Vec<String> = other.iter().map(|element| element.text.clone()).collect();
            let got = |pieces: Vec<Piece>| -> Vec<String> {
                pieces.into_iter().flat_map(|piece| match piece {
                    Piece::Taken(texts) => texts,
                    Piece::Conflict(_) => vec!["CONFLICT".to_owned()],
                }).collect()
            };
            prop_assert_eq!(got(merged(&base, &base, &other, &Refusing)), want.clone());
            prop_assert_eq!(got(merged(&base, &other, &base, &Refusing)), want.clone());
            prop_assert_eq!(got(merged(&base, &other, &other, &Refusing)), want);
        }

        #[test]
        fn changes_to_distinct_lines_far_apart_never_conflict(
            length in 3_usize..40,
            ours_at in 0_usize..40,
            theirs_at in 0_usize..40,
        ) {
            let (ours_at, theirs_at) = (ours_at % length, theirs_at % length);
            prop_assume!(ours_at.abs_diff(theirs_at) > 1);
            let base: Vec<String> = (0..length).map(|line| format!("line {line}")).collect();
            let mut ours = base.clone();
            ours[ours_at] = "ours".to_owned();
            let mut theirs = base.clone();
            theirs[theirs_at] = "theirs".to_owned();
            let elements = |texts: &[String]| texts.iter().map(|text| Element::plain(text)).collect::<Vec<_>>();
            let pieces = merged(&elements(&base), &elements(&ours), &elements(&theirs), &Refusing);
            let mut want = ours.clone();
            want[theirs_at] = "theirs".to_owned();
            prop_assert_eq!(pieces, vec![Piece::Taken(want)]);
        }
    }
}
