// SPDX-License-Identifier: Apache-2.0

//! A cell of a table both sides changed apart, merged against the base unit
//! by unit -- a sentence of prose, or an item of a list of names -- and
//! never word by word.
//!
//! A word is no unit of meaning: two sentences appended to one cell share
//! words ("And", "the", "by"), and a merge that aligns them by their words
//! keeps of each only what the other does not match (escape ESC-10: seven
//! rows of `ci/dependency-direction.tsv` ended in words without sentences,
//! and no check saw it). A sentence is the smallest text a
//! person writes whole, so it is the unit:
//!
//! - **The units.** A cell is a list where, in every version, it is names
//!   separated by commas -- or, holding no comma, by white space -- each
//!   one token with a digit or a mark no word of prose holds (`-`, `_`,
//!   `.`, `:`, `/`, `@`, `#`, `` ` ``, `=`, `+`), none ending a sentence,
//!   and at least two in one version: `links: atomos-cache atomos-oci`,
//!   `M0.119, M4.77`. A cell of one value -- a count, a day, a state -- and
//!   any other cell is sentences, bounded as Unicode's sentence boundaries
//!   bound them ([`sentences`]) -- and, where a side holds the whole base
//!   and appends after white space, by the base's end too
//!   ([`Units::parts_over`]): a note appended to a source with no full stop
//!   is a sentence of its own.
//! - **The merge** is the three-way merge's ([`super::merge`]) over the
//!   units, each keyed by its text: what one side left as the base had it
//!   takes the other's, and the units both sides inserted at one place the
//!   base held nothing at are a union -- ours, then theirs. Units both
//!   changed or deleted apart, one side's deletion of what the other
//!   changed among them, are a conflict, both cells left whole to a person.
//! - **The union of sentences** keeps each side's inserted sentences
//!   together and in their order: theirs' after ours', a run of them both
//!   inserted alike once -- where one side's run holds the other's, or the
//!   one ends with what the other begins with, joined there: theirs' first
//!   only where it ends with what ours' begins with. Any other sentence both
//!   inserted is a conflict, since a sentence taken out of its side's run
//!   loses what it says of the one before it.
//! - **The union of a list** is ours' items, then every item of theirs'
//!   ours' did not insert: a name says nothing of its neighbour.
//! - **What the union cannot keep whole** is a conflict too: a unit both
//!   sides inserted, each at a place of its own, which the result would
//!   hold more often than any version does; and units put side by side
//!   that would read as one sentence -- a side's sentence left unended at
//!   its cell's end, or one begun by a small letter after another's full
//!   stop: the merged cell, read again, must be the units merged.
//!
//! Every unit of the result therefore stands whole in the base, ours or
//! theirs, and every unit a side inserted stands in it as often as that
//! side holds it.

use std::collections::HashMap;

use super::merge::{self, Conflict, Element, Piece, Resolver, Unresolved};

/// What a cell is made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Units {
    /// Sentences of prose.
    Sentences,
    /// Names, separated by commas.
    Commas,
    /// Names, separated by white space.
    Spaces,
}

impl Units {
    /// The units of every version of a cell: a list where every version is
    /// one, of commas where any holds a comma; sentences otherwise.
    #[must_use]
    pub fn of(versions: &[&str]) -> Self {
        let commas = versions.iter().any(|version| version.contains(','));
        // Each version's items, where it is a list of names.
        let listed: Option<Vec<usize>> = versions
            .iter()
            .map(|version| {
                let items: Vec<&str> = if commas {
                    version.split(',').map(str::trim).collect()
                } else {
                    version.split_whitespace().collect()
                };
                let blank = version.trim().is_empty();
                (blank || items.iter().all(|item| named(item))).then_some(if blank {
                    0
                } else {
                    items.len()
                })
            })
            .collect();
        match listed {
            Some(counts) if counts.iter().any(|count| *count > 1) && commas => Self::Commas,
            Some(counts) if counts.iter().any(|count| *count > 1) => Self::Spaces,
            _ => Self::Sentences,
        }
    }

    /// What stands between two units where neither side wrote what does.
    fn separator(self) -> &'static str {
        match self {
            Self::Commas => ", ",
            Self::Sentences | Self::Spaces => " ",
        }
    }

    /// The units of `text`, read as these units.
    #[must_use]
    pub fn parts(self, text: &str) -> Vec<&str> {
        parted(text, self).units
    }

    /// The units of `text`, a version of a cell whose base is `base`, read
    /// as these units: where `text` holds the whole base and then, after
    /// white space, more, the base's end bounds a sentence, as its last
    /// one ended there.
    #[must_use]
    pub fn parts_over<'a>(self, text: &'a str, base: &str) -> Vec<&'a str> {
        parted_over(text, base, self).units
    }

    /// The word a conflict names them by.
    fn word(self) -> &'static str {
        match self {
            Self::Sentences => "sentences",
            Self::Commas | Self::Spaces => "items",
        }
    }
}

/// Whether `item` is a name: one token, with a digit or a mark no word of
/// prose holds, and not the end of a sentence.
fn named(item: &str) -> bool {
    !item.is_empty()
        && !item.chars().any(char::is_whitespace)
        && !item.ends_with(['.', '!', '?'])
        && item
            .chars()
            .any(|character| character.is_ascii_digit() || "-_.:/@#`=+".contains(character))
}

/// What a sentence ends with.
const TERMINATORS: [char; 3] = ['.', '!', '?'];

/// What may close a sentence after its terminator: a parenthesis, a quote
/// -- UAX #29's `Close` -- and Markdown's emphasis and code, which close a
/// sentence of the repository's tables as a parenthesis does.
const CLOSERS: [char; 8] = [')', ']', '}', '"', '\'', '*', '_', '`'];

/// What continues a sentence after a terminator and the space after it:
/// UAX #29's `SContinue` of ASCII, and the terminators (`SB8a`).
const CONTINUING: [char; 7] = [',', '-', ':', ';', '.', '!', '?'];

/// The sentences of `text`, each with the white space after it, so that
/// they are `text` again end to end.
///
/// Unicode's sentence boundaries (UAX #29, "Unicode Text Segmentation"),
/// over the repository's ASCII: a sentence ends after `.`, `!` or `?`, the
/// marks that close it and the white space after them (SB9 to SB11) --
/// unless a comma, a hyphen, a colon, a semicolon or another terminator
/// comes next (`SB8a`), or, after a full stop, the next letter is a small
/// one (SB8: `e.g. the`, `i.e. a`). A code span ends SB8's look ahead as a
/// capital does: in a table a sentence may begin with a name in code,
/// `` `cargo xtask` runs. `` A mark with no white space after it ends
/// nothing: `M0.119`, `atomos.toml`.
#[must_use]
pub fn sentences(text: &str) -> Vec<&str> {
    let mut sentences = Vec::new();
    let mut start = 0;
    let mut characters = text.char_indices().peekable();
    while let Some((_, terminator)) = characters.next() {
        if !TERMINATORS.contains(&terminator) {
            continue;
        }
        while characters
            .next_if(|(_, next)| CLOSERS.contains(next))
            .is_some()
        {}
        let mut spaced = false;
        while characters
            .next_if(|(_, next)| next.is_whitespace())
            .is_some()
        {
            spaced = true;
        }
        let Some(&(at, _)) = characters.peek() else {
            break;
        };
        let continued = text[at..].starts_with(CONTINUING);
        let small = terminator == '.'
            && text[at..]
                .chars()
                .find(|next| next.is_alphabetic() || *next == '`' || TERMINATORS.contains(next))
                .is_some_and(char::is_lowercase);
        if spaced && !continued && !small {
            sentences.push(&text[start..at]);
            start = at;
        }
    }
    if start < text.len() {
        sentences.push(&text[start..]);
    }
    sentences
}

/// A version of a cell taken apart: the white space it begins with, each
/// unit's text, what follows each but the last, and the white space it
/// ends with.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Parted<'a> {
    /// The white space before the first unit.
    lead: &'a str,
    /// Each unit, without the separator after it.
    units: Vec<&'a str>,
    /// What follows each unit but the last.
    separators: Vec<&'a str>,
    /// The white space after the last unit.
    trail: &'a str,
}

/// `text` taken apart into `units`.
fn parted(text: &str, units: Units) -> Parted<'_> {
    let body = text.trim();
    let lead = &text[..text.len() - text.trim_start().len()];
    let trail = &text[text.trim_end().len()..];
    let mut parted = Parted {
        lead,
        units: Vec::new(),
        separators: Vec::new(),
        trail,
    };
    if body.is_empty() {
        return parted;
    }
    let pieces: Vec<&str> = match units {
        Units::Sentences => sentences(body),
        Units::Commas | Units::Spaces => {
            // A piece begins at the first character of no separator after
            // one: a comma and the space after it, or the space alone.
            let is_separator = |character: char| {
                character.is_whitespace() || (units == Units::Commas && character == ',')
            };
            let mut pieces = Vec::new();
            let mut start = 0;
            let mut separated = false;
            for (at, character) in body.char_indices() {
                if separated && !is_separator(character) {
                    pieces.push(&body[start..at]);
                    start = at;
                }
                separated = if units == Units::Commas {
                    (separated && character.is_whitespace()) || character == ','
                } else {
                    character.is_whitespace()
                };
            }
            pieces.push(&body[start..]);
            pieces
        }
    };
    for piece in pieces {
        let unit = match units {
            Units::Commas => piece.trim_end().trim_end_matches(',').trim_end(),
            Units::Sentences | Units::Spaces => piece.trim_end(),
        };
        parted.units.push(unit);
        parted.separators.push(&piece[unit.len()..]);
    }
    parted.separators.pop();
    parted
}

/// `text`, a version of a cell whose base is `base`, taken apart into
/// `units`. Where they are sentences and `text` begins with the whole base
/// and goes on after white space, the base's end bounds a sentence: what
/// a side appended to a cell whose last sentence has no full stop -- an
/// amendment's note after a source, `Owner, voice 2026-12-12 **Amended
/// 2026-12-24** ...` -- is a sentence of its own, not the base's last one
/// grown.
fn parted_over<'a>(text: &'a str, base: &str, units: Units) -> Parted<'a> {
    let body = text.trim();
    let stem = base.trim();
    let appended = body
        .strip_prefix(stem)
        .filter(|rest| !stem.is_empty() && rest.starts_with(char::is_whitespace));
    let (Units::Sentences, Some(rest)) = (units, appended) else {
        return parted(text, units);
    };
    let head = parted(&body[..stem.len()], units);
    let tail = parted(rest, units);
    Parted {
        lead: &text[..text.len() - text.trim_start().len()],
        units: head.units.into_iter().chain(tail.units).collect(),
        separators: head
            .separators
            .into_iter()
            .chain([tail.lead])
            .chain(tail.separators)
            .collect(),
        trail: &text[text.trim_end().len()..],
    }
}

/// The units of `text`, as a cell of its own: its sentences, or the items
/// of the list it is.
#[must_use]
pub fn units(text: &str) -> Vec<&str> {
    Units::of(&[text]).parts(text)
}

/// Why a cell both sides changed apart is a person's to merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Clash {
    /// Units both changed or deleted apart, or both inserted at one place
    /// so that no union keeps each side's run whole.
    Changed {
        /// What the cell is made of.
        units: Units,
        /// Ours' units there, as written.
        ours: String,
        /// Theirs' units there, as written.
        theirs: String,
    },
    /// A unit each side inserted at a place of its own, which the merge
    /// would hold more often than either side does.
    Twice {
        /// The unit.
        unit: String,
    },
    /// Units put side by side that would read as one sentence no side
    /// wrote.
    Joined {
        /// The sentence the merged cell would read.
        sentence: String,
    },
}

impl Clash {
    /// The conflict of the row `key` it is.
    #[must_use]
    pub fn unresolved(self, key: &str) -> Unresolved {
        let key = key.to_owned();
        match self {
            Self::Changed {
                units,
                ours,
                theirs,
            } => Unresolved::Units {
                key,
                units: units.word(),
                ours,
                theirs,
            },
            Self::Twice { unit } => Unresolved::Twice { key, unit },
            Self::Joined { sentence } => Unresolved::Joined { key, sentence },
        }
    }
}

/// A cell both sides changed apart, merged unit by unit against the base.
///
/// # Errors
///
/// Where both changed the same units apart, one deleted what the other
/// changed, both inserted sentences no union keeps whole, both inserted
/// one unit at places of their own, or units put side by side would read
/// into the next.
pub fn merged(base: &str, ours: &str, theirs: &str) -> Result<String, Clash> {
    let units = Units::of(&[base, ours, theirs]);
    let sides = [base, ours, theirs].map(|text| parted_over(text, base, units));
    let elements = sides.each_ref().map(|side| {
        side.units
            .iter()
            .map(|unit| Element::plain(unit))
            .collect::<Vec<_>>()
    });
    let [b, o, t] = &elements;
    let mut merged = Vec::new();
    for piece in merge::merged(b, o, t, &Union { units }) {
        match piece {
            Piece::Taken(texts) => merged.extend(texts),
            Piece::Conflict(conflict) => {
                let separator = units.separator();
                return Err(Clash::Changed {
                    units,
                    ours: conflict.ours.join(separator),
                    theirs: conflict.theirs.join(separator),
                });
            }
        }
    }
    // A unit is in the result at most as often as the version that holds
    // it most: once where each side inserted it once.
    let held = sides.each_ref().map(|side| counted(&side.units));
    let merged_units: Vec<&str> = merged.iter().map(String::as_str).collect();
    let mut placed: Vec<(&str, usize)> = counted(&merged_units).into_iter().collect();
    placed.sort_unstable();
    for (unit, count) in placed {
        let most = held
            .iter()
            .map(|counted| counted.get(unit).copied().unwrap_or_default())
            .max()
            .unwrap_or_default();
        if count > most {
            return Err(Clash::Twice {
                unit: unit.to_owned(),
            });
        }
    }
    // Each unit followed by what one side wrote after it, ours first,
    // where that side did not end with it.
    let mut after: HashMap<&str, &str> = HashMap::new();
    for side in [&sides[1], &sides[2], &sides[0]] {
        for (unit, separator) in side.units.iter().zip(&side.separators) {
            after.entry(*unit).or_insert(*separator);
        }
    }
    let [_, our_side, _] = &sides;
    let mut cell = our_side.lead.to_owned();
    for (at, unit) in merged.iter().enumerate() {
        cell.push_str(unit);
        if at + 1 < merged.len() {
            cell.push_str(
                after
                    .get(unit.as_str())
                    .copied()
                    .unwrap_or_else(|| units.separator()),
            );
        }
    }
    cell.push_str(our_side.trail);
    // A sentence a side ended its cell with unended, or one a small letter
    // begins, runs into the one put before it: the cell read again must be
    // the units merged.
    let read = units.parts_over(&cell, base);
    if let Some((_, joined)) = merged_units
        .iter()
        .zip(&read)
        .find(|(merged, read)| merged != read)
    {
        return Err(Clash::Joined {
            sentence: (*joined).to_owned(),
        });
    }
    Ok(cell)
}

/// How often each of `units` stands among them.
fn counted<'a>(units: &[&'a str]) -> HashMap<&'a str, usize> {
    let mut counted: HashMap<&str, usize> = HashMap::new();
    for unit in units {
        *counted.entry(*unit).or_default() += 1;
    }
    counted
}

/// What the units both sides inserted at one place become.
#[derive(Debug, Clone, Copy)]
struct Union {
    /// What the cell is made of.
    units: Units,
}

impl Resolver for Union {
    /// A unit is keyed by its text: three alike, taken as they are.
    fn element(&self, _: &str, ours: &str, _: &str) -> Result<String, Unresolved> {
        Ok(ours.to_owned())
    }

    fn chunk(&self, base: &[Element], ours: &[Element], theirs: &[Element]) -> Vec<Piece> {
        let texts = |side: &[Element]| -> Vec<String> {
            side.iter().map(|element| element.text.clone()).collect()
        };
        let (our_texts, their_texts) = (texts(ours), texts(theirs));
        let united = if base.is_empty() {
            match self.units {
                Units::Sentences => runs(&our_texts, &their_texts),
                Units::Commas | Units::Spaces => {
                    // Ours', then each of theirs' beyond as often as ours
                    // holds it.
                    let mut left: HashMap<&String, usize> = HashMap::new();
                    for text in &our_texts {
                        *left.entry(text).or_default() += 1;
                    }
                    let mut united = our_texts.clone();
                    for text in &their_texts {
                        match left.get_mut(text) {
                            Some(count) if *count > 0 => *count -= 1,
                            _ => united.push(text.clone()),
                        }
                    }
                    Some(united)
                }
            }
        } else {
            None
        };
        vec![united.map_or_else(
            || {
                Piece::Conflict(Conflict {
                    base: Vec::new(),
                    ours: our_texts,
                    theirs: their_texts,
                    why: String::new(),
                })
            },
            Piece::Taken,
        )]
    }
}

/// The sentences each side inserted at one place, each side's run whole
/// and in its order: ours', then theirs'; the one where it holds the
/// other's; joined where one ends with what the other begins with -- ours'
/// end first. `None` where they share a sentence otherwise.
pub(crate) fn runs(ours: &[String], theirs: &[String]) -> Option<Vec<String>> {
    let holds = |outer: &[String], inner: &[String]| {
        inner.is_empty() || outer.windows(inner.len()).any(|window| window == inner)
    };
    if holds(ours, theirs) {
        return Some(ours.to_vec());
    }
    if holds(theirs, ours) {
        return Some(theirs.to_vec());
    }
    let joined = |first: &[String], second: &[String]| -> Option<Vec<String>> {
        let overlap = (0..=first.len().min(second.len()))
            .rev()
            .find(|length| first[first.len() - length..] == second[..*length])?;
        let rest = &second[overlap..];
        rest.iter()
            .all(|sentence| !first.contains(sentence))
            .then(|| first.iter().chain(rest).cloned().collect())
    };
    joined(ours, theirs).or_else(|| joined(theirs, ours))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Clash, Union, Units, merged, runs, sentences, units};
    use crate::fold::merge::Resolver as _;

    fn owned(texts: &[&str]) -> Vec<String> {
        texts.iter().map(|text| (*text).to_owned()).collect()
    }

    /// Verifies: REQ-CI-6098. Technique: syntax. Oracle: UAX #29's rules
    /// SB8 to SB11, the code span's departure as the documentation says.
    #[test]
    fn a_sentence_ends_after_its_mark_and_the_space_unless_its_sentence_goes_on() {
        assert_eq!(
            sentences("A leaf. And a moment (Q-454): a leaf. And more"),
            ["A leaf. ", "And a moment (Q-454): a leaf. ", "And more"]
        );
        // SB8: after a full stop a small letter next keeps the sentence;
        // a mark with no space after it ends nothing.
        assert_eq!(
            sentences("Read e.g. the file. M0.119 and atomos.toml stay."),
            ["Read e.g. the file. ", "M0.119 and atomos.toml stay."]
        );
        assert_eq!(sentences("Done. (and so)"), ["Done. (and so)"]);
        // SB8 is the full stop's alone; SB8a keeps a sentence going on
        // into the marks after it, and a number after them begins one
        // (SB11).
        assert_eq!(sentences("Is it? yes"), ["Is it? ", "yes"]);
        assert_eq!(sentences("Done. ... 42"), ["Done. ... ", "42"]);
        assert_eq!(
            sentences("Done. -- and so: more."),
            ["Done. -- and so: more."]
        );
        assert_eq!(sentences("Done.?"), ["Done.?"]);
        // Closing marks and Markdown's emphasis stay with their sentence;
        // so does the space after the last; a code span begins one.
        assert_eq!(
            sentences("It is (so.) **Built.** `Done!`  Is it? "),
            ["It is (so.) ", "**Built.** ", "`Done!`  ", "Is it? "]
        );
        assert_eq!(
            sentences("Read it. `cargo xtask` runs."),
            ["Read it. ", "`cargo xtask` runs."]
        );
        assert_eq!(sentences(""), Vec::<&str>::new());
    }

    /// Verifies: REQ-CI-6098. Technique: partition. Oracle: specification.
    #[test]
    fn a_cell_of_two_names_or_more_is_a_list_and_any_other_is_sentences() {
        assert_eq!(
            Units::of(&["links: atomos-cache atomos-oci", "links: atomos-cache", ""]),
            Units::Spaces
        );
        assert_eq!(Units::of(&["M0.119, M4.77", "M0.119"]), Units::Commas);
        // One value is no list; nor is a word of prose, a name ending a
        // sentence, a version of prose or an empty item.
        assert_eq!(Units::of(&["90", "100"]), Units::Sentences);
        assert_eq!(Units::of(&["", "a-1"]), Units::Sentences);
        assert_eq!(Units::of(&["open done", "a-1 b-2"]), Units::Sentences);
        assert_eq!(Units::of(&["M0.119. M0.2"]), Units::Sentences);
        assert_eq!(Units::of(&["a-b c-d", "The a-b."]), Units::Sentences);
        assert_eq!(Units::of(&["a-b, c d"]), Units::Sentences);
        assert_eq!(Units::of(&["a-1,", "a-1, b-2"]), Units::Sentences);
        assert_eq!(Units::Sentences.separator(), " ");
        assert_eq!(units(" a-b,c-d , e-f "), ["a-b", "c-d", "e-f"]);
        assert_eq!(units("links: a-b  c-d"), ["links:", "a-b", "c-d"]);
        assert_eq!(units("One. Two."), ["One.", "Two."]);
        assert_eq!(units("  "), Vec::<&str>::new());
    }

    /// Verifies: REQ-CI-6098. Technique: decision-table. Oracle: the
    /// specification's cases.
    #[test]
    fn sentences_both_sides_appended_follow_the_base_ours_first_each_whole() {
        let base = " The first. ";
        assert_eq!(
            merged(
                base,
                " The first. And the second, read by the one reader. ",
                " The first. And the third, read by the one writer. "
            ),
            Ok(" The first. And the second, read by the one reader. \
                And the third, read by the one writer. "
                .to_owned())
        );
        // A sentence both appended alike stands once; a run the other's
        // run holds, or one ending with what the other begins with, too.
        assert_eq!(
            merged("A.", "A. B. C.", "A. C. D."),
            Ok("A. B. C. D.".to_owned())
        );
        assert_eq!(merged("A.", "A. B. C.", "A. B."), Ok("A. B. C.".to_owned()));
        assert_eq!(merged("A.", "A. C.", "A. B. C."), Ok("A. B. C.".to_owned()));
        assert_eq!(
            merged("A.", "A. C. D.", "A. B. C."),
            Ok("A. B. C. D.".to_owned())
        );
        // Changes to sentences apart from each other are each side's.
        assert_eq!(
            merged("A. B. C.", "A2. B. C.", "A. B. C2."),
            Ok("A2. B. C2.".to_owned())
        );
        // Inserted in the middle where the base held nothing: ours first.
        assert_eq!(
            merged("A. Z.", "A. B. Z.", "A. C. Z."),
            Ok("A. B. C. Z.".to_owned())
        );
        // The space a side wrote between two sentences is kept.
        assert_eq!(merged("A.", "A.  B.", "A. C."), Ok("A.  B. C.".to_owned()));
        // A base whose last sentence has no full stop: what each side
        // appended after it is a sentence of its own.
        let source = "Owner, voice 2026-12-12 -- [decision 0057](decisions/0057-x.md)";
        assert_eq!(
            merged(
                source,
                &format!("{source} **Amended 2026-12-24** (a): one."),
                &format!("{source} **Amended 2026-12-25** (b): two.")
            ),
            Ok(format!(
                "{source} **Amended 2026-12-24** (a): one. **Amended 2026-12-25** (b): two."
            ))
        );
        assert_eq!(
            Units::Sentences.parts_over(&format!(" {source} And more "), source),
            [source, "And more"]
        );
        // Text glued to the base's end, or a base the side changed, is no
        // boundary.
        assert_eq!(
            Units::Sentences.parts_over("A note, more", "A note"),
            ["A note, more"]
        );
        assert_eq!(
            Units::Sentences.parts_over("A noted more", "A note"),
            ["A noted more"]
        );
        assert_eq!(Units::Spaces.parts_over("a-1 b-2", "a-1"), ["a-1", "b-2"]);
    }

    /// Verifies: REQ-CI-6098. Technique: decision-table. Oracle: the
    /// specification's cases.
    #[test]
    fn sentences_both_changed_or_one_deleted_and_the_other_changed_are_a_person_s() {
        let clash = |ours: &str, theirs: &str| Clash::Changed {
            units: Units::Sentences,
            ours: ours.to_owned(),
            theirs: theirs.to_owned(),
        };
        assert_eq!(
            merged("A. B.", "A. B1.", "A. B2."),
            Err(clash("B1.", "B2."))
        );
        assert_eq!(merged("A. B.", "A.", "A. B2."), Err(clash("", "B2.")));
        // One value both changed apart.
        assert_eq!(merged("90", "95", "100"), Err(clash("95", "100")));
        // Both inserted runs that share a sentence no union keeps whole.
        assert_eq!(
            merged("A.", "A. B. X. C.", "A. D. X. E."),
            Err(clash("B. X. C.", "D. X. E."))
        );
        assert_eq!(
            atomos_error::said(&clash("B1.", "B2.").unresolved("M1")),
            "the row M1: both sides changed the same sentences of a cell, ours to \"B1.\" and theirs to \"B2.\""
        );
        // A sentence each side inserted at a place of its own would stand
        // twice.
        let twice = merged("A. B.", "X. A. B.", "A. B. X.");
        assert_eq!(
            twice,
            Err(Clash::Twice {
                unit: "X.".to_owned()
            })
        );
        assert_eq!(
            twice.map_err(|clash| atomos_error::said(&clash.unresolved("M1"))),
            Err(
                "the row M1: both sides inserted \"X.\" into a cell, each at a place of its own"
                    .to_owned()
            )
        );
        // A sentence a side ended its cell with unended would run into the
        // next, and one a small letter begins into the one before it.
        let joined = merged("A.", "A. And so", "A. B.");
        assert_eq!(
            joined,
            Err(Clash::Joined {
                sentence: "And so B.".to_owned()
            })
        );
        assert_eq!(
            joined.map_err(|clash| atomos_error::said(&clash.unresolved("M1"))),
            Err("the row M1: merged, the cell would read \"And so B.\" as one sentence, which no side wrote".to_owned())
        );
        assert_eq!(
            merged("", "Done.", "and more."),
            Err(Clash::Joined {
                sentence: "Done. and more.".to_owned()
            })
        );
    }

    /// Verifies: REQ-CI-6098. Technique: decision-table. Oracle: the
    /// specification's cases.
    #[test]
    fn a_list_of_names_keeps_the_union_of_what_both_inserted() {
        assert_eq!(
            merged(
                "links: atomos-a atomos-b",
                "links: atomos-a atomos-b atomos-c",
                "links: atomos-a atomos-d atomos-b atomos-c"
            ),
            Ok("links: atomos-a atomos-d atomos-b atomos-c".to_owned())
        );
        assert_eq!(
            merged("M0.1, M0.2", "M0.1, M0.2, M0.3", "M0.1,M0.2, M0.4"),
            Ok("M0.1, M0.2, M0.3, M0.4".to_owned())
        );
        // A name a side inserted twice stands twice.
        assert_eq!(
            merged("x-0 y-0", "x-0 y-0 x-1", "x-0 y-0 x-1 x-1"),
            Ok("x-0 y-0 x-1 x-1".to_owned())
        );
        // An item both changed apart is a conflict, said as items.
        let clash = merged("a-1 b-2", "a-1 b-3", "a-1 b-4");
        assert_eq!(
            clash
                .clone()
                .map_err(|clash| atomos_error::said(&clash.unresolved("M2"))),
            Err("the row M2: both sides changed the same items of a cell, ours to \"b-3\" and theirs to \"b-4\"".to_owned())
        );
        assert_eq!(
            clash,
            Err(Clash::Changed {
                units: Units::Spaces,
                ours: "b-3".to_owned(),
                theirs: "b-4".to_owned()
            })
        );
    }

    /// Verifies: REQ-CI-6098. Technique: boundary. Oracle: specification.
    #[test]
    fn runs_of_sentences_join_only_where_each_stays_whole() {
        let run = |texts: &[&str]| owned(texts);
        assert_eq!(runs(&run(&[]), &run(&["a"])), Some(run(&["a"])));
        assert_eq!(runs(&run(&["a", "b"]), &run(&[])), Some(run(&["a", "b"])));
        assert_eq!(
            runs(&run(&["x", "a"]), &run(&["a", "y"])),
            Some(run(&["x", "a", "y"]))
        );
        assert_eq!(
            runs(&run(&["a", "y"]), &run(&["x", "a"])),
            Some(run(&["x", "a", "y"]))
        );
        assert_eq!(runs(&run(&["b", "a"]), &run(&["a", "b"])), None);
        // The union's element is only ever asked of three alike.
        assert_eq!(
            Union {
                units: Units::Sentences
            }
            .element("a", "a", "a"),
            Ok("a".to_owned())
        );
    }

    /// The sentences the properties draw from, `index`'s: words they share,
    /// so that a merge aligning words would mix them, and every form a
    /// sentence of the tables takes -- begun by a capital, a code span or a
    /// parenthesis, ended by a full stop, a question mark or a closing
    /// mark.
    fn sentence(index: u8) -> String {
        const WORDS: [&str; 6] = [
            "and the",
            "reader of",
            "a leaf",
            "by the one",
            "of it",
            "the",
        ];
        let word = |at: u8| WORDS[usize::from(at) % WORDS.len()];
        let first = word(index);
        let body = format!("{} {} {index}", word(index / 2 + 1), word(index / 3 + 2));
        match index % 4 {
            0 => format!("{}{} {body}.", first[..1].to_ascii_uppercase(), &first[1..]),
            1 => format!("`{first}` {body}?"),
            2 => format!(
                "({}{} {body}.)",
                first[..1].to_ascii_uppercase(),
                &first[1..]
            ),
            _ => format!(
                "**{}{} {body}.**",
                first[..1].to_ascii_uppercase(),
                &first[1..]
            ),
        }
    }

    /// A cell of the pool's sentences.
    fn cell(indices: &[u8]) -> String {
        indices
            .iter()
            .map(|index| sentence(*index))
            .collect::<Vec<_>>()
            .join(" ")
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6098. Technique: property. Oracle: the
        /// specification: the base, then ours', then theirs'.
        #[test]
        fn sentences_both_appended_are_the_base_then_ours_then_theirs(
            base in proptest::collection::vec(0_u8..40, 0..5),
            ours in proptest::collection::vec(40_u8..80, 1..5),
            theirs in proptest::collection::vec(80_u8..120, 1..5),
        ) {
            let side = |appended: &[u8]| -> Vec<u8> { base.iter().chain(appended).copied().collect() };
            let all: Vec<u8> = base.iter().chain(&ours).chain(&theirs).copied().collect();
            let got = merged(&cell(&base), &cell(&side(&ours)), &cell(&side(&theirs)));
            prop_assert_eq!(got, Ok(cell(&all)));
        }

        /// Verifies: REQ-CI-6098. Technique: property. Oracle: the
        /// specification: the base, then ours', then theirs', where the
        /// base's last sentence has no full stop.
        #[test]
        fn sentences_both_appended_to_an_unended_base_follow_it_ours_first(
            base in proptest::collection::vec(0_u8..40, 0..4),
            source in 0_u8..40,
            ours in proptest::collection::vec(40_u8..80, 1..4),
            theirs in proptest::collection::vec(80_u8..120, 1..4),
        ) {
            let unended = format!("Owner, voice {source} -- [decision {source}](x.md)");
            let held = [cell(&base), unended]
                .into_iter()
                .filter(|text| !text.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            let appended = |sentences: &[u8]| format!("{held} {}", cell(sentences));
            let all: Vec<u8> = ours.iter().chain(&theirs).copied().collect();
            prop_assert_eq!(
                merged(&held, &appended(&ours), &appended(&theirs)),
                Ok(appended(&all))
            );
        }

        /// Verifies: REQ-CI-6098. Technique: property. Oracle: the
        /// specification: sentences changed apart from each other are each
        /// side's, merged without a conflict.
        #[test]
        fn sentences_each_side_changed_apart_from_the_other_s_merge_cleanly(
            base in proptest::collection::vec(0_u8..40, 3..10),
            ours_at in 0_usize..10,
            theirs_at in 0_usize..10,
        ) {
            let (ours_at, theirs_at) = (ours_at % base.len(), theirs_at % base.len());
            prop_assume!(ours_at.abs_diff(theirs_at) > 1);
            let (mut ours, mut theirs, mut want) = (base.clone(), base.clone(), base.clone());
            ours[ours_at] = 200;
            theirs[theirs_at] = 201;
            want[ours_at] = 200;
            want[theirs_at] = 201;
            prop_assert_eq!(merged(&cell(&base), &cell(&ours), &cell(&theirs)), Ok(cell(&want)));
        }

        /// Verifies: REQ-CI-6098. Technique: property. Oracle: the
        /// specification: every sentence of a merge stands whole in a side,
        /// and every sentence a side inserted stands in it as often as the
        /// side holds it.
        #[test]
        fn every_sentence_of_a_merge_stands_whole_in_a_side_and_none_inserted_is_lost_or_doubled(
            base in proptest::collection::vec(0_u8..30, 0..6),
            our_edits in proptest::collection::vec((0_usize..8, 0_u8..3, 30_u8..60), 0..4),
            their_edits in proptest::collection::vec((0_usize..8, 0_u8..3, 40_u8..70), 0..4),
        ) {
            // Each side's sentences: the base's, each edit deleting,
            // changing or inserting at a place.
            let edited = |edits: &[(usize, u8, u8)]| -> Vec<u8> {
                let mut side = base.clone();
                for (at, kind, new) in edits {
                    let at = at % (side.len() + 1);
                    match kind {
                        0 if at < side.len() => { side.remove(at); }
                        1 if at < side.len() => side[at] = *new,
                        _ => side.insert(at, *new),
                    }
                }
                side
            };
            let texts = [cell(&base), cell(&edited(&our_edits)), cell(&edited(&their_edits))];
            let trimmed = |text: &str| -> Vec<String> {
                sentences(text).into_iter().map(|sentence| sentence.trim().to_owned()).collect()
            };
            let [base, ours, theirs] = texts.each_ref().map(|text| trimmed(text));
            let count = |side: &[String], sentence: &String| side.iter().filter(|other| *other == sentence).count();
            let got = merged(&texts[0], &texts[1], &texts[2]);
            // A side that left the base as it was takes the other's cell.
            if our_edits.is_empty() {
                prop_assert_eq!(&got, &Ok(texts[2].clone()));
            }
            if their_edits.is_empty() {
                prop_assert_eq!(&got, &Ok(texts[1].clone()));
            }
            if let Ok(got) = got {
                let got = trimmed(&got);
                for sentence in &got {
                    prop_assert!(
                        [&base, &ours, &theirs].iter().any(|side| side.contains(sentence)),
                        "{} stands in no side", sentence
                    );
                }
                for sentence in ours.iter().chain(&theirs).filter(|sentence| !base.contains(sentence)) {
                    prop_assert_eq!(
                        count(&got, sentence),
                        count(&ours, sentence).max(count(&theirs, sentence)),
                        "{} inserted", sentence
                    );
                }
            }
        }

        /// Verifies: REQ-CI-6098. Technique: property. Oracle: the text
        /// itself: sentences are the text end to end.
        #[test]
        fn sentences_are_their_text_end_to_end(text in "[A-Za-z .!?()`*,:;-]{0,60}") {
            prop_assert_eq!(sentences(&text).concat(), text);
        }
    }
}
