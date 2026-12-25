// SPDX-License-Identifier: Apache-2.0

//! An index merged row by row: the tables of the repository's indices --
//! the roadmap, the questions, the decisions and the measurements, the
//! lists under `ci/` -- whose rows two blocks add, change and delete at
//! once.
//!
//! A row is a line of a Markdown table (`| key | ... |`, its delimiter row
//! excepted), or of a tab-separated list (`ci/*.tsv`, its comments
//! excepted), keyed by its first cell where that cell names one row in each
//! version of the file. Every other line, and a row whose first cell names
//! two, is a plain line, keyed by its whole text.
//!
//! What the three-way merge ([`super::merge`]) leaves to this module:
//!
//! - a row both sides changed apart: merged cell by cell, a cell both
//!   changed apart sentence by sentence -- or item by item, where it is a
//!   list of names -- against the base, never word by word ([`super::cell`]);
//!   overlapping changes conflict, both rows left whole;
//! - a chunk both sides changed apart, all of it rows: merged by key. A row
//!   deleted on one side and left as the base had it on the other is
//!   deleted; deleted on one side and changed on the other, a conflict; a
//!   row the base never had, an addition, placed after the row it follows
//!   on its side; added on both sides, once if alike and a conflict if
//!   not. A row of the base neither side kept, where each side holds a
//!   row of its own at its place -- between the rows before and after it
//!   that the side kept -- is one row changed twice as likely as two rows:
//!   a first cell both sides changed gives three keys, and no key tells
//!   them apart. It is a conflict, the base's row written between ours'
//!   and theirs' as Git's `diff3` style writes it; a merge is not guessed,
//!   and a row both put there alike, a row both added, tells nothing of
//!   the rows each put there alone. A row deleted on one side beside a row
//!   added on the other stays a deletion and an addition. A table whose
//!   rows are in the order of their keys on every side stays so;
//! - a chunk both sides inserted at one place, the base holding nothing
//!   there: both kept, ours first, a row both added alike once;
//! - any other chunk both changed apart: a conflict.
//!
//! A row the merge leaves in two places -- each side added it, at places
//! of its own -- is a conflict too.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::cell;
use super::merge::{self, Conflict, Element, Piece, Resolver, Unresolved};

/// The kind of file whose rows are merged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Markdown: a row is a line of a table.
    Markdown,
    /// A tab-separated list: a row is a line that is no comment.
    Tabulated,
}

impl Kind {
    /// The kind of the file at `path`: tab-separated where it ends with
    /// `.tsv`, Markdown otherwise.
    #[must_use]
    pub fn of(path: &str) -> Self {
        if std::path::Path::new(path)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("tsv"))
        {
            Self::Tabulated
        } else {
            Self::Markdown
        }
    }

    /// The cells of `line`, where it is a row: as written, each with the
    /// spaces around it.
    pub(crate) fn cells(self, line: &str) -> Option<Vec<&str>> {
        match self {
            Self::Markdown => {
                if !line.starts_with('|') {
                    return None;
                }
                let cells = split_unescaped(line);
                // The delimiter row, `| --- | :-: |`, is no row of data.
                let delimiter = cells.iter().all(|cell| {
                    let cell = cell.trim();
                    cell.is_empty()
                        || (cell.contains('-') && cell.chars().all(|c| c == '-' || c == ':'))
                });
                (!delimiter).then_some(cells)
            }
            Self::Tabulated => {
                (!line.is_empty() && !line.starts_with('#')).then(|| line.split('\t').collect())
            }
        }
    }

    /// The key of `line`, where it is a row: its first cell, trimmed.
    pub(crate) fn key(self, line: &str) -> Option<String> {
        let cells = self.cells(line)?;
        // A Markdown row's first cell follows the `|` it begins with.
        let at = match self {
            Self::Markdown => 1,
            Self::Tabulated => 0,
        };
        let first = cells.get(at).map_or("", |cell| cell.trim());
        (!first.is_empty()).then(|| first.to_owned())
    }

    /// What separates cells.
    fn separator(self) -> &'static str {
        match self {
            Self::Markdown => "|",
            Self::Tabulated => "\t",
        }
    }
}

/// `line` split at every `|` that no backslash escapes.
fn split_unescaped(line: &str) -> Vec<&str> {
    let mut cells = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (at, character) in line.char_indices() {
        match character {
            '\\' => escaped = !escaped,
            '|' if !escaped => {
                cells.push(&line[start..at]);
                start = at + 1;
            }
            _ => escaped = false,
        }
    }
    cells.push(&line[start..]);
    cells
}

/// What a row's key is prefixed with, so that no plain line's key is one.
const ROW: char = '\u{1}';
/// What a plain line's key is prefixed with.
const PLAIN: char = '\u{2}';

/// The elements of three versions of a file of `kind`, each a line: a row
/// keyed by its first cell where that cell names no other row in any
/// version, every other line by its text.
#[must_use]
pub fn elements(kind: Kind, versions: [&[String]; 3]) -> [Vec<Element>; 3] {
    let mut shared: HashMap<String, bool> = HashMap::new();
    for version in versions {
        let mut counted: HashMap<String, usize> = HashMap::new();
        for key in version.iter().filter_map(|line| kind.key(line)) {
            *counted.entry(key).or_default() += 1;
        }
        for (key, count) in counted {
            *shared.entry(key).or_default() |= count > 1;
        }
    }
    versions.map(|version| {
        version
            .iter()
            .map(|line| match kind.key(line) {
                Some(key) if shared.get(&key) == Some(&false) => Element {
                    key: format!("{ROW}{key}"),
                    text: line.clone(),
                },
                _ => Element {
                    key: format!("{PLAIN}{line}"),
                    text: line.clone(),
                },
            })
            .collect()
    })
}

/// The row key of an element, where it is a row.
fn row_key(element: &Element) -> Option<&str> {
    element.key.strip_prefix(ROW)
}

/// The resolver of a file of rows.
#[derive(Debug, Clone, Copy)]
pub struct Rows {
    /// The kind of file.
    pub kind: Kind,
}

impl Resolver for Rows {
    fn element(&self, base: &str, ours: &str, theirs: &str) -> Result<String, Unresolved> {
        let key = self.kind.key(base).unwrap_or_default();
        let separator = self.kind.separator();
        let split = |line: &'_ str| -> Vec<String> {
            match self.kind {
                Kind::Markdown => split_unescaped(line)
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                Kind::Tabulated => line.split('\t').map(str::to_owned).collect(),
            }
        };
        let (base_cells, our_cells, their_cells) = (split(base), split(ours), split(theirs));
        if base_cells.len() != our_cells.len() || base_cells.len() != their_cells.len() {
            return Err(Unresolved::Cells { key: key.clone() });
        }
        let mut cells = Vec::with_capacity(base_cells.len());
        for ((base, ours), theirs) in base_cells.iter().zip(&our_cells).zip(&their_cells) {
            let cell = match merge::settled(base, ours, theirs) {
                Some(cell) => cell.clone(),
                None => cell::merged(base, ours, theirs).map_err(|clash| clash.unresolved(&key))?,
            };
            cells.push(cell);
        }
        Ok(cells.join(separator))
    }

    fn chunk(&self, base: &[Element], ours: &[Element], theirs: &[Element]) -> Vec<Piece> {
        if base.is_empty() {
            return inserted(ours, theirs);
        }
        if [base, ours, theirs]
            .iter()
            .any(|side| side.iter().any(|element| row_key(element).is_none()))
        {
            let texts =
                |side: &[Element]| side.iter().map(|element| element.text.clone()).collect();
            return vec![Piece::Conflict(Conflict {
                base: Vec::new(),
                ours: texts(ours),
                theirs: texts(theirs),
                why: format!(
                    "both sides changed the lines from \"{}\", which are not all rows of a table",
                    base.first().map_or("", |element| element.text.as_str())
                ),
            })];
        }
        by_key(*self, base, ours, theirs)
    }
}

/// What both sides inserted at one place the base held nothing at: ours,
/// then theirs, a row both inserted alike once, and differently a
/// conflict. Where no line of them is a row -- comments, prose, a
/// manifest's stanzas -- each side's run stays whole, as a cell's
/// sentences do ([`cell::runs`]): a run both inserted alike, or one the
/// other's holds, stands once, and runs that end and begin alike are
/// joined there; any other two stand whole, ours first.
fn inserted(ours: &[Element], theirs: &[Element]) -> Vec<Piece> {
    if ours
        .iter()
        .chain(theirs)
        .all(|element| row_key(element).is_none())
    {
        let texts = |side: &[Element]| -> Vec<String> {
            side.iter().map(|element| element.text.clone()).collect()
        };
        let (ours, theirs) = (texts(ours), texts(theirs));
        let lines = cell::runs(&ours, &theirs).unwrap_or_else(|| [ours, theirs].concat());
        return vec![Piece::Taken(lines)];
    }
    let our_rows: HashMap<&str, &str> = ours
        .iter()
        .filter_map(|element| row_key(element).map(|key| (key, element.text.as_str())))
        .collect();
    let mut placed: Vec<(Option<String>, Piece)> = ours
        .iter()
        .map(|element| {
            (
                row_key(element).map(str::to_owned),
                Piece::Taken(vec![element.text.clone()]),
            )
        })
        .collect();
    for element in theirs {
        match row_key(element).map(|key| (key, our_rows.get(key))) {
            Some((_, Some(text))) if *text == element.text => {}
            Some((key, Some(text))) => {
                let at = placed
                    .iter()
                    .position(|(placed_key, _)| placed_key.as_deref() == Some(key))
                    .unwrap_or_default();
                placed[at].1 = Piece::Conflict(Conflict {
                    base: Vec::new(),
                    ours: vec![(*text).to_owned()],
                    theirs: vec![element.text.clone()],
                    why: format!("the row {key}: both sides added it, differently"),
                });
            }
            _ => placed.push((
                row_key(element).map(str::to_owned),
                Piece::Taken(vec![element.text.clone()]),
            )),
        }
    }
    let sides = [ours, theirs];
    sorted_if_ordered(placed, &sides)
}

/// A chunk of rows both sides changed apart, merged by key.
fn by_key(rows: Rows, base: &[Element], ours: &[Element], theirs: &[Element]) -> Vec<Piece> {
    let map = |side: &'_ [Element]| -> HashMap<String, String> {
        side.iter()
            .filter_map(|element| {
                row_key(element).map(|key| (key.to_owned(), element.text.clone()))
            })
            .collect()
    };
    let (base_rows, our_rows, their_rows) = (map(base), map(ours), map(theirs));
    let replaced = replaced_twice(base, ours, theirs);
    let mut placed: Vec<(Option<String>, Piece)> = Vec::new();
    for (at, element) in ours.iter().enumerate() {
        let key = row_key(element).unwrap_or_default();
        // A row of a place both sides replaced stands in that place's
        // conflict, which its first row of ours places, keyed so.
        if let Some(group) = replaced.iter().find(|group| group.ours.contains(&at)) {
            if group.ours.first() == Some(&at) {
                placed.push((Some(key.to_owned()), group.conflict([base, ours, theirs])));
            }
            continue;
        }
        let ours = &element.text;
        let piece = match (base_rows.get(key), their_rows.get(key)) {
            (Some(base), Some(theirs)) => Some(match merge::settled(base, ours, theirs) {
                Some(text) => Piece::Taken(vec![text.clone()]),
                None => rows.element(base, ours, theirs).map_or_else(
                    |why| {
                        Piece::Conflict(Conflict {
                            base: Vec::new(),
                            ours: vec![ours.clone()],
                            theirs: vec![theirs.clone()],
                            why: why.to_string(),
                        })
                    },
                    |text| Piece::Taken(vec![text]),
                ),
            }),
            // Theirs deleted it: deleted, where ours left it as it was.
            (Some(base), None) if base == ours => None,
            (Some(_), None) => Some(Piece::Conflict(Conflict {
                base: Vec::new(),
                ours: vec![ours.clone()],
                theirs: Vec::new(),
                why: format!("the row {key}: ours changed it, and theirs deleted it"),
            })),
            (None, Some(theirs)) if theirs == ours => Some(Piece::Taken(vec![ours.clone()])),
            (None, Some(theirs)) => Some(Piece::Conflict(Conflict {
                base: Vec::new(),
                ours: vec![ours.clone()],
                theirs: vec![theirs.clone()],
                why: format!("the row {key}: both sides added it, differently"),
            })),
            (None, None) => Some(Piece::Taken(vec![ours.clone()])),
        };
        if let Some(piece) = piece {
            placed.push((Some(key.to_owned()), piece));
        }
    }
    for (at, element) in theirs.iter().enumerate() {
        let key = row_key(element).unwrap_or_default();
        if our_rows.contains_key(key) || replaced.iter().any(|group| group.theirs.contains(&at)) {
            continue;
        }
        let piece = match base_rows.get(key) {
            // Ours deleted it: deleted, where theirs left it as it was.
            Some(base) if *base == element.text => continue,
            Some(_) => Piece::Conflict(Conflict {
                base: Vec::new(),
                ours: Vec::new(),
                theirs: vec![element.text.clone()],
                why: format!("the row {key}: ours deleted it, and theirs changed it"),
            }),
            None => Piece::Taken(vec![element.text.clone()]),
        };
        // After the row it follows on its side, where that row is placed:
        // a row of a place both replaced, where that place's conflict is.
        let after = theirs[..at]
            .iter()
            .enumerate()
            .rev()
            .find_map(|(before_at, before)| {
                let before = replaced
                    .iter()
                    .find(|group| group.theirs.contains(&before_at))
                    .map_or(before, |group| group.first_of_ours(ours));
                let before = row_key(before)?;
                placed
                    .iter()
                    .position(|(placed_key, _)| placed_key.as_deref() == Some(before))
            });
        placed.insert(
            after.map_or(0, |after| after + 1),
            (Some(key.to_owned()), piece),
        );
    }
    sorted_if_ordered(placed, &[base, ours, theirs])
}

/// Rows of the base both sides replaced at their place: by their places
/// in the chunk, the base's rows, and the rows ours and theirs each put
/// there.
#[derive(Debug)]
struct Replaced {
    /// The base's rows, neither side's any more.
    base: BTreeSet<usize>,
    /// The rows ours put at their place.
    ours: BTreeSet<usize>,
    /// The rows theirs put at their place.
    theirs: BTreeSet<usize>,
}

impl Replaced {
    /// Ours' first row of it, which its conflict is placed and keyed by.
    fn first_of_ours<'a>(&self, ours: &'a [Element]) -> &'a Element {
        &ours[self.ours.first().copied().unwrap_or_default()]
    }

    /// The conflict it is: the three versions, for a person to make one
    /// row of -- each side's row may be the base's with its first cell
    /// changed, which no key tells.
    fn conflict(&self, [base, ours, theirs]: [&[Element]; 3]) -> Piece {
        let texts = |side: &[Element], places: &BTreeSet<usize>| -> Vec<String> {
            places.iter().map(|&at| side[at].text.clone()).collect()
        };
        let keys: Vec<&str> = self
            .base
            .iter()
            .map(|&at| row_key(&base[at]).unwrap_or_default())
            .collect();
        let why = if let [key] = keys.as_slice() {
            format!(
                "the row {key}: neither side kept it, and each put a row of its own at its place -- one row changed twice, its three versions left between the markers"
            )
        } else {
            format!(
                "the rows {}: neither side kept them, and each put rows of its own at their place -- rows changed twice, their three versions left between the markers",
                keys.join("; ")
            )
        };
        Piece::Conflict(Conflict {
            base: texts(base, &self.base),
            ours: texts(ours, &self.ours),
            theirs: texts(theirs, &self.theirs),
            why,
        })
    }
}

/// The rows of the base both sides replaced at their place in a chunk of
/// rows: a base row neither side kept, where each side holds a row of its
/// own -- one the base and the other side lack -- between the side's
/// places of the nearest rows before and after it that the side kept.
/// Such a row is one row changed twice as likely as two rows, and no key
/// tells which: a first cell both changed keys three rows. A row both
/// sides put there alike tells nothing of the rows each put there alone,
/// and is merged as a row both added. Base rows that share a side's row
/// are one place.
fn replaced_twice(base: &[Element], ours: &[Element], theirs: &[Element]) -> Vec<Replaced> {
    let places = |side: &[Element]| -> HashMap<String, usize> {
        side.iter()
            .enumerate()
            .map(|(at, element)| (row_key(element).unwrap_or_default().to_owned(), at))
            .collect()
    };
    let (base_at, our_at, their_at) = (places(base), places(ours), places(theirs));
    // The places of the rows of `side` the base and the other side lack,
    // at the place of the base's row `at`.
    let own_at = |at: usize,
                  side: &[Element],
                  side_at: &HashMap<String, usize>,
                  other_at: &HashMap<String, usize>| {
        let kept = |row: &Element| side_at.get(row_key(row).unwrap_or_default()).copied();
        let from = base[..at]
            .iter()
            .rev()
            .find_map(kept)
            .map_or(0, |kept| kept + 1);
        let to = base[at + 1..].iter().find_map(kept).unwrap_or(side.len());
        (from..to)
            .filter(|&place| {
                let key = row_key(&side[place]).unwrap_or_default();
                !base_at.contains_key(key) && !other_at.contains_key(key)
            })
            .collect::<BTreeSet<usize>>()
    };
    let mut replaced: Vec<Replaced> = Vec::new();
    for (at, row) in base.iter().enumerate() {
        let key = row_key(row).unwrap_or_default();
        if our_at.contains_key(key) || their_at.contains_key(key) {
            continue;
        }
        let mut place = Replaced {
            base: BTreeSet::from([at]),
            ours: own_at(at, ours, &our_at, &their_at),
            theirs: own_at(at, theirs, &their_at, &our_at),
        };
        if place.ours.is_empty() || place.theirs.is_empty() {
            continue;
        }
        let (shared, apart): (Vec<Replaced>, Vec<Replaced>) =
            replaced.into_iter().partition(|other| {
                !other.ours.is_disjoint(&place.ours) || !other.theirs.is_disjoint(&place.theirs)
            });
        for other in shared {
            place.base.extend(other.base);
            place.ours.extend(other.ours);
            place.theirs.extend(other.theirs);
        }
        replaced = apart;
        replaced.push(place);
    }
    replaced
}

/// `placed`, sorted by key where every one is a resolved row and every
/// side's rows of the chunk are in the order of their keys.
fn sorted_if_ordered(mut placed: Vec<(Option<String>, Piece)>, sides: &[&[Element]]) -> Vec<Piece> {
    let ordered = |side: &&[Element]| {
        side.iter()
            .map(row_key)
            .collect::<Option<Vec<&str>>>()
            .is_some_and(|keys| {
                keys.windows(2)
                    .all(|pair| natural(pair[0], pair[1]).is_le())
            })
    };
    let resolved = placed
        .iter()
        .all(|(key, piece)| key.is_some() && matches!(piece, Piece::Taken(_)));
    if resolved && sides.iter().all(ordered) {
        placed.sort_by(|(a, _), (b, _)| {
            natural(
                a.as_deref().unwrap_or_default(),
                b.as_deref().unwrap_or_default(),
            )
        });
    }
    placed.into_iter().map(|(_, piece)| piece).collect()
}

/// `a` and `b` compared as a person orders numbered names: a run of digits
/// by its number, anything else by its characters -- `M0.99` before
/// `M0.117`.
#[must_use]
pub fn natural(a: &str, b: &str) -> Ordering {
    let runs = |text: &'_ str| -> Vec<(bool, String)> {
        let mut runs: Vec<(bool, String)> = Vec::new();
        for character in text.chars() {
            let digit = character.is_ascii_digit();
            match runs.last_mut() {
                Some((was_digit, run)) if *was_digit == digit => run.push(character),
                _ => runs.push((digit, character.to_string())),
            }
        }
        runs
    };
    let (a_runs, b_runs) = (runs(a), runs(b));
    for ((a_digit, a_run), (b_digit, b_run)) in a_runs.iter().zip(&b_runs) {
        let order = if *a_digit && *b_digit {
            let (a_number, b_number) =
                (a_run.trim_start_matches('0'), b_run.trim_start_matches('0'));
            a_number
                .len()
                .cmp(&b_number.len())
                .then_with(|| a_number.cmp(b_number))
        } else {
            a_run.cmp(b_run)
        };
        if order.is_ne() {
            return order;
        }
    }
    a_runs.len().cmp(&b_runs.len()).then_with(|| a.cmp(b))
}

/// `pieces` with every row of `kind` the merge placed twice -- once
/// standing in at most one place of each version -- made a conflict at its
/// second place.
#[must_use]
pub fn twice_placed(kind: Kind, versions: [&[String]; 3], pieces: Vec<Piece>) -> Vec<Piece> {
    let [base, ours, theirs] = elements(kind, versions);
    let keyed: std::collections::HashSet<&str> = base
        .iter()
        .chain(&ours)
        .chain(&theirs)
        .filter_map(row_key)
        .collect();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut out = Vec::with_capacity(pieces.len());
    for piece in pieces {
        let Piece::Taken(texts) = piece else {
            out.push(piece);
            continue;
        };
        let mut run = Vec::new();
        for text in texts {
            let key = kind.key(&text).filter(|key| keyed.contains(key.as_str()));
            let again = key.as_ref().is_some_and(|key| {
                let count = seen.entry(key.clone()).or_default();
                *count += 1;
                *count > 1
            });
            if again {
                if !run.is_empty() {
                    out.push(Piece::Taken(std::mem::take(&mut run)));
                }
                out.push(Piece::Conflict(Conflict {
                    base: Vec::new(),
                    ours: Vec::new(),
                    theirs: vec![text],
                    why: format!(
                        "the row {}: both sides added it, each at a place of its own",
                        key.unwrap_or_default()
                    ),
                }));
            } else {
                run.push(text);
            }
        }
        if !run.is_empty() {
            out.push(Piece::Taken(run));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use proptest::prelude::*;

    use super::{Kind, Rows, elements, natural, twice_placed};
    use crate::fold::merge::Unresolved;
    use crate::fold::merge::{self, Piece, Resolver as _};

    fn lines(text: &str) -> Vec<String> {
        merge::Lines::of(text).lines
    }

    /// The merge of three versions of a Markdown index, as written.
    fn merged(kind: Kind, base: &str, ours: &str, theirs: &str) -> (String, Vec<String>) {
        let (base, ours, theirs) = (lines(base), lines(ours), lines(theirs));
        let [b, o, t] = elements(kind, [&base, &ours, &theirs]);
        let pieces = merge::merged(&b, &o, &t, &Rows { kind });
        let pieces = twice_placed(kind, [&base, &ours, &theirs], pieces);
        let why = merge::conflicts(&pieces)
            .into_iter()
            .map(str::to_owned)
            .collect();
        (merge::written(&pieces, true), why)
    }

    const HEAD: &str = "| Id | Text |\n| --- | --- |\n";

    fn table(rows: &[(&str, &str)]) -> String {
        let mut text = HEAD.to_owned();
        for (key, value) in rows {
            text.push_str(&["| ", key, " | ", value, " |\n"].concat());
        }
        text
    }

    /// Verifies: REQ-CI-509. Technique: partition. Oracle: specification.
    #[test]
    fn rows_added_on_both_sides_are_both_kept() {
        let (got, why) = merged(
            Kind::Markdown,
            &table(&[("1", "a")]),
            &table(&[("1", "a"), ("2", "b")]),
            &table(&[("1", "a"), ("3", "c")]),
        );
        assert_eq!(got, table(&[("1", "a"), ("2", "b"), ("3", "c")]));
        assert_eq!(why, Vec::<String>::new());
    }

    /// Verifies: REQ-CI-509. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_row_deleted_on_one_side_and_left_on_the_other_is_deleted() {
        let base = table(&[("1", "a"), ("2", "b")]);
        let (got, why) = merged(
            Kind::Markdown,
            &base,
            &table(&[("1", "a"), ("4", "d")]),
            &table(&[("1", "a"), ("2", "b"), ("3", "c")]),
        );
        assert_eq!(got, table(&[("1", "a"), ("3", "c"), ("4", "d")]));
        assert_eq!(why, Vec::<String>::new());
        let (got, _) = merged(
            Kind::Markdown,
            &base,
            &table(&[("1", "a"), ("2", "b"), ("4", "d")]),
            &table(&[("1", "a"), ("3", "c")]),
        );
        assert_eq!(got, table(&[("1", "a"), ("3", "c"), ("4", "d")]));
    }

    /// Verifies: REQ-CI-509. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_row_deleted_on_one_side_and_changed_on_the_other_is_a_conflict() {
        let base = table(&[("1", "a"), ("2", "b")]);
        let (got, why) = merged(
            Kind::Markdown,
            &base,
            &table(&[("1", "a"), ("4", "d")]),
            &table(&[("1", "a"), ("2", "B changed"), ("3", "c")]),
        );
        assert_eq!(why, ["the row 2: ours deleted it, and theirs changed it"]);
        assert!(
            got.contains("<<<<<<< ours\n=======\n| 2 | B changed |\n>>>>>>> theirs\n"),
            "{got}"
        );
        let (_, why) = merged(
            Kind::Markdown,
            &base,
            &table(&[("1", "a"), ("2", "B changed"), ("3", "c")]),
            &table(&[("1", "a"), ("4", "d")]),
        );
        assert_eq!(why, ["the row 2: ours changed it, and theirs deleted it"]);
    }

    /// Verifies: REQ-CI-509. Technique: decision-table. Oracle: the
    /// specification's cases.
    #[test]
    fn a_row_both_changed_is_merged_cell_by_cell_and_sentence_by_sentence() {
        let base = "| M1 | The first text. | open |\n";
        let (got, why) = merged(
            Kind::Markdown,
            base,
            "| M1 | The first text. And longer. | open |\n",
            "| M1 | The first text. | done |\n",
        );
        assert_eq!(got, "| M1 | The first text. And longer. | done |\n");
        assert_eq!(why, Vec::<String>::new());
        // A sentence both changed is a person's, both rows whole: the
        // words they share are never aligned.
        let (got, why) = merged(
            Kind::Markdown,
            base,
            "| M1 | A first text. | open |\n",
            "| M1 | The first words. | open |\n",
        );
        assert_eq!(
            got,
            "<<<<<<< ours\n| M1 | A first text. | open |\n=======\n| M1 | The first words. | open |\n>>>>>>> theirs\n"
        );
        assert_eq!(
            why,
            [
                "the row M1: both sides changed the same sentences of a cell, ours to \"A first text.\" and theirs to \"The first words.\""
            ]
        );
        let (_, why) = merged(
            Kind::Markdown,
            base,
            "| M1 | The first text. | open | more |\n",
            "| M1 | The first text. | done |\n",
        );
        assert_eq!(
            why,
            ["the row M1: both sides changed it, and its cells differ in number"]
        );
        let rows = Rows {
            kind: Kind::Tabulated,
        };
        assert_eq!(
            rows.element("a\tb c\td", "a\tB c\td", "a\tb c\tD"),
            Ok("a\tB c\tD".to_owned())
        );
        assert_eq!(
            rows.element(
                "a\tlinks: a-1\tOne.",
                "a\tlinks: a-1 a-2\tOne. Two.",
                "a\tlinks: a-1 a-3\tOne. Three."
            ),
            Ok("a\tlinks: a-1 a-2 a-3\tOne. Two. Three.".to_owned())
        );
    }

    /// Verifies: REQ-CI-509. Technique: partition. Oracle: specification.
    #[test]
    fn an_ordered_table_stays_ordered_and_a_row_added_follows_its_neighbour() {
        let (got, _) = merged(
            Kind::Markdown,
            &table(&[("0233", "a"), ("0234", "b")]),
            &table(&[("0233", "a"), ("0236", "d")]),
            &table(&[("0233", "a"), ("0234", "b"), ("0235", "c")]),
        );
        assert_eq!(got, table(&[("0233", "a"), ("0235", "c"), ("0236", "d")]));
        // Out of order on a side: ours's order, theirs's row after the one
        // it follows there.
        let (got, _) = merged(
            Kind::Markdown,
            &table(&[("b", "1"), ("a", "1"), ("z", "1")]),
            &table(&[("b", "2"), ("a", "1"), ("z", "1")]),
            &table(&[("b", "1"), ("a", "1"), ("c", "1"), ("z", "2")]),
        );
        assert_eq!(
            got,
            table(&[("b", "2"), ("a", "1"), ("c", "1"), ("z", "2")])
        );
    }

    /// Verifies: REQ-CI-509. Technique: partition. Oracle: specification.
    #[test]
    fn lines_both_inserted_at_one_place_are_kept_ours_first() {
        let base = "[[bin]]\nname = \"a\"\n";
        let (got, why) = merged(
            Kind::Markdown,
            base,
            "[[bin]]\nname = \"a\"\n\n[[bin]]\nname = \"b\"\n",
            "[[bin]]\nname = \"a\"\n\n[[bin]]\nname = \"c\"\n",
        );
        assert_eq!(why, Vec::<String>::new());
        assert_eq!(
            got,
            "[[bin]]\nname = \"a\"\n\n[[bin]]\nname = \"b\"\n\n[[bin]]\nname = \"c\"\n"
        );
        // A row both inserted alike is kept once; differently, a conflict.
        let (got, _) = merged(
            Kind::Tabulated,
            "x\t1\n",
            "x\t1\ny\t2\nz\t3\n",
            "x\t1\nz\t3\nw\t4\n",
        );
        assert_eq!(got, "x\t1\ny\t2\nz\t3\nw\t4\n");
        let (_, why) = merged(Kind::Tabulated, "x\t1\n", "x\t1\ny\t2\n", "x\t1\ny\t3\n");
        assert_eq!(why, ["the row y: both sides added it, differently"]);
    }

    /// Verifies: REQ-CI-6098. Technique: scenario. Oracle: the
    /// specification: a union keeps whole lines, each side's run whole.
    #[test]
    fn comments_both_sides_wrote_at_one_place_stay_each_side_s_whole_lines() {
        let base = "[package]\nname = \"a\"\n";
        let (got, why) = merged(
            Kind::Markdown,
            base,
            "[package]\n# And the reader of the\n# one format.\nname = \"a\"\n",
            "[package]\n# And the writer of the\n# other one.\nname = \"a\"\n",
        );
        assert_eq!(why, Vec::<String>::new());
        assert_eq!(
            got,
            "[package]\n# And the reader of the\n# one format.\n# And the writer of the\n# other one.\nname = \"a\"\n"
        );
        // A line both inserted stands once where the runs join; runs that
        // do not join stand whole, ours first; a run both inserted alike
        // stands once.
        for (ours, theirs, want) in [
            (
                "# A.\n# Shared.\n",
                "# Shared.\n# B.\n",
                "# A.\n# Shared.\n# B.\n",
            ),
            (
                "# X.\n# Shared.\n",
                "# Z.\n# Shared.\n",
                "# X.\n# Shared.\n# Z.\n# Shared.\n",
            ),
            ("\n[a]\nb = 1\n", "\n[a]\nb = 1\n", "\n[a]\nb = 1\n"),
        ] {
            let (got, why) = merged(
                Kind::Markdown,
                "# Title\n",
                &format!("# Title\n{ours}"),
                &format!("# Title\n{theirs}"),
            );
            assert_eq!(why, Vec::<String>::new());
            assert_eq!(got, format!("# Title\n{want}"));
        }
        // A comment both changed apart is a person's, both whole.
        let (got, why) = merged(
            Kind::Markdown,
            "# The reader.\n",
            "# The reader of the format.\n",
            "# The one reader.\n",
        );
        assert_eq!(why.len(), 1, "{why:?}");
        assert_eq!(
            got,
            "<<<<<<< ours\n# The reader of the format.\n=======\n# The one reader.\n>>>>>>> theirs\n"
        );
    }

    #[test]
    fn lines_that_are_no_rows_both_changed_are_a_conflict() {
        let (got, why) = merged(
            Kind::Markdown,
            "# Title\n\nprose\n",
            "# Title\n\nours\n",
            "# Title\n\ntheirs\n",
        );
        assert_eq!(
            why,
            ["both sides changed the lines from \"prose\", which are not all rows of a table"]
        );
        assert_eq!(
            got,
            "# Title\n\n<<<<<<< ours\nours\n=======\ntheirs\n>>>>>>> theirs\n"
        );
    }

    /// Verifies: REQ-CI-509. Technique: partition. Oracle: specification.
    #[test]
    fn a_row_added_by_both_at_places_of_their_own_is_a_conflict() {
        let base = table(&[("1", "a"), ("2", "b"), ("3", "c"), ("4", "d")]);
        let ours = table(&[("9", "x"), ("1", "a"), ("2", "b"), ("3", "c"), ("4", "d")]);
        let theirs = table(&[("1", "a"), ("2", "b"), ("3", "c"), ("4", "d"), ("9", "x")]);
        let (got, why) = merged(Kind::Markdown, &base, &ours, &theirs);
        assert_eq!(
            why,
            ["the row 9: both sides added it, each at a place of its own"]
        );
        assert!(got.ends_with("| 4 | d |\n<<<<<<< ours\n=======\n| 9 | x |\n>>>>>>> theirs\n"));
    }

    /// Verifies: REQ-CI-509. Technique: partition. Oracle: specification.
    #[test]
    fn rows_both_changed_alike_or_both_added_alike_are_kept_once() {
        let base = table(&[("1", "a"), ("2", "b")]);
        let ours = table(&[("1", "A"), ("2", "b"), ("3", "c"), ("5", "e")]);
        let theirs = table(&[("1", "A"), ("3", "c"), ("4", "d")]);
        let (got, why) = merged(Kind::Markdown, &base, &ours, &theirs);
        assert!(why.is_empty(), "{why:?}");
        assert_eq!(
            got,
            table(&[("1", "A"), ("3", "c"), ("4", "d"), ("5", "e")])
        );
        let (_, why) = merged(
            Kind::Markdown,
            &table(&[("1", "a"), ("2", "b")]),
            &table(&[("1", "a"), ("3", "x")]),
            &table(&[("1", "a"), ("3", "y")]),
        );
        assert_eq!(why, ["the row 3: both sides added it, differently"]);
        let (got, _) = merged(
            Kind::Markdown,
            &table(&[("1", "a"), ("2", "b"), ("3", "c")]),
            &table(&[("1", "a"), ("3", "c")]),
            &table(&[("1", "a"), ("2", "b"), ("3", "C")]),
        );
        assert_eq!(got, table(&[("1", "a"), ("3", "C")]));
    }

    /// Verifies: REQ-CI-509. Technique: partition. Oracle: specification.
    #[test]
    fn a_row_is_known_by_a_first_cell_that_names_one_row() {
        let rows = |text: &str| lines(text);
        let one = rows("| a | 1 |\n| b | 2 |\n| --- |\nprose\n");
        let two = rows("| a | 1 |\n| a | 3 |\n");
        let [first, second, _] = elements(Kind::Markdown, [&one, &two, &one]);
        let keys: Vec<&str> = first.iter().map(|element| element.key.as_str()).collect();
        assert_eq!(
            keys,
            ["\u{2}| a | 1 |", "\u{1}b", "\u{2}| --- |", "\u{2}prose"]
        );
        assert!(
            second
                .iter()
                .all(|element| element.key.starts_with('\u{2}'))
        );
        let tsv = rows("# comment\nx\ty\n\n");
        let [listed, _, _] = elements(Kind::Tabulated, [&tsv, &tsv, &tsv]);
        let keys: Vec<&str> = listed.iter().map(|element| element.key.as_str()).collect();
        assert_eq!(keys, ["\u{2}# comment", "\u{1}x", "\u{2}"]);
        assert_eq!(Kind::of("ci/test-durations.tsv"), Kind::Tabulated);
        assert_eq!(Kind::of("docs/QUESTIONS.md"), Kind::Markdown);
        // A pipe a backslash escapes is in its cell; an empty first cell
        // keys nothing.
        let escaped = rows("| a \\| b | 1 |\n|  | 2 |\n");
        let [cells, _, _] = elements(Kind::Markdown, [&escaped, &escaped, &escaped]);
        assert_eq!(cells[0].key, "\u{1}a \\| b");
        assert_eq!(cells[1].key, "\u{2}|  | 2 |");
    }

    /// Verifies: REQ-CI-509. Technique: partition. Oracle: specification.
    #[test]
    fn names_are_ordered_by_their_numbers() {
        assert_eq!(natural("M0.99", "M0.117"), Ordering::Less);
        assert_eq!(natural("0233", "0234"), Ordering::Less);
        assert_eq!(natural("Q-10", "Q-9"), Ordering::Greater);
        assert_eq!(natural("a", "a1"), Ordering::Less);
        assert_eq!(natural("007", "7"), Ordering::Less);
        assert_eq!(natural("b", "a"), Ordering::Greater);
        assert_eq!(natural("", ""), Ordering::Equal);
    }

    /// The seven rows of `ci/dependency-direction.tsv` a fold merged word
    /// by word into words without sentences (escape ESC-10): for each, the
    /// stack's row before the first pick, each pick's base and theirs as
    /// the fold read them, and the row QA mended by hand, each block's
    /// sentence whole -- and where both sides changed one sentence, as QA
    /// resolved it.
    const TRAIN_C: [(&str, &str); 7] = [
        (
            "atomos-ci",
            include_str!("../../tests/fixtures/fold/atomos-ci.rows"),
        ),
        (
            "atomos-cli",
            include_str!("../../tests/fixtures/fold/atomos-cli.rows"),
        ),
        (
            "atomos-config",
            include_str!("../../tests/fixtures/fold/atomos-config.rows"),
        ),
        (
            "atomos-engine",
            include_str!("../../tests/fixtures/fold/atomos-engine.rows"),
        ),
        (
            "atomos-modules",
            include_str!("../../tests/fixtures/fold/atomos-modules.rows"),
        ),
        (
            "atomos-testd",
            include_str!("../../tests/fixtures/fold/atomos-testd.rows"),
        ),
        (
            "atomos-system-settings",
            include_str!("../../tests/fixtures/fold/atomos-system-settings.rows"),
        ),
    ];

    /// Verifies: REQ-CI-6098. Technique: scenario. Oracle: QA's mend by
    /// hand: six rows merge into it, and the seventh, whose sentence both
    /// sides changed, is a conflict QA resolved so. Escape: ESC-10.
    #[test]
    fn sentences_blocks_appended_to_one_cell_merge_whole_as_a_person_mends_them() {
        let rows = Rows {
            kind: Kind::Tabulated,
        };
        let sentences = |row: &str| -> Vec<String> {
            row.split('\t')
                .flat_map(crate::fold::cell::units)
                .map(str::to_owned)
                .collect()
        };
        let mut conflicted = Vec::new();
        for (name, fixture) in TRAIN_C {
            let lines: Vec<(&str, &str)> = fixture
                .lines()
                .filter_map(|line| line.split_once('\t'))
                .collect();
            let [("ours", first), picks @ .., ("mended", mended)] = lines.as_slice() else {
                panic!("{name}: no stack's row and mend around the picks");
            };
            let mut stack = (*first).to_owned();
            for pick in picks.chunks(2) {
                let [("base", base), ("theirs", theirs)] = pick else {
                    panic!("{name}: a pick without its base and theirs");
                };
                let merged = match rows.element(base, &stack, theirs) {
                    Ok(merged) => merged,
                    // Both changed one sentence: the person's, who
                    // wrote the mend.
                    Err(Unresolved::Units {
                        key,
                        units,
                        ours,
                        theirs: their_units,
                    }) => {
                        assert_eq!((key.as_str(), units), (name, "sentences"));
                        assert!(sentences(&stack).contains(&ours), "{name}: {ours}");
                        assert!(
                            sentences(theirs).contains(&their_units),
                            "{name}: {their_units}"
                        );
                        conflicted.push(name);
                        (*mended).to_owned()
                    }
                    Err(other) => panic!("{name}: {}", atomos_error::said(&other)),
                };
                let sides: Vec<String> = [*base, stack.as_str(), *theirs, *mended]
                    .into_iter()
                    .flat_map(sentences)
                    .collect();
                for sentence in sentences(&merged) {
                    assert!(
                        sides.contains(&sentence),
                        "{name}: {sentence:?} stands in no side"
                    );
                }
                stack = merged;
            }
            assert_eq!(&stack, mended, "{name}");
        }
        // One pick changed a sentence the stack had changed too: a
        // conflict, never a mix, both sentences whole.
        assert_eq!(conflicted, ["atomos-system-settings"]);
    }

    /// Verifies: REQ-CI-509. Technique: partition. Oracle: specification.
    #[test]
    fn a_row_placed_again_at_the_start_of_a_piece_is_a_conflict_there() {
        let (ours, theirs) = ("| A | 1 |".to_owned(), "| A | 2 |".to_owned());
        let pieces = vec![
            Piece::Taken(vec![ours.clone()]),
            Piece::Taken(vec![theirs.clone()]),
        ];
        assert_eq!(
            twice_placed(
                Kind::Markdown,
                [
                    &[],
                    std::slice::from_ref(&ours),
                    std::slice::from_ref(&theirs)
                ],
                pieces
            ),
            [
                Piece::Taken(vec![ours]),
                Piece::Conflict(merge::Conflict {
                    base: Vec::new(),
                    ours: Vec::new(),
                    theirs: vec![theirs],
                    why: "the row A: both sides added it, each at a place of its own".to_owned(),
                })
            ]
        );
    }

    /// Verifies: REQ-CI-509. Technique: partition. Oracle: specification.
    #[test]
    fn a_row_every_side_holds_in_a_chunk_that_moved_is_merged_by_its_key() {
        // Ours moved K before the rows theirs deleted; no row stands where
        // both sides left it, so the whole is one chunk, and K is in it on
        // every side.
        let row = |key: &str, text: &str| format!("| {key} | {text} |\n");
        let base = |k: &str| [row("M", "m"), row("N", "n"), k.to_owned()].concat();
        let ours = |k: &str| [k.to_owned(), row("M", "m"), row("N", "n")].concat();
        let (got, why) = merged(
            Kind::Markdown,
            &base(&row("K", "k")),
            &ours(&row("K", "k")),
            &row("K", "k"),
        );
        assert_eq!((got, why), (row("K", "k"), Vec::new()));
        let (got, why) = merged(
            Kind::Markdown,
            &base("| K | a | b |\n"),
            &ours("| K | A | b |\n"),
            "| K | a | B |\n",
        );
        assert_eq!((got, why), ("| K | A | B |\n".to_owned(), Vec::new()));
        let (_, why) = merged(
            Kind::Markdown,
            &base(&row("K", "k")),
            &ours(&row("K", "x")),
            &row("K", "y"),
        );
        assert_eq!(
            why,
            [
                "the row K: both sides changed the same sentences of a cell, ours to \"x\" and theirs to \"y\""
            ]
        );
    }

    /// Verifies: REQ-CI-509. Technique: decision-table. Oracle: the
    /// specification's cases: a row neither side kept, each side's own row
    /// at its place, is one conflict with the three versions.
    #[test]
    fn a_row_whose_first_cell_both_sides_changed_is_a_conflict_with_its_three_versions() {
        let (got, why) = merged(
            Kind::Markdown,
            &table(&[("1", "a"), ("K", "x"), ("3", "c")]),
            &table(&[("1", "a"), ("K1", "x"), ("3", "c")]),
            &table(&[("1", "a"), ("K2", "y"), ("3", "c")]),
        );
        assert_eq!(
            why,
            [
                "the row K: neither side kept it, and each put a row of its own at its place -- one row changed twice, its three versions left between the markers"
            ]
        );
        assert_eq!(
            got,
            [
                HEAD,
                "| 1 | a |\n<<<<<<< ours\n| K1 | x |\n||||||| base\n| K | x |\n=======\n",
                "| K2 | y |\n>>>>>>> theirs\n| 3 | c |\n"
            ]
            .concat()
        );
        // A row both put there alike is a row both added; the rows each
        // put there alone are still the base's row changed twice.
        let (got, why) = merged(
            Kind::Markdown,
            &table(&[("1", "a"), ("2", "b"), ("3", "c")]),
            &table(&[("1", "a"), ("5", "e"), ("7", "g"), ("3", "c")]),
            &table(&[("1", "a"), ("5", "e"), ("6", "f"), ("3", "c")]),
        );
        assert_eq!(why.len(), 1, "{why:?}");
        assert!(
            why[0].starts_with("the row 2: neither side kept it"),
            "{why:?}"
        );
        assert_eq!(
            got,
            [
                HEAD,
                "| 1 | a |\n| 5 | e |\n<<<<<<< ours\n| 7 | g |\n||||||| base\n| 2 | b |\n",
                "=======\n| 6 | f |\n>>>>>>> theirs\n| 3 | c |\n"
            ]
            .concat()
        );
        // A row of theirs after the place follows its conflict.
        let (got, _) = merged(
            Kind::Markdown,
            &table(&[("K", "k"), ("Y", "y")]),
            &table(&[("K1", "k")]),
            &table(&[("K2", "k"), ("Y", "y"), ("N", "n")]),
        );
        assert_eq!(
            got,
            [
                HEAD,
                "<<<<<<< ours\n| K1 | k |\n||||||| base\n| K | k |\n=======\n| K2 | k |\n",
                ">>>>>>> theirs\n| N | n |\n"
            ]
            .concat()
        );
        // Rows side by side both replaced share each side's place: one
        // conflict, its versions in their order.
        let (got, why) = merged(
            Kind::Markdown,
            &table(&[("1", "a"), ("A", "a"), ("B", "b"), ("4", "d")]),
            &table(&[("1", "a"), ("A1", "a"), ("B1", "b"), ("4", "d")]),
            &table(&[("1", "a"), ("A2", "a"), ("B2", "b"), ("4", "d")]),
        );
        assert_eq!(
            why,
            [
                "the rows A; B: neither side kept them, and each put rows of its own at their place -- rows changed twice, their three versions left between the markers"
            ]
        );
        assert!(
            got.contains(
                "<<<<<<< ours\n| A1 | a |\n| B1 | b |\n||||||| base\n| A | a |\n| B | b |\n=======\n| A2 | a |\n| B2 | b |\n>>>>>>> theirs\n"
            ),
            "{got}"
        );
        // A row each side kept where the other did not parts two places:
        // two conflicts, and the rows one side deleted and the other left
        // deleted.
        let (got, why) = merged(
            Kind::Markdown,
            &table(&[("A", "a"), ("X", "x"), ("Y", "y"), ("B", "b")]),
            &table(&[("A1", "a"), ("X", "x"), ("B1", "b")]),
            &table(&[("A2", "a"), ("Y", "y"), ("B2", "b")]),
        );
        assert_eq!(why.len(), 2, "{why:?}");
        assert!(
            why[0].starts_with("the row A: neither side kept it"),
            "{why:?}"
        );
        assert!(
            why[1].starts_with("the row B: neither side kept it"),
            "{why:?}"
        );
        assert_eq!(
            got,
            [
                HEAD,
                "<<<<<<< ours\n| A1 | a |\n||||||| base\n| A | a |\n=======\n| A2 | a |\n>>>>>>> theirs\n",
                "<<<<<<< ours\n| B1 | b |\n||||||| base\n| B | b |\n=======\n| B2 | b |\n>>>>>>> theirs\n"
            ]
            .concat()
        );
    }

    /// Verifies: REQ-CI-509. Technique: decision-table. Oracle: the
    /// specification: a deletion beside an addition is no change of a row.
    #[test]
    fn a_row_deleted_beside_a_row_added_stays_a_deletion_and_an_addition() {
        let base = table(&[("1", "a"), ("2", "b"), ("3", "c")]);
        // Both deleted it, one added a row at its place.
        let (got, why) = merged(
            Kind::Markdown,
            &base,
            &table(&[("1", "a"), ("3", "c")]),
            &table(&[("1", "a"), ("9", "z"), ("3", "c")]),
        );
        assert_eq!(
            (got, why),
            (table(&[("1", "a"), ("9", "z"), ("3", "c")]), Vec::new())
        );
        // One deleted it, the other kept it and added a row beside it.
        let (got, why) = merged(
            Kind::Markdown,
            &base,
            &table(&[("1", "a"), ("8", "y"), ("3", "c")]),
            &table(&[("1", "a"), ("2", "b"), ("9", "z"), ("3", "c")]),
        );
        assert_eq!(
            (got, why),
            (
                table(&[("1", "a"), ("8", "y"), ("9", "z"), ("3", "c")]),
                Vec::new()
            )
        );
    }

    /// Verifies: REQ-CI-509. Technique: partition. Oracle: specification.
    #[test]
    fn a_merged_file_without_rows_has_nothing_placed_twice() {
        let pieces = vec![Piece::Taken(vec!["a".to_owned(), "a".to_owned()])];
        let none: Vec<String> = Vec::new();
        assert_eq!(
            twice_placed(Kind::Markdown, [&none, &none, &none], pieces.clone()),
            pieces
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-509. Technique: property. Oracle: specification.
        #[test]
        fn rows_of_unique_keys_merge_as_sets_of_their_keys(
            base in proptest::collection::btree_set(0_u8..12, 0..10),
            ours_deleted in proptest::collection::btree_set(0_u8..12, 0..4),
            theirs_deleted in proptest::collection::btree_set(0_u8..12, 0..4),
            both_deleted_last in 0_usize..3,
            ours_added in proptest::collection::btree_set(12_u8..18, 0..4),
            theirs_added in proptest::collection::btree_set(18_u8..24, 0..4),
        ) {
            let text = |keys: &std::collections::BTreeSet<u8>| {
                let rows: Vec<(String, String)> = keys.iter().map(|key| (format!("{key:02}"), "v".to_owned())).collect();
                let rows: Vec<(&str, &str)> = rows.iter().map(|(key, value)| (key.as_str(), value.as_str())).collect();
                table(&rows)
            };
            // Both sides delete the base's last rows as well, so that the
            // rows they add stand at a place of a row neither kept.
            let last: Vec<u8> = base.iter().rev().take(both_deleted_last).copied().collect();
            let ours_deleted: std::collections::BTreeSet<u8> = ours_deleted.into_iter().chain(last.iter().copied()).collect();
            let theirs_deleted: std::collections::BTreeSet<u8> = theirs_deleted.into_iter().chain(last.iter().copied()).collect();
            let ours: std::collections::BTreeSet<u8> = base.difference(&ours_deleted).copied().chain(ours_added.iter().copied()).collect();
            let theirs: std::collections::BTreeSet<u8> = base.difference(&theirs_deleted).copied().chain(theirs_added.iter().copied()).collect();
            let (got, why) = merged(Kind::Markdown, &text(&base), &text(&ours), &text(&theirs));
            // The rows added sort after every row of the base: a row both
            // deleted with no row of the base after it that a side kept has
            // each side's additions at its place, and is a row replaced
            // twice, a conflict; nothing else is.
            let kept_after = |deleted: &std::collections::BTreeSet<u8>, key: u8| {
                base.range(key + 1..).any(|later| !deleted.contains(later))
            };
            let replaced = !ours_added.is_empty()
                && !theirs_added.is_empty()
                && base.iter().any(|&key| {
                    ours_deleted.contains(&key)
                        && theirs_deleted.contains(&key)
                        && !kept_after(&ours_deleted, key)
                        && !kept_after(&theirs_deleted, key)
                });
            let conflicted = why.iter().any(|why| why.contains("neither side kept"));
            prop_assert_eq!(conflicted, replaced, "{:?}", why);
            if replaced {
                return Ok(());
            }
            prop_assert!(why.is_empty(), "{:?}", why);
            let want: std::collections::BTreeSet<u8> = base
                .iter()
                .filter(|key| !ours_deleted.contains(key) && !theirs_deleted.contains(key))
                .chain(&ours_added)
                .chain(&theirs_added)
                .copied()
                .collect();
            prop_assert_eq!(got, text(&want));
        }

        /// Verifies: REQ-CI-509. Technique: property. Oracle: the
        /// specification: a row of the base stands at most once in a merge
        /// without a conflict -- as it was, changed, or under a first cell
        /// a side changed at its place -- and rows no side changed both of
        /// are merged without one.
        #[test]
        fn no_merge_keeps_two_rows_of_one_base_row_without_a_conflict(
            count in 1_usize..8,
            our_changes in proptest::collection::vec(0_u8..4, 8),
            their_changes in proptest::collection::vec(0_u8..4, 8),
            ours_added in proptest::collection::vec(0_usize..10, 0..3),
            theirs_added in proptest::collection::vec(0_usize..10, 0..3),
            alike in proptest::option::of(0_usize..10),
        ) {
            // Each row of the base kept, changed, deleted or given a first
            // cell of the side's own; then the side's own rows added, and a
            // row both add alike.
            let side = |name: &str, changes: &[u8], added: &[usize]| -> String {
                let mut rows: Vec<String> = Vec::new();
                for (at, change) in changes.iter().take(count).enumerate() {
                    match change {
                        0 => rows.push(format!("| b{at} | v |\n")),
                        1 => rows.push(format!("| b{at} | {name} |\n")),
                        2 => {}
                        _ => rows.push(format!("| {name}-b{at} | v |\n")),
                    }
                }
                for (at, place) in added.iter().enumerate() {
                    rows.insert(place % (rows.len() + 1), format!("| {name}-new{at} | v |\n"));
                }
                if let Some(place) = alike {
                    rows.insert(place % (rows.len() + 1), "| alike | v |\n".to_owned());
                }
                rows.concat()
            };
            let base = (0..count).map(|at| format!("| b{at} | v |\n")).collect::<Vec<String>>().concat();
            let (got, why) = merged(
                Kind::Markdown,
                &[HEAD, &base].concat(),
                &[HEAD, &side("ours", &our_changes, &ours_added)].concat(),
                &[HEAD, &side("theirs", &their_changes, &theirs_added)].concat(),
            );
            let both = (0..count).any(|at| our_changes[at] != 0 && their_changes[at] != 0);
            // Where no row is changed by both, the one conflict there may be
            // is the row both added alike, standing at a place of its own on
            // each side.
            if !both {
                prop_assert!(
                    why.iter().all(|why| why == "the row alike: both sides added it, each at a place of its own"),
                    "{:?}", why
                );
            }
            if why.is_empty() {
                let keys: Vec<String> = lines(&got).iter().filter_map(|line| Kind::Markdown.key(line)).collect();
                for at in 0..count {
                    let of_it = [format!("b{at}"), format!("ours-b{at}"), format!("theirs-b{at}")];
                    let standing = keys.iter().filter(|key| of_it.contains(key)).count();
                    prop_assert!(standing <= 1, "b{} stands {} times: {}", at, standing, got);
                }
            }
        }
    }
}
