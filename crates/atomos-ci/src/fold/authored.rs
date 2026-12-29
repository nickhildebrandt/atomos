// SPDX-License-Identifier: Apache-2.0

//! No cell of a merged table says what no side said: `validate fold` after
//! every pick, and over each commit of a pin named with its twin (roadmap
//! M3.355, REQ-CI-6184).
//!
//! The rows merge keeps each sentence of a cell it merges whole -- a
//! sentence, or an item of a list of names, is its unit ([`super::cell`],
//! REQ-CI-6098) -- so no merge of the fold's writes a sentence no side
//! wrote. A person's resolution, or a lane's script of its own, still can:
//! the fold `6a73fabbc14` of train B rebuilt thirteen rows of
//! `ci/dependency-direction.tsv` word by word, every key right and the
//! sentences nobody's, and `validate fold`, which holds rows by their keys and
//! lines by their counts, passed it; it was found by reading, over 222
//! folds, days later (escape ESC-15).
//!
//! - **What is judged.** Each file the four trees do not hold alike that
//!   `.gitattributes` merges row by row (`merge=atomos-rows`); in it, each
//!   row of the result no side holds as it is; in that, each cell no side's
//!   row of its key holds as it is.
//! - **The units** are the merge's own: a cell's units as the rows merge
//!   reads the cell of its key -- [`Units::of`] the base's, ours's and
//!   theirs's -- bounded by the base's end where a version holds the whole
//!   base cell and appends to it ([`Units::parts_over`]); a row of a key no
//!   side holds read as a cell of its own ([`cell::units`]), its key left
//!   out: a new key is the row's name, which [`super::check`]'s keys hold.
//! - **What holds.** Each unit stands whole as a unit of a cell of the
//!   base's, ours's or theirs's version of the file, read the same way, in
//!   any of its rows: a sentence a side moved from one row to another is
//!   still that side's. A unit that stands in none is a finding: the file,
//!   the row's key, the cell, the unit, and the unit of the key's rows on
//!   the sides that shares the most words with it, in order.
//! - **At a pick** the four trees are the block's base, ours (the stack
//!   before the pick), theirs (the block's commit) and the result (the
//!   index). **Over a pin** (`validate fold --base <base> <pin> --laid-from
//!   <commit>=<twin>...`) each commit of the pin after its base, along its
//!   first parents, that a twin is named for is judged as that twin's pick:
//!   the twin's parent the base, the commit's parent ours, the twin theirs
//!   and the commit the result; its tables are those the pin's
//!   `.gitattributes` names, so that the answer is the pin's own, whatever
//!   tree asks, and a commit made before a path was given its merge is
//!   judged by the pin's table as well. A commit no twin is named for is
//!   not judged, and said so; a twin on the pin's own line is refused. No
//!   twin is guessed -- by a subject, an author's date or a patch: a line
//!   of folds carries one block many times, re-cuts among them, and a twin
//!   that carries the same damage passes it.
//! - **A sentence of one's own.** `validate fold` takes no reason for a
//!   finding, and this check adds none: a sentence a person writes on
//!   purpose -- both sides changed one sentence, and neither's is right
//!   alone -- is a change of its own, a commit after the pick whose message
//!   says why, which a pin's check names among the commits not judged.
//!
//! Prose outside a table's rows -- a Markdown paragraph, a list's
//! comments -- is not judged yet, and so a person's resolution that glues
//! a paragraph's words passes: no check reads its sentences, and none was
//! found glued among train B's 222 folds. [`super::check::doubled`] holds
//! only a line both sides added. Read as paragraphs, the last 20 folds of
//! develop gave no false finding, and B's re-cut line 343, 331 of them in
//! a generated page and about 9 list items a paragraph reader joined: the
//! check carries over with Markdown's blocks read and generated files left
//! out, which waits (roadmap M3.355).
//!
//! Cells are read by their places in a row. A side that adds or removes
//! a column in a row moves every cell after it, and the cell of one place
//! is then read by another place's units: a unit stands in a side in any
//! cell, so this finds no unit wrongly, but the nearest it names may be
//! another column's.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::path::Path;

use atomos_task_grammar::fold::Twin;

use super::cell::{self, Units};
use super::check::{self, BASE, OURS, RESULT, THEIRS, Versions, short};
use super::rows::Kind;
use super::{Error, Side};
use crate::repository;

/// A unit of a cell of the result that stands whole in no side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unwritten {
    /// The file.
    pub path: String,
    /// The key of the row.
    pub key: String,
    /// The cell's place in its row, its key's the first.
    pub cell: usize,
    /// The unit, a sentence or an item of a list.
    pub unit: String,
    /// The unit of the key's rows on a side that shares the most words
    /// with it, in order, and that side; none where no such unit shares a
    /// word with it.
    pub nearest: Option<(Side, String)>,
}

impl fmt::Display for Unwritten {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let nearest = self.nearest.as_ref().map_or_else(
            || format!("no side's row {} shares a word with it", self.key),
            |(side, unit)| format!("the nearest a side holds is {}'s \"{unit}\"", side.word()),
        );
        write!(
            formatter,
            "{}: the row {}, cell {}: \"{}\" stands whole in no side; {nearest}",
            self.path, self.key, self.cell, self.unit
        )
    }
}

/// The rows of one key each side holds -- the base's, ours's and
/// theirs's -- each row its cells as written.
type Held<'k, 'a> = [&'k [Vec<&'a str>]; 3];

/// The rows of `text`, a file of `kind`, by their keys: each row its cells,
/// as written.
fn keyed(kind: Kind, text: &str) -> HashMap<String, Vec<Vec<&str>>> {
    let mut keyed: HashMap<String, Vec<Vec<&str>>> = HashMap::new();
    for line in text.lines() {
        if let (Some(key), Some(cells)) = (kind.key(line), kind.cells(line)) {
            keyed.entry(key).or_default().push(cells);
        }
    }
    keyed
}

/// How the rows merge reads the cell `at` of a key whose rows on each side
/// are `held`: its units, by the first row of each side, and the base's
/// cell, which bounds them.
fn reading<'a>(held: &Held<'_, 'a>, at: usize) -> (Units, &'a str) {
    let [base, ours, theirs] = held.map(|rows| {
        rows.first()
            .and_then(|row| row.get(at))
            .copied()
            .unwrap_or_default()
    });
    (Units::of(&[base, ours, theirs]), base)
}

/// The rows of `key` each of `sides` holds.
fn held<'k, 'a>(sides: &'k [HashMap<String, Vec<Vec<&'a str>>>; 3], key: &str) -> Held<'k, 'a> {
    sides
        .each_ref()
        .map(|side| side.get(key).map_or(&[][..], Vec::as_slice))
}

/// Every unit of every cell of every row of `sides`, each cell read as the
/// rows merge reads its key's.
fn said<'a>(sides: &[HashMap<String, Vec<Vec<&'a str>>>; 3]) -> HashSet<&'a str> {
    let keys: BTreeSet<&String> = sides.iter().flat_map(HashMap::keys).collect();
    let mut said = HashSet::new();
    for key in keys {
        let held = held(sides, key);
        let rows: Vec<&Vec<&str>> = held.iter().flat_map(|rows| rows.iter()).collect();
        let width = rows.iter().map(|row| row.len()).max().unwrap_or_default();
        for at in 0..width {
            let (units, base) = reading(&held, at);
            for cell in rows.iter().filter_map(|row| row.get(at)) {
                said.extend(units.parts_over(cell, base));
            }
        }
    }
    said
}

/// The unit of the rows `held` that shares the most words with `unit`, in
/// order, as a share of both's words, the first of the base's, ours's and
/// theirs's where two share as much: none where no unit shares a word.
fn nearest(unit: &str, held: &Held<'_, '_>) -> Option<(Side, String)> {
    let words: Vec<&str> = unit.split_whitespace().collect();
    // The best so far: its words shared, both's words, its side and text.
    let mut best: Option<(usize, usize, Side, &str)> = None;
    for (side, rows) in [Side::Base, Side::Ours, Side::Theirs].into_iter().zip(held) {
        for row in *rows {
            for (at, cell) in row.iter().enumerate() {
                let (units, base) = reading(held, at);
                for candidate in units.parts_over(cell, base) {
                    let other: Vec<&str> = candidate.split_whitespace().collect();
                    let shared = atomos_diff::matched(&words, &other).len();
                    let both = words.len() + other.len();
                    // shared / both above the best's, as a product of whole
                    // numbers.
                    let above = best.is_none_or(|(best_shared, best_both, _, _)| {
                        shared * best_both > best_shared * both
                    });
                    if shared > 0 && above {
                        best = Some((shared, both, side, candidate));
                    }
                }
            }
        }
    }
    best.map(|(_, _, side, text)| (side, text.to_owned()))
}

/// The place a person counts the cell `at` of a row of `kind` by: its
/// key's the first. A Markdown row begins with a `|`, and the empty text
/// before it is a cell of the split's own.
fn counted(kind: Kind, at: usize) -> usize {
    match kind {
        Kind::Markdown => at,
        Kind::Tabulated => at + 1,
    }
}

/// Each unit of a cell of `versions` -- the base's, ours's, theirs's and
/// the result's text of the row table at `path` -- that stands whole in no
/// side, in the result's order.
#[must_use]
pub fn unwritten(path: &str, versions: [&str; 4]) -> Vec<Unwritten> {
    let kind = Kind::of(path);
    let [base, ours, theirs, result] = versions;
    let sides = [base, ours, theirs].map(|text| keyed(kind, text));
    let lines: [HashSet<&str>; 3] = [base, ours, theirs].map(|text| text.lines().collect());
    // Read once, where a cell no side holds as it is asks for it.
    let mut every: Option<HashSet<&str>> = None;
    let mut found = Vec::new();
    for line in result.lines() {
        let (Some(key), Some(cells)) = (kind.key(line), kind.cells(line)) else {
            continue;
        };
        if lines.iter().any(|lines| lines.contains(line)) {
            continue;
        }
        let held = held(&sides, &key);
        let keyed = held.iter().any(|rows| !rows.is_empty());
        for (at, cell) in cells.iter().enumerate() {
            // A key no side holds is a new row's name, not a sentence.
            if !keyed && counted(kind, at) == 1 {
                continue;
            }
            let as_it_is = held
                .iter()
                .flat_map(|rows| rows.iter())
                .any(|row| row.get(at) == Some(cell));
            if as_it_is {
                continue;
            }
            let units = if keyed {
                let (units, base) = reading(&held, at);
                units.parts_over(cell, base)
            } else {
                cell::units(cell)
            };
            let every = every.get_or_insert_with(|| said(&sides));
            for unit in units.into_iter().filter(|unit| !every.contains(unit)) {
                found.push(Unwritten {
                    path: path.to_owned(),
                    key: key.clone(),
                    cell: counted(kind, at),
                    unit: unit.to_owned(),
                    nearest: nearest(unit, &held),
                });
            }
        }
    }
    found
}

/// Each unit of a cell that stands whole in no side, in each of `files` --
/// the four trees' versions of every file they do not hold alike -- that
/// `tables` names, a file merged row by row: in the order of the files.
/// A file the result does not hold has no cell to judge.
#[must_use]
pub fn picked(files: &BTreeMap<String, Versions>, tables: &BTreeSet<String>) -> Vec<Unwritten> {
    files
        .iter()
        .filter(|(path, _)| tables.contains(*path))
        .filter_map(|(path, versions)| {
            let result = versions[RESULT].as_deref()?;
            let side = |at: usize| versions[at].as_deref().unwrap_or_default();
            Some(unwritten(
                path,
                [side(BASE), side(OURS), side(THEIRS), result],
            ))
        })
        .flatten()
        .collect()
}

/// A unit found at a commit of a pin judged as its twin's pick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The pin's commit.
    pub commit: String,
    /// Its twin.
    pub twin: String,
    /// The unit.
    pub unwritten: Unwritten,
}

impl fmt::Display for Found {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} as the pick of {}: {}",
            short(&self.commit),
            short(&self.twin),
            self.unwritten
        )
    }
}

/// What the commits of a pin came to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pinned {
    /// How many were judged, each as its twin's pick.
    pub judged: usize,
    /// Each no twin was named for, by its full name, oldest first.
    pub unjudged: Vec<String>,
    /// Each unit found, oldest commit first.
    pub found: Vec<Found>,
    /// How many trees were listed from Git: one a commit before it asked
    /// is not listed again.
    pub listed: usize,
}

/// The commits of the repository at `root` from `base`, not included, to
/// `pin` along its first parents, oldest first, by their full names.
///
/// # Errors
///
/// Git could not be asked.
fn line(root: &Path, base: &str, pin: &str) -> Result<Vec<String>, Error> {
    let said = repository::asked(
        root,
        &[
            "rev-list",
            "--first-parent",
            "--reverse",
            "--end-of-options",
            &format!("{base}..{pin}"),
        ],
        None,
    )?;
    Ok(String::from_utf8_lossy(&said)
        .lines()
        .map(str::to_owned)
        .collect())
}

/// Each of `twins` by the full names of its commit and its twin: each
/// commit one `line` holds, named once, with a twin `line` does not hold.
///
/// # Errors
///
/// A name that is no commit, a commit `line` does not hold, one named
/// twice, or a twin `line` holds.
fn paired(root: &Path, line: &[String], twins: &[Twin]) -> Result<BTreeMap<String, String>, Error> {
    let mut paired = BTreeMap::new();
    for named in twins {
        let unpaired = |why| Error::Unpaired {
            named: format!("{}={}", named.commit, named.twin),
            why,
        };
        let commit = check::commit(root, &named.commit)?;
        if !line.contains(&commit) {
            return Err(unpaired(
                "the pin holds no such commit after its base, along its first parents",
            ));
        }
        let twin = check::commit(root, &named.twin)?;
        if line.contains(&twin) {
            return Err(unpaired("its twin is a commit of the pin's own line"));
        }
        if paired.insert(commit, twin).is_some() {
            return Err(unpaired("its commit is named with a twin already"));
        }
    }
    Ok(paired)
}

/// The commits of `pin`, a commit of the repository at `root`, after
/// `base` along its first parents, each that `twins` names judged as its
/// twin's pick by the tables the pin's `.gitattributes` names, and each
/// other said as not judged.
///
/// # Errors
///
/// A name that is no commit, a twin that pairs nothing, a commit or twin
/// with no parent or more than one, or the trees could not be read.
pub fn pinned(root: &Path, base: &str, pin: &str, twins: &[Twin]) -> Result<Pinned, Error> {
    let pin = check::commit(root, pin)?;
    let line = line(root, base, &pin)?;
    let paired = paired(root, &line, twins)?;
    let mut pinned = Pinned::default();
    let mut listings = check::Listings::default();
    for commit in line {
        let Some(twin) = paired.get(&commit) else {
            pinned.unjudged.push(commit);
            continue;
        };
        let trees = [
            check::parent(root, twin)?,
            check::parent(root, &commit)?,
            twin.clone(),
            commit.clone(),
        ];
        let [base, ours, theirs, result] = trees.each_ref().map(|tree| Some(tree.as_str()));
        // A result a side holds as it is, or none, says nothing no side
        // said: only the others are read.
        let touched: BTreeMap<String, [Option<String>; 4]> =
            check::listed(root, [base, ours, theirs, result], &mut listings)?
                .into_iter()
                .filter(|(_, [base, ours, theirs, result])| {
                    result.is_some() && ![base, ours, theirs].contains(&result)
                })
                .collect();
        let tables = check::tables(root, Some(pin.as_str()), touched.keys())?;
        let read = touched
            .iter()
            .filter(|(path, _)| tables.contains(*path))
            .flat_map(|(_, objects)| objects.iter().flatten());
        let texts = check::texts(root, read)?;
        let files: BTreeMap<String, Versions> = touched
            .into_iter()
            .filter(|(path, _)| tables.contains(path))
            .map(|(path, objects)| {
                let versions =
                    objects.map(|object| object.and_then(|object| texts.get(&object).cloned()));
                (path, versions)
            })
            .collect();
        pinned
            .found
            .extend(picked(&files, &tables).into_iter().map(|unwritten| Found {
                commit: commit.clone(),
                twin: twin.clone(),
                unwritten,
            }));
        pinned.judged += 1;
    }
    pinned.listed = listings.read;
    Ok(pinned)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;

    use super::{Found, Side, Unwritten, picked, unwritten};
    use crate::fold::merge::Resolver as _;
    use crate::fold::rows::{Kind, Rows};

    const LIST: &str = "ci/dependency-direction.tsv";

    /// What judging the result of `versions` finds, each said.
    fn found(path: &str, versions: [&str; 4]) -> Vec<String> {
        unwritten(path, versions)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// The rows merge's own merge of one row of a tab-separated list.
    fn merged(base: &str, ours: &str, theirs: &str) -> Option<String> {
        Rows {
            kind: Kind::Tabulated,
        }
        .element(base, ours, theirs)
        .ok()
    }

    /// Verifies: REQ-CI-6184. Technique: decision-table -- a cell the rows
    /// merge made, a side's row taken whole, words of two appended
    /// sentences glued, and an item of a list no side named. Oracle:
    /// specification (every unit of a cell no side holds as it is stands
    /// whole in one; the nearest is the unit sharing the most words, the
    /// base's, ours's and theirs's in that order where two share as much).
    #[test]
    fn a_sentence_no_side_wrote_is_found_with_the_nearest_a_side_holds() {
        let base = "a\tlinks: a-1\tThe first. The second.\n";
        let ours = "a\tlinks: a-1 a-2\tThe first. The second. And ours, read once.\n";
        let theirs = "a\tlinks: a-1 a-3\tThe first. The second. And theirs, read twice.\n";
        let merge = merged(base.trim_end(), ours.trim_end(), theirs.trim_end()).expect("merged");
        assert_eq!(
            merge,
            "a\tlinks: a-1 a-2 a-3\tThe first. The second. And ours, read once. And theirs, \
             read twice."
        );
        for result in [merge.as_str(), ours, theirs] {
            assert_eq!(
                found(LIST, [base, ours, theirs, result]),
                Vec::<String>::new()
            );
        }
        let garbled = "a\tlinks: a-1 a-2 a-3\tThe first. The second. And ours, read twice. And \
                       theirs, read.\n";
        assert_eq!(
            found(LIST, [base, ours, theirs, garbled]),
            [
                "ci/dependency-direction.tsv: the row a, cell 3: \"And ours, read twice.\" stands \
                 whole in no side; the nearest a side holds is ours's \"And ours, read once.\"",
                "ci/dependency-direction.tsv: the row a, cell 3: \"And theirs, read.\" stands \
                 whole in no side; the nearest a side holds is theirs's \"And theirs, read \
                 twice.\"",
            ]
        );
        let named = "a\tlinks: a-1 a-2 a-4\tThe first. The second.\n";
        assert_eq!(
            unwritten(LIST, [base, ours, theirs, named]),
            [Unwritten {
                path: LIST.to_owned(),
                key: "a".to_owned(),
                cell: 2,
                unit: "a-4".to_owned(),
                nearest: None,
            }]
        );
        assert_eq!(
            found(LIST, [base, ours, theirs, named]),
            [
                "ci/dependency-direction.tsv: the row a, cell 2: \"a-4\" stands whole in no side; \
              no side's row a shares a word with it"
            ]
        );
    }

    /// Verifies: REQ-CI-6184. Technique: partition -- a sentence a side
    /// moved to another row, a row of a key no side holds, a key two rows
    /// share, a note appended to a cell with no full stop, comments and a
    /// Markdown table's delimiter row. Oracle: specification (a unit stands
    /// in a side in any of its rows, read as the merge reads its key's
    /// cell; only a table's rows are judged).
    #[test]
    fn a_unit_stands_in_a_side_in_any_of_its_rows_read_as_the_merge_reads_it() {
        // Theirs moved a sentence from b to a, and ours changed b's other.
        let base = "a\tOne.\nb\tTwo. Moved.\n";
        let ours = "a\tOne.\nb\tTwo again. Moved.\n";
        let theirs = "a\tOne. Moved.\nb\tTwo.\n";
        let result = "a\tOne. Moved.\nb\tTwo again.\n";
        assert_eq!(
            found(LIST, [base, ours, theirs, result]),
            Vec::<String>::new()
        );
        // A row of a key no side holds is read as a cell of its own, its
        // key, the new row's name, left out; a sentence of it a side said
        // elsewhere stands.
        let added = "c\tOne. Said here alone.\n";
        let units: Vec<(usize, String)> = unwritten(LIST, [base, ours, theirs, added])
            .into_iter()
            .map(|found| (found.cell, found.unit))
            .collect();
        assert_eq!(units, [(2, "Said here alone.".to_owned())]);
        // A key two rows of a side share: each row's cells a side's.
        let twice = "d\tFirst.\nd\tSecond.\n";
        assert_eq!(
            found(
                LIST,
                [
                    "",
                    twice,
                    "",
                    "d\tFirst. Second.\n# a comment no side wrote\n"
                ]
            ),
            Vec::<String>::new()
        );
        // Notes appended after a source with no full stop: each a unit of
        // its own, as the merge bounds them.
        let source = "e\tOwner, voice 2026-12-12 -- [decision 0057](x.md)";
        let [ours, theirs] = [
            "**Amended 2026-12-24** (a): one.",
            "**Amended 2026-12-25** (b): two.",
        ]
        .map(|note| format!("{source} {note}"));
        let merge = merged(source, &ours, &theirs).expect("merged");
        assert_eq!(
            found(LIST, [source, &ours, &theirs, &merge]),
            Vec::<String>::new()
        );
        // A Markdown table: its cells counted from its key, a new row's key
        // left out, its delimiter row and its prose no row.
        let table =
            |rows: &str| format!("# Title\n\nProse.\n\n| Id | Text |\n| --- | --- |\n{rows}");
        let [base, ours, theirs] =
            ["| M1 | A. |\n", "| M1 | A. B. |\n", "| M1 | A. C. |\n"].map(table);
        let result =
            table("| M1 | A. B. D. |\n| M2 | A. |\n").replace("Prose.", "Prose no side wrote.");
        assert_eq!(
            found("docs/planning/roadmap.md", [&base, &ours, &theirs, &result]),
            [
                "docs/planning/roadmap.md: the row M1, cell 2: \"D.\" stands whole in no side; no \
              side's row M1 shares a word with it"
            ]
        );
    }

    /// The numbers of the records train B named that this tree holds no
    /// record of: a fixture writes each in braces, `{0317}`, so that the
    /// check of the records' references reads it as no reference, and
    /// [`versions`] writes it back as the fold read it.
    const UNRECORDED: [&str; 3] = ["0317", "0346", "0356"];

    /// The four versions a `.rows` fixture holds of one table, each line
    /// `base`, `ours`, `theirs` or `result`, a tab, and a row, each number
    /// of [`UNRECORDED`] out of its braces.
    fn versions(fixture: &str) -> [String; 4] {
        let mut versions: [String; 4] = Default::default();
        for line in fixture.lines() {
            let line = UNRECORDED.iter().fold(line.to_owned(), |line, number| {
                line.replace(&format!("{{{number}}}"), number)
            });
            let (label, row) = line.split_once('\t').expect("a labelled row");
            let at = ["base", "ours", "theirs", "result"]
                .iter()
                .position(|known| *known == label)
                .expect("a version's label");
            versions[at].push_str(row);
            versions[at].push('\n');
        }
        versions
    }

    /// The thirteen rows of `ci/dependency-direction.tsv` the fold
    /// `6a73fabbc14` rebuilt word by word, as its pick read them: the base
    /// the twin's parent `d8fbea6cb42`, ours the fold's parent
    /// `0c057a5c2be`, theirs the twin `9e36e39ac49` and the result the fold.
    const GARBLED: &str = include_str!("../../tests/fixtures/fold/6a73fabbc14.rows");

    /// The same thirteen rows of the twin `9e36e39ac49`, the same block
    /// folded at 03:50 that day, as its own pick read them: the base
    /// `8e9f68344f1`, ours `d8fbea6cb42`, theirs `e7a3110e7f7` -- the commit
    /// it picked -- and the result the twin.
    const CLEAN: &str = include_str!("../../tests/fixtures/fold/9e36e39ac49.rows");

    /// The keys of the thirteen rows, as foldtrainb's audit named them.
    const ROWS: [&str; 13] = [
        "atomos-config",
        "atomos-engine",
        "atomos-modulekit",
        "atomos-scan",
        "atomos-modules",
        "atomos-testd",
        "atomos-peer",
        "atomos-hardware-harness",
        "atomos-forecasts",
        "atomos-ipp",
        "atomos-printd",
        "atomos-compositor",
        "atomos-system-monitor-model",
    ];

    /// Verifies: REQ-CI-6184, M3.355. Technique: scenario -- the real fold
    /// `6a73fabbc14` and its clean twin, each reduced to the thirteen rows.
    /// Oracle: specification and the audit of foldtrainb (every one of the
    /// rows garbled; the twin's none, each of its rows the rows merge's own
    /// or a side's). Escape: ESC-15.
    #[test]
    fn the_thirteen_rows_train_b_s_fold_rebuilt_word_by_word_are_named_and_its_twin_s_none() {
        let [base, ours, theirs, result] = versions(GARBLED);
        let garbled = unwritten(LIST, [&base, &ours, &theirs, &result]);
        let named: BTreeSet<&str> = garbled.iter().map(|unit| unit.key.as_str()).collect();
        assert_eq!(named, ROWS.into_iter().collect::<BTreeSet<_>>());
        // The audit's own words: what was left of the twin's sentence.
        assert!(
            garbled
                .iter()
                .any(|unit| unit.unit.contains("iproute2 leaves image Debian 0300)."))
        );
        let scan = garbled
            .iter()
            .find(|unit| unit.key == "atomos-scan")
            .expect("the scanner's row");
        assert_eq!(scan.cell, 3);
        assert_eq!(
            scan.nearest.as_ref().map(|(side, _)| *side),
            Some(Side::Ours)
        );
        let [base, ours, theirs, result] = versions(CLEAN);
        assert_eq!(
            found(LIST, [&base, &ours, &theirs, &result]),
            Vec::<String>::new()
        );
        // The rows merge itself, over the fold's three sides: each row
        // merged passes; the others are a person's, a conflict.
        let [base, ours, theirs, _] = versions(GARBLED);
        let row = |text: &str, key: &str| {
            text.lines()
                .find(|line| line.starts_with(&format!("{key}\t")))
                .expect("the row")
                .to_owned()
        };
        for key in ROWS {
            let [base, ours, theirs] = [&base, &ours, &theirs].map(|text| row(text, key));
            if let Some(merge) = merged(&base, &ours, &theirs) {
                assert_eq!(
                    found(LIST, [&base, &ours, &theirs, &merge]),
                    Vec::<String>::new()
                );
            }
        }
    }

    /// Verifies: REQ-CI-6184. Technique: partition -- a file merged row by
    /// row, one merged otherwise, and one the result no longer holds; a
    /// unit found at a pin's commit. Oracle: specification.
    #[test]
    fn only_a_table_the_result_holds_is_judged_and_a_pin_s_unit_names_its_commit() {
        let versions = |result: Option<&str>| {
            [
                Some("a\tOne.\n"),
                Some("a\tOne. Two.\n"),
                Some("a\tOne. Three.\n"),
                result,
            ]
            .map(|text| text.map(str::to_owned))
        };
        let files = BTreeMap::from([
            ("ci/a.tsv".to_owned(), versions(Some("a\tOne. Tw.\n"))),
            ("ci/b.tsv".to_owned(), versions(Some("a\tOne. Tw.\n"))),
            ("ci/c.tsv".to_owned(), versions(None)),
        ]);
        let tables = BTreeSet::from(["ci/a.tsv".to_owned(), "ci/c.tsv".to_owned()]);
        let found = picked(&files, &tables);
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].path.as_str(), found[0].unit.as_str()),
            ("ci/a.tsv", "Tw.")
        );
        assert_eq!(
            Found {
                commit: "6a73fabbc1463167d730ede2f0ee11b23850a872".to_owned(),
                twin: "9e36e39ac4999ad5efce20caadcf26d98d37a6d5".to_owned(),
                unwritten: found[0].clone(),
            }
            .to_string(),
            "6a73fabbc146 as the pick of 9e36e39ac499: ci/a.tsv: the row a, cell 2: \"Tw.\" \
             stands whole in no side; no side's row a shares a word with it"
        );
    }

    /// The sentences the property draws from: each its own words, so that
    /// a word taken out of one makes a sentence no other is.
    fn sentence(index: u8) -> String {
        const WORDS: [&str; 4] = ["reader", "writer", "leaf", "table"];
        format!(
            "And the {} of {index} keeps it.",
            WORDS[usize::from(index) % WORDS.len()]
        )
    }

    /// The row `k` of a list whose cell is `indices`' sentences.
    fn row(indices: &[u8]) -> String {
        let cell: Vec<String> = indices.iter().map(|index| sentence(*index)).collect();
        format!("k\t{}", cell.join(" "))
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-6184, REQ-CI-6098. Technique: property --
        /// generated cells both sides edited, merged by the rows merge, and
        /// the merge with a word taken out of one of its sentences. Oracle:
        /// invariant -- the merge's own result passes (each of its units
        /// stands in a side), and a sentence a word left is found, alone.
        #[test]
        fn the_rows_merge_s_cell_passes_and_one_a_word_left_is_found(
            base in proptest::collection::vec(0_u8..30, 0..6),
            our_edits in proptest::collection::vec((0_usize..8, 0_u8..3, 30_u8..60), 0..4),
            their_edits in proptest::collection::vec((0_usize..8, 0_u8..3, 60_u8..90), 0..4),
            garbled in 0_usize..12,
        ) {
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
            let [base_row, our_row, their_row] =
                [base.clone(), edited(&our_edits), edited(&their_edits)]
                    .map(|indices| row(&indices));
            let Some(merge) = merged(&base_row, &our_row, &their_row) else {
                return Ok(());
            };
            prop_assert_eq!(
                found(LIST, [&base_row, &our_row, &their_row, &merge]),
                Vec::<String>::new()
            );
            let sentences: Vec<&str> = merge["k\t".len()..].split(". ").collect();
            if sentences.iter().any(|sentence| sentence.is_empty()) {
                return Ok(());
            }
            // Its third word -- its reader, writer, leaf or table -- taken
            // out.
            let at = garbled % sentences.len();
            let left: Vec<&str> = sentences[at]
                .split(' ')
                .enumerate()
                .filter(|(place, _)| *place != 2)
                .map(|(_, word)| word)
                .collect();
            let mut garbled_sentences: Vec<String> =
                sentences.iter().map(|sentence| (*sentence).to_owned()).collect();
            garbled_sentences[at] = left.join(" ");
            let result = format!("k\t{}", garbled_sentences.join(". "));
            let units: Vec<String> = unwritten(LIST, [&base_row, &our_row, &their_row, &result])
                .into_iter()
                .map(|found| found.unit)
                .collect();
            let unit = if at + 1 < sentences.len() {
                format!("{}.", garbled_sentences[at])
            } else {
                garbled_sentences[at].clone()
            };
            prop_assert_eq!(units, vec![unit]);
        }
    }

    /// A pin judged in a repository of the test's own.
    mod pins {
        use std::path::Path;

        use atomos_task_grammar::fold::Twin;

        use crate::fold::authored::pinned;
        use crate::fold::check;
        use crate::repository;

        /// Git asked in `root`: what it said, trimmed.
        fn git(root: &Path, arguments: &[&str]) -> String {
            let said = repository::asked(root, arguments, None).expect("git ran");
            String::from_utf8_lossy(&said).trim().to_owned()
        }

        /// `files` written and committed in `root` as `message`: the
        /// commit's name.
        fn commit(root: &Path, files: &[(&str, &str)], message: &str) -> String {
            for (path, text) in files {
                std::fs::write(root.join(path), text).expect("written");
            }
            git(root, &["add", "-A"]);
            git(
                root,
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-q",
                    "--allow-empty",
                    "-m",
                    message,
                ],
            );
            git(root, &["rev-parse", "HEAD"])
        }

        fn twin(commit: &str, twin: &str) -> Twin {
            Twin {
                commit: commit.to_owned(),
                twin: twin.to_owned(),
            }
        }

        /// Verifies: REQ-CI-6184. Technique: scenario -- a pin whose fold
        /// glued a cell, judged as the pick of its twin, without a twin,
        /// against a twin of no parent, and twins that pair nothing; and
        /// the check of the pin said. Oracle: specification (the twin's
        /// parent the base, the commit's parent ours, the twin theirs; a
        /// commit with no twin named not judged; no twin guessed).
        #[test]
        fn a_pin_s_commit_is_judged_as_the_pick_of_its_named_twin() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            git(root, &["init", "-q"]);
            let base = commit(
                root,
                &[
                    (".gitattributes", "*.tsv merge=atomos-rows\n"),
                    ("list.tsv", "a\tThe first.\n"),
                ],
                "the base",
            );
            let block = commit(
                root,
                &[("list.tsv", "a\tThe first. And theirs, read twice.\n")],
                "the block",
            );
            git(root, &["checkout", "-q", &base]);
            let stack = commit(
                root,
                &[("list.tsv", "a\tThe first. And ours, read once.\n")],
                "the stack",
            );
            let glued = commit(
                root,
                &[(
                    "list.tsv",
                    "a\tThe first. And ours, read twice. And theirs, read.\n",
                )],
                "the block",
            );
            let judged = pinned(root, &stack, &glued, &[twin(&glued, &block)]).expect("judged");
            assert_eq!((judged.judged, judged.unjudged.len()), (1, 0));
            let units: Vec<(&str, &str, &str)> = judged
                .found
                .iter()
                .map(|found| {
                    (
                        found.commit.as_str(),
                        found.twin.as_str(),
                        found.unwritten.unit.as_str(),
                    )
                })
                .collect();
            assert_eq!(
                units,
                [
                    (glued.as_str(), block.as_str(), "And ours, read twice."),
                    (glued.as_str(), block.as_str(), "And theirs, read."),
                ]
            );
            let unnamed = pinned(root, &stack, &glued, &[]).expect("said");
            assert_eq!(
                (unnamed.judged, unnamed.unjudged, unnamed.found.len()),
                (0, vec![glued.clone()], 0)
            );
            for (twins, why) in [
                (
                    vec![twin(&block, &glued)],
                    "the pin holds no such commit after its base, along its first parents",
                ),
                (
                    vec![twin(&glued, &block), twin("HEAD", &block)],
                    "its commit is named with a twin already",
                ),
                (
                    vec![twin(&glued, &glued)],
                    "its twin is a commit of the pin's own line",
                ),
                (vec![twin(&glued, &base)], "has 0 parent(s)"),
            ] {
                let refused = pinned(root, &stack, &glued, &twins).expect_err("refused");
                assert!(
                    atomos_error::said(&refused).contains(why),
                    "{why}: {refused:?}"
                );
            }
            // Said as the check says each part: the count of its findings,
            // each under it, and the commits not judged.
            let (output, kept) = atomos_output::Output::kept(false);
            let failed = check::check_pin(root, &stack, &glued, &[twin(&glued, &block)], &output)
                .expect("checked");
            assert_eq!(failed, 1);
            let said = kept.status();
            assert!(
                said.contains("(1 commit(s) judged)") && said.contains("2 finding(s)"),
                "{said}"
            );
            let (output, kept) = atomos_output::Output::kept(false);
            let failed = check::check_pin(root, &base, &glued, &[], &output).expect("checked");
            assert_eq!(failed, 0);
            // Each commit not judged on a line of its own.
            let said = kept.status();
            assert!(
                said.contains(&format!(
                    "note: 2 commit(s) of the pin not judged, no twin named for them:\n        \
                     {}\n        {}\n",
                    &stack[..12],
                    &glued[..12]
                )) && said.contains("no commit of the pin has a twin named"),
                "{said}"
            );
        }

        /// Verifies: REQ-CI-6184. Technique: partition -- a commit made
        /// before its file was given the rows merge, a file merged
        /// otherwise, and a commit that changes nothing. Oracle:
        /// specification (the tables are those the pin's `.gitattributes`
        /// names; only a table is judged; a tree a commit before asked for
        /// is not listed again).
        #[test]
        fn a_pin_s_commits_are_judged_by_the_pin_s_table() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            git(root, &["init", "-q"]);
            let base = commit(
                root,
                &[(".gitattributes", ""), ("list.tsv", "a\tThe first.\n")],
                "the base",
            );
            let block = commit(
                root,
                &[("list.tsv", "a\tThe first. And theirs, read twice.\n")],
                "the block",
            );
            git(root, &["checkout", "-q", &base]);
            let stack = commit(
                root,
                &[("list.tsv", "a\tThe first. And ours, read once.\n")],
                "the stack",
            );
            let early = commit(
                root,
                &[
                    (
                        "list.tsv",
                        "a\tThe first. And ours, read twice. And theirs, read.\n",
                    ),
                    ("notes.tsv", "a\tWords no side wrote.\n"),
                ],
                "the block, before the table",
            );
            let empty = commit(root, &[], "nothing");
            let pin = commit(
                root,
                &[(".gitattributes", "list.tsv merge=atomos-rows\n")],
                "the table",
            );
            let judged = pinned(
                root,
                &stack,
                &pin,
                &[twin(&early, &block), twin(&empty, &block)],
            )
            .expect("judged");
            let paths: Vec<(&str, &str)> = judged
                .found
                .iter()
                .map(|found| (found.commit.as_str(), found.unwritten.path.as_str()))
                .collect();
            assert_eq!(
                (judged.judged, judged.unjudged.clone(), paths),
                (
                    2,
                    vec![pin.clone()],
                    vec![(early.as_str(), "list.tsv"), (early.as_str(), "list.tsv")]
                )
            );
            // The early commit's four trees; then of the empty one's -- the
            // block's parent, the early commit, the block and itself -- only
            // itself: eight asked, five listed.
            assert_eq!(judged.listed, 5);
        }
    }
}
