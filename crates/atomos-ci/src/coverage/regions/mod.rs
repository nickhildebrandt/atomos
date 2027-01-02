// SPDX-License-Identifier: Apache-2.0

//! Every region of critical code run (CONTRIBUTING section 7a rule 11;
//! decision 0259 section 6; roadmap M0.132; REQ-CI-425): a region is a
//! piece of code with a counter of its own -- an operand of `&&` or `||`,
//! a match arm, a `?`'s error -- and a line that runs can hold one that
//! does not, which line coverage cannot see.
//!
//! What a run measured of regions is read from llvm-cov's JSON export
//! (`cargo llvm-cov report --json`, `llvm.coverage.json.export`), from its
//! functions: each code region by its file and its span, once over every
//! instance of a generic function, run where any instance ran it -- the
//! reason [`super::lcov`] reads lines from the lcov export rather than
//! llvm-cov's summary holds for regions too. A count that reads below
//! zero -- which the export clamps to the highest signed 64-bit count --
//! is read as none: the line measure fails it by its line.
//!
//! The judge holds every file the specification's table of levels rates
//! critical ([`atomos_conformance::specification::Levels`]) to every
//! region the lines cannot see: an unrun region that begins on a line the
//! line measure holds, and every measured line of whose span it counts
//! reached. A region whose span holds an unreached line is that line's,
//! judged by the line measure and its lists; one that begins on a line the
//! line measure leaves out -- test code -- measures no product.
//!
//! - **A change** ([`super::Scope::Change`]): each such region that begins
//!   on a line the change adds or alters fails, named by its span; no list
//!   grants one.
//! - **Either**: each critical file the line measure holds lines of and
//!   the export no region of fails, where it is judged: the export does
//!   not cover it, and its regions would pass unread. In a change, a
//!   file is critical where its base or the change rates it so
//!   ([`Higher`]): a change that lowers a file's level is held to the
//!   level it lowers it from. A level follows the file across a move: a
//!   file the change renames or moves (Git's rename detection) is held at
//!   the higher of its new path's level and its old path's level at the
//!   base, however the old path was levelled -- by its own row or a
//!   directory's. Git pairs the move only once the new path is tracked,
//!   staged or committed, as it is in a landing; a file moved and not yet
//!   added reads as one removed and one new.
//! - **The whole tree**: each critical file held to its row of
//!   [`REGIONS`], the regions it may keep unrun, which only ever falls --
//!   short by more, or on no row, a loss that fails; by fewer, said, the
//!   row to be lowered from that measure (`ATOMOS_COVERAGE_GAPS=write`);
//!   and every row to a critical file the run measured.
//!
//! Its rules, as each finding says them (decision 0279's classes, until
//! the registry of rules lands): section 7a rule 11, class T -- the
//! tests held to what they run.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::path::Path;

use atomos_conformance::coverage::{Lists, REGIONS};
use atomos_conformance::specification::{Level, Levels};
use serde::de::{Deserializer, SeqAccess, Visitor};

use super::{Measured, Said, Scope};

/// The variable that names the region export of the run being judged:
/// where it is set, the regions are judged beside the lines.
pub const EXPORT: &str = "ATOMOS_COVERAGE_REGIONS";

/// A count at or above this is one below zero: llvm-cov's JSON export
/// writes each count clamped to the highest signed 64-bit number, so a
/// counter that fell below zero, `1 << 63` and above as the lcov export
/// prints it ([`super::lcov::BELOW_ZERO`]), reads as this.
const CLAMPED: u64 = u64::MAX >> 1;

/// llvm-cov's kind of a code region, the one kind a region's count is of
/// (a gap, a skipped region, an expansion and a branch are none).
const CODE: u64 = 0;

/// A region's place: its first line and column and its last, each from
/// one, as llvm-cov says them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Span {
    /// Its first line.
    pub line: usize,
    /// Its first column.
    pub column: usize,
    /// Its last line.
    pub end_line: usize,
    /// The column after its last character.
    pub end_column: usize,
}

impl fmt::Display for Span {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}:{}-{}:{}",
            self.line, self.column, self.end_line, self.end_column
        )
    }
}

/// What an export says of regions: each file under the root, by its path
/// from the root, and each of its code regions by its span with whether
/// any instance of its function ran it.
pub type Regions = BTreeMap<String, BTreeMap<Span, bool>>;

/// What rates a file's level for the regions: the table of levels of the
/// tree judged, or in a change the higher of its base's and its own.
pub trait Rates {
    /// The level the file at `path`, from the root, is held to; none
    /// where no row holds it.
    fn level_of(&self, path: &str) -> Option<Level>;
}

impl Rates for Levels {
    fn level_of(&self, path: &str) -> Option<Level> {
        self.of(path)
    }
}

/// A change's levels: each file at the higher of the level its base rates
/// it and the level the change rates it, so that a change that lowers a
/// file's level is held to the level it lowers it from (a change grants
/// itself nothing). A file the change moved is rated by its base at its
/// old path too: its level follows it across the move.
#[derive(Debug, Clone, Copy)]
pub struct Higher<'l> {
    /// The change's own table.
    pub now: &'l Levels,
    /// Its base's, where there is a base.
    pub base: Option<&'l Levels>,
    /// Each file the change moved, by its new path with its old.
    pub moved: Option<&'l BTreeMap<String, String>>,
}

impl Rates for Higher<'_> {
    fn level_of(&self, path: &str) -> Option<Level> {
        let before = self.base.and_then(|base| {
            let old = self
                .moved
                .and_then(|moved| moved.get(path))
                .and_then(|old| base.of(old));
            base.of(path).max(old)
        });
        self.now.of(path).max(before)
    }
}

/// The name an export of llvm-cov's gives its kind.
const KIND: &str = "llvm.coverage.json.export";

atomos_error::error! {
    /// Why an export could not be read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unread {
        /// No JSON of an export's form.
        #[error("the region export {name} is no export of llvm-cov's that reads: {why}")]
        Unparsed {
            /// The export, as a finding names it.
            name: String,
            /// Where and how it does not read, never what it held.
            why: crate::json::Unparsed,
        },
        /// JSON of an export's form whose kind is another than llvm-cov's.
        #[error("the region export {name} names a kind other than {KIND}")]
        Kind {
            /// The export, as a finding names it.
            name: String,
        },
    }
}

/// The regions of every function of an export, as read: by each file's
/// path as the export names it, each span's count summed over the
/// function's instances.
#[derive(Debug, Default)]
struct Folded(BTreeMap<String, BTreeMap<Span, u64>>);

/// A function of an export, as much of it as a region's count needs:
/// its files, the first its own, and its regions, each `[line, column,
/// end line, end column, count, file, expanded file, kind]`.
#[derive(serde::Deserialize)]
struct Function {
    filenames: Vec<String>,
    regions: Vec<[u64; 8]>,
}

impl Folded {
    /// `function`'s code regions added, each to its file's.
    fn add(&mut self, function: Function) {
        for [line, column, end_line, end_column, count, file, _, kind] in function.regions {
            let Some(path) = usize::try_from(file)
                .ok()
                .and_then(|file| function.filenames.get(file))
            else {
                continue;
            };
            let number = |value: u64| usize::try_from(value).unwrap_or(usize::MAX);
            if kind != CODE {
                continue;
            }
            let span = Span {
                line: number(line),
                column: number(column),
                end_line: number(end_line),
                end_column: number(end_column),
            };
            let count = if count >= CLAMPED { 0 } else { count };
            let kept = self
                .0
                .entry(path.clone())
                .or_default()
                .entry(span)
                .or_insert(0);
            *kept = kept.saturating_add(count);
        }
    }
}

impl<'de> serde::Deserialize<'de> for Folded {
    /// The functions of a datum, each added as it is read: an export of
    /// the whole workspace holds every instance of every function, which
    /// are never all held at once.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The visitor of the functions' list.
        struct Each;
        impl<'de> Visitor<'de> for Each {
            type Value = Folded;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a list of functions")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut each: A) -> Result<Folded, A::Error> {
                let mut folded = Folded::default();
                while let Some(function) = each.next_element::<Function>()? {
                    folded.add(function);
                }
                Ok(folded)
            }
        }
        deserializer.deserialize_seq(Each)
    }
}

/// A datum of an export: its functions; its files and totals passed over.
#[derive(serde::Deserialize)]
struct Datum {
    functions: Folded,
}

/// An export: its data and the name of its kind, its version passed over.
#[derive(serde::Deserialize)]
struct Export {
    data: Vec<Datum>,
    #[serde(rename = "type")]
    kind: String,
}

/// The regions the export `reader`, named `name`, says of the tree at
/// `root`: a file outside the root passed over.
///
/// # Errors
///
/// [`Unread::Unparsed`]: no JSON, or none of an export's form -- no
/// `data` or `type`, a function with no `filenames` or `regions`, a region
/// of other than eight whole numbers; [`Unread::Kind`]: another kind.
pub fn read(reader: impl Read, root: &Path, name: &str) -> Result<Regions, Unread> {
    let export: Export = atomos_json::from_reader(reader).map_err(|source| Unread::Unparsed {
        name: name.to_owned(),
        why: crate::json::Unparsed::of(&source),
    })?;
    if export.kind != KIND {
        return Err(Unread::Kind {
            name: name.to_owned(),
        });
    }
    let mut regions = Regions::new();
    for datum in export.data {
        for (path, spans) in datum.functions.0 {
            let Some(path) = Path::new(&path)
                .strip_prefix(root)
                .ok()
                .and_then(Path::to_str)
            else {
                continue;
            };
            let kept = regions.entry(path.to_owned()).or_default();
            for (span, count) in spans {
                let run = kept.entry(span).or_insert(false);
                *run = *run || count > 0;
            }
        }
    }
    Ok(regions)
}

/// The regions of each critical file of `regions` that no test ran and the
/// line measure `measured` cannot see: its first line one `measured`
/// holds -- product code, never a test's, which the line measure leaves
/// out -- and no measured line of its span unreached. A file `measured`
/// does not hold -- no crate's own source, or generated -- is passed over;
/// so is one every such region of which ran.
#[must_use]
pub fn unseen(
    regions: &Regions,
    measured: &Measured,
    levels: &impl Rates,
) -> BTreeMap<String, BTreeSet<Span>> {
    let mut unseen = BTreeMap::new();
    for (path, spans) in regions {
        let Some(lines) = measured.get(path) else {
            continue;
        };
        if levels.level_of(path) != Some(Level::Critical) {
            continue;
        }
        let held: BTreeSet<Span> = spans
            .iter()
            .filter(|(span, run)| {
                !**run
                    && lines.contains_key(&span.line)
                    && lines
                        .range(span.line..=span.end_line.max(span.line))
                        .all(|(_, reached)| *reached)
            })
            .map(|(span, _)| *span)
            .collect();
        if !held.is_empty() {
            unseen.insert(path.clone(), held);
        }
    }
    unseen
}

/// Each critical file `measured` holds lines of that `regions` holds no
/// region of: a file the export does not cover -- an export of another
/// checkout, of some crates alone, or of another run -- whose regions
/// would otherwise pass unread.
#[must_use]
pub fn uncovered(regions: &Regions, measured: &Measured, levels: &impl Rates) -> BTreeSet<String> {
    measured
        .iter()
        .filter(|(path, lines)| {
            !lines.is_empty()
                && levels.level_of(path) == Some(Level::Critical)
                && regions.get(*path).is_none_or(BTreeMap::is_empty)
        })
        .map(|(path, _)| path.clone())
        .collect()
}

/// The spans of `spans` said as a finding says them: `12:5-12:30, 40:9-41:2`.
fn places(spans: &BTreeSet<Span>) -> String {
    spans
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// What the regions `unseen` of the critical files are said to be in
/// `scope`, `measured` the files the run measured, held to `lists`' rows
/// of [`REGIONS`] and to `levels`; each critical file of `uncovered`, of
/// which the export holds no region, fails where it is judged -- the
/// whole tree's, or one the change touches.
#[must_use]
pub fn judged(
    unseen: &BTreeMap<String, BTreeSet<Span>>,
    uncovered: &BTreeSet<String>,
    measured: &Measured,
    levels: &impl Rates,
    lists: &Lists,
    scope: &Scope,
) -> Vec<Said> {
    let judged_here = |path: &String| match scope {
        Scope::Change(own) => own.contains_key(path),
        Scope::Whole => true,
    };
    let mut said: Vec<Said> = uncovered
        .iter()
        .filter(|path| judged_here(path))
        .map(|path| {
            Said::Fail(format!(
                "{path} is critical, and the run measured its lines, but the region export holds \
                 no region of it: the export does not cover it -- hand the export of this run, of \
                 this checkout, of every crate (\u{a7}7a rule 11)"
            ))
        })
        .collect();
    said.extend(match scope {
        Scope::Change(own) => change(unseen, own),
        Scope::Whole => whole(unseen, uncovered.len(), measured, levels, lists),
    });
    said
}

/// A change judged: each region of critical code no test ran, the lines
/// cannot see, that begins on a line the change adds or alters, fails;
/// a row of [`REGIONS`] is no grant to it.
fn change(
    unseen: &BTreeMap<String, BTreeSet<Span>>,
    own: &BTreeMap<String, BTreeSet<usize>>,
) -> Vec<Said> {
    let mut said = Vec::new();
    let mut counted = 0usize;
    for (path, lines) in own {
        let Some(spans) = unseen.get(path) else {
            continue;
        };
        let mine: BTreeSet<Span> = spans
            .iter()
            .filter(|span| lines.contains(&span.line))
            .copied()
            .collect();
        counted += mine.len();
        if !mine.is_empty() {
            said.push(Said::Fail(format!(
                "{path} is critical, and regions the change adds or alters no test runs, on lines \
                 that run: {}: run each -- an operand, an arm, a `?`'s error (\u{a7}7a rule 11) -- \
                 a row of {REGIONS} is no grant",
                places(&mine)
            )));
        }
    }
    said.push(Said::Note(format!(
        "the change's own regions of critical code judged (\u{a7}7a rule 11): {counted} unrun \
         that the lines cannot see; the whole tree's rows of {REGIONS} are judged after the \
         landing"
    )));
    said
}

/// The whole tree judged: each critical file's unrun regions held to its
/// row of [`REGIONS`], each row to a critical file the run measured.
fn whole(
    unseen: &BTreeMap<String, BTreeSet<Span>>,
    uncovered: usize,
    measured: &Measured,
    levels: &impl Rates,
    lists: &Lists,
) -> Vec<Said> {
    let mut said = Vec::new();
    for (path, spans) in unseen {
        let allowed = lists.regions.get(path).copied().unwrap_or(0);
        let short = spans.len() as u64;
        if short > allowed {
            said.push(Said::Fail(format!(
                "{path} is critical, and has {short} regions no test runs on lines that run, \
                 {allowed} allowed ({}): run them -- a loss of the whole tree (\u{a7}7a rule 11)",
                places(spans)
            )));
        }
    }
    for (path, allowed) in &lists.regions {
        let short = unseen.get(path).map_or(0, |spans| spans.len() as u64);
        if !measured.contains_key(path) {
            said.push(Said::Fail(format!(
                "the row of {path} in {REGIONS} is no file the run measured: take it out"
            )));
        } else if levels.level_of(path) != Some(Level::Critical) {
            said.push(Said::Fail(format!(
                "the row of {path} in {REGIONS} is of a file the specification does not rate \
                 critical: take it out -- the lines hold it"
            )));
        } else if short < *allowed {
            said.push(Said::Note(format!(
                "{path} has {short} unrun regions on lines that run, {REGIONS} allows {allowed}: \
                 lower it"
            )));
        }
    }
    let critical = measured
        .keys()
        .filter(|path| levels.level_of(path) == Some(Level::Critical))
        .count();
    let short: usize = unseen.values().map(BTreeSet::len).sum();
    said.push(Said::Note(format!(
        "{} of {critical} critical files run in every region the lines cannot see; {short} such \
         regions unrun in all, {} file(s) on {REGIONS}; {uncovered} the export does not cover",
        critical.saturating_sub(unseen.len() + uncovered),
        lists.regions.len()
    )));
    said
}

/// Each critical file's unrun regions the lines cannot see, as
/// `ATOMOS_COVERAGE_GAPS=write` writes them into [`REGIONS`].
#[must_use]
pub fn counted(unseen: &BTreeMap<String, BTreeSet<Span>>) -> BTreeMap<String, u64> {
    unseen
        .iter()
        .map(|(path, spans)| (path.clone(), spans.len() as u64))
        .collect()
}

#[cfg(test)]
mod tests;
