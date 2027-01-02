// SPDX-License-Identifier: Apache-2.0

//! The selection backtested: the changes lanes handed, each selected again
//! by the per-test function map and by crate-level `affected`, and the
//! reds their stage 2 recorded held against both (roadmap M0.614, item
//! 3: function-level selection is switched on only where this shows the
//! gain and no missed failure).
//!
//! The inputs, each a table of tab-separated columns:
//!
//! - the blocks ([`BLOCKS`]): each lane's base and the commit it handed,
//!   whose difference is its change;
//! - what `affected` reaches of each path ([`REACH`]): its crates by name,
//!   `*` for every crate, `-` for none -- crate-level `affected`'s own
//!   answer for the path alone, asked of the map's tree -- and, of them,
//!   those that read it as data, in the same form;
//! - the reds ([`REDS`]): each test a lane's stage 2 saw fail, by its
//!   crate, its program's name and its full name, as the gates' logs name
//!   it.
//!
//! For each block it says how many of the map's tests each selection
//! runs, their programs, and the seconds they took alone in the map's run
//! (a sum of processor-bound runs, not a stage's wall clock); and for each
//! red whether each selection runs it. A red the function-level selection
//! misses and crate-level `affected` runs is a finding, named with its
//! block: the oracle is the verdicts the gates recorded.
//!
//! The map is one tree's, and a block is backtested only where that tree
//! is its base's: a function's callers may differ between two trees, so
//! that a test that ran it in one does not in the other, and a map of
//! another tree could leave out a test the change reaches. A block of
//! another base is said and left out.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use atomos_tsv::Form;

use super::change::{self, Compiled};
use super::map::Map;
use super::{Crates, Reached, select};
use crate::repository;

/// The blocks' table: a lane, its base, the commit it handed.
pub const BLOCKS: Form<3> = Form::new(["lane", "base", "handed"]);

/// The reach table: a path, `affected`'s crates for it, and those of
/// them that read it as data.
pub const REACH: Form<3> = Form::new(["path", "crates", "readers"]);

/// The reds' table: a lane, and a test its stage 2 saw fail.
pub const REDS: Form<4> = Form::new(["lane", "crate", "program", "test"]);

atomos_error::error! {
    /// Why the backtest could not be made.
    #[derive(Debug)]
    pub enum Error {
        /// A table's line is out of its form.
        #[error("{table}'s line {line} is out of its form: {misfit}")]
        Table {
            /// Which table.
            table: &'static str,
            /// The line, from one.
            line: usize,
            /// What is wrong with it.
            misfit: atomos_tsv::Misfit,
        },
        /// A path changed that the reach table does not hold.
        #[error("the reach table holds no answer for {0}")]
        Unreached(String),
        /// The map is of another tree than the block's base.
        #[error("the map is of the tree {map}, the base of the tree {base}")]
        Tree {
            /// The map's tree.
            map: String,
            /// The base's.
            base: String,
        },
        /// Git could not be asked.
        #[error(transparent)]
        Repository(#[from] repository::Error),
    }
}

/// `affected`'s answers, by path.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reach {
    /// Each path's crates, and those of them that read it.
    answers: BTreeMap<String, Reached>,
}

impl Reach {
    /// The reach table `text`.
    ///
    /// # Errors
    ///
    /// A line out of the table's form.
    pub fn read(text: &str) -> Result<Self, Error> {
        let mut answers = BTreeMap::new();
        for row in REACH.rows(text) {
            let row = row.map_err(|refused| Error::Table {
                table: "the reach table",
                line: refused.line,
                misfit: refused.misfit,
            })?;
            let [path, crates, readers] = row.values;
            let named = |crates: &str| match crates {
                "*" => Crates::Every,
                "-" => Crates::none(),
                named => Crates::Named(named.split(' ').map(ToOwned::to_owned).collect()),
            };
            answers.insert(
                path.to_owned(),
                Reached {
                    crates: named(crates),
                    readers: named(readers),
                },
            );
        }
        Ok(Self { answers })
    }

    /// The crates `paths` reach together, and those that read them.
    ///
    /// # Errors
    ///
    /// [`Error::Unreached`] for a path the table does not hold.
    pub fn of(&self, paths: &[String]) -> Result<Reached, Error> {
        let none = Reached {
            crates: Crates::none(),
            readers: Crates::none(),
        };
        paths.iter().try_fold(none, |together, path| {
            let reached = self
                .answers
                .get(path)
                .ok_or_else(|| Error::Unreached(path.clone()))?;
            Ok(Reached {
                crates: together.crates.joined(reached.crates.clone()),
                readers: together.readers.joined(reached.readers.clone()),
            })
        })
    }
}

/// What a selection runs, counted.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Counted {
    /// The map's tests.
    pub tests: usize,
    /// Their programs.
    pub programs: usize,
    /// The seconds they took alone in the map's run.
    pub seconds: f64,
}

/// A block, selected both ways.
#[derive(Debug, Clone, PartialEq)]
pub struct Backtested {
    /// The lane.
    pub lane: String,
    /// The files it changed.
    pub files: usize,
    /// Those whose change was within functions' bodies alone, and found in
    /// the map.
    pub in_bodies: usize,
    /// What crate-level `affected` runs.
    pub crate_level: Counted,
    /// What the function-level selection runs.
    pub function_level: Counted,
    /// Each of its reds: the test, whether the map holds it, whether
    /// crate-level runs it and whether function-level does.
    pub reds: Vec<(String, bool, bool, bool)>,
}

/// What runs of the map's tests where `runs` says a test of its index
/// does.
fn counted(map: &Map, runs: impl Fn(usize) -> bool) -> Counted {
    let mut programs = BTreeSet::new();
    let mut counted = Counted::default();
    for (at, test) in map.tests.iter().enumerate() {
        if runs(at) {
            counted.tests += 1;
            counted.seconds += test.seconds;
            programs.insert(test.program());
        }
    }
    counted.programs = programs.len();
    counted
}

/// The block `lane`, from `base` to `handed` in the repository at `root`,
/// selected both ways by `map`, `reach` and `compiled`, and held against
/// its `reds` -- each its crate, its program's name and its full name.
///
/// # Errors
///
/// Git could not say the difference, a file's bytes or the base's tree;
/// the map is of another tree than the base; or a path changed is not in
/// the reach table.
pub fn block(
    root: &Path,
    (lane, base, handed): (&str, &str, &str),
    map: &Map,
    reach: &Reach,
    compiled: &Compiled,
    reds: &[(String, String, String)],
) -> Result<Backtested, Error> {
    let base_tree = String::from_utf8_lossy(&repository::asked(
        root,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{base}^{{tree}}"),
        ],
        None,
    )?)
    .trim()
    .to_owned();
    if base_tree != map.tree {
        return Err(Error::Tree {
            map: map.tree.clone(),
            base: base_tree,
        });
    }
    let difference = crate::unified::sided(root, base, handed)?;
    let mut asked = Vec::new();
    for file in &difference {
        let rust = |path: &Option<String>| {
            path.as_ref()
                .filter(|path| Path::new(path).extension().is_some_and(|end| end == "rs"))
                .cloned()
        };
        if let (Some(old), Some(new)) = (rust(&file.old), rust(&file.new)) {
            asked.push((false, old));
            asked.push((true, new));
        }
    }
    let objects: Vec<String> = asked
        .iter()
        .map(|(new, path)| format!("{}:{path}", if *new { handed } else { base }))
        .collect();
    let bytes: BTreeMap<(bool, String), Vec<u8>> = asked
        .into_iter()
        .zip(repository::objects(root, &objects)?)
        .collect();
    let changes = change::every(&difference, &bytes, compiled);
    // Every path the selection asks of is one of the changes', which the
    // crate-level answer below asks of first.
    let every: Vec<String> = changes
        .iter()
        .map(|change| change.path().to_owned())
        .collect();
    let crate_level = reach.of(&every)?.crates;
    let selection = select(&changes, map, &|paths: &[String]| {
        reach.of(paths).unwrap_or(Reached {
            crates: Crates::Every,
            readers: Crates::Every,
        })
    });
    let by_name: BTreeMap<(String, String, String), usize> = map
        .tests
        .iter()
        .enumerate()
        .filter_map(|(at, test)| {
            atomos_conformance::lists::identity::TestIdentity::of(&test.identity).map(|identity| {
                (
                    (
                        identity.crate_name,
                        identity.target.name.replace('-', "_"),
                        identity.test,
                    ),
                    at,
                )
            })
        })
        .collect();
    let backtested_reds = reds
        .iter()
        .map(|(crate_name, program, test)| {
            let at = by_name
                .get(&(crate_name.clone(), program.clone(), test.clone()))
                .copied();
            let crate_runs = crate_level.holds(crate_name);
            // A test the map does not hold runs wherever crate-level
            // `affected` runs its crate.
            let function_runs = at.map_or(crate_runs, |at| selection.runs(map, at));
            (
                format!("{crate_name}/{program}/{test}"),
                at.is_some(),
                crate_runs,
                function_runs,
            )
        })
        .collect();
    Ok(Backtested {
        lane: lane.to_owned(),
        files: difference.len(),
        in_bodies: changes
            .iter()
            .filter(|change| matches!(change, change::Change::Bodies { .. }))
            .count(),
        crate_level: counted(map, |at| crate_level.holds(&map.tests[at].crate_name())),
        function_level: counted(map, |at| selection.runs(map, at)),
        reds: backtested_reds,
    })
}

/// A figure of a block the report sums: its name, and how it is had.
type Figure = (&'static str, fn(&Backtested) -> f64);

/// The report of `blocks`: a line each, then the sums and the medians,
/// then every red the function-level selection misses.
#[must_use]
pub fn report(blocks: &[Backtested]) -> String {
    let mut said = String::from(
        "lane\tfiles\tin bodies\ttests crate-level\ttests function-level\tprograms crate-level\tprograms function-level\tseconds crate-level\tseconds function-level\treds\treds missed\n",
    );
    for block in blocks {
        let missed = block.reds.iter().filter(|red| red.2 && !red.3).count();
        let _ = writeln!(
            said,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{:.1}\t{:.1}\t{}\t{missed}",
            block.lane,
            block.files,
            block.in_bodies,
            block.crate_level.tests,
            block.function_level.tests,
            block.crate_level.programs,
            block.function_level.programs,
            block.crate_level.seconds,
            block.function_level.seconds,
            block.reds.len(),
        );
    }
    let sum = |of: fn(&Backtested) -> f64| blocks.iter().map(of).sum::<f64>();
    let median = |of: fn(&Backtested) -> f64| {
        let mut values: Vec<f64> = blocks.iter().map(of).collect();
        values.sort_by(f64::total_cmp);
        values.get(values.len() / 2).copied().unwrap_or(0.0)
    };
    #[expect(
        clippy::cast_precision_loss,
        reason = "counts of tests and programs, far below 2^52"
    )]
    let figures: [Figure; 6] = [
        ("tests crate-level", |block| block.crate_level.tests as f64),
        ("tests function-level", |block| {
            block.function_level.tests as f64
        }),
        ("programs crate-level", |block| {
            block.crate_level.programs as f64
        }),
        ("programs function-level", |block| {
            block.function_level.programs as f64
        }),
        ("seconds crate-level", |block| block.crate_level.seconds),
        ("seconds function-level", |block| {
            block.function_level.seconds
        }),
    ];
    let _ = writeln!(said, "\n{} block(s)", blocks.len());
    for (name, of) in figures {
        let _ = writeln!(said, "{name}: sum {:.1}, median {:.1}", sum(of), median(of));
    }
    let _ = writeln!(said, "\nreds the function-level selection misses:");
    for block in blocks {
        for (test, mapped, crate_runs, function_runs) in &block.reds {
            if *crate_runs && !function_runs {
                let _ = writeln!(
                    said,
                    "{}\t{test}\t{}",
                    block.lane,
                    if *mapped { "mapped" } else { "not mapped" }
                );
            }
        }
    }
    said
}
