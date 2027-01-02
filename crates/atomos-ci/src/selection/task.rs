// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask __selection`: the per-test function map measured, and the
//! choice of tests by it replayed over lanes' changes.

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::Invocation;
use atomos_output::Output;
use atomos_task_grammar::programs::{JOBS, MACHINE_BOUND};
use atomos_task_grammar::selection::{
    BLOCKS, MAP, MEASURE, REACH, RECORDING, REDS, RUN, TARGETS, TOOLS,
};

use super::backtest::{self, Reach};
use super::change::Compiled;
use super::map::Map;
use super::measure::{self, Setting};
use crate::deps::metadata::{self, Metadata};
use crate::process::Program;
use crate::programs::bound::MachineBound;
use crate::programs::recorded;
use crate::task::grammar::WITHIN;
use crate::task::{self, Misread, failed};

/// What `measure` was asked, as the tree read it.
struct Measure {
    /// The recording of the step.
    recorded: PathBuf,
    /// The file naming the test programs.
    programs: PathBuf,
    /// The list of the tests that need the machine's network.
    bound: PathBuf,
    /// Where the coverage runs are made.
    run: PathBuf,
    /// The coverage build's tools.
    tools: PathBuf,
    /// How many tests run at once.
    jobs: u64,
    /// The longest one test's run may take, in seconds.
    within: NonZeroU32,
    /// Where the map is written.
    map: PathBuf,
}

/// What `backtest` was asked, as the tree read it.
struct Backtest {
    /// The map.
    map: PathBuf,
    /// The lanes' changes.
    blocks: PathBuf,
    /// The crates each file reaches.
    reach: PathBuf,
    /// The reds the lanes' gates recorded.
    reds: PathBuf,
}

atomos_error::error! {
    /// Why the task could not do its work.
    #[derive(Debug)]
    enum Error {
        /// A file could not be read or written.
        #[error("{} could not be {what}", path.display())]
        File {
            /// It.
            path: PathBuf,
            /// Read or written.
            what: &'static str,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A count is none.
        #[error("{what} is {word:?}, not a whole number of at least one")]
        Count {
            /// What it counts.
            what: &'static str,
            /// The word given.
            word: String,
        },
        /// The recording could not be read.
        #[error(transparent)]
        Recorded(#[from] recorded::Error),
        /// The list of the tests that need the machine could not be read.
        #[error(transparent)]
        Bound(#[from] crate::programs::bound::Error),
        /// The measurement failed.
        #[error(transparent)]
        Measure(#[from] measure::Error),
        /// The map could not be read or written.
        #[error(transparent)]
        Map(#[from] super::map::Unread),
        /// The backtest failed.
        #[error(transparent)]
        Backtest(#[from] backtest::Error),
        /// Cargo could not say the workspace's graph.
        #[error(transparent)]
        Metadata(#[from] metadata::Error),
        /// A table's line is out of its form.
        #[error("{table}'s line {line} is out of its form: {misfit}")]
        Table {
            /// Which.
            table: &'static str,
            /// Its line.
            line: usize,
            /// What is wrong.
            misfit: atomos_tsv::Misfit,
        },
        /// The driver's own program cannot be named.
        #[error("the driver's own program cannot be named")]
        Driver(#[source] std::io::Error),
        /// The directory the task runs in cannot be named.
        #[error("the directory the task runs in cannot be named")]
        Directory(#[source] std::io::Error),
    }
}

/// The file at `path`, read.
fn read(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|source| Error::File {
        path: path.to_owned(),
        what: "read",
        source,
    })
}

/// The file at `path`, read as text.
fn text(path: &Path) -> Result<String, Error> {
    Ok(String::from_utf8_lossy(&read(path)?).into_owned())
}

/// A count of at least one, `count` as the tree read it.
fn at_least_one(what: &'static str, count: u64) -> Result<u64, Error> {
    if count > 0 {
        Ok(count)
    } else {
        Err(Error::Count {
            what,
            word: count.to_string(),
        })
    }
}

/// `cargo xtask __selection measure` or `backtest`, the command
/// `invocation` names, saying what it does through `output`: what the
/// process exits with.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let result = if std::ptr::eq(invocation.command(), &raw const MEASURE) {
        measured(
            &Measure {
                recorded: task::required(invocation, &RECORDING)?,
                programs: task::required(invocation, &TARGETS)?,
                bound: task::required(invocation, &MACHINE_BOUND)?,
                run: task::required(invocation, &RUN)?,
                tools: task::required(invocation, &TOOLS)?,
                jobs: task::required(invocation, &JOBS)?,
                within: task::required(invocation, &WITHIN)?,
                map: task::required(invocation, &MAP)?,
            },
            output,
        )
    } else {
        // `backtest`, the other command of this module's tree.
        backtested(
            &Backtest {
                map: task::required(invocation, &MAP)?,
                blocks: task::required(invocation, &BLOCKS)?,
                reach: task::required(invocation, &REACH)?,
                reds: task::required(invocation, &REDS)?,
            },
            output,
        )
    };
    Ok(match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => failed(output, &atomos_error::said(&error)),
    })
}

/// `__selection measure`.
fn measured(asked: &Measure, output: &Output) -> Result<(), Error> {
    let recorded = recorded::read(&asked.recorded)?;
    let programs: Vec<PathBuf> = text(&asked.programs)?
        .lines()
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .collect();
    let machine_bound = MachineBound::read(&asked.bound)?;
    let root = std::env::current_dir().map_err(Error::Directory)?;
    let setting = Setting {
        root,
        run: asked.run.clone(),
        tools: asked.tools.clone(),
        driver: std::env::current_exe().map_err(Error::Driver)?,
        jobs: usize::try_from(at_least_one("--jobs", asked.jobs)?).unwrap_or(usize::MAX),
        bound: Duration::from_secs(u64::from(asked.within.get())),
    };
    let measured = measure::measure(&recorded, &programs, &machine_bound, &setting, output)?;
    let whole = measured.tests.iter().filter(|test| test.whole).count();
    let compiled = measured
        .functions
        .iter()
        .filter(|function| function.compiled)
        .count();
    std::fs::write(&asked.map, measured.written()?).map_err(|source| Error::File {
        path: asked.map.clone(),
        what: "written",
        source,
    })?;
    output.answer(&format!(
        "{} test(s), {whole} of them run whole; {} function(s), {compiled} of them compiled; tree {}\n",
        measured.tests.len(),
        measured.functions.len(),
        measured.tree
    ));
    Ok(())
}

/// The crates whose code runs while the compiler builds, of the workspace
/// `metadata` says, its root `root`: every member a build script's edge
/// reaches, every procedural macro, and every member either links.
#[must_use]
pub fn compiled_of(metadata: &Metadata, root: &Path) -> Compiled {
    let edges = |id: &str| {
        metadata
            .resolve
            .nodes
            .iter()
            .find(|node| node.id == id)
            .map_or_else(Vec::new, |node| node.deps.clone())
    };
    let mut reached: Vec<String> = Vec::new();
    for node in &metadata.resolve.nodes {
        let procedural = metadata
            .package(&node.id)
            .is_some_and(metadata::Package::is_procedural_macro);
        if procedural {
            reached.push(node.id.clone());
        }
        for edge in &node.deps {
            if edge
                .dep_kinds
                .iter()
                .any(|kind| kind.kind.as_deref() == Some("build"))
            {
                reached.push(edge.pkg.clone());
            }
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    while let Some(id) = reached.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        reached.extend(
            edges(&id)
                .into_iter()
                .filter(metadata::Edge::is_built_in)
                .map(|edge| edge.pkg),
        );
    }
    let crates = seen
        .iter()
        .filter(|id| metadata.is_member(id))
        .filter_map(|id| metadata.package(id))
        .filter_map(|package| {
            let directory = Path::new(&package.manifest_path).parent()?;
            let relative = directory.strip_prefix(root).ok()?;
            Some(format!("{}/", relative.display()))
        })
        .collect();
    Compiled { crates }
}

/// `__selection backtest`.
fn backtested(asked: &Backtest, output: &Output) -> Result<(), Error> {
    let map = Map::read(&read(&asked.map)?)?;
    let reach = Reach::read(&text(&asked.reach)?)?;
    let root = std::env::current_dir().map_err(Error::Directory)?;
    let graph = metadata::asked(&root, "the workspace", &Program::cargo(), None)?;
    let compiled = compiled_of(&graph, &root);
    let table = |table: &'static str| {
        move |refused: atomos_tsv::Refused| Error::Table {
            table,
            line: refused.line,
            misfit: refused.misfit,
        }
    };
    let reds_text = text(&asked.reds)?;
    let mut red_rows: Vec<(String, (String, String, String))> = Vec::new();
    for row in backtest::REDS.rows(&reds_text) {
        let [lane, crate_name, program, test] = row.map_err(table("the reds"))?.values;
        red_rows.push((
            lane.to_owned(),
            (crate_name.to_owned(), program.to_owned(), test.to_owned()),
        ));
    }
    let blocks_text = text(&asked.blocks)?;
    let mut found = Vec::new();
    for row in backtest::BLOCKS.rows(&blocks_text) {
        let [lane, base, handed] = row.map_err(table("the blocks"))?.values;
        let reds: Vec<(String, String, String)> = red_rows
            .iter()
            .filter(|(of, _)| of == lane)
            .map(|(_, red)| red.clone())
            .collect();
        match backtest::block(&root, (lane, base, handed), &map, &reach, &compiled, &reds) {
            Ok(block) => found.push(block),
            Err(error) => output.note(&format!(
                "{lane}: not backtested: {}",
                atomos_error::said(&error)
            )),
        }
    }
    output.answer(&backtest::report(&found));
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Verifies: M0.614 (the crates whose code runs while the compiler
    //! builds are taken whole).

    use std::collections::BTreeSet;
    use std::path::Path;

    use super::compiled_of;
    use crate::deps::metadata;

    /// A package of `cargo metadata`'s answer: its name, its id, and its
    /// one target's kind.
    fn package(name: &str, kind: &str) -> String {
        format!(
            "{{\"id\":\"{name}\",\"name\":\"{name}\",\"version\":\"0.1.0\",\"source\":null,\
             \"manifest_path\":\"/w/crates/{name}/Cargo.toml\",\"targets\":[{{\"name\":\"{name}\",\
             \"kind\":[\"{kind}\"],\"src_path\":\"/w/crates/{name}/src/lib.rs\"}}]}}"
        )
    }

    /// An edge to `to`, declared under `kind` (none for `[dependencies]`).
    fn edge(to: &str, kind: &str) -> String {
        format!("{{\"pkg\":\"{to}\",\"name\":\"{to}\",\"dep_kinds\":[{{\"kind\":{kind}}}]}}")
    }

    // Technique: partition over the edges a member is reached by -- a
    // build script's, a procedural macro's own, one a built crate links, a
    // development one alone -- and over members and the registry's crates;
    // oracle: cargo's own kinds of dependency.
    #[test]
    fn the_crates_a_build_script_or_a_procedural_macro_links_are_compiled() {
        let packages = [
            package("m", "lib"),
            package("b", "lib"),
            package("c", "lib"),
            package("p", "proc-macro"),
            package("d", "lib"),
            package("e", "lib"),
        ]
        .join(",");
        let nodes = [
            format!(
                "{{\"id\":\"m\",\"deps\":[{},{}]}}",
                edge("b", "\"build\""),
                edge("c", "\"build\"")
            ),
            format!("{{\"id\":\"b\",\"deps\":[{}]}}", edge("c", "null")),
            "{\"id\":\"c\",\"deps\":[]}".to_owned(),
            format!("{{\"id\":\"p\",\"deps\":[{}]}}", edge("e", "null")),
            format!(
                "{{\"id\":\"d\",\"deps\":[{},{}]}}",
                edge("c", "\"dev\""),
                edge("m", "null")
            ),
            "{\"id\":\"e\",\"deps\":[]}".to_owned(),
        ]
        .join(",");
        let answer = format!(
            "{{\"packages\":[{packages}],\"workspace_members\":[\"m\",\"b\",\"c\",\"p\",\"d\"],\
             \"resolve\":{{\"nodes\":[{nodes}]}}}}"
        );
        let graph = metadata::read(answer.as_bytes()).expect("cargo's answer");
        let compiled = compiled_of(&graph, Path::new("/w"));
        assert_eq!(
            compiled.crates,
            BTreeSet::from([
                "crates/b/".to_owned(),
                "crates/c/".to_owned(),
                "crates/p/".to_owned()
            ])
        );
    }
}
