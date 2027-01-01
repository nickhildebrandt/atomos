// SPDX-License-Identifier: Apache-2.0

//! The continuous mutation job: `cargo xtask __mutation run <results>`
//! runs one part of the workspace's mutants, the next its plan names, and
//! records it in the results directory (decision 0059 as amended
//! 2026-12-23: mutation across all of atomos, everywhere, toward 100 %).
//!
//! **The plan** is every crate of the workspace, in the order of the risk
//! a mutant of it left untested carries ([`Class`]): the crates that hold
//! the core first (§7, `ci/core-paths.tsv`), then those that choose or use
//! cryptography -- `atomos-cryptography` and every crate that depends on it
//! directly -- then the readers of what comes from outside, the crates the
//! fuzz targets read with, then the rest; by name within a class. The
//! owner's words were "security and data first"; the core goes before
//! them because it is where decision 0059 and §7 already ask every mutant
//! caught, and it holds the security- and data-critical code of the
//! others' kinds -- the configuration's validation, the keys, the
//! readers of archives and images. A crate's mutants are
//! cut into parts of at most [`crate::mutation::PART`], so that a part is
//! hours, not days, and a stopped run loses one part at most.
//!
//! **Incremental by content.** A crate's mutants are run again only where
//! what decides them changed: its [`key`], the one key of a verdict on
//! mutants the mutation stage's units take too
//! ([`crate::mutation::units::key`]) -- Git's name of the trees of the
//! crate and of every crate of the workspace it depends on, the
//! workspace's manifest, the lock file, cargo's configuration,
//! `.cargo/mutants.toml`, the toolchain's pin and what the crates' sources
//! name beyond their trees. A part
//! recorded at the crate's key is done; a crate every part of which is
//! done at its key is passed over. So a round after a move of `develop`
//! runs only the crates the move reached, the riskiest first, and a crate
//! whose key never changes is run once.
//!
//! **The record** is the results' `mutation.tsv` ([`Ran`]): a line a part
//! run, appended whole when it ends, with the crate's key and what it
//! tested. A part whose baseline failed is done at its key too -- run
//! again it would fail again -- and so is one that came to no result (it
//! ran past its time, or cargo-mutants ended it before its end), which run
//! again would lose its hours again: the crate is passed over, and says so
//! in the record, in the step's failure and in the import, until its key
//! moves. Each part's results are kept as every
//! mutation run's ([`super::results`], [`super::runs`]): its directory
//! named `<crate>.<part>of<parts>-<revision>-<time>`.
//!
//! **Many machines.** `cargo xtask __mutation run <results> <i>/<n>`
//! takes the crates of the plan whose place in it is `i` modulo `n`: so
//! the gate machines, each at a share of its own,
//! never run the same part twice. The job runs at the least priority a
//! machine has (`CPUWeight=idle`, `Nice=19`, `IOSchedulingClass=idle` in
//! its unit, docs/ci.md "Mutation"), so that a gate is never slowed by it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use atomos_conformance::coverage::CORE;
use jiff::Timestamp;

use super::tables::Second;
use crate::deps::metadata::{self, Metadata};
use crate::mutation::{self, Part, Scope, Tally, Verdict, Work};
use crate::process::Program;

/// The record's file in the results directory.
pub const RECORD: &str = "mutation.tsv";

/// The crate every use of cryptography goes through (§4).
pub const CRYPTOGRAPHY: &str = "atomos-cryptography";

/// Why a crate stands where the plan puts it: the risk a mutant of it left
/// untested carries, the gravest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// It holds a file of the core (§7): where a silent mistake is
    /// expensive.
    Core,
    /// It chooses or uses cryptography -- it is `atomos-cryptography`, or
    /// depends on it directly: the vault, signatures, updates, login.
    Security,
    /// It reads what comes from outside: a fuzz target reads with it.
    Data,
    /// Any other.
    Other,
}

impl Class {
    /// The class as the record and a person read it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Security => "security",
            Self::Data => "data",
            Self::Other => "other",
        }
    }
}

/// A crate of the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    /// Its name.
    pub name: String,
    /// Its class.
    pub class: Class,
    /// Its directory and those of every crate of the workspace it depends
    /// on, of any kind, from the repository's root; its own first.
    pub trees: Vec<String>,
}

/// The plan: every member of the workspace `workspace`, whose root is
/// `root`, classed by the core's `paths` and by what the fuzz targets'
/// workspace `fuzz` reads with, in the plan's order.
#[must_use]
pub fn planned(workspace: &Metadata, fuzz: &Metadata, root: &Path, paths: &[&str]) -> Vec<Planned> {
    let read_by_fuzz: BTreeSet<String> = fuzz
        .resolve
        .nodes
        .iter()
        .filter(|node| fuzz.is_member(&node.id))
        .flat_map(|node| node.deps.iter())
        .filter_map(|edge| fuzz.package(&edge.pkg))
        .filter(|package| package.source.is_none())
        .map(|package| package.name.clone())
        .collect();
    let direct = |name: &str| -> bool {
        workspace
            .packages
            .iter()
            .find(|package| package.name == name && workspace.is_member(&package.id))
            .and_then(|package| {
                workspace
                    .resolve
                    .nodes
                    .iter()
                    .find(|node| node.id == package.id)
            })
            .is_some_and(|node| {
                node.deps.iter().any(|edge| {
                    workspace
                        .package(&edge.pkg)
                        .is_some_and(|dependency| dependency.name == CRYPTOGRAPHY)
                })
            })
    };
    let mut plan: Vec<Planned> = mutation::units::closures(workspace, root)
        .into_iter()
        .map(|closure| {
            let own = &closure.directory;
            let class = if paths
                .iter()
                .any(|path| path.starts_with(&format!("{own}/")))
            {
                Class::Core
            } else if closure.name == CRYPTOGRAPHY || direct(&closure.name) {
                Class::Security
            } else if read_by_fuzz.contains(&closure.name) {
                Class::Data
            } else {
                Class::Other
            };
            Planned {
                name: closure.name,
                class,
                trees: closure.trees,
            }
        })
        .collect();
    plan.sort_by(|one, other| (one.class, &one.name).cmp(&(other.class, &other.name)));
    plan
}

/// What a part of a crate came to, as the record keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kept {
    /// It tested mutants.
    Tested {
        /// Caught.
        caught: usize,
        /// Survived.
        missed: usize,
        /// Ran into their time: caught.
        timeout: usize,
        /// Did not compile.
        unviable: usize,
    },
    /// The crate, unchanged, did not build or pass its tests.
    BaselineFailed,
    /// The part came to no result: it ran past its time, cargo-mutants
    /// ended it before its end, or its results were out of their form.
    Unfinished,
    /// The crate has no mutant to test.
    Empty,
}

/// A part of a crate run, as the record keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ran {
    /// When it ended.
    pub ended: Second,
    /// The crate.
    pub package: String,
    /// The crate's key when it ran.
    pub key: String,
    /// The part.
    pub part: Part,
    /// The revision it ran at.
    pub revision: String,
    /// What it came to.
    pub kept: Kept,
}

/// The columns of a line of the record, in their order.
const RECORD_FORM: atomos_tsv::Form<10> = atomos_tsv::Form::new([
    "ended", "crate", "key", "part", "revision", "outcome", "caught", "missed", "timeout",
    "unviable",
]);

impl Ran {
    /// The run as a line of the record, its end included: its end, the
    /// crate, the key, the part, the revision, the outcome -- `tested`,
    /// `baseline-failed`, `unfinished` or `empty` -- and the caught,
    /// missed, timed-out and unviable mutants.
    ///
    /// # Errors
    ///
    /// [`atomos_tsv::Unwritable`]: a crate or a key no line may hold --
    /// empty, or with a tab or a line's end in it.
    pub fn line(&self) -> Result<String, atomos_tsv::Unwritable> {
        let (word, counts) = match self.kept {
            Kept::Tested {
                caught,
                missed,
                timeout,
                unviable,
            } => ("tested", [caught, missed, timeout, unviable]),
            Kept::BaselineFailed => ("baseline-failed", [0; 4]),
            Kept::Unfinished => ("unfinished", [0; 4]),
            Kept::Empty => ("empty", [0; 4]),
        };
        let [caught, missed, timeout, unviable] = counts.map(|count| count.to_string());
        let mut line = RECORD_FORM.write([
            &self.ended.to_string(),
            &self.package,
            &self.key,
            &self.part.to_string(),
            &self.revision,
            word,
            &caught,
            &missed,
            &timeout,
            &unviable,
        ])?;
        line.push('\n');
        Ok(line)
    }
}

atomos_error::error! {
    /// A line of the record that says no run.
    #[error("line {line} of the mutation record is no run: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Misread {
        /// The line, from one.
        pub line: usize,
        /// What is wrong with it.
        pub why: String,
    }
}

/// The runs the record `text` holds, in its order; a blank line is none.
///
/// # Errors
///
/// The first line that is no run, by its number from one, and why.
pub fn read(text: &str) -> Result<Vec<Ran>, Misread> {
    let mut runs = Vec::new();
    for row in RECORD_FORM.rows(text) {
        let row = row.map_err(|refused| Misread {
            line: refused.line,
            why: atomos_error::said(&refused.misfit),
        })?;
        let wrong = |why: &str| Misread {
            line: row.line,
            why: why.to_owned(),
        };
        let [
            ended,
            package,
            key,
            part,
            revision,
            word,
            caught,
            missed,
            timeout,
            unviable,
        ] = row.values;
        let count = |count: &str| {
            count
                .parse::<usize>()
                .map_err(|_| wrong("a count that is no whole number"))
        };
        let part = part
            .split_once('/')
            .and_then(|(index, count)| {
                Some(Part {
                    index: index.parse().ok()?,
                    count: count.parse().ok()?,
                })
            })
            .filter(|part| part.index < part.count.max(1))
            .ok_or_else(|| wrong("a part that is no `<index>/<count>` below its count"))?;
        let kept = match word {
            "tested" => Kept::Tested {
                caught: count(caught)?,
                missed: count(missed)?,
                timeout: count(timeout)?,
                unviable: count(unviable)?,
            },
            "baseline-failed" | "unfinished" | "empty" => {
                for each in [caught, missed, timeout, unviable] {
                    count(each)?;
                }
                match word {
                    "baseline-failed" => Kept::BaselineFailed,
                    "unfinished" => Kept::Unfinished,
                    _ => Kept::Empty,
                }
            }
            _ => return Err(wrong("an outcome that is none of the record's four")),
        };
        if !super::is_revision(revision) {
            return Err(wrong("a revision not of seven to forty hexadecimal digits"));
        }
        runs.push(Ran {
            ended: Second::read(ended).ok_or_else(|| {
                wrong("a time not written YYYY-MM-DDTHH:MM:SSZ, a whole second of UTC")
            })?,
            package: package.to_owned(),
            key: key.to_owned(),
            part,
            revision: revision.to_owned(),
            kept,
        });
    }
    Ok(runs)
}

/// What the plan asks for next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// A part of a crate, at its key.
    Part {
        /// The crate.
        package: String,
        /// Its key.
        key: String,
        /// The part.
        part: Part,
    },
    /// A crate not yet run at its key: how many parts its mutants make is
    /// to be counted first.
    Count {
        /// The crate.
        package: String,
        /// Its key.
        key: String,
    },
    /// Every crate is done at its key.
    Done,
}

/// The next part of `keyed` -- the plan's crates in its order, each with
/// its key -- that `records` does not hold done at its crate's key; a
/// crate one of whose parts failed its baseline, or came to no result, at
/// its key is passed over.
#[must_use]
pub fn next(keyed: &[(String, String)], records: &[Ran]) -> Next {
    for (package, key) in keyed {
        let at_key: Vec<&Ran> = records
            .iter()
            .filter(|ran| &ran.package == package && &ran.key == key)
            .collect();
        let Some(first) = at_key.first() else {
            return Next::Count {
                package: package.clone(),
                key: key.clone(),
            };
        };
        // A baseline that failed at the key fails for every part of it, and
        // a part that came to no result would lose its hours again: the
        // crate is passed over until its key moves.
        if at_key
            .iter()
            .any(|ran| matches!(ran.kept, Kept::BaselineFailed | Kept::Unfinished))
        {
            continue;
        }
        let count = first.part.count;
        let done: BTreeSet<usize> = at_key
            .iter()
            .filter(|ran| ran.part.count == count)
            .map(|ran| ran.part.index)
            .collect();
        if let Some(index) = (0..count).find(|index| !done.contains(index)) {
            return Next::Part {
                package: package.clone(),
                key: key.clone(),
                part: Part { index, count },
            };
        }
    }
    Next::Done
}

/// A crate's pass: every part of it done at one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pass {
    /// The crate.
    pub package: String,
    /// The revision its newest part ran at.
    pub revision: String,
    /// When its newest part ended.
    pub ended: Second,
    /// What its parts tested together, survivors counted.
    pub caught: usize,
    /// Survived.
    pub missed: usize,
    /// Ran into their time.
    pub timeout: usize,
    /// Did not compile.
    pub unviable: usize,
    /// The newest run of each of its parts, by their index: where a
    /// module's mutants are counted from (roadmap M0.133).
    pub parts: Vec<Ran>,
}

impl Pass {
    /// Its score ([`super::tables::scores::of`]).
    #[must_use]
    pub fn score(&self) -> Option<u32> {
        super::tables::scores::of(self.caught, self.missed, self.timeout)
    }
}

/// Each crate's newest complete pass in `records`: of the keys at which
/// every part of the crate tested -- none failing its baseline -- the one
/// whose last part ended last.
#[must_use]
pub fn passes(records: &[Ran]) -> Vec<Pass> {
    let mut by_key: BTreeMap<(&str, &str), Vec<&Ran>> = BTreeMap::new();
    for ran in records {
        by_key
            .entry((ran.package.as_str(), ran.key.as_str()))
            .or_default()
            .push(ran);
    }
    let mut newest: BTreeMap<&str, Pass> = BTreeMap::new();
    for ((package, _), runs) in by_key {
        let count = runs[0].part.count;
        // The newest run of each part.
        let mut parts: BTreeMap<usize, &Ran> = BTreeMap::new();
        for ran in runs.iter().filter(|ran| ran.part.count == count) {
            let kept = parts.entry(ran.part.index).or_insert(ran);
            if ran.ended > kept.ended {
                *kept = ran;
            }
        }
        if count == 0 || parts.len() != count {
            continue;
        }
        let mut pass = Pass {
            package: package.to_owned(),
            revision: String::new(),
            ended: Second::containing(Timestamp::MIN),
            caught: 0,
            missed: 0,
            timeout: 0,
            unviable: 0,
            parts: parts.values().map(|ran| (*ran).clone()).collect(),
        };
        let mut whole = true;
        for ran in parts.values() {
            match ran.kept {
                Kept::Tested {
                    caught,
                    missed,
                    timeout,
                    unviable,
                } => {
                    pass.caught = pass.caught.saturating_add(caught);
                    pass.missed = pass.missed.saturating_add(missed);
                    pass.timeout = pass.timeout.saturating_add(timeout);
                    pass.unviable = pass.unviable.saturating_add(unviable);
                }
                Kept::BaselineFailed | Kept::Unfinished | Kept::Empty => whole = false,
            }
            if ran.ended >= pass.ended {
                pass.ended = ran.ended;
                pass.revision.clone_from(&ran.revision);
            }
        }
        if whole
            && newest
                .get(package)
                .is_none_or(|kept| pass.ended > kept.ended)
        {
            newest.insert(package, pass);
        }
    }
    newest.into_values().collect()
}

atomos_error::error! {
    /// Why `cargo xtask __mutation run` failed.
    #[derive(Debug)]
    pub enum Failure {
        /// A file of the checkout or the results could not be read or written.
        #[error("{} could not be read or written", path.display())]
        File {
            /// It.
            path: PathBuf,
            /// What the file system answered.
            #[source]
            source: std::io::Error,
        },
        /// The record is out of its form.
        #[error("{} is out of its form", path.display())]
        Record {
            /// It.
            path: PathBuf,
            /// Where.
            #[source]
            misread: Misread,
        },
        /// The core's list is out of its form.
        #[error("{} is out of its form", path.display())]
        Core {
            /// It.
            path: PathBuf,
            /// Its first row out of the form.
            #[source]
            refused: atomos_tsv::Refused,
        },
        /// A run no line of the record can hold.
        #[error("the run cannot be written as a line of the record")]
        Unwritable(#[source] atomos_tsv::Unwritable),
        /// Cargo could not say the workspace's graph.
        #[error("the workspace's graph could not be read")]
        Graph(#[from] metadata::Error),
        /// A program could not be run, or refused: what it was and what it
        /// said.
        #[error("{program} failed: {said}")]
        Program {
            /// The program, as a person types it.
            program: String,
            /// What it said, or why it could not run.
            said: String,
        },
        /// The machine has no room for a copy of the checkout, or could not
        /// say its room.
        #[error("no copy of the checkout could be built")]
        Room(#[source] mutation::Error),
        /// The jobserver the copies' builds would draw from could not be made.
        #[error("no jobserver could be made")]
        Jobserver(#[source] atomos_syscall_process::jobserver::Error),
    }
}

/// The checkout a step works in, and what every program it asks is given
/// besides the job's own environment.
#[derive(Debug, Clone, Copy)]
pub struct Checkout<'a> {
    /// The repository's root.
    pub root: &'a Path,
    /// The variables each program is given: none for the job, and a
    /// test's stand-ins on `PATH` and as `CARGO` for its tests.
    pub environment: &'a [(String, String)],
}

impl Checkout<'_> {
    /// `program`, in the root, with the environment.
    fn within(&self, program: Program) -> Program {
        self.environment
            .iter()
            .fold(program.current_dir(self.root), |program, (name, value)| {
                program.env(name, value)
            })
    }

    /// Cargo: the one the environment names as `CARGO`, else the job's.
    fn cargo(&self) -> Program {
        let cargo = self
            .environment
            .iter()
            .find(|(name, _)| name == "CARGO")
            .map_or_else(Program::cargo, |(_, cargo)| Program::cargo_at(cargo));
        self.within(cargo)
    }
}

/// A file at `path` that could not be read or written: the failure, of
/// what the file system answered.
fn at(path: &Path) -> impl FnOnce(std::io::Error) -> Failure + '_ {
    move |source| Failure::File {
        path: path.to_owned(),
        source,
    }
}

/// `program` run to its end within `within`: what it said on its standard
/// output.
fn asked(program: &Program, within: Duration) -> Result<String, Failure> {
    let failed = |said: String| Failure::Program {
        program: program.said(),
        said,
    };
    let said = program
        .output(within)
        .map_err(|error| failed(atomos_error::said(&error)))?;
    if !said.exit.success() {
        return Err(failed(
            String::from_utf8_lossy(&said.errors).trim().to_owned(),
        ));
    }
    Ok(String::from_utf8_lossy(&said.output).into_owned())
}

/// The key of `planned` in `checkout`: the shared key of a verdict on a
/// crate's mutants ([`mutation::units::key`]) over its closure's trees,
/// what decides them and what they read beyond them, as `HEAD` holds them,
/// of no change -- every mutant of the crate.
///
/// # Errors
///
/// Git could not be asked, or refused.
pub fn key(checkout: &Checkout<'_>, planned: &Planned) -> Result<String, Failure> {
    mutation::units::key(
        checkout.root,
        checkout.environment,
        "HEAD",
        &planned.trees,
        &[],
    )
    .map(|key| key.as_text().to_owned())
    .map_err(|error| Failure::Program {
        program: "git".to_owned(),
        said: atomos_error::said(&error),
    })
}

/// The plan of `checkout`, the share `machine` (`i`, `n`) of
/// it where one is named.
///
/// # Errors
///
/// The core's list, or the graph of either workspace, could not be read.
pub fn plan_of(
    checkout: &Checkout<'_>,
    machine: Option<(usize, usize)>,
) -> Result<Vec<Planned>, Failure> {
    let root = checkout.root;
    let listed = root.join(CORE);
    let list = std::fs::read_to_string(&listed).map_err(at(&listed))?;
    let paths = mutation::core(&list).map_err(|refused| Failure::Core {
        path: listed.clone(),
        refused,
    })?;
    // The graph is asked offline, as the deps stage asks it, of every
    // target's crates: each fetched first, as the copies' builds need
    // them too.
    for manifest in ["Cargo.toml", "fuzz/Cargo.toml"] {
        asked(
            &checkout
                .cargo()
                .args(["fetch", "--manifest-path", manifest]),
            Duration::from_mins(30),
        )?;
    }
    let workspace = metadata::asked(root, "the workspace", &checkout.cargo(), None)?;
    let fuzz = metadata::asked(
        &root.join("fuzz"),
        "the fuzz targets",
        &checkout.cargo(),
        None,
    )?;
    let plan = planned(&workspace, &fuzz, root, &paths);
    Ok(match machine {
        None => plan,
        Some((index, count)) => plan
            .into_iter()
            .enumerate()
            .filter(|(place, _)| place % count == index)
            .map(|(_, planned)| planned)
            .collect(),
    })
}

/// The next part of `checkout` that the record `records` does
/// not hold done, the share `machine` of the plan where one is named:
/// each crate's key taken only until one is not done.
///
/// # Errors
///
/// The plan or a key could not be made.
pub fn next_of(
    checkout: &Checkout<'_>,
    machine: Option<(usize, usize)>,
    records: &[Ran],
) -> Result<Next, Failure> {
    for planned in plan_of(checkout, machine)? {
        let keyed = [(planned.name.clone(), key(checkout, &planned)?)];
        let next = next(&keyed, records);
        if next != Next::Done {
            return Ok(next);
        }
    }
    Ok(Next::Done)
}

/// How many mutants cargo-mutants lists of `package` in `checkout`, the
/// ones `.cargo/mutants.toml` leaves out left out.
///
/// # Errors
///
/// cargo-mutants could not list them.
pub fn listed(checkout: &Checkout<'_>, package: &str) -> Result<usize, Failure> {
    let said = asked(
        &checkout
            .cargo()
            .args(["mutants", "--list", "--package", package]),
        Duration::from_mins(10),
    )?;
    Ok(said.lines().filter(|line| !line.is_empty()).count())
}

/// The record of the results directory `results`, read; none where there
/// is none yet.
///
/// # Errors
///
/// It could not be read, or is out of its form.
pub fn record(results: &Path) -> Result<Vec<Ran>, Failure> {
    let path = results.join(RECORD);
    match std::fs::read_to_string(&path) {
        Ok(text) => read(&text).map_err(|misread| Failure::Record { path, misread }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(source) => Err(Failure::File { path, source }),
    }
}

/// `ran` appended to the record of `results` in one write, as `O_APPEND`
/// keeps it whole beside another's; the directory made where it is not.
///
/// # Errors
///
/// What the file system answered.
pub fn recorded(results: &Path, ran: &Ran) -> Result<(), Failure> {
    let path = results.join(RECORD);
    let line = ran.line().map_err(Failure::Unwritable)?;
    std::fs::create_dir_all(results)
        .and_then(|()| super::appended(&path, &line))
        .map_err(|source| Failure::File { path, source })
}

/// The part `part` of `package`'s mutants, at `key` and `revision`, run in
/// `checkout` on `cores`, its results kept under `results`:
/// what it came to, recorded.
///
/// # Errors
///
/// A directory, the run or the record could not be made.
pub fn run_part(
    checkout: &Checkout<'_>,
    results: &Path,
    package: &str,
    key: &str,
    part: Part,
    revision: &str,
    cores: usize,
) -> Result<Ran, Failure> {
    let began = Timestamp::now();
    let name = format!(
        "{package}.{}of{}-{revision}-{}",
        part.index,
        part.count,
        began.strftime("%Y%m%dT%H%M")
    );
    let kept = results.join("mutants").join(&name);
    std::fs::create_dir_all(&kept).map_err(at(&kept))?;
    let log_path = kept.join("run.log");
    let log = File::create(&log_path).map_err(at(&log_path))?;
    let var = Path::new("/var/tmp");
    let work = Work::made(var).map_err(at(var))?;
    let setting = crate::replay::Setting {
        root: checkout.root.to_owned(),
        build: checkout.root.join(crate::replay::BUILD),
        environment: checkout.environment.to_vec(),
        jobserver: Some(
            atomos_syscall_process::jobserver::Server::new_in(&kept, 1)
                .map_err(Failure::Jobserver)?,
        ),
        stop: Arc::new(atomos_syscall_process::supervision::Stop::new()),
    };
    let scope = Scope::Part {
        package: package.to_owned(),
        part,
    };
    let parent = checkout.root.join(mutation::COPIES);
    std::fs::create_dir_all(&parent).map_err(at(&parent))?;
    // A part is one unit: the copies one unit is judged in at the most.
    let copies = mutation::room(&setting, &parent, cores)
        .map_err(Failure::Room)?
        .min(mutation::MOST_COPIES);
    // HEAD's commit, the one its key was told at: what the working tree
    // holds beside it is no part of the part.
    let commit = mutation::head(&setting).map_err(Failure::Room)?;
    let made = mutation::Copies::made(&setting, &parent, copies).map_err(Failure::Room)?;
    made.at(&setting, &commit).map_err(Failure::Room)?;
    let outputs: Vec<PathBuf> = (0..copies)
        .map(|copy| work.path().join("out").join(copy.to_string()))
        .collect();
    let unchanged = work.path().join("change.diff");
    let asked = mutation::Asked {
        scope: &scope,
        paths: &[],
        diff: &unchanged,
        work: &work,
        within: mutation::WHOLE_WITHIN,
    };
    let waited = mutation::mutated(&setting, &log, &asked, made.each(), &outputs);
    drop(made);
    // A list cargo-mutants did not write is a list of none.
    mutation::gathered(&outputs, &kept).map_err(at(&kept))?;
    let program = || format!("cargo mutants over {}", scope.said());
    let mut unfinished = None;
    let named = scope.said();
    let kept_as = match mutation::concluded(waited, mutation::WHOLE_WITHIN, &named, &outputs) {
        Ok(Verdict::Caught(tally) | Verdict::Survived(tally)) => tested(&tally),
        Ok(Verdict::BaselineFailed(_)) => Kept::BaselineFailed,
        Ok(Verdict::Nothing) => Kept::Empty,
        // Cut short -- past its time, a status that ends no run, a signal
        // -- or out of its form: recorded, so that the plan passes over
        // the crate until its key moves rather than lose the part's hours
        // again at every start.
        Ok(Verdict::Unfinished(why)) => {
            unfinished = Some(why);
            Kept::Unfinished
        }
        // The job asked to end: nothing recorded, the part asked for again
        // at the next start.
        Err((_, lines)) => {
            return Err(Failure::Program {
                program: program(),
                said: lines.join("; "),
            });
        }
    };
    let ran = Ran {
        ended: Second::containing(Timestamp::now()),
        package: package.to_owned(),
        key: key.to_owned(),
        part,
        revision: revision.to_owned(),
        kept: kept_as,
    };
    recorded(results, &ran)?;
    match unfinished {
        Some(why) => Err(Failure::Program {
            program: program(),
            said: format!(
                "{why}; recorded as unfinished at the crate's key, which the plan passes over \
                 until the key moves"
            ),
        }),
        None => Ok(ran),
    }
}

/// What the record keeps of `tally`.
fn tested(tally: &Tally) -> Kept {
    Kept::Tested {
        caught: tally.caught,
        missed: tally.missed.len(),
        timeout: tally.timeout.len(),
        unviable: tally.unviable,
    }
}

/// What a step came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stepped {
    /// A part run and recorded, or a crate's parts counted: what, said.
    Ran(String),
    /// Every crate of the plan done at its key: said. Nothing comes to do
    /// until the checkout moves.
    Done(String),
}

/// One step of the job in `checkout`, its results in
/// `results`, the share `machine` of the plan where one is named, on
/// `cores`: a part run and recorded, a crate's parts counted, or nothing
/// left to do. What it did, said.
///
/// # Errors
///
/// What kept it from its step.
pub fn step(
    checkout: &Checkout<'_>,
    results: &Path,
    machine: Option<(usize, usize)>,
    cores: usize,
) -> Result<Stepped, Failure> {
    let records = record(results)?;
    let revision = asked(
        &checkout.within(Program::new("git").args(["rev-parse", "--short=8", "HEAD"])),
        Duration::from_mins(1),
    )?
    .trim()
    .to_owned();
    match next_of(checkout, machine, &records)? {
        Next::Done => Ok(Stepped::Done(format!(
            "every crate of the plan is done at its key, at {revision}: nothing to mutate"
        ))),
        Next::Count { package, key } => {
            let mutants = listed(checkout, &package)?;
            if mutants == 0 {
                let ran = Ran {
                    ended: Second::containing(Timestamp::now()),
                    package: package.clone(),
                    key,
                    part: Part { index: 0, count: 0 },
                    revision,
                    kept: Kept::Empty,
                };
                recorded(results, &ran)?;
                return Ok(Stepped::Ran(format!(
                    "{package}: no mutant to test, recorded"
                )));
            }
            let part = Part {
                index: 0,
                count: Part::count_for(mutants),
            };
            said_run(&run_part(
                checkout, results, &package, &key, part, &revision, cores,
            )?)
            .map(Stepped::Ran)
        }
        Next::Part { package, key, part } => said_run(&run_part(
            checkout, results, &package, &key, part, &revision, cores,
        )?)
        .map(Stepped::Ran),
    }
}

/// What a part run says of itself; a part whose baseline failed is a
/// failure of the job, so that its unit says so loudly.
fn said_run(ran: &Ran) -> Result<String, Failure> {
    match ran.kept {
        Kept::Tested {
            caught,
            missed,
            timeout,
            unviable,
        } => Ok(format!(
            "{} part {}: {caught} caught, {timeout} by running out of time, {unviable} \
             unviable, {missed} survived, at {}",
            ran.package, ran.part, ran.revision
        )),
        Kept::Empty => Ok(format!(
            "{} part {}: no mutant to test, at {}",
            ran.package, ran.part, ran.revision
        )),
        // Said by the part's run itself, which fails the step.
        Kept::Unfinished => Ok(format!(
            "{} part {}: unfinished, at {}",
            ran.package, ran.part, ran.revision
        )),
        Kept::BaselineFailed => Err(Failure::Program {
            program: format!(
                "cargo mutants --package {} --shard {}",
                ran.package, ran.part
            ),
            said: format!(
                "the crate, unchanged, did not build or pass its tests at {}: no mutant was \
                 tested; the part is done at the crate's key until it moves",
                ran.revision
            ),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use proptest::prelude::*;

    use super::{
        CORE, Checkout, Class, Failure, Kept, Next, Pass, Planned, Ran, key, listed, next, passes,
        plan_of, planned, read, record, recorded, run_part,
    };
    use crate::deps::metadata;
    use crate::mutation::Part;

    /// A member of the fixture's workspace: its ID, name and directory.
    fn package(name: &str, source: &str) -> String {
        format!(
            r#"{{"id": "{name} 1", "name": "{name}", "version": "0.1.0", "source": {source},
                 "manifest_path": "/r/crates/{name}/Cargo.toml"}}"#
        )
    }

    /// The fixture's workspace: a core crate, the cryptography crate and
    /// one that uses it, one the fuzz targets read with, one depending on
    /// the core crate, and a registry crate that is no member.
    fn workspace() -> metadata::Metadata {
        let names = [
            "atomos-dhcp",
            "atomos-cryptography",
            "atomos-vault",
            "atomos-yaml",
            "atomos-cli",
        ];
        let packages: Vec<String> = names
            .iter()
            .map(|name| package(name, "null"))
            .chain([package("serde", r#""registry""#)])
            .collect();
        let members: Vec<String> = names.iter().map(|name| format!(r#""{name} 1""#)).collect();
        let text = format!(
            r#"{{"packages": [{}], "workspace_members": [{}], "resolve": {{"nodes": [
                {{"id": "atomos-dhcp 1", "deps": [{{"pkg": "serde 1", "name": "serde", "dep_kinds": [{{"kind": null}}]}}, {{"pkg": "atomos-cryptography 1", "name": "atomos_cryptography", "dep_kinds": [{{"kind": null}}]}}]}},
                {{"id": "atomos-cryptography 1"}},
                {{"id": "atomos-vault 1", "deps": [{{"pkg": "atomos-cryptography 1", "name": "atomos_cryptography", "dep_kinds": [{{"kind": null}}]}}, {{"pkg": "serde 1", "name": "serde", "dep_kinds": [{{"kind": null}}]}}]}},
                {{"id": "atomos-yaml 1"}},
                {{"id": "atomos-cli 1", "deps": [{{"pkg": "atomos-vault 1", "name": "atomos_vault", "dep_kinds": [{{"kind": null}}]}}, {{"pkg": "atomos-dhcp 1", "name": "atomos_dhcp", "dep_kinds": [{{"kind": null}}]}}]}},
                {{"id": "serde 1"}}
            ]}}}}"#,
            packages.join(","),
            members.join(",")
        );
        metadata::read(text.as_bytes()).expect("the fixture's form")
    }

    /// The fuzz targets' workspace of the fixture: it reads with
    /// atomos-yaml and with the registry's serde.
    fn fuzz() -> metadata::Metadata {
        let text = format!(
            r#"{{"packages": [{}, {}, {}], "workspace_members": ["fuzz 1"], "resolve": {{"nodes": [
                {{"id": "fuzz 1", "deps": [{{"pkg": "atomos-yaml 1", "name": "atomos_yaml", "dep_kinds": [{{"kind": null}}]}}, {{"pkg": "serde 1", "name": "serde", "dep_kinds": [{{"kind": null}}]}}]}}
            ]}}}}"#,
            package("fuzz", "null"),
            package("atomos-yaml", "null"),
            package("serde", r#""registry""#)
        );
        metadata::read(text.as_bytes()).expect("the fixture's form")
    }

    /// Verifies: REQ-CI-328. Technique: equivalence partitioning over the
    /// classes, one crate each, and the closure over the workspace's
    /// edges. Oracle: decision 0059 as amended 2026-12-23 ("security and
    /// data first", the brief's order of risk) and the module's definition
    /// -- the core, cryptography, the readers of what comes from outside,
    /// the rest, by name within a class; a crate's trees its own and its
    /// members', never a registry crate's.
    #[test]
    fn the_plan_orders_the_crates_by_risk_and_keys_them_by_their_closure() {
        let plan = planned(
            &workspace(),
            &fuzz(),
            Path::new("/r"),
            &["crates/atomos-dhcp/src/message.rs"],
        );
        let order: Vec<(&str, Class)> = plan
            .iter()
            .map(|planned| (planned.name.as_str(), planned.class))
            .collect();
        assert_eq!(
            order,
            [
                ("atomos-dhcp", Class::Core),
                ("atomos-cryptography", Class::Security),
                ("atomos-vault", Class::Security),
                ("atomos-yaml", Class::Data),
                ("atomos-cli", Class::Other),
            ]
        );
        let cli = &plan[4];
        assert_eq!(
            cli.trees,
            [
                "crates/atomos-cli",
                "crates/atomos-cryptography",
                "crates/atomos-dhcp",
                "crates/atomos-vault"
            ]
        );
        // Its own tree first; reached twice from atomos-cli, through
        // atomos-vault and atomos-dhcp, a tree is there once.
        assert_eq!(
            plan[0].trees,
            ["crates/atomos-dhcp", "crates/atomos-cryptography"]
        );
        assert_eq!(
            [Class::Core, Class::Security, Class::Data, Class::Other].map(Class::word),
            ["core", "security", "data", "other"]
        );
        // A path of the core in a crate whose name begins alike is no file
        // of it.
        let near = planned(
            &workspace(),
            &fuzz(),
            Path::new("/r"),
            &["crates/atomos-dhcp-x/a.rs"],
        );
        assert_eq!(near[0].class, Class::Security);
    }

    /// A part of `package` at `key`, ended at the minute `minute`.
    fn ran(package: &str, key: &str, part: (usize, usize), minute: u32, kept: Kept) -> Ran {
        Ran {
            ended: super::super::tables::Second::read(&format!("2026-12-23T08:{minute:02}:00Z"))
                .expect("a time"),
            package: package.to_owned(),
            key: key.to_owned(),
            part: Part {
                index: part.0,
                count: part.1,
            },
            revision: "0442d3ba".to_owned(),
            kept,
        }
    }

    /// What a part that tested `caught` and `missed` keeps.
    fn tested(caught: usize, missed: usize) -> Kept {
        Kept::Tested {
            caught,
            missed,
            timeout: 1,
            unviable: 2,
        }
    }

    /// Verifies: REQ-CI-328. Technique: state transitions of a crate in
    /// the record -- never run at its key, a part done, a baseline failed
    /// with parts not yet run, no mutant at all, a key moved. Oracle: the
    /// module's definition of the plan's next step.
    #[test]
    fn the_next_part_is_the_first_not_done_at_its_crate_s_key() {
        let keyed = [
            ("a".to_owned(), "k1".to_owned()),
            ("b".to_owned(), "k2".to_owned()),
        ];
        assert_eq!(
            next(&keyed, &[]),
            Next::Count {
                package: "a".to_owned(),
                key: "k1".to_owned()
            }
        );
        let mut records = vec![ran("a", "k1", (0, 3), 1, tested(5, 0))];
        assert_eq!(
            next(&keyed, &records),
            Next::Part {
                package: "a".to_owned(),
                key: "k1".to_owned(),
                part: Part { index: 1, count: 3 }
            }
        );
        // A baseline that failed is done at its key, and so is its crate,
        // the parts not yet run among it: run again, each fails again.
        records.push(ran("a", "k1", (1, 3), 2, Kept::BaselineFailed));
        // A run at an old key counts nothing.
        records.push(ran("b", "k0", (0, 1), 4, tested(1, 0)));
        assert_eq!(
            next(&keyed, &records),
            Next::Count {
                package: "b".to_owned(),
                key: "k2".to_owned()
            }
        );
        records.push(ran("b", "k2", (0, 0), 5, Kept::Empty));
        assert_eq!(next(&keyed, &records), Next::Done);
        // A part that came to no result is recorded, and its crate passed
        // over at its key: started again, the job does not lose the part's
        // hours again and again.
        let keyed = [("c".to_owned(), "k3".to_owned())];
        let records = vec![
            ran("c", "k3", (0, 2), 1, tested(5, 0)),
            ran("c", "k3", (1, 2), 2, Kept::Unfinished),
        ];
        assert_eq!(next(&keyed, &records), Next::Done);
        assert_eq!(passes(&records), Vec::new());
        assert_eq!(
            super::said_run(&records[1]).ok().as_deref(),
            Some("c part 1/2: unfinished, at 0442d3ba")
        );
    }

    /// Verifies: REQ-CI-329. Technique: state transitions of a crate's
    /// passes -- incomplete, complete, a part run again, a newer key
    /// complete, a part whose baseline failed. Oracle: the score's
    /// definition (M0.133 as amended 2026-12-23): the killed, caught or
    /// timed out, over caught, missed and timed out.
    #[test]
    fn a_pass_is_every_part_at_one_key_and_the_newest_counts() {
        let mut records = vec![ran("a", "k1", (0, 2), 1, tested(8, 2))];
        assert_eq!(passes(&records), Vec::<Pass>::new());
        records.push(ran("a", "k1", (1, 2), 2, tested(9, 0)));
        let pass = &passes(&records)[0];
        assert_eq!(
            (pass.caught, pass.missed, pass.timeout, pass.unviable),
            (17, 2, 2, 4)
        );
        // 17 caught and 2 timed out, killed, of 21: 90.47 %, cut.
        assert_eq!(pass.score(), Some(9047));
        // Part 0 run again at the same key: its newest run counts.
        records.push(ran("a", "k1", (0, 2), 3, tested(10, 0)));
        assert_eq!(passes(&records)[0].caught, 19);
        // A newer key complete counts; one whose part failed its baseline
        // is no pass.
        records.push(ran("a", "k2", (0, 1), 4, tested(3, 0)));
        assert_eq!(passes(&records)[0].caught, 3);
        records.push(ran("a", "k3", (0, 1), 5, Kept::BaselineFailed));
        assert_eq!(passes(&records)[0].caught, 3);
        assert_eq!(passes(&records).len(), 1);
    }

    proptest! {

        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-328. Technique: property -- every run the job
        /// records reads back as itself. Oracle: the record's definition,
        /// written and read by the one pair of functions.
        #[test]
        fn every_run_recorded_reads_back_as_itself(
            package in "[a-z][a-z0-9-]{0,20}",
            key in "[0-9a-f]{40}",
            count in 1_usize..50,
            index in 0_usize..50,
            counts in proptest::array::uniform4(0_usize..100_000),
            outcome in 0_u8..4,
            minute in 0_u32..60,
        ) {
            let kept = match outcome {
                0 => Kept::Tested {
                    caught: counts[0],
                    missed: counts[1],
                    timeout: counts[2],
                    unviable: counts[3],
                },
                1 => Kept::BaselineFailed,
                2 => Kept::Unfinished,
                _ => Kept::Empty,
            };
            let part = if outcome == 3 { (0, 0) } else { (index % count, count) };
            let run = ran(&package, &key, part, minute, kept);
            prop_assert_eq!(read(&run.line().expect("a line")), Ok(vec![run]));
        }
    }

    /// Verifies: REQ-CI-328. Technique: equivalence partitioning -- one run
    /// of each outcome, as the coverage stage runs no property. Oracle: the
    /// record's definition, written and read by the one pair of functions.
    #[test]
    fn a_run_of_each_outcome_reads_back_as_itself() {
        let tested = Kept::Tested {
            caught: 7,
            missed: 1,
            timeout: 2,
            unviable: 3,
        };
        for (part, kept) in [
            ((1, 4), tested),
            ((0, 1), Kept::BaselineFailed),
            ((0, 1), Kept::Unfinished),
            ((0, 0), Kept::Empty),
        ] {
            let run = ran("atomos-a", "k1", part, 9, kept);
            assert_eq!(read(&run.line().expect("a line")), Ok(vec![run]));
        }
    }

    /// Verifies: REQ-CI-328. Technique: error guessing over what a step
    /// reads and asks -- a cargo that refuses, one that is not there, a
    /// checkout without the core's list, a results directory that is a
    /// file. Oracle: the module's failures: each said with its program or
    /// its file, none read as a step done.
    #[test]
    fn what_a_step_cannot_read_or_ask_fails_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let refusing = [("CARGO".to_owned(), "/bin/false".to_owned())];
        let checkout = Checkout {
            root,
            environment: &refusing,
        };
        assert!(matches!(
            listed(&checkout, "a"),
            Err(Failure::Program { program, .. }) if program.starts_with("/bin/false --locked mutants --list")
        ));
        let missing = [("CARGO".to_owned(), "/nonexistent/cargo".to_owned())];
        assert!(matches!(
            listed(
                &Checkout {
                    root,
                    environment: &missing
                },
                "a"
            ),
            Err(Failure::Program { .. })
        ));
        assert!(matches!(
            plan_of(&checkout, None),
            Err(Failure::File { path, .. }) if path.ends_with("ci/core-paths.tsv")
        ));
        // A list of the core out of its form: refused at its line, before
        // any program is asked.
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(root.join(CORE), "crates/a/src/lib.rs\n").expect("written");
        assert!(matches!(
            plan_of(&checkout, None),
            Err(Failure::Core { path, refused }) if path.ends_with("ci/core-paths.tsv")
                && refused.line == 1
        ));
        std::fs::remove_dir_all(root.join("ci")).expect("removed");
        // A key in no repository: Git refuses to say the trees.
        let crate_a = Planned {
            name: "a".to_owned(),
            class: Class::Core,
            trees: vec!["a".to_owned()],
        };
        assert!(matches!(
            key(&checkout, &crate_a),
            Err(Failure::Program { program, said }) if program == "git" && !said.is_empty()
        ));
        let file = root.join("results");
        std::fs::write(&file, "a file").expect("written");
        assert!(matches!(record(&file), Err(Failure::File { .. })));
        let ran = ran("a", "k1", (0, 1), 1, Kept::Empty);
        assert!(matches!(recorded(&file, &ran), Err(Failure::File { .. })));
        assert!(matches!(
            run_part(
                &checkout,
                &file,
                "a",
                "k1",
                Part { index: 0, count: 1 },
                "0123abcd",
                3
            ),
            Err(Failure::File { .. })
        ));
    }

    /// Verifies: REQ-CI-328. Technique: equivalence partitioning of lines
    /// out of the record's form, each refused at its number. Oracle: the
    /// record's definition.
    #[test]
    fn a_line_out_of_the_record_s_form_is_refused_at_its_number() {
        let good = ran("a", "k", (0, 1), 1, tested(1, 0))
            .line()
            .expect("a line");
        assert_eq!(read(&format!("\n{good}")).map(|runs| runs.len()), Ok(1));
        for bad in [
            "x".to_owned(),
            good.replace("tested", "won"),
            good.replace("\t0/1\t", "\t1/1\t"),
            good.replace("\t0/1\t", "\t0-1\t"),
            good.replace("0442d3ba", "zz"),
            good.replace("2026-12-23T08:01:00Z", "yesterday"),
            good.replace("\t1\t0\t1\t2", "\t1\t0\t1"),
            good.replace("\t1\t0\t1\t2", "\t1\t0\t1\tmany"),
            good.replacen('a', "", 1),
        ] {
            assert_eq!(
                read(&format!("{good}{bad}")).map_err(|misread| misread.line),
                Err(2),
                "{bad:?}"
            );
        }
    }
}
