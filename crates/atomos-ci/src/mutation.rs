// SPDX-License-Identifier: Apache-2.0

//! The mutation stage's job: cargo-mutants over the code a run is asked to
//! hold, each mutant -- an operator turned round, a function made to
//! return its default -- built and given its crate's own tests, and every
//! mutant those tests do not tell from the code named as a missing test
//! (§7; decision 0059, amended 2026-12-23 by the owner's "mutation testing
//! runs on a block's own diff in stage 2 for critical code, and across all
//! of atomos, everywhere, toward 100 %").
//!
//! What it mutates is its [`Scope`]:
//!
//! - **stage 2** ([`Scope::Changed`]): the lines of the core
//!   (`ci/core-paths.tsv`, §7) the block changed since its base, the base
//!   the affected stage's ([`crate::repository::base`]); a block that
//!   changed no line of the core passes at once;
//! - **stage 3** ([`Scope::Core`]): every mutant of the core;
//! - **the continuous job** ([`Scope::Part`]): a part of one crate's
//!   mutants, the next its plan names ([`crate::continuous::mutate`]).
//!
//! In stages 2 and 3 a mutant that survives fails the job, named by its
//! file, line, column and change; a mutant that runs into the time its
//! tests are given is caught, as a test that never ends is a test that does
//! not pass; one that does not compile is no mutant. A mutant no test can
//! tell from the code -- an equivalent mutant -- is never waved through: it
//! is written into `.cargo/mutants.toml` with the reasoning that proves it
//! equivalent above it, where cargo-mutants itself leaves it out.
//!
//! Each mutant is built in a copy of the checkout the stage makes itself
//! ([`Copies`]), below the checkout's own build directory, on the disk the
//! run was given: `cp -a --reflink=auto` of the tree, Git's directory with
//! it (a test of atomos-cli reads its checkout's configuration), every
//! file's mode kept -- cargo-mutants' own copies make each file anew and
//! lose the executable bit of the programs a test starts from its tree
//! (the backup's `zfs` of atomos-modules' tests, 2026-12-23). Each copy
//! runs cargo-mutants over a shard of the mutants (`--in-place --shard`),
//! mutating the copy it runs in, never the checkout itself. The copies'
//! home and temporary directory are in a directory of the run's own in
//! `/var/tmp`, where the tests' sockets keep their paths short ([`Work`]),
//! so that a path a mutant got wrong is a path in there. Each copy runs in
//! a scope of the person's service manager, its memory bounded
//! ([`MEMORY_PER_COPY`]): a mutant that makes a list grow without end is the
//! one program the kernel stops -- a test that fails -- and nothing else of
//! the machine; and what a test a mutant hung left running goes with the
//! scope.
//!
//! Its rules, as each finding says them (decision 0279's classes, until
//! the registry of rules lands): §7 and decision 0059 -- a mutant of the
//! code a run holds that survives is a missing test; class T, the tests
//! held to what they check.

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::continuous::mutants::{self, Mutant};
use crate::continuous::outcomes::{self, Baseline};
use crate::continuous::results::LISTS;
use crate::model::Tier;
use crate::process::{Exit, Program, Waited};
use crate::replay::Setting;
use crate::run::Outcome;

/// The list of the core's files (§7), from the repository's root: a row a
/// file, its path, a tab, and why it is of the core.
pub const CORE: &str = "ci/core-paths.tsv";

/// Where a gate's results are kept, from the repository's root: the last
/// run's lists and its log, for whoever writes the tests for what
/// survived.
pub const RESULTS: &str = "target/mutants";

/// The cores a copy of the checkout is given: one builds the mutated crate
/// and its dependents while another runs its tests; three a copy kept the
/// router VM's six cores busy at two copies (2026-12-09 to 2026-12-13).
pub const CORES_PER_COPY: usize = 3;

/// The most copies built at once: each is a build directory of the
/// workspace's size on the disk.
pub const MOST_COPIES: usize = 8;

/// Where the copies are made, from the repository's root: below the
/// checkout's own build directory, on the disk the run was given -- a
/// gate's slot's -- where a copy shares the checkout's blocks where the
/// file system can.
pub const COPIES: &str = "target/mutation-copies";

/// What a copy leaves out, from the repository's root: the build outputs
/// `.gitignore` names -- gigabytes no mutant's build reads, the copies
/// among them.
pub const LEFT_OUT: [&str; 7] = [
    "target",
    "out",
    "coverage",
    "fuzz/artifacts",
    "fuzz/target",
    "fuzz/target-afl",
    "fuzz/out",
];

/// How long a copy of the checkout may take to make: 24,000 files, shared
/// blocks where the file system shares them, written where not.
pub const COPY_WITHIN: Duration = Duration::from_mins(30);

/// The disk a copy of the checkout may fill, in gibibytes: its sources and
/// a build directory of the mutated crate, its dependencies and its tests
/// -- 4.6 GiB the build directory of atomos-cli's tests, the crate with
/// the most dependencies, 2.6 GiB atomos-compositor's, and the copy of
/// atomos-cache 2.8 GiB with its sources, a mutant's builds adding to it
/// (measurement 0224). A machine with room for fewer copies
/// than its cores would take builds fewer, and one with room for none
/// tests nothing and says so, rather than fill the disk it shares.
pub const DISK_PER_COPY: u64 = 8;

/// The memory a copy may hold, in gibibytes: four compilers and their tests
/// took under ten gibibytes together (the shell stage's bound, 24 GiB for
/// four copies), with room for the desktop's window tests.
pub const MEMORY_PER_COPY: u64 = 6;

/// The memory above which a copy is held back, in gibibytes: the kernel
/// takes back what it can of the copy's before it lets it grow, so that a
/// copy the continuous job holds frozen while a gate runs keeps no more of
/// the machine's memory than this from it.
pub const MEMORY_HIGH_PER_COPY: u64 = 4;

/// The most mutants a part of a crate holds, so that a part of the slowest
/// crate is within the twelve hours a part may run at one copy -- the Text
/// Editor's window tests took 197 s of the clock a mutant a copy, 5.5 h for
/// a hundred (measurement 0224) -- and a stopped run loses one part at
/// most.
pub const PART: usize = 100;

/// How the processor's time a mutant's tests may take is set: cargo-mutants
/// sets it from the baseline's tests, five times as long and at least 20 s;
/// a test that waits on purpose -- a deadline it checks -- may take longer
/// under a mutant that removes the wait's end, and is then caught.
pub const TIMEOUT_MULTIPLIER: &str = "5";

/// The most cargo-mutants may run over a block's change ([`Scope::within`]):
/// the run's own bound is sized from the mutants the change holds
/// ([`bound`]), and a change whose mutants do not fit in this is not judged,
/// and fails, saying how many it holds.
pub const CHANGE_WITHIN: Duration = Duration::from_mins(90);

/// The time a copy's baseline is given -- the crates' build and their tests
/// unmutated: 39 s of build and 260 s of tests for atomos-config's on a
/// build VM (2026-12-23), with room for a crate of more.
pub const BASELINE_WITHIN: Duration = Duration::from_mins(10);

/// The time a mutant is given at a copy, its build and its crate's tests:
/// the trial over the core's change of 2026-12-23 took 72 s a mutant a
/// copy (79 mutants, 17 min at eight copies, the baseline's five minutes
/// aside; measurement 0224), with room for a test that runs into its time.
pub const MUTANT_WITHIN: Duration = Duration::from_mins(2);

/// How long cargo-mutants may run over the core or a part of a crate
/// ([`Scope::within`]).
pub const WHOLE_WITHIN: Duration = Duration::from_hours(12);

/// What a run mutates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// The lines of the core changed since `base`: stage 2.
    Changed {
        /// The commit the change is measured from.
        base: String,
    },
    /// Every mutant of the core: stage 3.
    Core,
    /// A part of one crate's mutants: the continuous job.
    Part {
        /// The crate.
        package: String,
        /// Which part.
        part: Part,
    },
}

/// A part of a crate's mutants, as cargo-mutants' `--shard` takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Part {
    /// Which, from nought.
    pub index: usize,
    /// Of how many.
    pub count: usize,
}

impl fmt::Display for Part {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.index, self.count)
    }
}

impl Part {
    /// The parts `mutants` mutants are cut into: at most [`PART`] a part,
    /// at least one part.
    #[must_use]
    pub fn count_for(mutants: usize) -> usize {
        mutants.div_ceil(PART).max(1)
    }
}

impl Scope {
    /// The scope of the mutation stage in `tier`: the whole core in the
    /// release tier, else the block's change, measured from the base
    /// `based` names -- the feature tier's, and the stage's where it is
    /// named alone, which runs in the commit tier (stage 1 itself runs no
    /// mutation).
    ///
    /// # Errors
    ///
    /// The base could not be told.
    pub fn of<E>(tier: Tier, based: impl FnOnce() -> Result<String, E>) -> Result<Self, E> {
        match tier {
            Tier::Commit | Tier::Feature => Ok(Self::Changed { base: based()? }),
            Tier::Release => Ok(Self::Core),
        }
    }

    /// The scope as a person reads it.
    #[must_use]
    pub fn said(&self) -> String {
        match self {
            Self::Changed { base } => format!("the lines of the core changed since {base}"),
            Self::Core => "every mutant of the core".to_owned(),
            Self::Part { package, part } => format!("part {part} of {package}'s mutants"),
        }
    }

    /// The processors' weight of the copies' scope: the continuous job's
    /// at the least there is (`cpu.idle`), so that every other unit of the
    /// machine -- a gate's -- comes first; a stage's as any unit's. The
    /// scope is a unit of its own beside the job's, so it does not take the
    /// job's weight; the copies take its niceness and its disk's class, as a
    /// child does.
    #[must_use]
    pub fn weight(&self) -> &'static str {
        match self {
            Self::Changed { .. } | Self::Core => "CPUWeight=100",
            Self::Part { .. } => "CPUWeight=idle",
        }
    }

    /// The most cargo-mutants may run before it is taken for hung and
    /// ended: the driver's deadline of the job is the backstop.
    ///
    /// - a block's change: ninety minutes at most, the run's own bound
    ///   sized from its mutants ([`bound`]) -- the eight critical blocks of
    ///   2026-12-22 took at most 33 min of the clock at four copies on a
    ///   loaded build VM (measurement 0213), and twice the copies run here;
    /// - the core: twelve hours -- its 4 576 mutants took 1 h 51 at four
    ///   copies (measurement 0062), and it has 7 793 now (measurement
    ///   0224);
    /// - a part: twelve hours -- [`PART`] mutants of the slowest crate
    ///   measured took 5.5 h at one copy (measurement 0224).
    #[must_use]
    pub fn within(&self) -> Duration {
        match self {
            Self::Changed { .. } => CHANGE_WITHIN,
            Self::Core | Self::Part { .. } => WHOLE_WITHIN,
        }
    }
}

/// The paths of the core the list `text` names: a row's first field, its
/// comments (`#`) and blank lines aside.
#[must_use]
pub fn core(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.split('\t').next())
        .filter(|path| !path.is_empty())
        .collect()
}

/// How many copies of the checkout a run on `cores` builds at once: one
/// for each [`CORES_PER_COPY`], at least one, at most [`MOST_COPIES`].
#[must_use]
pub fn copies(cores: usize) -> usize {
    (cores / CORES_PER_COPY).clamp(1, MOST_COPIES)
}

/// How many of `copies` fit in `free` bytes of the disk, [`DISK_PER_COPY`]
/// each: none where not one does.
#[must_use]
pub fn fitting(copies: usize, free: u64) -> usize {
    let room = free / (DISK_PER_COPY << 30);
    copies.min(usize::try_from(room).unwrap_or(usize::MAX))
}

/// The bytes free on a file system, as `df --output=avail --block-size=1`
/// says them: a header, and the figure on the last line.
#[must_use]
pub fn available(said: &str) -> Option<u64> {
    said.lines().last()?.trim().parse().ok()
}

/// Why a run could not be set up.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A program it asks could not be run.
    #[error("{program} could not be run")]
    Run {
        /// The program, as a person types it.
        program: String,
        /// Why.
        #[source]
        source: crate::process::Error,
    },
    /// `df` said no room that could be read.
    #[error("df could not say the room under {}: {said}", path.display())]
    Unsaid {
        /// Where it was asked of.
        path: PathBuf,
        /// What it said.
        said: String,
    },
    /// Not one copy fits on the disk.
    #[error(
        "the disk under {} holds {free} GiB free, and a copy of the checkout needs up to \
         {DISK_PER_COPY} GiB: no copy fits, so no mutant is tested",
        path.display()
    )]
    NoRoom {
        /// Where.
        path: PathBuf,
        /// The room, in whole gibibytes.
        free: u64,
    },
    /// The core's list could not be read.
    #[error("{CORE} could not be read")]
    Unlisted(#[source] std::io::Error),
    /// The core's list names no file.
    #[error("{CORE} names no file: a core of nothing (\u{a7}7)")]
    NoCore,
    /// The core's list names a path that is no file of the checkout.
    #[error(
        "{CORE} names {0}, which is no file of the checkout: a row of the core with nothing in it"
    )]
    Absent(String),
    /// The run's own directory could not be made.
    #[error("no directory of the run's own could be made under /var/tmp")]
    NoWork(#[source] std::io::Error),
    /// A copy of the checkout could not be made.
    #[error("no copy of the checkout could be made at {}", path.display())]
    Uncopied {
        /// Where.
        path: PathBuf,
        /// What the file system answered.
        #[source]
        source: std::io::Error,
    },
    /// `cp` failed to copy the checkout.
    #[error("cp could not copy the checkout into {}: {said}", path.display())]
    CopyFailed {
        /// Where.
        path: PathBuf,
        /// What it said.
        said: String,
    },
    /// cargo-mutants could not list the mutants.
    #[error("cargo-mutants could not list the mutants: {said}")]
    Uncounted {
        /// What it said.
        said: String,
    },
    /// The gate's results could not be made anew.
    #[error("{RESULTS} could not be made anew")]
    NoResults(#[source] std::io::Error),
    /// The change could not be written for cargo-mutants.
    #[error("the change could not be written")]
    Unwritten(#[source] std::io::Error),
    /// Git refused to compare the tree with the base.
    #[error("git cannot compare the tree with {base}: {said}")]
    Uncompared {
        /// The base.
        base: String,
        /// What Git said.
        said: String,
    },
}

/// The copies a run on `cores` builds below `parent`: as many as the cores
/// take and the disk under it holds.
///
/// # Errors
///
/// `df` could not be asked or read, or not one copy fits.
pub fn room(setting: &Setting, parent: &Path, cores: usize) -> Result<usize, Error> {
    let program = setting
        .within(Program::new("df"))
        .args(["--output=avail", "--block-size=1", "--"])
        .arg(parent);
    let said = program
        .output(Duration::from_mins(1))
        .map_err(|source| Error::Run {
            program: program.said(),
            source,
        })?;
    let text = String::from_utf8_lossy(&said.output);
    let free = available(&text)
        .filter(|_| said.exit.success())
        .ok_or_else(|| Error::Unsaid {
            path: parent.to_owned(),
            said: text.trim().to_owned(),
        })?;
    match fitting(copies(cores), free) {
        0 => Err(Error::NoRoom {
            path: parent.to_owned(),
            free: free >> 30,
        }),
        fit => Ok(fit),
    }
}

/// The share of `scope`'s mutants the copy `copy` of `copies` tests, as
/// cargo-mutants' `--shard` takes it with `--sharding round-robin`: the
/// mutant of place `p` in the list falls to the shard `p` modulo the
/// shards. A part `i` of `n` of a crate's list is so the shards `i`,
/// `i + n`, `i + 2n` ... of `n` times the copies: together, exactly the
/// mutants the part holds alone, however many copies share it.
#[must_use]
pub fn shard(scope: &Scope, copy: usize, copies: usize) -> Part {
    let (index, count) = match scope {
        Scope::Part { part, .. } => (part.index, part.count.max(1)),
        Scope::Changed { .. } | Scope::Core => (0, 1),
    };
    Part {
        index: index + count * copy,
        count: count * copies.max(1),
    }
}

/// What cargo-mutants is handed to choose `scope`'s mutants: the core's
/// `paths`, the change's `diff` (a file of a unified diff, for
/// [`Scope::Changed`]).
#[must_use]
pub fn chosen(scope: &Scope, paths: &[&str], diff: &Path) -> Vec<OsString> {
    let mut words: Vec<OsString> = Vec::new();
    match scope {
        // The diff names the core's files alone (`changed`), so that the
        // workspace's other changed lines are no mutants of this stage.
        Scope::Changed { .. } => {
            words.extend(["--workspace".into(), "--in-diff".into(), diff.into()]);
        }
        Scope::Core => {
            words.push("--workspace".into());
            for path in paths {
                words.extend(["--file".into(), (*path).into()]);
            }
        }
        Scope::Part { package, .. } => {
            words.extend(["--package".into(), package.into()]);
        }
    }
    words
}

/// What cargo-mutants is handed in the copy that tests the share `shard`
/// of `scope`'s mutants ([`chosen`]), its results under `output`: it
/// mutates the copy it runs in (`--in-place`), never a copy of its own,
/// which would lose every file's mode.
#[must_use]
pub fn arguments(
    scope: &Scope,
    paths: &[&str],
    diff: &Path,
    shard: Part,
    output: &Path,
) -> Vec<OsString> {
    let mut words: Vec<OsString> = vec!["mutants".into(), "--in-place".into()];
    words.extend(chosen(scope, paths, diff));
    words.extend([
        "--shard".into(),
        shard.to_string().into(),
        "--sharding".into(),
        "round-robin".into(),
        // The same mutants in the same order every run, so that a part is
        // the same part every time it is asked for.
        "--no-shuffle".into(),
        "--timeout-multiplier".into(),
        TIMEOUT_MULTIPLIER.into(),
        "--output".into(),
        output.into(),
    ]);
    words
}

/// How long cargo-mutants may take over `mutants` mutants at `copies`
/// copies: the baseline's build and tests, and each copy's share of the
/// mutants at [`MUTANT_WITHIN`] a mutant.
#[must_use]
pub fn bound(mutants: usize, copies: usize) -> Duration {
    let each = u32::try_from(mutants.div_ceil(copies.max(1))).unwrap_or(u32::MAX);
    BASELINE_WITHIN.saturating_add(MUTANT_WITHIN.saturating_mul(each))
}

/// What a run tested, by outcome.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tally {
    /// Mutants a test told from the code.
    pub caught: usize,
    /// Mutants no test told from the code.
    pub missed: Vec<Mutant>,
    /// Mutants whose tests ran into their time: caught, and each named, so
    /// that a test that is merely slow is seen.
    pub timeout: Vec<Mutant>,
    /// Mutants that did not compile: no mutants.
    pub unviable: usize,
}

impl Tally {
    /// How many mutants were tested: caught, missed or timed out.
    #[must_use]
    pub fn tested(&self) -> usize {
        self.caught + self.missed.len() + self.timeout.len()
    }

    /// The tally as a person reads it.
    #[must_use]
    pub fn said(&self) -> String {
        format!(
            "{} caught, {} by running out of time, {} unviable, {} survived",
            self.caught,
            self.timeout.len(),
            self.unviable,
            self.missed.len()
        )
    }

    /// `self` and `other`, tested by two copies, together.
    #[must_use]
    pub fn and(mut self, other: Self) -> Self {
        self.caught += other.caught;
        self.missed.extend(other.missed);
        self.timeout.extend(other.timeout);
        self.unviable += other.unviable;
        self
    }
}

/// How a run of cargo-mutants came out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// It tested, and every mutant tested was caught.
    Caught(Tally),
    /// It tested, and mutants survived: each is a missing test.
    Survived(Tally),
    /// The checkout, unchanged, did not build or pass its tests: no mutant
    /// was tested.
    BaselineFailed(String),
    /// It found no mutant to test -- a change of the core that holds none,
    /// as one of comments alone -- and ended well.
    Nothing,
    /// It ended without a result to read: why.
    Unfinished(String),
}

/// The verdicts of the copies that shared a run, as one: a copy cut short
/// leaves the run without a result, a copy whose baseline failed fails it,
/// and the mutants the others tested are tallied together.
#[must_use]
pub fn joined(verdicts: Vec<Verdict>) -> Verdict {
    let mut tally: Option<Tally> = None;
    let mut failed = None;
    for verdict in verdicts {
        match verdict {
            Verdict::Unfinished(why) => return Verdict::Unfinished(why),
            Verdict::BaselineFailed(how) => failed = failed.or(Some(how)),
            Verdict::Nothing => {}
            Verdict::Caught(more) | Verdict::Survived(more) => {
                tally = Some(tally.unwrap_or_default().and(more));
            }
        }
    }
    match (failed, tally) {
        (Some(how), _) => Verdict::BaselineFailed(how),
        (None, None) => Verdict::Nothing,
        (None, Some(tally)) if tally.missed.is_empty() => Verdict::Caught(tally),
        (None, Some(tally)) => Verdict::Survived(tally),
    }
}

/// cargo-mutants' statuses of a run that came to its end: every mutant
/// caught (0), mutants missed (2), mutants timed out (3), the baseline
/// failed (4). Any other -- a usage it refused, a diff that does not fit the
/// tree, its own failure, a signal -- ended it before its end, its lists
/// those of the mutants it had come to.
pub const ENDED: [i32; 4] = [0, 2, 3, 4];

/// What contradicts a run's status `code` in its lists: a run that says
/// mutants were missed names none, or names some and says otherwise; one
/// that says they timed out names none, or one that says all were caught
/// names some that timed out.
fn contradiction(code: i32, tally: &Tally) -> Option<String> {
    match (code, tally.missed.is_empty(), tally.timeout.is_empty()) {
        (2, true, _) => Some("its status 2 says mutants survived, and missed.txt names none"),
        (0, false, _) => Some("missed.txt names survivors, and its status 0 says none"),
        (3, _, true) => Some("its status 3 says mutants timed out, and timeout.txt names none"),
        (0, _, false) => Some("timeout.txt names mutants, and its status 0 says none timed out"),
        _ => None,
    }
    .map(|why| format!("cargo-mutants' results contradict themselves: {why}"))
}

/// The verdict on a run that ended so, `exit`, whose results directory --
/// cargo-mutants' `mutants.out` -- holds `outcomes` (its `outcomes.json`)
/// and the four lists `lists`, in the order of [`LISTS`], each none where
/// it was not written.
#[must_use]
pub fn verdict(exit: Exit, outcomes: Option<&str>, lists: [Option<&str>; 4]) -> Verdict {
    let code = match exit {
        Exit::Code(code) if ENDED.contains(&code) => code,
        Exit::Code(code) => {
            return Verdict::Unfinished(format!(
                "cargo-mutants exited with status {code}, which ends no run it finished"
            ));
        }
        Exit::Signal(signal) => {
            return Verdict::Unfinished(format!("cargo-mutants was ended by signal {signal}"));
        }
    };
    let Some(outcomes) = outcomes else {
        // It writes its results before it tests the first mutant; without
        // them, a run that ended well found none to test.
        return if exit.success() {
            Verdict::Nothing
        } else {
            Verdict::Unfinished("cargo-mutants wrote no outcomes.json".to_owned())
        };
    };
    match outcomes::read(outcomes) {
        Ok(summary) => {
            if let Baseline::Failed(how) = summary.baseline {
                return Verdict::BaselineFailed(how);
            }
        }
        Err(misread) => return Verdict::Unfinished(atomos_error::said(&misread)),
    }
    let read = |list: Option<&str>| {
        list.map_or(Ok(Vec::new()), mutants::read)
            .map_err(|misread| {
                Verdict::Unfinished(format!(
                    "a list of cargo-mutants' is out of its form: {}",
                    atomos_error::said(&misread)
                ))
            })
    };
    let [missed, caught, timeout, unviable] = lists;
    match (read(missed), read(caught), read(timeout), read(unviable)) {
        (Ok(missed), Ok(caught), Ok(timeout), Ok(unviable)) => {
            let tally = Tally {
                caught: caught.len(),
                missed,
                timeout,
                unviable: unviable.len(),
            };
            if let Some(why) = contradiction(code, &tally) {
                Verdict::Unfinished(why)
            } else if tally.missed.is_empty() {
                Verdict::Caught(tally)
            } else {
                Verdict::Survived(tally)
            }
        }
        (Err(unfinished), _, _, _)
        | (_, Err(unfinished), _, _)
        | (_, _, Err(unfinished), _)
        | (_, _, _, Err(unfinished)) => unfinished,
    }
}

/// What the verdict on a gate's run says to the gate: the job's outcome,
/// and each finding's line. A mutant whose tests ran into their time is
/// caught, and named, so that a test that is merely slow is seen.
#[must_use]
pub fn judged(verdict: &Verdict, scope: &Scope) -> (Outcome, Vec<String>) {
    let slow = |tally: &Tally| -> Vec<String> {
        tally
            .timeout
            .iter()
            .map(|mutant| {
                format!(
                    "a mutant ran into its tests' time, and is caught: {} -- a test that is \
                     slow, or one the mutant made wait for ever",
                    mutant.name()
                )
            })
            .collect()
    };
    match verdict {
        Verdict::Caught(tally) => {
            let mut lines = slow(tally);
            lines.push(format!("{}: {}", scope.said(), tally.said()));
            (Outcome::Passed, lines)
        }
        Verdict::Survived(tally) => {
            let mut lines: Vec<String> = tally
                .missed
                .iter()
                .map(|mutant| {
                    format!(
                        "a mutant survived its crate's tests (\u{a7}7, decision 0059): {} -- \
                         write the test that tells it from the code, or, where no test can, \
                         write it into .cargo/mutants.toml with the proof why",
                        mutant.name()
                    )
                })
                .collect();
            lines.extend(slow(tally));
            lines.push(format!("{}: {}", scope.said(), tally.said()));
            (
                Outcome::Failed(format!(
                    "{} mutant(s) survived the tests: {}",
                    tally.missed.len(),
                    scope.said()
                )),
                lines,
            )
        }
        Verdict::BaselineFailed(how) => {
            let why = format!(
                "the checkout, unchanged, did not build or pass its tests ({how}), so no mutant \
                 was tested: see {RESULTS}"
            );
            (Outcome::Failed(why.clone()), vec![why])
        }
        Verdict::Nothing => (
            Outcome::Passed,
            vec![format!("{}: no mutant to test", scope.said())],
        ),
        Verdict::Unfinished(why) => {
            let why = format!("cargo-mutants did not come to a result: {why}");
            (Outcome::Failed(why.clone()), vec![why])
        }
    }
}

/// A directory of a run's own under `/var/tmp`: made exclusively, of mode
/// 0700, the copies' home, temporary directory and results in it; taken
/// away with what the tests left in it, however its modes were left, when
/// it is dropped.
#[derive(Debug)]
pub struct Work {
    /// Its path.
    path: PathBuf,
}

impl Work {
    /// A new one under `parent`, `atomos-mutants-` and six random letters
    /// and digits (`tempfile`'s own) -- short, as the tests' sockets lie
    /// below its `tmp` with their own directory, and an address holds 107
    /// bytes -- made exclusively and of mode 0700, as the `tempfile` crate
    /// makes a directory: no directory another made first, no link
    /// followed.
    ///
    /// # Errors
    ///
    /// What the file system answered.
    pub fn made(parent: &Path) -> Result<Self, std::io::Error> {
        // Its own from here: dropped, it goes, should what is in it not be
        // made, however the tests left its modes.
        let work = Self {
            path: tempfile::Builder::new()
                .prefix("atomos-mutants-")
                .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .tempdir_in(parent)?
                .keep(),
        };
        for inner in ["home", "tmp", "out"] {
            std::fs::create_dir(work.path.join(inner))?;
        }
        Ok(work)
    }

    /// Its path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = removed(&self.path);
    }
}

/// `path` and everything under it removed, each directory first opened to
/// its owner: a test a mutant stopped can leave a directory it had closed
/// to show a refusal, which its end would have opened again. A link is
/// removed as itself, never followed.
///
/// # Errors
///
/// What the file system answered.
pub fn removed(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt as _;
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !metadata.is_dir() {
        return std::fs::remove_file(path);
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    for entry in std::fs::read_dir(path)? {
        removed(&entry?.path())?;
    }
    std::fs::remove_dir(path)
}

/// What of the checkout at `root` a copy takes: groups of a directory,
/// from the root, and the entries in it copied whole -- every entry but
/// those `left_out` names; a directory that holds one is made, not copied,
/// and its entries taken in turn. In the order a copy makes them: a
/// directory before what is in it.
///
/// # Errors
///
/// A directory could not be read.
pub fn taken(
    root: &Path,
    left_out: &[&str],
) -> Result<Vec<(PathBuf, Vec<PathBuf>)>, std::io::Error> {
    let mut groups = Vec::new();
    let mut waiting = vec![PathBuf::new()];
    while let Some(directory) = waiting.pop() {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(root.join(&directory))? {
            names.push(directory.join(entry?.file_name()));
        }
        names.sort();
        let mut whole = Vec::new();
        for path in names {
            let text = path.to_string_lossy();
            if left_out.iter().any(|left| *left == text) {
                continue;
            }
            if left_out
                .iter()
                .any(|left| left.starts_with(&format!("{text}/")))
            {
                waiting.push(path);
            } else {
                whole.push(path);
            }
        }
        groups.push((directory, whole));
    }
    Ok(groups)
}

/// The checkout `setting` names copied into `into`, which is made: what
/// [`taken`] takes of it, each entry by `cp -a --reflink=auto` -- every
/// file's mode, owner and times kept, and its blocks shared where the file
/// system shares them -- and each directory made in its place with its
/// source's mode.
///
/// # Errors
///
/// A directory could not be read or made, or `cp` could not be run or
/// failed.
pub fn copied(setting: &Setting, into: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt as _;
    let root = &setting.root;
    let uncopied = |path: &Path| {
        let path = path.to_owned();
        move |source| Error::Uncopied { path, source }
    };
    for (directory, whole) in taken(root, &LEFT_OUT).map_err(uncopied(root))? {
        let made = into.join(&directory);
        let source_mode = std::fs::metadata(root.join(&directory))
            .map_err(uncopied(&root.join(&directory)))?
            .permissions()
            .mode();
        std::fs::create_dir_all(&made)
            .and_then(|()| {
                std::fs::set_permissions(&made, std::fs::Permissions::from_mode(source_mode))
            })
            .map_err(uncopied(&made))?;
        if whole.is_empty() {
            continue;
        }
        let program = setting
            .within(Program::new("cp"))
            .args(["-a", "--reflink=auto", "-t"])
            .arg(&made)
            .arg("--")
            .args(whole.iter().map(|path| root.join(path)));
        let said = ran(&program, COPY_WITHIN)?;
        if !said.exit.success() {
            return Err(Error::CopyFailed {
                path: made,
                said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
            });
        }
    }
    Ok(())
}

/// What `program` said, run to its end within `within`.
///
/// # Errors
///
/// It could not be run.
fn ran(program: &Program, within: Duration) -> Result<crate::process::Said, Error> {
    program.output(within).map_err(|source| Error::Run {
        program: program.said(),
        source,
    })
}

/// The directory `parent` the copies are made in, made anew: what a run
/// cut short left there taken away first.
///
/// # Errors
///
/// It could not be emptied or made.
fn anew(parent: &Path) -> Result<(), Error> {
    removed(parent)
        .and_then(|()| std::fs::create_dir_all(parent))
        .map_err(|source| Error::Uncopied {
            path: parent.to_owned(),
            source,
        })
}

/// The copies of a checkout a run builds in, made by the stage itself, one
/// a copy of cargo-mutants', below the checkout's own build directory:
/// taken away, with what their builds left, when they are dropped.
#[derive(Debug)]
pub struct Copies {
    /// The directory they are in.
    parent: PathBuf,
    /// Each, in the order of the shards it tests.
    each: Vec<PathBuf>,
}

impl Copies {
    /// `count` copies of the checkout `setting` names, made anew under
    /// `parent` -- what a run cut short left there taken away first.
    ///
    /// # Errors
    ///
    /// A copy could not be made.
    pub fn made(setting: &Setting, parent: &Path, count: usize) -> Result<Self, Error> {
        let copies = Self {
            parent: parent.to_owned(),
            each: (0..count)
                .map(|copy| parent.join(copy.to_string()))
                .collect(),
        };
        anew(parent)?;
        for copy in &copies.each {
            copied(setting, copy)?;
        }
        Ok(copies)
    }

    /// Each copy.
    #[must_use]
    pub fn each(&self) -> &[PathBuf] {
        &self.each
    }
}

impl Drop for Copies {
    fn drop(&mut self) {
        let _ = removed(&self.parent);
    }
}

/// The text of the result file at `path`: none where it was not written.
fn result(path: &Path) -> Result<Option<String>, std::io::Error> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The verdict on the results cargo-mutants wrote under `output`, having
/// ended so, `exit`: a result that is there and cannot be read leaves the
/// run without one.
#[must_use]
pub fn read(output: &Path, exit: Exit) -> Verdict {
    let mut texts: [Option<String>; 5] = Default::default();
    for (index, name) in std::iter::once("outcomes.json").chain(LISTS).enumerate() {
        let path = output.join("mutants.out").join(name);
        match result(&path) {
            Ok(text) => texts[index] = text,
            Err(error) => {
                return Verdict::Unfinished(format!(
                    "{} could not be read: {}",
                    path.display(),
                    atomos_error::said(&error)
                ));
            }
        }
    }
    let [outcomes, lists @ ..] = texts;
    verdict(
        exit,
        outcomes.as_deref(),
        [0, 1, 2, 3].map(|index| lists[index].as_deref()),
    )
}

/// The results the copies wrote under `outputs` gathered into `into`, as
/// one run's: each list the copies' lists one after the other, and the
/// outcomes of the copy whose baseline failed, else of the last copy that
/// wrote any.
///
/// # Errors
///
/// A result could not be read or written.
pub fn gathered(outputs: &[PathBuf], into: &Path) -> Result<(), std::io::Error> {
    for name in LISTS {
        let mut all = String::new();
        for output in outputs {
            all.push_str(&result(&output.join("mutants.out").join(name))?.unwrap_or_default());
        }
        if !all.is_empty() {
            std::fs::write(into.join(name), all)?;
        }
    }
    let mut chosen = None;
    for output in outputs {
        if let Some(outcomes) = result(&output.join("mutants.out/outcomes.json"))? {
            let failed = outcomes::read(&outcomes)
                .is_ok_and(|summary| matches!(summary.baseline, Baseline::Failed(_)));
            if chosen.as_ref().is_none_or(|(kept_failed, _)| !kept_failed) {
                chosen = Some((failed, outcomes));
            }
        }
    }
    if let Some((_, outcomes)) = chosen {
        std::fs::write(into.join("outcomes.json"), outcomes)?;
    }
    Ok(())
}

/// The scope a copy's cargo-mutants runs in: its unit's name, `unit`.
fn scope_unit(work: &Work, copy: usize) -> String {
    format!(
        "atomos-mutation-{}-{copy}",
        work.path()
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
    )
}

/// What the copies of a run are asked: the mutants of `scope`, the core's
/// `paths`, their home, temporary directory and the change's file in
/// `work`, and the time they may take, `within`.
#[derive(Debug, Clone, Copy)]
pub struct Asked<'a> {
    /// What is mutated.
    pub scope: &'a Scope,
    /// The core's files.
    pub paths: &'a [&'a str],
    /// The run's own directory.
    pub work: &'a Work,
    /// How long they may take.
    pub within: Duration,
}

/// cargo-mutants run as `asked` in each of `copies`, a shard of the
/// mutants each ([`shard`]), each copy's results under its own directory of
/// `outputs`, what they said written to `log`: how each ended, where it
/// came to an end within its time. A copy runs in a scope
/// of the person's service manager, its memory bounded, and above its high
/// mark held back -- so that the continuous job, frozen while a gate runs
/// (docs/ci.md, "Mutation"), keeps no more than that from it.
#[must_use]
pub fn mutated(
    setting: &Setting,
    log: &File,
    asked: &Asked<'_>,
    copies: &Copies,
    outputs: &[PathBuf],
) -> Vec<Result<Waited, std::io::Error>> {
    let Asked {
        scope,
        paths,
        work,
        within,
    } = *asked;
    let diff = work.path().join("change.diff");
    let home = work.path().join("home");
    let count = copies.each().len();
    let mut started = Vec::new();
    for (copy, (directory, output)) in copies.each().iter().zip(outputs).enumerate() {
        let program = setting
            .within(Program::new("systemd-run"))
            .current_dir(directory)
            .args(["--user", "--scope", "--quiet", "--collect"])
            .arg(format!("--unit={}", scope_unit(work, copy)))
            .args(["--property", &format!("MemoryHigh={MEMORY_HIGH_PER_COPY}G")])
            .args(["--property", &format!("MemoryMax={MEMORY_PER_COPY}G")])
            .args(["--property", "MemorySwapMax=0"])
            .args(["--property", "OOMPolicy=continue"])
            .args(["--property", scope.weight()])
            .arg("--")
            .arg(std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo")))
            .args(arguments(
                scope,
                paths,
                &diff,
                shard(scope, copy, count),
                output,
            ))
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("XDG_CACHE_HOME", home.join(".cache"))
            .env("XDG_DATA_HOME", home.join(".local/share"))
            .env("TMPDIR", work.path().join("tmp"))
            // Each copy builds in its own directory, within the copy, as the
            // disk's bound counts it: a target directory the gate names for
            // the checkout, shared, would have the copies wait on its lock
            // and build each other's crates again.
            .env_remove("CARGO_TARGET_DIR")
            .env("CARGO_BUILD_JOBS", CORES_PER_COPY.to_string());
        started.push(program.start(log, None).map_err(std::io::Error::other));
    }
    let mut waited = Vec::new();
    let mut ending = None;
    for started in &mut started {
        let result = match (started, ending) {
            (Err(error), _) => Err(std::io::Error::other(atomos_error::said(&*error))),
            // The job was asked to end: the copies still running go with
            // it, ended as their values are dropped.
            (Ok(_), Some(asked)) => Ok(asked),
            (Ok(running), None) => running.wait(within, Some(&setting.stop)),
        };
        if let Ok(asked @ (Waited::Interrupted(_) | Waited::Stopped)) = result {
            ending = Some(asked);
        }
        waited.push(result);
    }
    drop(started);
    // What a test a mutant hung left running, waiting on a pipe nobody
    // writes, goes with its scope.
    for copy in 0..count {
        let _ = setting
            .within(Program::new("systemctl"))
            .args([
                "--user",
                "stop",
                &format!("{}.scope", scope_unit(work, copy)),
            ])
            .output(Duration::from_mins(1));
    }
    waited
}

/// The change since `base` of the core's `paths`, as `git diff` writes it,
/// in the checkout at `root`.
///
/// # Errors
///
/// Git could not be asked, or refused: what it said.
pub fn changed(setting: &Setting, base: &str, paths: &[&str]) -> Result<Vec<u8>, Error> {
    let program = setting
        .within(Program::new("git"))
        .args(["diff", "--no-ext-diff", "--no-color", base, "--"])
        .args(paths);
    let said = program
        .output(Duration::from_mins(5))
        .map_err(|source| Error::Run {
            program: program.said(),
            source,
        })?;
    if said.exit.success() {
        Ok(said.output)
    } else {
        Err(Error::Uncompared {
            base: base.to_owned(),
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        })
    }
}

/// The change since `base` of the core's `paths` written into `work`, as
/// cargo-mutants reads it: whether there is one.
///
/// # Errors
///
/// Git could not compare, or the change could not be written.
fn change_written(
    setting: &Setting,
    base: &str,
    paths: &[&str],
    work: &Work,
) -> Result<bool, Error> {
    let diff = changed(setting, base, paths)?;
    if diff.is_empty() {
        return Ok(false);
    }
    std::fs::write(work.path().join("change.diff"), diff).map_err(Error::Unwritten)?;
    Ok(true)
}

/// How many mutants cargo-mutants lists of `scope` in the checkout
/// `setting` names, the core's `paths` and the change's `diff` as a run
/// hands them.
///
/// # Errors
///
/// cargo-mutants could not be run, or refused.
pub fn counted(
    setting: &Setting,
    scope: &Scope,
    paths: &[&str],
    diff: &Path,
) -> Result<usize, Error> {
    let program = setting
        .within(Program::new(
            std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo")),
        ))
        .args(["mutants", "--list"])
        .args(chosen(scope, paths, diff));
    let said = ran(&program, Duration::from_mins(10))?;
    if !said.exit.success() {
        return Err(Error::Uncounted {
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&said.output)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count())
}

/// How cargo-mutants' run over `scope` ended, `waited` for within
/// `within`: its status, or the job's outcome and its lines where it came
/// to none -- cancelled where the job was asked to end, failed where it ran
/// past its time or could not run.
///
/// # Errors
///
/// The job's outcome and what it says, where the run came to no status.
pub fn ended(
    waited: Result<Waited, std::io::Error>,
    within: Duration,
    scope: &Scope,
) -> Result<Exit, (Outcome, Vec<String>)> {
    let failed = |why: String| (Outcome::Failed(why.clone()), vec![why]);
    match waited {
        Ok(Waited::Exited(exit)) => Ok(exit),
        Ok(Waited::Interrupted(_) | Waited::Stopped) => Err((
            Outcome::Cancelled,
            vec!["the job was asked to end, and ended cargo-mutants".to_owned()],
        )),
        Ok(Waited::Overran) => Err(failed(format!(
            "cargo-mutants ran past {} s and was ended: {}",
            within.as_secs(),
            scope.said()
        ))),
        Err(error) => Err(failed(format!(
            "cargo-mutants could not be run: {}",
            atomos_error::said(&error)
        ))),
    }
}

/// The verdict on the copies' runs of cargo-mutants over `scope`, each
/// `waited` for within `within`, their results under `outputs`, as one: a
/// run cut short where a copy came to no status; or the job's outcome,
/// where it was asked to end.
///
/// # Errors
///
/// The job's outcome and its lines, where the job was asked to end.
pub fn concluded(
    waited: Vec<Result<Waited, std::io::Error>>,
    within: Duration,
    scope: &Scope,
    outputs: &[PathBuf],
) -> Result<Verdict, (Outcome, Vec<String>)> {
    let mut verdicts = Vec::new();
    for (waited, output) in waited.into_iter().zip(outputs) {
        match ended(waited, within, scope) {
            Ok(exit) => verdicts.push(read(output, exit)),
            Err((Outcome::Cancelled, lines)) => return Err((Outcome::Cancelled, lines)),
            Err((_, lines)) => verdicts.push(Verdict::Unfinished(lines.join("; "))),
        }
    }
    Ok(joined(verdicts))
}

/// The mutation stage's job over `scope`, in the checkout `setting`
/// names, on `cores`, what it did written to `log`: how it came out.
#[must_use]
pub fn run(setting: &Setting, mut log: File, scope: &Scope, cores: usize) -> Outcome {
    let (outcome, lines) = judging(setting, &log, scope, cores).unwrap_or_else(|error| {
        let why = atomos_error::said(&error);
        (Outcome::Failed(why.clone()), vec![why])
    });
    for line in lines {
        let mark = if matches!(outcome, Outcome::Passed) {
            "      "
        } else {
            "  FAIL"
        };
        let _ = writeln!(log, "{mark}  {line}");
    }
    outcome
}

/// The core's paths the list in the checkout at `root` names, each a file
/// there.
///
/// # Errors
///
/// The list could not be read, names no file, or names a path that is no
/// file of the checkout.
pub fn listed(root: &Path) -> Result<Vec<String>, Error> {
    let list = std::fs::read_to_string(root.join(CORE)).map_err(Error::Unlisted)?;
    let paths: Vec<String> = core(&list).into_iter().map(str::to_owned).collect();
    if paths.is_empty() {
        return Err(Error::NoCore);
    }
    if let Some(absent) = paths.iter().find(|path| !root.join(path).is_file()) {
        return Err(Error::Absent(absent.clone()));
    }
    Ok(paths)
}

/// The stage's job over `scope` run, what cargo-mutants said written to
/// `log`: its outcome and the lines that say it.
///
/// # Errors
///
/// What kept the job from running cargo-mutants.
fn judging(
    setting: &Setting,
    log: &File,
    scope: &Scope,
    cores: usize,
) -> Result<(Outcome, Vec<String>), Error> {
    let owned = listed(&setting.root)?;
    let paths: Vec<&str> = owned.iter().map(String::as_str).collect();
    let work = Work::made(Path::new("/var/tmp")).map_err(Error::NoWork)?;
    if let Scope::Changed { base } = scope
        && !change_written(setting, base, &paths, &work)?
    {
        let said = format!("no line of the core changed since {base}");
        return Ok((Outcome::Passed, vec![said]));
    }
    let results = setting.root.join(RESULTS);
    removed(&results)
        .and_then(|()| std::fs::create_dir_all(&results))
        .map_err(Error::NoResults)?;
    let parent = setting.root.join(COPIES);
    anew(&parent)?;
    let copies = room(setting, &parent, cores)?;
    let diff = work.path().join("change.diff");
    let within = match scope {
        Scope::Changed { .. } => {
            let mutants = counted(setting, scope, &paths, &diff)?;
            let needed = bound(mutants, copies);
            if mutants == 0 {
                return Ok((
                    Outcome::Passed,
                    vec![format!("{}: no mutant to test", scope.said())],
                ));
            }
            if needed > CHANGE_WITHIN {
                let why = format!(
                    "{}: {mutants} mutants, which at {copies} copies need up to {} min, more than \
                     the {} min the stage may take: not judged, so not passed -- a block whose \
                     change of the core is this large is cut into blocks",
                    scope.said(),
                    needed.as_secs() / 60,
                    CHANGE_WITHIN.as_secs() / 60
                );
                return Ok((Outcome::Failed(why.clone()), vec![why]));
            }
            needed
        }
        Scope::Core | Scope::Part { .. } => WHOLE_WITHIN,
    };
    let made = Copies::made(setting, &parent, copies)?;
    let outputs: Vec<PathBuf> = (0..copies)
        .map(|copy| results.join(copy.to_string()))
        .collect();
    let mut said = log;
    let _ = writeln!(
        said,
        "        {}: {copies} copies of the checkout, each its shard, under {}, within {} min",
        scope.said(),
        parent.display(),
        within.as_secs() / 60
    );
    let asked = Asked {
        scope,
        paths: &paths,
        work: &work,
        within,
    };
    let waited = mutated(setting, log, &asked, &made, &outputs);
    drop(made);
    let _ = gathered(&outputs, &results);
    Ok(concluded(waited, within, scope, &outputs)
        .map_or_else(|ended| ended, |verdict| judged(&verdict, scope)))
}

/// The mutation stage in `tier`, in the checkout `setting` names, on
/// `cores`, what it did written to `log`: the block's change measured from
/// the affected stage's base -- `named` (`ATOMOS_AFFECTED_BASE`) where it
/// is given ([`crate::repository::base`]).
#[must_use]
pub fn stage(
    setting: &Setting,
    log: File,
    tier: Tier,
    cores: usize,
    named: Option<&str>,
) -> Outcome {
    let based = || crate::repository::base(&setting.root, named);
    match Scope::of(tier, based) {
        Ok(scope) => run(setting, log, &scope, cores),
        Err(error) => unbased(log, &error),
    }
}

/// The stage's failure where the block's change has no base to be
/// measured from, written to `log`.
fn unbased(mut log: File, error: &crate::repository::Error) -> Outcome {
    let why = format!(
        "where the block's change begins could not be told: {}",
        atomos_error::said(error)
    );
    let _ = writeln!(log, "  FAIL  {why}");
    Outcome::Failed(why)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use super::{
        BASELINE_WITHIN, CHANGE_WITHIN, CORES_PER_COPY, DISK_PER_COPY, LEFT_OUT, MOST_COPIES,
        MUTANT_WITHIN, Part, Scope, Tally, Verdict, WHOLE_WITHIN, Work, arguments, available,
        bound, copies, core, ended, fitting, joined, judged, removed, shard, taken, verdict,
    };
    use crate::continuous::mutants::Mutant;
    use crate::model::Tier;
    use crate::process::{Exit, Waited};
    use crate::run::Outcome;

    /// cargo-mutants' outcomes with the baseline's summary `summary`.
    fn outcomes(summary: &str) -> String {
        format!(
            r#"{{"outcomes":[{{"scenario":"Baseline","summary":"{summary}"}}],"end_time":"2026-12-23T08:00:00Z"}}"#
        )
    }

    /// Verifies: REQ-CI-265, REQ-CI-266. Technique: equivalence
    /// partitioning over the tiers, and the base that could not be told.
    /// Oracle: decision 0059 as amended 2026-12-23 -- a block's change of
    /// the core in stage 2, the whole core in stage 3; the stage named
    /// alone runs in the commit tier, which runs no mutation of its own,
    /// and mutates the block's change.
    #[test]
    fn each_tier_mutates_what_the_decision_gives_it() {
        let base = || Ok::<_, ()>("abc".to_owned());
        let change = Scope::Changed {
            base: "abc".to_owned(),
        };
        assert_eq!(Scope::of(Tier::Commit, base), Ok(change.clone()));
        assert_eq!(Scope::of(Tier::Feature, base), Ok(change.clone()));
        assert_eq!(Scope::of(Tier::Release, base), Ok(Scope::Core));
        // The whole core asks no base; a change's base that cannot be told
        // is the stage's failure.
        assert_eq!(
            Scope::of(Tier::Release, || Err::<String, _>("no base")),
            Ok(Scope::Core)
        );
        assert_eq!(
            Scope::of(Tier::Feature, || Err::<String, _>("no base")),
            Err("no base")
        );
        // A block's change is bounded tighter than the whole core.
        assert_eq!(change.within(), CHANGE_WITHIN);
        assert_eq!(Scope::Core.within(), WHOLE_WITHIN);
        // A gate's mutants weigh as any unit's; the continuous job's yield.
        assert_eq!(Scope::Core.weight(), "CPUWeight=100");
        assert_eq!(
            Scope::Changed {
                base: "abc".to_owned()
            }
            .weight(),
            "CPUWeight=100"
        );
        assert_eq!(
            Scope::Part {
                package: "atomos-dhcp".to_owned(),
                part: Part { index: 0, count: 1 }
            }
            .weight(),
            "CPUWeight=idle"
        );
        assert_eq!(
            Scope::Changed {
                base: "abc".to_owned()
            }
            .said(),
            "the lines of the core changed since abc"
        );
        assert_eq!(
            Scope::Part {
                package: "atomos-dhcp".to_owned(),
                part: Part { index: 2, count: 8 }
            }
            .said(),
            "part 2/8 of atomos-dhcp's mutants"
        );
    }

    /// Verifies: REQ-CI-265. Technique: equivalence partitioning of a
    /// list's lines -- a row, a comment, a blank line, a row without its
    /// reason. Oracle: the list's form (its header): a row's first field
    /// is a path.
    #[test]
    fn the_core_is_the_first_field_of_each_row() {
        let list = "# The core.\n\ncrates/a/src/plan.rs\tthe planner\n# more\ncrates/b/src/x.rs\n";
        assert_eq!(core(list), ["crates/a/src/plan.rs", "crates/b/src/x.rs"]);
        assert_eq!(core("# nothing\n\n"), Vec::<&str>::new());
        // The repository's own list: the core's Rust sources.
        let paths = core(include_str!("../../../ci/core-paths.tsv"));
        assert!(paths.len() > 100, "{}", paths.len());
        for path in paths {
            assert!(
                path.starts_with("crates/")
                    && Path::new(path)
                        .extension()
                        .is_some_and(|extension| extension == "rs"),
                "{path}"
            );
        }
    }

    /// Verifies: REQ-CI-328. Technique: boundary values of the disk's room
    /// -- none, a byte short of a copy, exactly one copy's, more than the
    /// cores take -- and equivalence classes of what df says. Oracle: the
    /// constant's definition; df's documented form.
    #[test]
    fn the_copies_are_bounded_by_the_disk_s_room() {
        let copy = DISK_PER_COPY << 30;
        assert_eq!(fitting(4, 0), 0);
        assert_eq!(fitting(4, copy - 1), 0);
        assert_eq!(fitting(4, copy), 1);
        assert_eq!(fitting(4, 2 * copy + copy / 2), 2);
        assert_eq!(fitting(4, 100 * copy), 4);
        assert_eq!(fitting(4, u64::MAX), 4);
        assert_eq!(available("   Avail\n12345678\n"), Some(12_345_678));
        assert_eq!(available("Avail\n 42"), Some(42));
        assert_eq!(available("Avail\n"), None);
        assert_eq!(available("Avail\n-\n"), None);
        assert_eq!(available(""), None);
    }

    /// Verifies: REQ-CI-265. Technique: boundary values of the cores
    /// granted -- none, fewer than a copy takes, exactly one copy's, the
    /// most copies' and beyond. Oracle: the constants' definition.
    #[test]
    fn a_copy_is_built_for_each_three_cores_within_its_bounds() {
        assert_eq!(copies(0), 1);
        assert_eq!(copies(CORES_PER_COPY - 1), 1);
        assert_eq!(copies(CORES_PER_COPY), 1);
        assert_eq!(copies(2 * CORES_PER_COPY), 2);
        assert_eq!(copies(2 * CORES_PER_COPY + 2), 2);
        assert_eq!(copies(MOST_COPIES * CORES_PER_COPY), MOST_COPIES);
        assert_eq!(copies(64), MOST_COPIES);
        // A part holds at most PART mutants, and a crate at least one part.
        assert_eq!(Part::count_for(0), 1);
        assert_eq!(Part::count_for(super::PART), 1);
        assert_eq!(Part::count_for(super::PART + 1), 2);
    }

    /// Verifies: REQ-CI-265, REQ-CI-266, REQ-CI-328. Technique: equivalence
    /// partitioning over the scopes. Oracle: cargo-mutants 27's options --
    /// `--in-diff` for a change, `--file` for each file of the core,
    /// `--package` for a crate -- and the copies' needs: each mutates the
    /// copy it runs in (`--in-place`), its shard of the mutants by
    /// `--shard` and round-robin, the timeout's multiplier, the output.
    #[test]
    fn each_scope_hands_cargo_mutants_its_own_selection() {
        let words = |scope: &Scope, shard: Part| -> Vec<String> {
            arguments(
                scope,
                &["crates/a/src/x.rs", "crates/b/src/y.rs"],
                Path::new("/w/change.diff"),
                shard,
                Path::new("/w/out"),
            )
            .into_iter()
            .map(|word: OsString| word.to_string_lossy().into_owned())
            .collect()
        };
        let tail = |shard: &'static str| {
            [
                "--shard",
                shard,
                "--sharding",
                "round-robin",
                "--no-shuffle",
                "--timeout-multiplier",
                "5",
                "--output",
                "/w/out",
            ]
        };
        let changed = Scope::Changed {
            base: "abc".to_owned(),
        };
        assert_eq!(
            words(&changed, shard(&changed, 1, 4)),
            [
                &[
                    "mutants",
                    "--in-place",
                    "--workspace",
                    "--in-diff",
                    "/w/change.diff"
                ][..],
                &tail("1/4")[..]
            ]
            .concat()
        );
        assert_eq!(
            words(&Scope::Core, shard(&Scope::Core, 0, 1)),
            [
                &[
                    "mutants",
                    "--in-place",
                    "--workspace",
                    "--file",
                    "crates/a/src/x.rs",
                    "--file",
                    "crates/b/src/y.rs"
                ][..],
                &tail("0/1")[..]
            ]
            .concat()
        );
        let part = Scope::Part {
            package: "atomos-vault".to_owned(),
            part: Part { index: 3, count: 7 },
        };
        assert_eq!(
            words(&part, shard(&part, 2, 3)),
            [
                &["mutants", "--in-place", "--package", "atomos-vault"][..],
                &tail("17/21")[..]
            ]
            .concat()
        );
    }

    /// Verifies: REQ-CI-328. Technique: property over the shards -- every
    /// place of a crate's list, every part, every count of copies. Oracle:
    /// cargo-mutants' round-robin sharding (the mutant of place `p` to the
    /// shard `p` modulo the shards): the copies of a part test together
    /// exactly the mutants the part holds alone, each once.
    #[test]
    fn the_copies_of_a_part_test_its_mutants_and_no_other() {
        for count in 1..6 {
            for copies in 1..5 {
                for index in 0..count {
                    let scope = Scope::Part {
                        package: "a".to_owned(),
                        part: Part { index, count },
                    };
                    for place in 0..(count * copies * 3) {
                        let holders: Vec<usize> = (0..copies)
                            .filter(|&copy| {
                                let shard = shard(&scope, copy, copies);
                                place % shard.count == shard.index
                            })
                            .collect();
                        let alone = usize::from(place % count == index);
                        assert_eq!(holders.len(), alone, "{place} {index}/{count} {copies}");
                    }
                }
            }
        }
        // A gate's scope is one part: each copy a share of it.
        assert_eq!(shard(&Scope::Core, 2, 8), Part { index: 2, count: 8 });
    }

    /// Verifies: REQ-CI-265. Technique: boundary values of the mutants a
    /// change holds and the copies that share them. Oracle: the constants'
    /// definition -- a baseline, and each copy's share at a mutant's time;
    /// a change too large for the stage's most is not judged.
    #[test]
    fn a_change_s_bound_is_sized_from_its_mutants() {
        assert_eq!(bound(0, 4), BASELINE_WITHIN);
        assert_eq!(bound(1, 4), BASELINE_WITHIN + MUTANT_WITHIN);
        assert_eq!(bound(8, 4), BASELINE_WITHIN + MUTANT_WITHIN * 2);
        assert_eq!(bound(9, 4), BASELINE_WITHIN + MUTANT_WITHIN * 3);
        assert_eq!(bound(3, 0), BASELINE_WITHIN + MUTANT_WITHIN * 3);
        assert!(bound(usize::MAX, 1) > CHANGE_WITHIN);
        // The trial's 79 mutants of 2026-12-23 at eight copies fit; the
        // 857 of a line's whole change since its merge base do not.
        assert!(bound(79, 8) <= CHANGE_WITHIN);
        assert!(bound(857, 8) > CHANGE_WITHIN);
    }

    /// Verifies: REQ-CI-265. Technique: equivalence partitioning of the
    /// copies' verdicts joined -- one cut short, one whose baseline failed,
    /// none tested, caught and survived together. Oracle: decision 0059:
    /// the run is as good as its worst copy, its tally theirs together.
    #[test]
    fn the_copies_verdicts_are_one_run_s() {
        let one = |caught: usize, missed: usize| Tally {
            caught,
            missed: (0..u32::try_from(missed).expect("a few"))
                .map(|line| Mutant {
                    path: "crates/a/src/x.rs".to_owned(),
                    line,
                    column: 1,
                    mutation: "replace f -> u8 with 0".to_owned(),
                })
                .collect(),
            timeout: Vec::new(),
            unviable: 1,
        };
        assert_eq!(joined(Vec::new()), Verdict::Nothing);
        assert_eq!(
            joined(vec![Verdict::Nothing, Verdict::Nothing]),
            Verdict::Nothing
        );
        assert_eq!(
            joined(vec![
                Verdict::Caught(one(2, 0)),
                Verdict::Nothing,
                Verdict::Caught(one(3, 0))
            ]),
            Verdict::Caught(Tally {
                caught: 5,
                unviable: 2,
                ..Tally::default()
            })
        );
        assert!(matches!(
            joined(vec![Verdict::Caught(one(2, 0)), Verdict::Survived(one(1, 2))]),
            Verdict::Survived(tally) if tally.caught == 3 && tally.missed.len() == 2
        ));
        assert_eq!(
            joined(vec![
                Verdict::Survived(one(1, 1)),
                Verdict::BaselineFailed("Failure".to_owned())
            ]),
            Verdict::BaselineFailed("Failure".to_owned())
        );
        assert_eq!(
            joined(vec![
                Verdict::BaselineFailed("Failure".to_owned()),
                Verdict::Unfinished("cut".to_owned()),
                Verdict::Caught(one(1, 0))
            ]),
            Verdict::Unfinished("cut".to_owned())
        );
    }

    /// Verifies: REQ-CI-265. Technique: equivalence partitioning of a
    /// checkout's entries -- a file, a directory, a build output at the
    /// root, one below a directory, a program's mode. Oracle: `.gitignore`'s
    /// build outputs, each left out; `cp -a`'s keeping of every file's mode,
    /// which cargo-mutants' own copies lose.
    #[test]
    fn a_copy_takes_the_tree_with_its_modes_and_leaves_the_builds_out() {
        use std::os::unix::fs::PermissionsExt as _;
        let ignored = include_str!("../../../.gitignore");
        for left in LEFT_OUT {
            assert!(
                ignored.lines().any(|line| line == format!("/{left}/")),
                "{left}"
            );
        }
        let checkout = tempfile::tempdir().expect("a directory");
        let root = checkout.path();
        for path in [
            "Cargo.toml",
            "crates/a/src/lib.rs",
            "fuzz/Cargo.toml",
            "fuzz/target/built/big",
            "fuzz/corpus/seed",
            "target/built/big",
            "out/image",
            ".git/HEAD",
        ] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(&path, "x").expect("written");
        }
        std::fs::create_dir_all(root.join("crates/a/tests")).expect("made");
        atomos_testkit::executable::write(root.join("crates/a/tests/zfs"), "#!/bin/sh\n", 0o755);
        std::fs::set_permissions(root.join("fuzz"), std::fs::Permissions::from_mode(0o750))
            .expect("its mode");
        let groups = taken(root, &LEFT_OUT).expect("taken");
        assert_eq!(
            groups,
            [
                (
                    std::path::PathBuf::new(),
                    vec![".git".into(), "Cargo.toml".into(), "crates".into()]
                ),
                (
                    "fuzz".into(),
                    vec!["fuzz/Cargo.toml".into(), "fuzz/corpus".into()]
                ),
            ]
        );
        let system = setting(root, "/usr/bin:/bin");
        let parent = tempfile::tempdir().expect("a directory");
        let copies =
            super::Copies::made(&system, &parent.path().join("copies"), 2).expect("copied");
        assert_eq!(copies.each().len(), 2);
        for copy in copies.each() {
            let mode = |path: &str| {
                std::fs::metadata(copy.join(path))
                    .expect("there")
                    .permissions()
                    .mode()
                    & 0o777
            };
            assert_eq!(mode("crates/a/tests/zfs"), 0o755);
            assert_eq!(mode("fuzz"), 0o750);
            assert!(copy.join(".git/HEAD").is_file() && copy.join("fuzz/corpus/seed").is_file());
            for left in ["target", "out", "fuzz/target"] {
                assert!(!copy.join(left).exists(), "{left}");
            }
        }
        let made = parent.path().join("copies");
        drop(copies);
        assert!(!made.exists());
        // A copy that cannot be made: cp is not there, or refuses.
        let nowhere = setting(root, "/nonexistent");
        assert!(matches!(
            super::Copies::made(&nowhere, &parent.path().join("again"), 1),
            Err(super::Error::Run { .. })
        ));
        let refused = setting(root, "/usr/bin:/bin");
        std::fs::set_permissions(root.join("crates"), std::fs::Permissions::from_mode(0o000))
            .expect("closed");
        let said = super::Copies::made(&refused, &parent.path().join("third"), 1);
        std::fs::set_permissions(root.join("crates"), std::fs::Permissions::from_mode(0o755))
            .expect("opened");
        assert!(
            matches!(said, Err(super::Error::CopyFailed { .. })),
            "{said:?}"
        );
    }

    /// Verifies: REQ-CI-265. Technique: error guessing over the making of
    /// the copies -- a directory of builds alone, a directory the copy must
    /// look into that cannot be read, a parent below a file -- and over
    /// cargo-mutants' list, refused. Oracle: §7 -- each failure is the
    /// stage's, said; a directory of builds alone is made, empty.
    #[test]
    fn what_a_copy_cannot_read_or_make_is_said() {
        use std::os::unix::fs::PermissionsExt as _;
        let checkout = tempfile::tempdir().expect("a directory");
        let root = checkout.path();
        for path in ["Cargo.toml", "fuzz/target/built/big"] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(&path, "x").expect("written");
        }
        let system = setting(root, "/usr/bin:/bin");
        let parent = tempfile::tempdir().expect("a directory");
        let copies =
            super::Copies::made(&system, &parent.path().join("copies"), 1).expect("copied");
        let fuzz = copies.each().first().expect("a copy").join("fuzz");
        assert_eq!(std::fs::read_dir(&fuzz).expect("made").count(), 0);
        drop(copies);
        std::fs::set_permissions(root.join("fuzz"), std::fs::Permissions::from_mode(0o000))
            .expect("closed");
        let said = super::Copies::made(&system, &parent.path().join("closed"), 1);
        std::fs::set_permissions(root.join("fuzz"), std::fs::Permissions::from_mode(0o755))
            .expect("opened");
        assert!(
            matches!(&said, Err(super::Error::Uncopied { path, .. }) if path == root),
            "{said:?}"
        );
        let file = parent.path().join("file");
        std::fs::write(&file, "x").expect("written");
        let said = super::Copies::made(&system, &file.join("copies"), 1);
        assert!(
            matches!(&said, Err(super::Error::Uncopied { path, .. }) if *path == file.join("copies")),
            "{said:?}"
        );
        // No workspace to list the mutants of: its manifest out of form.
        let said = super::counted(
            &system,
            &Scope::Core,
            &["src/lib.rs"],
            &parent.path().join("change.diff"),
        );
        assert!(
            matches!(said, Err(super::Error::Uncounted { .. })),
            "{said:?}"
        );
    }

    /// Verifies: REQ-CI-265. Technique: equivalence partitioning of the
    /// copies' results -- a baseline that failed in one, passed in a later
    /// one, a list some wrote and one none wrote. Oracle: one run's
    /// results: each list the copies' together, the outcomes of the copy
    /// whose baseline failed.
    #[test]
    fn the_copies_results_are_gathered_as_one_run_s() {
        let outputs = tempfile::tempdir().expect("a directory");
        let each = [outputs.path().join("0"), outputs.path().join("1")];
        for (output, (summary, caught)) in each.iter().zip([("Failure", "a\n"), ("Success", "b\n")])
        {
            let results = output.join("mutants.out");
            std::fs::create_dir_all(&results).expect("made");
            std::fs::write(results.join("outcomes.json"), outcomes(summary)).expect("written");
            std::fs::write(results.join("caught.txt"), caught).expect("written");
        }
        let into = outputs.path().join("into");
        std::fs::create_dir_all(&into).expect("made");
        super::gathered(&each, &into).expect("gathered");
        let read = |name: &str| std::fs::read_to_string(into.join(name)).expect("read");
        assert_eq!(read("caught.txt"), "a\nb\n");
        assert_eq!(read("outcomes.json"), outcomes("Failure"));
        assert!(!into.join("missed.txt").exists());
    }

    /// Verifies: REQ-CI-265. Technique: equivalence partitioning of how the
    /// copies' runs start and end -- none can start, the job asked to end
    /// while the first runs. Oracle: a run that cannot start is the copy's
    /// failure; asked to end, every copy ends with the job, none waited for.
    #[test]
    fn the_copies_runs_end_with_the_job() {
        let checkout = tempfile::tempdir().expect("a directory");
        let root = checkout.path();
        std::fs::write(root.join("Cargo.toml"), "x").expect("written");
        let parent = tempfile::tempdir().expect("a directory");
        let copies = super::Copies::made(
            &setting(root, "/usr/bin:/bin"),
            &parent.path().join("copies"),
            2,
        )
        .expect("copied");
        let work = Work::made(parent.path()).expect("made");
        let outputs: Vec<std::path::PathBuf> = (0..2)
            .map(|copy| work.path().join(copy.to_string()))
            .collect();
        let log = tempfile::tempfile().expect("a log");
        let asked = super::Asked {
            scope: &Scope::Core,
            paths: &[],
            work: &work,
            within: CHANGE_WITHIN,
        };
        let none = tempfile::tempdir().expect("a directory");
        let waited = super::mutated(
            &setting(root, none.path().to_str().expect("UTF-8")),
            &log,
            &asked,
            &copies,
            &outputs,
        );
        assert_eq!(waited.len(), 2);
        for result in &waited {
            assert!(result.is_err(), "{result:?}");
        }
        let programs = tempfile::tempdir().expect("a directory");
        atomos_testkit::executable::write(
            programs.path().join("systemd-run"),
            "#!/bin/sh\nexec /bin/sleep 60\n",
            0o755,
        );
        let stopping = setting(root, programs.path().to_str().expect("UTF-8"));
        stopping
            .stop
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let waited = super::mutated(&stopping, &log, &asked, &copies, &outputs);
        assert!(
            matches!(
                waited.as_slice(),
                [Ok(Waited::Stopped), Ok(Waited::Stopped)]
            ),
            "{waited:?}"
        );
    }

    /// Verifies: REQ-CI-265. Technique: equivalence partitioning of how a
    /// run ends -- a status that ends no run, a signal, no outcomes after
    /// a status of 0 and after another, outcomes out of form, the baseline
    /// failed, a list out of form, every mutant caught, one survived --
    /// with the boundary of no list written. Oracle: cargo-mutants 27's
    /// statuses and results (outcomes.json, the four lists; a change that
    /// holds no mutant exits 0 and writes none, tried on a build VM
    /// 2026-12-23) and §7: a survivor fails, a timeout is caught, an
    /// unviable mutant is none, a run cut short is no result.
    #[test]
    fn a_run_s_results_are_judged_by_its_status_its_baseline_and_its_lists() {
        let ended = Exit::Code(0);
        let missed_some = Exit::Code(2);
        assert!(matches!(
            verdict(missed_some, None, [None; 4]),
            Verdict::Unfinished(why) if why == "cargo-mutants wrote no outcomes.json"
        ));
        assert_eq!(verdict(ended, None, [None; 4]), Verdict::Nothing);
        // Cut short, its lists those of the mutants it came to: no result,
        // however many it caught.
        for exit in [
            Exit::Code(1),
            Exit::Code(5),
            Exit::Code(70),
            Exit::Signal(9),
        ] {
            assert!(
                matches!(
                    verdict(
                        exit,
                        Some(&outcomes("Success")),
                        [
                            None,
                            Some("crates/a/src/x.rs:4:1: replace f -> u8 with 0\n"),
                            None,
                            None
                        ]
                    ),
                    Verdict::Unfinished(_)
                ),
                "{exit:?}"
            );
        }
        assert!(matches!(
            verdict(ended, Some("{"), [None; 4]),
            Verdict::Unfinished(_)
        ));
        assert_eq!(
            verdict(Exit::Code(4), Some(&outcomes("Failure")), [None; 4]),
            Verdict::BaselineFailed("Failure".to_owned())
        );
        assert!(matches!(
            verdict(missed_some, Some(&outcomes("Success")), [Some("no place"), None, None, None]),
            Verdict::Unfinished(why) if why.starts_with("a list of cargo-mutants' is out of its form")
        ));
        let missed = "crates/a/src/x.rs:3:9: replace + with - in add\n";
        let caught = "crates/a/src/x.rs:4:1: replace f -> u8 with 0\ncrates/a/src/x.rs:5:1: replace g -> u8 with 1\n";
        let timeout = "crates/a/src/x.rs:6:5: delete ! in h\n";
        let unviable = "crates/a/src/x.rs:7:1: replace k -> Box<u8> with Default::default()\n";
        let slow = Mutant {
            path: "crates/a/src/x.rs".to_owned(),
            line: 6,
            column: 5,
            mutation: "delete ! in h".to_owned(),
        };
        assert_eq!(
            verdict(
                Exit::Code(3),
                Some(&outcomes("Success")),
                [None, Some(caught), Some(timeout), Some(unviable)]
            ),
            Verdict::Caught(Tally {
                caught: 2,
                missed: Vec::new(),
                timeout: vec![slow],
                unviable: 1
            })
        );
        let survived = verdict(
            missed_some,
            Some(&outcomes("Success")),
            [Some(missed), Some(caught), None, None],
        );
        assert_eq!(
            survived,
            Verdict::Survived(Tally {
                caught: 2,
                missed: vec![Mutant {
                    path: "crates/a/src/x.rs".to_owned(),
                    line: 3,
                    column: 9,
                    mutation: "replace + with - in add".to_owned()
                }],
                timeout: Vec::new(),
                unviable: 0
            })
        );
        // Tested are the caught, the missed and the timed out alone.
        if let Verdict::Survived(tally) = &survived {
            assert_eq!(tally.tested(), 3);
        }
    }

    /// Verifies: REQ-CI-265. Technique: equivalence partitioning of results
    /// that are no result -- a status the lists contradict four ways, a list
    /// and the outcomes that are there and cannot be read. Oracle: §7 -- a
    /// run whose survivors cannot be told is never judged caught.
    #[test]
    fn a_run_s_results_it_contradicts_or_cannot_read_are_no_result() {
        let ended = Exit::Code(0);
        let missed_some = Exit::Code(2);
        let missed = "crates/a/src/x.rs:3:9: replace + with - in add\n";
        let caught = "crates/a/src/x.rs:4:1: replace f -> u8 with 0\n";
        let timeout = "crates/a/src/x.rs:6:5: delete ! in h\n";
        // A status its lists contradict is no result: mutants missed and
        // none named, none missed and some named, timeouts said and none
        // named, all caught and some timed out.
        for (code, lists) in [
            (2, [None, Some(caught), None, None]),
            (0, [Some(missed), Some(caught), None, None]),
            (3, [None, Some(caught), None, None]),
            (0, [None, Some(caught), Some(timeout), None]),
        ] {
            assert!(
                matches!(
                    verdict(Exit::Code(code), Some(&outcomes("Success")), lists),
                    Verdict::Unfinished(why) if why.starts_with("cargo-mutants' results contradict themselves")
                ),
                "{code} {lists:?}"
            );
        }
        // Timeouts outrank survivors in cargo-mutants' status: a run that
        // timed out and missed ends 3 (the router's atomos-cache, part 0
        // of 5, 2026-12-23), and its survivors fail it.
        assert!(matches!(
            verdict(
                Exit::Code(3),
                Some(&outcomes("Success")),
                [Some(missed), Some(caught), Some(timeout), None]
            ),
            Verdict::Survived(tally) if tally.missed.len() == 1 && tally.timeout.len() == 1
        ));
        // A result that is there and cannot be read is no result: never a
        // list of none.
        let output = tempfile::tempdir().expect("a directory");
        let results = output.path().join("mutants.out");
        std::fs::create_dir_all(results.join("missed.txt")).expect("made");
        std::fs::write(results.join("outcomes.json"), outcomes("Success")).expect("written");
        std::fs::write(results.join("caught.txt"), caught).expect("written");
        assert!(matches!(
            super::read(output.path(), missed_some),
            Verdict::Unfinished(why) if why.contains("missed.txt could not be read")
        ));
        std::fs::remove_dir(results.join("missed.txt")).expect("removed");
        std::fs::create_dir(results.join("outcomes.json.d")).expect("made");
        std::fs::remove_file(results.join("outcomes.json")).expect("removed");
        std::fs::rename(
            results.join("outcomes.json.d"),
            results.join("outcomes.json"),
        )
        .expect("renamed");
        assert!(matches!(
            super::read(output.path(), ended),
            Verdict::Unfinished(why) if why.contains("outcomes.json could not be read")
        ));
    }

    /// A setting of the checkout `root` whose programs are looked for along
    /// `path` alone.
    fn setting(root: &Path, path: &str) -> super::Setting {
        super::Setting {
            root: root.to_owned(),
            environment: vec![("PATH".to_owned(), path.to_owned())],
            jobserver: jobserver::Client::new(1).expect("a jobserver"),
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// The outcome of the stage's job over `scope` in `setting`, and what
    /// it wrote to its log.
    fn ran(setting: &super::Setting, scope: &Scope) -> (Outcome, String) {
        let log = tempfile::NamedTempFile::new().expect("a log");
        let outcome = super::run(setting, log.reopen().expect("the log"), scope, 3);
        (
            outcome,
            std::fs::read_to_string(log.path()).expect("the log read"),
        )
    }

    /// Verifies: REQ-CI-265. Technique: error guessing over what the
    /// stage's job needs before cargo-mutants runs -- the core's list
    /// missing or naming nothing, a base Git does not know, no Git, no df,
    /// a change that cannot be written, a directory that cannot be read.
    /// Oracle: §7 -- each is the job's failure, said with its cause; none
    /// passes.
    #[test]
    fn what_the_job_cannot_set_up_fails_it_saying_why() {
        let checkout = tempfile::tempdir().expect("a directory");
        let root = checkout.path();
        let nowhere = setting(root, "/nonexistent");
        let (outcome, log) = ran(&nowhere, &Scope::Core);
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(log.contains("ci/core-paths.tsv could not be read"), "{log}");
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(root.join(super::CORE), "# none\n").expect("written");
        let (_, log) = ran(&nowhere, &Scope::Core);
        assert!(log.contains("names no file"), "{log}");
        std::fs::write(root.join(super::CORE), "src/lib.rs\tthe core\n").expect("written");
        // A row of the core whose file is not there.
        let (_, log) = ran(&nowhere, &Scope::Core);
        assert!(
            log.contains("names src/lib.rs, which is no file of the checkout"),
            "{log}"
        );
        std::fs::create_dir_all(root.join("src")).expect("made");
        std::fs::write(root.join("src/lib.rs"), "fn one() {}\n").expect("written");
        // Neither Git nor df on the way: each said as not run.
        let changed = Scope::Changed {
            base: "abc".to_owned(),
        };
        let (_, log) = ran(&nowhere, &changed);
        assert!(log.contains("git diff"), "{log}");
        let (_, log) = ran(&nowhere, &Scope::Core);
        assert!(log.contains("df --output=avail"), "{log}");
        // Git, in no repository: it refuses to compare.
        let system = setting(root, "/usr/bin:/bin");
        let (_, log) = ran(&system, &changed);
        assert!(
            log.contains("git cannot compare the tree with abc"),
            "{log}"
        );
        // A change that cannot be written: its directory gone.
        for arguments in [
            &["init", "-q"][..],
            &["add", "."],
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=",
                "commit",
                "-qm",
                "one",
            ],
        ] {
            let said = atomos_testkit::run::command("git")
                .args(arguments)
                .current_dir(root)
                .output()
                .expect("git ran");
            assert!(said.status.success(), "{said:?}");
        }
        std::fs::write(root.join("src/lib.rs"), "fn two() {}\n").expect("written");
        let work = Work::made(root).expect("made");
        removed(work.path()).expect("removed");
        let paths = ["src/lib.rs"];
        assert!(matches!(
            super::change_written(&system, "HEAD", &paths, &work),
            Err(super::Error::Unwritten(_))
        ));
        // A directory that cannot be looked into, as the person.
        let closed = root.join("closed");
        std::fs::create_dir_all(closed.join("inner")).expect("made");
        std::fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(0o000))
            .expect("closed");
        let refused = removed(&closed.join("inner"));
        std::fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .expect("opened");
        assert!(refused.is_err(), "{refused:?}");
        // Results that cannot be made anew: the build directory a file.
        removed(&root.join("target")).expect("removed");
        std::fs::write(root.join("target"), "a file").expect("written");
        let (_, log) = ran(&system, &Scope::Core);
        assert!(
            log.contains("target/mutants could not be made anew"),
            "{log}"
        );
        // A change with no base to measure it from: no repository.
        let elsewhere = tempfile::tempdir().expect("a directory");
        let log = tempfile::NamedTempFile::new().expect("a log");
        let outcome = super::stage(
            &setting(elsewhere.path(), "/usr/bin:/bin"),
            log.reopen().expect("the log"),
            Tier::Feature,
            3,
            None,
        );
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        let said = std::fs::read_to_string(log.path()).expect("the log read");
        assert!(
            said.contains("where the block's change begins could not be told"),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-265. Technique: equivalence partitioning of how a
    /// wait for cargo-mutants ends -- a status, a signal noted, the job
    /// stopped, its time run out, no start. Oracle: the job's outcomes --
    /// cancelled where it was asked to end, failed where the run came to no
    /// result.
    #[test]
    fn a_wait_that_came_to_no_status_is_the_job_s_outcome() {
        let scope = Scope::Core;
        let within = WHOLE_WITHIN;
        assert_eq!(
            ended(Ok(Waited::Exited(Exit::Code(2))), within, &scope),
            Ok(Exit::Code(2))
        );
        for waited in [Waited::Interrupted(15), Waited::Stopped] {
            assert!(
                matches!(ended(Ok(waited), within, &scope), Err((Outcome::Cancelled, lines)) if lines.len() == 1)
            );
        }
        let overran = format!(
            "cargo-mutants ran past {} s and was ended: every mutant of the core",
            within.as_secs()
        );
        assert_eq!(
            ended(Ok(Waited::Overran), within, &scope),
            Err((Outcome::Failed(overran.clone()), vec![overran.clone()]))
        );
        let nowhere = [
            Path::new("/nowhere").to_owned(),
            Path::new("/nowhere").to_owned(),
        ];
        // One copy past its time leaves the run without a result; one the
        // job was asked to end ends the job.
        assert_eq!(
            super::concluded(
                vec![Ok(Waited::Exited(Exit::Code(0))), Ok(Waited::Overran)],
                within,
                &scope,
                &nowhere
            ),
            Ok(Verdict::Unfinished(overran))
        );
        assert!(matches!(
            super::concluded(vec![Ok(Waited::Stopped)], within, &scope, &nowhere),
            Err((Outcome::Cancelled, _))
        ));
        assert!(matches!(
            ended(Err(std::io::Error::other("no such program")), within, &scope),
            Err((Outcome::Failed(why), _)) if why.starts_with("cargo-mutants could not be run: no such program")
        ));
    }

    /// Verifies: REQ-CI-265. Technique: equivalence partitioning of the
    /// verdicts as a gate reads them. Oracle: §7 and decision 0059 -- a
    /// survivor fails the job, named by its file, line, column and change,
    /// with what to do; a run that tested nothing fails, never passes.
    #[test]
    fn a_survivor_fails_the_gate_named_by_its_place_and_its_change() {
        let scope = Scope::Changed {
            base: "abc".to_owned(),
        };
        let tally = Tally {
            caught: 4,
            missed: vec![Mutant {
                path: "crates/a/src/x.rs".to_owned(),
                line: 3,
                column: 9,
                mutation: "replace + with - in add".to_owned(),
            }],
            timeout: vec![Mutant {
                path: "crates/a/src/x.rs".to_owned(),
                line: 8,
                column: 2,
                mutation: "replace wait -> () with ()".to_owned(),
            }],
            unviable: 2,
        };
        let (outcome, lines) = judged(&Verdict::Survived(tally.clone()), &scope);
        assert_eq!(
            outcome,
            Outcome::Failed(
                "1 mutant(s) survived the tests: the lines of the core changed since abc"
                    .to_owned()
            )
        );
        assert!(
            lines[0].contains("crates/a/src/x.rs:3:9: replace + with - in add")
                && lines[0].contains(".cargo/mutants.toml with the proof why"),
            "{lines:?}"
        );
        // A mutant that ran into its time is caught, and named.
        assert!(
            lines[1].starts_with(
                "a mutant ran into its tests' time, and is caught: crates/a/src/x.rs:8:2: \
                 replace wait -> () with ()"
            ),
            "{lines:?}"
        );
        assert_eq!(
            lines[2],
            "the lines of the core changed since abc: 4 caught, 1 by running out of time, 2 \
             unviable, 1 survived"
        );
        let caught = Tally {
            missed: Vec::new(),
            ..tally
        };
        let (outcome, lines) = judged(&Verdict::Caught(caught), &scope);
        assert_eq!(outcome, Outcome::Passed);
        assert!(lines[0].contains("replace wait -> () with ()"), "{lines:?}");
        // A change that holds no mutant passes, saying so.
        assert_eq!(
            judged(&Verdict::Nothing, &scope),
            (
                Outcome::Passed,
                vec!["the lines of the core changed since abc: no mutant to test".to_owned()]
            )
        );
        for verdict in [
            Verdict::BaselineFailed("Failure".to_owned()),
            Verdict::Unfinished("no outcomes".to_owned()),
        ] {
            assert!(
                matches!(judged(&verdict, &scope).0, Outcome::Failed(_)),
                "{verdict:?}"
            );
        }
    }

    /// Verifies: REQ-CI-265. Technique: state transition of a run's own
    /// directory -- made, filled as a test a mutant stopped leaves it (a
    /// directory closed to its owner, a link out of it), dropped. Oracle:
    /// mkdir(2)'s exclusivity and mode, and the directory gone whole
    /// without following the link.
    #[test]
    fn a_run_s_directory_is_its_own_and_goes_with_what_the_tests_left() {
        use std::os::unix::fs::PermissionsExt as _;
        let parent = tempfile::tempdir().expect("a directory");
        let outside = parent.path().join("outside");
        std::fs::write(&outside, "kept").expect("written");
        let work = Work::made(parent.path()).expect("made");
        let path = work.path().to_owned();
        assert_eq!(
            std::fs::metadata(&path)
                .expect("there")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        for inner in ["home", "tmp", "out"] {
            assert!(path.join(inner).is_dir(), "{inner}");
        }
        // Short: below /var/tmp its tmp is 34 bytes, which leaves a test's
        // own directory of the longest topic (`atomos-document-scanner-`
        // and six, 30) and a socket's name of 32 bytes within the 107 an
        // address holds.
        let name = path
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        assert!(
            name.len() == 21
                && name.starts_with("atomos-mutants-")
                && name[15..].bytes().all(|byte| byte.is_ascii_alphanumeric()),
            "{name}"
        );
        assert!(
            "/var/tmp/".len() + name.len() + "/tmp/".len() + 30 + "/".len() + 32 <= 107,
            "{name}"
        );
        let closed = path.join("tmp/closed");
        std::fs::create_dir_all(closed.join("inner")).expect("made");
        std::fs::write(closed.join("inner/file"), "x").expect("written");
        std::os::unix::fs::symlink(&outside, path.join("tmp/link")).expect("linked");
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).expect("closed");
        drop(work);
        assert!(!path.exists());
        assert_eq!(std::fs::read_to_string(&outside).expect("kept"), "kept");
        // Nothing to remove is no failure; a second directory of the same
        // moment is a directory of its own.
        assert!(removed(&path).is_ok());
        let one = Work::made(parent.path()).expect("made");
        let two = Work::made(parent.path()).expect("made");
        assert_ne!(one.path(), two.path());
    }
}
