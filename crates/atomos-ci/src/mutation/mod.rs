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
//!   the affected stage's ([`crate::base::resolved`]), **each commit's on
//!   its own** ([`units`]): every commit after the base, and the change not
//!   yet committed, is a unit whose change is measured against its parent
//!   alone, built and tested at its own tree, and bounded by itself; a
//!   block that changed no line of the core passes at once;
//! - **after a landing** ([`Scope::Changed`], [`Cut::Range`]; until 1.0,
//!   the coordinator's ruling mut-3 (a)): the lines of the core the
//!   landed range changed since its base, as one change at the tree it
//!   ends on, so that a survivor is one `develop`'s tests leave; run
//!   apart from the judging run, by a job of its own
//!   ([`crate::after_landing::mutants`]);
//! - **stage 3** ([`Scope::Core`]): every mutant of the core;
//! - **the continuous job** ([`Scope::Part`]): a part of one crate's
//!   mutants, the next its plan names ([`crate::continuous::mutate`]).
//!
//! In every tier a mutant that survives fails the job, named by its
//! file, line, column and change; a mutant that runs into the time its
//! tests are given is caught, as a test that never ends is a test that does
//! not pass; one that does not compile is no mutant. A mutant no test can
//! tell from the code -- an equivalent mutant -- is never waved through: it
//! is written into `.cargo/mutants.toml` with the reasoning that proves it
//! equivalent above it, where cargo-mutants itself leaves it out.
//!
//! **A verdict is kept in the gate's own record** (the coordinator's
//! rulings of 2026-12-24 and 2026-12-27): a unit whose every mutant was
//! caught is written there by its key ([`recorded`]), and a later run --
//! QA's of the same commit, a fold's of the commit picked onto its line --
//! takes that verdict in place of a run, wherever the record holds it at
//! the key the commit's tree gives: the mutants chosen, the code mutated
//! and the tests that judged it, what decides their build, and how
//! cargo-mutants is run and its results judged, all unchanged
//! ([`units::key`]). A verdict counts only where the runner wrote it, with
//! the version of cargo-mutants the checkout pins and the run's id beside
//! its key; nothing a commit carries counts, and no key is ever said. The
//! record guards against mistakes, not a hostile test: the tests run as
//! the same user and could write it ([`recorded`]). So a fold runs only
//! its units the record holds no verdict of, its own mends among them,
//! each within the bound a block's change has; the bound is not raised,
//! and nothing is put off to stage 3. Units are judged side by side where
//! the copies the cores and the memory allow are more than one unit's
//! [`MOST_COPIES`] ([`lanes`]).
//!
//! Each mutant is built in a copy of the checkout the stage makes itself
//! ([`Copies`]), below the checkout's own build directory, on the disk the
//! run was given: a clone of the repository that shares its objects
//! (`git clone --shared --no-checkout`), turned to each unit's commit in
//! turn (`git checkout --force --detach`, what the commit does not hold
//! cleaned away but the copy's own build directory, which the next unit
//! builds on), so that every file is the commit's, its mode with it --
//! cargo-mutants' own copies make each file anew and lose the executable
//! bit of the programs a test starts from its tree (the backup's `zfs` of
//! atomos-modules' tests, 2026-12-23). Each copy runs cargo-mutants over a
//! shard of the mutants (`--in-place --shard`), mutating the copy it runs
//! in, never the checkout itself. The copies' home and temporary directory
//! are in a directory of the run's own in `/var/tmp` ([`Work`]), so that a
//! path a mutant got wrong is a path in there; the tests' sockets have
//! directories of their own in `/dev/shm` (`atomos_testkit::shallow`, §5d
//! rule 31). Each copy runs in a scope of the person's
//! service manager, its memory bounded ([`MEMORY_PER_COPY`]): a mutant that
//! makes a list grow without end is the one program the kernel stops -- a
//! test that fails -- and nothing else of the machine; and what a test a
//! mutant hung left running goes with the scope. The continuous job's
//! scopes are started in its slice ([`Scope::slice`]), a gate's in none of
//! its, so that the job's yield to a gate freezes the job's alone.
//!
//! A landed range's survivors are tested again, before any is said,
//! against the tests of their package's direct dependents as well
//! ([`dependents`]).
//!
//! Its rules, as each finding says them (decision 0279's classes, until
//! the registry of rules lands): §7 and decision 0059 -- a mutant of the
//! code a run holds that survives is a missing test; class T, the tests
//! held to what they check.

pub mod dependents;
pub mod recorded;
pub mod units;

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_conformance::coverage::CORE;

use crate::continuous::mutants::{self, Mutant};
use crate::continuous::outcomes::{self, Baseline};
use crate::continuous::results::LISTS;
use crate::model::Tier;
use crate::process::{Exit, Program, Waited};
use crate::replay::Setting;
use crate::run::Outcome;

/// Where a gate's results are kept, from the repository's root: the last
/// run's lists and its log, for whoever writes the tests for what
/// survived -- each unit's in a directory of its own, `<unit>/`, the units
/// numbered from 0 in their order.
pub const RESULTS: &str = "target/mutants";

/// The file a unit's results under [`RESULTS`] hold where its run came to
/// a verdict on every mutant cargo-mutants listed -- every one caught,
/// some surviving, or none to test -- and never where it was cut short, a
/// copy ended before its end or its baseline failed: so that a reader of
/// the results tells a run that judged its change whole from one that
/// judged a part of it (the mutation job after a landing,
/// [`crate::after_landing::mutants`]).
pub const WHOLE: &str = "whole";

/// The cores a copy of the checkout is given: one builds the mutated crate
/// and its dependents while another runs its tests; three a copy kept the
/// router VM's six cores busy at two copies (2026-12-09 to 2026-12-13).
pub const CORES_PER_COPY: usize = 3;

/// The most copies a unit is judged in: each is a build directory of the
/// workspace's size on the disk, and a unit's mutants shared among more
/// would leave each copy too few to be worth its baseline's build.
pub const MOST_COPIES: usize = 8;

/// The most units judged side by side, each in copies of its own: two
/// units of ninety minutes one after the other are too long for a gate
/// (the coordinator, 2026-12-27), so that a machine whose cores and memory
/// hold twice [`MOST_COPIES`] judges two at once.
pub const MOST_LANES: usize = 2;

/// The version of the stage's rules of what a run's results come to --
/// what is caught, timed out, unviable or survived, and when a run is no
/// result ([`verdict`], [`judged`], [`complete`]): raised with every change
/// of them, so that no verdict recorded under the old rules is taken
/// ([`units::judging`]).
pub const JUDGING: u32 = 1;

/// Where the copies are made, from the repository's root: below the
/// checkout's own build directory, on the disk the run was given -- a
/// gate's slot's -- where a copy shares the checkout's blocks where the
/// file system can.
pub const COPIES: &str = "target/mutation-copies";

/// How long a copy of the checkout may take to make, or to turn to a
/// unit's commit: a clone that shares the repository's objects, and the
/// 24,000 files of a commit written out.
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

/// The memory a copy may hold, in gibibytes: [`MEMORY_HIGH_PER_COPY`] and
/// two more, which the build's page cache fills and the kernel takes back
/// (measurement 0597: 8.2 GiB at the most of one copy's baseline and
/// mutant unbounded, page cache but 2.4 GiB of it).
pub const MEMORY_PER_COPY: u64 = 8;

/// The memory above which a copy is held back, in gibibytes: the kernel
/// takes back what it can of the copy's before it lets it grow, so that a
/// copy the continuous job holds frozen while a gate runs keeps no more of
/// the machine's memory than this from it. It is above the most a copy's
/// compilers and tests were measured to hold that no reclaim frees --
/// 4.0 GiB of anonymous memory at the stage's former four, where eight
/// copies held back at it spent 44.9 processor-hours in 75 minutes
/// reclaiming nothing, 97 % of them the kernel's, with no swap to take it;
/// 2.4 GiB sampled each second over a copy's baseline unbounded, 2.7 over
/// four copies' mutants (measurement 0597, 2027-01-01) -- by half again.
pub const MEMORY_HIGH_PER_COPY: u64 = 6;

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

/// How long cargo-mutants may run over a landed range after a landing, of
/// the clock ([`Scope::within`]): forty-four hours. Its mutants are of the
/// core's lines, so never more than the core's, which [`WHOLE_WITHIN`]
/// holds; its copies are frozen while a gate holds the machine
/// ([`Scope::slice`]), and the clock runs on while they are -- a job after
/// a landing has days, never the machines others need within the hour
/// (the coordinator, 2027-01-01) -- so it is held to two days less the
/// job's own builds, not to the twelve hours the core runs in unfrozen.
pub const LANDED_WITHIN: Duration = Duration::from_hours(44);

/// How a change since its base is cut into the units a run judges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    /// Each commit since the base on its own, at its own tree, and the
    /// change not yet committed ([`units::units`]): a block's, in stage 2.
    Commits,
    /// The whole range as one change, at the tree it ends on: a landing's,
    /// judged on `develop` after it, where a mutant is held to the tests
    /// `develop` holds ([`crate::after_landing::mutants`]).
    Range,
}

/// What a run mutates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// The lines of the core changed since `base`: a block's in stage 2,
    /// a landed range's in the tier after landing.
    Changed {
        /// The commit the change is measured from.
        base: String,
        /// How it is cut into units.
        cut: Cut,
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
    /// The scope of the mutation stage in `tier`, the change measured from
    /// the base `based` names: the whole core in the release tier; the
    /// landed range's change as one after a landing, its base the tree
    /// the tier's last run judged ([`crate::after_landing`]); else the
    /// block's change commit by commit -- the feature tier's, and the
    /// stage's where it is named alone, which runs in the commit tier
    /// (stage 1 itself runs no mutation).
    ///
    /// # Errors
    ///
    /// The base could not be told.
    pub fn of<E>(tier: Tier, based: impl FnOnce() -> Result<String, E>) -> Result<Self, E> {
        let cut = match tier {
            Tier::Commit | Tier::Feature => Cut::Commits,
            Tier::AfterLanding => Cut::Range,
            Tier::Release => return Ok(Self::Core),
        };
        Ok(Self::Changed {
            base: based()?,
            cut,
        })
    }

    /// The scope as a person reads it.
    #[must_use]
    pub fn said(&self) -> String {
        match self {
            Self::Changed {
                base,
                cut: Cut::Commits,
            } => format!("the lines of the core changed since {base}"),
            Self::Changed {
                base,
                cut: Cut::Range,
            } => format!("the lines of the core the range since {base} changed, as one"),
            Self::Core => "every mutant of the core".to_owned(),
            Self::Part { package, part } => format!("part {part} of {package}'s mutants"),
        }
    }

    /// The processors' weight of the copies' scope: the continuous job's,
    /// and a landed range's after a landing, at the least there is
    /// (`cpu.idle`), so that every other unit of the machine -- a gate's --
    /// comes first (the coordinator, 2027-01-01, coord-0101-lm: a mutation
    /// job after a landing has days, never the machines others need within
    /// the hour); a gate's stage's as any unit's. The
    /// scope is a unit of its own beside the job's, so it does not take the
    /// job's weight; the copies take its niceness and its disk's class, as a
    /// child does.
    #[must_use]
    pub fn weight(&self) -> &'static str {
        match self {
            Self::Changed {
                cut: Cut::Commits, ..
            }
            | Self::Core => "CPUWeight=100",
            Self::Changed {
                cut: Cut::Range, ..
            }
            | Self::Part { .. } => "CPUWeight=idle",
        }
    }

    /// The slice of the person's service manager the copies' scopes are
    /// started in: the continuous job's own, which it yields to a gate by
    /// freezing ([`crate::continuous::claims::SLICE`]), and a landed
    /// range's in it too, so that the job after a landing gives way to a
    /// gate as the continuous job does; a gate's stage's in none of its
    /// own, so that no yield ever freezes a gate's mutants.
    #[must_use]
    pub fn slice(&self) -> Option<&'static str> {
        match self {
            Self::Changed {
                cut: Cut::Commits, ..
            }
            | Self::Core => None,
            Self::Changed {
                cut: Cut::Range, ..
            }
            | Self::Part { .. } => Some(crate::continuous::claims::SLICE),
        }
    }

    /// The hard bound of each copy's processors, where there is one: a
    /// landed range's copy takes [`CORES_PER_COPY`] cores at the most,
    /// whatever threads it runs -- `CARGO_BUILD_JOBS` bounds cargo's build
    /// jobs alone, and cargo-mutants' jobserver and each test program take
    /// as many as the machine has (measured on atomos-build11, 2027-01-01:
    /// 28 to 38 cores busy under eight copies of three jobs) -- so that the
    /// copies together take no more cores than the plan granted (the
    /// coordinator, 2027-01-01, coord-0101-lm); a gate's stage's and the
    /// continuous job's, none beyond their grant and their weight.
    #[must_use]
    pub fn quota(&self) -> Option<String> {
        match self {
            Self::Changed {
                cut: Cut::Range, ..
            } => Some(format!("CPUQuota={}%", CORES_PER_COPY * 100)),
            Self::Changed {
                cut: Cut::Commits, ..
            }
            | Self::Core
            | Self::Part { .. } => None,
        }
    }

    /// The option of `systemd-run` that places the copies' scopes: in
    /// [`Self::slice`] where there is one, else in the slice of the run
    /// that started the stage (`--slice-inherit`), so that a bound the run
    /// is held to holds its mutants too, as every other scope a run starts.
    #[must_use]
    pub fn placed(&self) -> String {
        match self.slice() {
            Some(slice) => format!("--slice={slice}"),
            None => "--slice-inherit".to_owned(),
        }
    }

    /// The most cargo-mutants may run before it is taken for hung and
    /// ended: the driver's deadline of the job is the backstop.
    ///
    /// - a block's change: ninety minutes at most, the run's own bound
    ///   sized from its mutants ([`bound`]) -- the eight critical blocks of
    ///   2026-12-22 took at most 33 min of the clock at four copies on a
    ///   loaded build VM (measurement 0213), and twice the copies run here;
    /// - a landed range's change: [`LANDED_WITHIN`], as its copies are
    ///   frozen while a gate holds the machine and its clock runs on;
    /// - the core: twelve hours -- its 4 576 mutants took 1 h 51 at four
    ///   copies (measurement 0062), and it has 7 793 now (measurement
    ///   0224);
    /// - a part: twelve hours -- [`PART`] mutants of the slowest crate
    ///   measured took 5.5 h at one copy (measurement 0224).
    #[must_use]
    pub fn within(&self) -> Duration {
        match self {
            Self::Changed {
                cut: Cut::Commits, ..
            } => CHANGE_WITHIN,
            Self::Changed {
                cut: Cut::Range, ..
            } => LANDED_WITHIN,
            Self::Core | Self::Part { .. } => WHOLE_WITHIN,
        }
    }
}

/// The columns of a row of the core's list, as its header declares them:
/// a path, and why it is of the core.
const CORE_FORM: atomos_tsv::Form<2> = atomos_tsv::Form::new(["path", "why"]);

/// The paths of the core the list `text` names, in its order: each row's
/// path, its comments (`#`) and blank lines aside.
///
/// # Errors
///
/// [`atomos_tsv::Refused`]: the first row out of the list's form -- a
/// column missing, empty or one too many.
pub fn core(text: &str) -> Result<Vec<&str>, atomos_tsv::Refused> {
    CORE_FORM
        .rows(text)
        .map(|row| row.map(|row| row.values[0]))
        .collect()
}

/// How many copies of the checkout a run on `cores` builds at once: one
/// for each [`CORES_PER_COPY`], at least one, at most [`MOST_COPIES`] for
/// each of [`MOST_LANES`].
#[must_use]
pub fn copies(cores: usize) -> usize {
    (cores / CORES_PER_COPY).clamp(1, MOST_COPIES * MOST_LANES)
}

/// How many copies `memory` bytes hold, [`MEMORY_PER_COPY`] each, at least
/// one: what the plan grants the stage beside the cores.
#[must_use]
pub fn held(memory: u64) -> usize {
    usize::try_from(memory / (MEMORY_PER_COPY << 30))
        .unwrap_or(usize::MAX)
        .max(1)
}

/// How many of `units` are judged side by side where there is room for
/// `copies`, and how many copies they are made: a lane for each
/// [`MOST_COPIES`] copies, the last taking what is left, at most one a unit
/// and at least one -- and no more copies than the lanes take, so that a
/// single unit is never shared among more than [`MOST_COPIES`].
#[must_use]
pub fn lanes(copies: usize, units: usize) -> (usize, usize) {
    let lanes = copies.div_ceil(MOST_COPIES).clamp(1, units.max(1));
    (lanes, copies.clamp(1, lanes * MOST_COPIES))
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
    /// The core's list is out of its form.
    #[error("{CORE} is out of its form")]
    Unformed(#[source] atomos_tsv::Refused),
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
    /// A copy of the checkout could not be made, or its directory made
    /// anew.
    #[error("no copy of the checkout could be made at {}", path.display())]
    Uncopied {
        /// Where.
        path: PathBuf,
        /// What the file system answered.
        #[source]
        source: std::io::Error,
    },
    /// Git failed to make a copy of the checkout, or to turn one to a
    /// unit's commit.
    #[error("git failed in {}: {said}", path.display())]
    CopyFailed {
        /// The copy.
        path: PathBuf,
        /// What it said.
        said: String,
    },
    /// Git could not say the units of the change, a unit's change or its
    /// key, or the tree a run judges.
    #[error("git could not say what the run judges")]
    Units(#[from] units::Error),
    /// Cargo could not say a unit's workspace.
    #[error("the workspace of a unit could not be read")]
    Graph(#[from] crate::deps::metadata::Error),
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
    /// The gate's record of verdicts could not be read or written.
    #[error("the gate's record of verdicts, {path}, could not be read or written")]
    Unrecorded {
        /// The record.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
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

/// `verdict` held to the `listed` mutants cargo-mutants listed for the
/// run, where it listed them: a run whose copies came to fewer of them --
/// tested, or found unviable -- judged a part of the change, and is no
/// result.
#[must_use]
pub fn complete(verdict: Verdict, listed: Option<usize>) -> Verdict {
    let came = match &verdict {
        Verdict::Caught(tally) | Verdict::Survived(tally) => tally.tested() + tally.unviable,
        Verdict::Nothing => 0,
        Verdict::BaselineFailed(_) | Verdict::Unfinished(_) => return verdict,
    };
    match listed {
        Some(listed) if came < listed => Verdict::Unfinished(format!(
            "cargo-mutants listed {listed} mutant(s), and its copies came to {came} of them"
        )),
        _ => verdict,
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

/// What the verdict on a gate's run of what `said` names says to the gate:
/// the job's outcome, and each finding's line. A mutant whose tests ran into their time is
/// caught, and named, so that a test that is merely slow is seen.
#[must_use]
pub fn judged(verdict: &Verdict, said: &str) -> (Outcome, Vec<String>) {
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
            lines.push(format!("{}: {}", said, tally.said()));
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
            lines.push(format!("{}: {}", said, tally.said()));
            (
                Outcome::Failed(format!(
                    "{} mutant(s) survived the tests: {}",
                    tally.missed.len(),
                    said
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
            vec![format!("{}: no mutant to test", said)],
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
                .tempdir_in(parent)?
                .keep(),
        };
        // The runner's alone: under /var/tmp, which every user can list.
        std::fs::set_permissions(&work.path, std::fs::Permissions::from_mode(0o700))?;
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
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !metadata.is_dir() {
        return std::fs::remove_file(path);
    }
    // Opened to its owner, so that what it holds can be removed.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    for entry in std::fs::read_dir(path)? {
        removed(&entry?.path())?;
    }
    std::fs::remove_dir(path)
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
/// clones of the repository that share its objects, each turned to the
/// commit a unit is judged at; taken away, with what their builds left,
/// when they are dropped.
#[derive(Debug)]
pub struct Copies {
    /// The directory they are in.
    parent: PathBuf,
    /// Each, in the order of the shards it tests.
    each: Vec<PathBuf>,
}

impl Copies {
    /// `count` copies of the repository of the checkout `setting` names,
    /// made anew under `parent` -- what a run cut short left there taken
    /// away first: each a clone that borrows the repository's objects and
    /// holds no file until it is turned to a commit ([`Copies::at`]).
    ///
    /// # Errors
    ///
    /// Git could not say the repository's directory, or a clone could not
    /// be made.
    pub fn made(setting: &Setting, parent: &Path, count: usize) -> Result<Self, Error> {
        let copies = Self {
            parent: parent.to_owned(),
            each: (0..count)
                .map(|copy| parent.join(copy.to_string()))
                .collect(),
        };
        anew(parent)?;
        let common = asked_git(
            setting,
            &setting.root,
            &["rev-parse", "--path-format=absolute", "--git-common-dir"],
        )?;
        for copy in &copies.each {
            asked_git(
                setting,
                parent,
                &[
                    "clone",
                    "--quiet",
                    "--shared",
                    "--no-checkout",
                    common.trim(),
                    &copy.to_string_lossy(),
                ],
            )?;
        }
        Ok(copies)
    }

    /// Each copy turned to `commit`: its files the commit's, each with its
    /// mode, and nothing else but the copy's own build directory, which a
    /// later unit's build takes up where an earlier one's left it.
    ///
    /// # Errors
    ///
    /// Git could not turn a copy.
    pub fn at(&self, setting: &Setting, commit: &str) -> Result<(), Error> {
        turned(setting, &self.each, commit)
    }

    /// Each copy.
    #[must_use]
    pub fn each(&self) -> &[PathBuf] {
        &self.each
    }
}

/// Each of `copies` turned to `commit`, as [`Copies::at`] turns them.
///
/// # Errors
///
/// Git could not turn a copy.
fn turned(setting: &Setting, copies: &[PathBuf], commit: &str) -> Result<(), Error> {
    for copy in copies {
        asked_git(
            setting,
            copy,
            &["checkout", "--quiet", "--force", "--detach", commit],
        )?;
        asked_git(setting, copy, &["clean", "-ffdxq", "--exclude=/target"])?;
    }
    Ok(())
}

/// The tree the checkout `setting` names holds now -- every file but those
/// `.gitignore` names, as it is -- made a commit of its own, through an
/// index of its own in `work` ([`units::worktree`]): what the whole core's
/// and a part's copies are turned to.
///
/// # Errors
///
/// Git could not write the tree or the commit.
pub fn tree_commit(setting: &Setting, work: &Work) -> Result<String, Error> {
    let tree = units::worktree(&setting.root, &setting.environment, work.path())?;
    Ok(asked_git(
        setting,
        &setting.root,
        &[
            "-c",
            "user.name=atomos",
            "-c",
            "user.email=",
            "commit-tree",
            &tree,
            "-m",
            units::UNCOMMITTED,
        ],
    )?
    .trim()
    .to_owned())
}

/// The landed range since `base` as one unit: the tree the checkout
/// `setting` names holds now, made a commit of its own ([`tree_commit`]),
/// its change measured from `base`, and known by the range's commits.
///
/// # Errors
///
/// Git could not write the tree or the commit, or say `HEAD`.
fn landed(setting: &Setting, work: &Work, base: &str) -> Result<units::Unit, Error> {
    let commit = tree_commit(setting, work)?;
    let head = head(setting)?;
    let short = |name: &str| name.get(..12).unwrap_or(name).to_owned();
    Ok(units::Unit {
        commit,
        parent: base.to_owned(),
        said: format!("the landed range {}..{}", short(base), short(&head)),
    })
}

/// The commit `HEAD` of the checkout `setting` names, by its full name:
/// what a part of the continuous job's copies are turned to, the commit
/// its key is told at -- never what the working tree holds beside it.
///
/// # Errors
///
/// Git could not say it.
pub fn head(setting: &Setting) -> Result<String, Error> {
    Ok(asked_git(
        setting,
        &setting.root,
        &["rev-parse", "--verify", "HEAD^{commit}"],
    )?
    .trim()
    .to_owned())
}

/// Git in `directory`, with the job's environment, asked `arguments` within
/// [`COPY_WITHIN`]: what it said on its standard output, where it ended
/// well.
///
/// # Errors
///
/// Git could not be run, or failed.
fn asked_git(setting: &Setting, directory: &Path, arguments: &[&str]) -> Result<String, Error> {
    // The repository at `directory` alone, whatever the job's environment
    // or the caller's points Git at: a variable set is handed on over one
    // removed, so the locating ones are never set.
    let locating = crate::repository::LOCATING;
    let program = setting
        .environment
        .iter()
        .filter(|(name, _)| !locating.contains(&name.as_str()))
        .fold(Program::new("git"), |program, (name, value)| {
            program.env(name, value)
        });
    let program = locating
        .into_iter()
        .fold(program, Program::env_remove)
        .current_dir(directory)
        .args(arguments);
    let said = ran(&program, COPY_WITHIN)?;
    if said.exit.success() {
        Ok(String::from_utf8_lossy(&said.output).into_owned())
    } else {
        Err(Error::CopyFailed {
            path: directory.to_owned(),
            said: format!(
                "{}: {}",
                program.said(),
                String::from_utf8_lossy(&said.errors).trim()
            ),
        })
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

/// Whether the results the copies wrote under `outputs` were gathered into
/// `into` ([`gathered`]), where they could not, said to `log` of the unit
/// `said`: lists that could not be gathered may have lost a survivor, so
/// that the unit is then no whole verdict, whatever its copies said.
fn gathered_whole(outputs: &[PathBuf], into: &Path, mut log: &File, said: &str) -> bool {
    gathered(outputs, into)
        .inspect_err(|error| {
            let _ = writeln!(
                log,
                "        {said}: its copies' lists could not be gathered: {}",
                atomos_error::said(error)
            );
        })
        .is_ok()
}

/// The unit's mark of a verdict on every mutant ([`WHOLE`]) written under
/// `results` where its copies' lists were `gathered` and `verdict` is one:
/// every mutant caught, some survived, or none to test.
///
/// # Errors
///
/// The mark could not be written.
pub fn marked(results: &Path, gathered: bool, verdict: &Verdict) -> Result<(), Error> {
    if gathered
        && matches!(
            verdict,
            Verdict::Caught(_) | Verdict::Survived(_) | Verdict::Nothing
        )
    {
        std::fs::write(results.join(WHOLE), "").map_err(Error::NoResults)?;
    }
    Ok(())
}

/// The unit's lists of survivors and of mutants timed out under `results`
/// written anew from `verdict`, as the second pass over a landed range's
/// survivors left them ([`dependents`]): each mutant a line, a list of none
/// no file.
///
/// # Errors
///
/// A list could not be written or removed.
pub fn listed_anew(results: &Path, verdict: &Verdict) -> Result<(), Error> {
    let (Verdict::Caught(tally) | Verdict::Survived(tally)) = verdict else {
        return Ok(());
    };
    for (name, mutants) in [
        ("missed.txt", &tally.missed),
        ("timeout.txt", &tally.timeout),
    ] {
        let path = results.join(name);
        if mutants.is_empty() {
            match std::fs::remove_file(&path) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(Error::NoResults(error));
                }
                Ok(()) | Err(_) => {}
            }
        } else {
            let mut text = String::new();
            for mutant in mutants {
                text.push_str(&mutant.name());
                text.push('\n');
            }
            std::fs::write(&path, text).map_err(Error::NoResults)?;
        }
    }
    Ok(())
}

/// The scope the copy in `directory` runs its cargo-mutants in, by the
/// run's directory and the copy's own name -- each copy's its own, however
/// many units are judged side by side.
fn scope_unit(work: &Work, directory: &Path) -> String {
    let name = |path: &Path| {
        path.file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
    };
    format!("atomos-mutation-{}-{}", name(work.path()), name(directory))
}

/// What the copies of a run are asked: the mutants of `scope`, the core's
/// `paths`, the change's file `diff` (a unit's, for [`Scope::Changed`]),
/// their home and temporary directory in `work`, and the time they may
/// take, `within`.
#[derive(Debug, Clone, Copy)]
pub struct Asked<'a> {
    /// What is mutated.
    pub scope: &'a Scope,
    /// The core's files.
    pub paths: &'a [&'a str],
    /// The change's file.
    pub diff: &'a Path,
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
    copies: &[PathBuf],
    outputs: &[PathBuf],
) -> Vec<Result<Waited, std::io::Error>> {
    let Asked {
        scope,
        paths,
        diff,
        within,
        ..
    } = *asked;
    let count = copies.len();
    let mut started = Vec::new();
    for (copy, (directory, output)) in copies.iter().zip(outputs).enumerate() {
        let words = arguments(scope, paths, diff, shard(scope, copy, count), output);
        let program = placed_cargo(setting, asked, directory, words);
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
    for directory in copies {
        stopped(setting, asked.work, directory);
    }
    waited
}

/// `cargo` with `words` in the copy at `directory`, as a copy of the run
/// `asked` runs it: in a scope of the person's service manager, its memory
/// bounded and above its high mark held back -- so that the continuous
/// job, frozen while a gate runs (docs/ci.md, "Mutation"), keeps no more
/// than that from it --, its processors as the scope places, weighs and
/// bounds them, its home and temporary directory the run's own.
#[must_use]
pub fn placed_cargo(
    setting: &Setting,
    asked: &Asked<'_>,
    directory: &Path,
    words: Vec<OsString>,
) -> Program {
    let Asked { scope, work, .. } = *asked;
    let home = work.path().join("home");
    setting
        .within(Program::new("systemd-run"))
        .current_dir(directory)
        .args(["--user", "--scope", "--quiet", "--collect"])
        .arg(scope.placed())
        .arg(format!("--unit={}", scope_unit(work, directory)))
        .args(["--property", &format!("MemoryHigh={MEMORY_HIGH_PER_COPY}G")])
        .args(["--property", &format!("MemoryMax={MEMORY_PER_COPY}G")])
        .args(["--property", "MemorySwapMax=0"])
        .args(["--property", "OOMPolicy=continue"])
        .args(["--property", scope.weight()])
        .args(
            scope
                .quota()
                .map(|quota| ["--property".to_owned(), quota])
                .into_iter()
                .flatten(),
        )
        .arg("--")
        .arg(std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo")))
        .args(words)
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
        // The gate's record is the stage's alone: no test a mutant
        // runs is told where it is, so that none writes a verdict.
        .env_remove(recorded::RECORD)
        .env("CARGO_BUILD_JOBS", CORES_PER_COPY.to_string())
}

/// The scope of the copy at `directory` of the run in `work` stopped: what
/// a test a mutant hung left running, waiting on a pipe nobody writes, goes
/// with it.
pub fn stopped(setting: &Setting, work: &Work, directory: &Path) {
    let _ = setting
        .within(Program::new("systemctl"))
        .args([
            "--user",
            "stop",
            &format!("{}.scope", scope_unit(work, directory)),
        ])
        .output(Duration::from_mins(1));
}

/// How many mutants cargo-mutants lists of `scope` in `directory` -- a
/// copy turned to the commit judged -- the core's `paths` and the change's
/// `diff` as a run hands them.
///
/// # Errors
///
/// cargo-mutants could not be run, or refused.
pub fn counted(
    setting: &Setting,
    directory: &Path,
    scope: &Scope,
    paths: &[&str],
    diff: &Path,
) -> Result<usize, Error> {
    let program = setting
        .within(Program::new(
            std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo")),
        ))
        .current_dir(directory)
        .env_remove("CARGO_TARGET_DIR")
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

/// How cargo-mutants' run over the mutants `named` ended, `waited` for
/// within `within`: its status, or the job's outcome and its lines where it came
/// to none -- cancelled where the job was asked to end, failed where it ran
/// past its time or could not run.
///
/// # Errors
///
/// The job's outcome and what it says, where the run came to no status.
pub fn ended(
    waited: Result<Waited, std::io::Error>,
    within: Duration,
    named: &str,
) -> Result<Exit, (Outcome, Vec<String>)> {
    ended_as("cargo-mutants", waited, within, named)
}

/// How the `program` -- cargo-mutants, or the second pass's cargo test --
/// ended, as [`ended`] says of cargo-mutants, by its own name.
///
/// # Errors
///
/// The job's outcome and what it says, where the run came to no status.
pub fn ended_as(
    program: &str,
    waited: Result<Waited, std::io::Error>,
    within: Duration,
    named: &str,
) -> Result<Exit, (Outcome, Vec<String>)> {
    let failed = |why: String| (Outcome::Failed(why.clone()), vec![why]);
    match waited {
        Ok(Waited::Exited(exit)) => Ok(exit),
        Ok(Waited::Interrupted(_) | Waited::Stopped) => Err((
            Outcome::Cancelled,
            vec![format!("the job was asked to end, and ended {program}")],
        )),
        Ok(Waited::Overran) => Err(failed(format!(
            "{program} ran past {} s and was ended: {named}",
            within.as_secs()
        ))),
        Err(error) => Err(failed(format!(
            "{program} could not be run: {}",
            atomos_error::said(&error)
        ))),
    }
}

/// The verdict on the copies' runs of cargo-mutants over the mutants
/// `named`, each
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
    named: &str,
    outputs: &[PathBuf],
) -> Result<Verdict, (Outcome, Vec<String>)> {
    let mut verdicts = Vec::new();
    for (waited, output) in waited.into_iter().zip(outputs) {
        match ended(waited, within, named) {
            Ok(exit) => verdicts.push(read(output, exit)),
            Err((Outcome::Cancelled, lines)) => return Err((Outcome::Cancelled, lines)),
            Err((_, lines)) => verdicts.push(Verdict::Unfinished(lines.join("; "))),
        }
    }
    Ok(joined(verdicts))
}

/// The mutation stage's job over `scope`, in the checkout `setting`
/// names, on `cores`, its verdicts taken from and written to the gate's
/// `record` where one is named ([`recorded`]), what it did written to
/// `log`: how it came out.
#[must_use]
pub fn run(
    setting: &Setting,
    mut log: File,
    scope: &Scope,
    cores: usize,
    record: Option<recorded::Gate<'_>>,
) -> Outcome {
    let (outcome, lines) = judging(setting, &log, scope, cores, record).unwrap_or_else(|error| {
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
    let paths: Vec<String> = core(&list)
        .map_err(Error::Unformed)?
        .into_iter()
        .map(str::to_owned)
        .collect();
    if paths.is_empty() {
        return Err(Error::NoCore);
    }
    if let Some(absent) = paths.iter().find(|path| !root.join(path).is_file()) {
        return Err(Error::Absent(absent.clone()));
    }
    Ok(paths)
}

/// The version of cargo-mutants the checkout at `root` pins, which every
/// verdict taken was come to by and every verdict kept is written with,
/// and the gate's `record` where it pins one: where it pins none, no
/// verdict is taken or kept either, and `lines` says so.
fn pinned<'a>(
    root: &Path,
    record: Option<recorded::Gate<'a>>,
    lines: &mut Vec<String>,
) -> (String, Option<recorded::Gate<'a>>) {
    let tool =
        units::pinned(&std::fs::read_to_string(root.join(crate::tools::LIST)).unwrap_or_default());
    if record.is_some() && tool == "-" {
        lines.push(format!(
            "the checkout's {} pins no version of {}: no unit is taken as judged already, and \
             no verdict is kept",
            crate::tools::LIST,
            units::MUTANTS
        ));
        return (tool, None);
    }
    (tool, record)
}

/// Each of `units` with its change of the core's `paths`, those that
/// change none left out.
///
/// # Errors
///
/// Git could not say a unit's change.
fn changing(
    setting: &Setting,
    units: Vec<units::Unit>,
    paths: &[&str],
) -> Result<Vec<(units::Unit, String)>, Error> {
    let mut changing = Vec::new();
    for unit in units {
        // Its prefixes named, whatever the person's configuration of Git
        // says: the paths cargo-mutants reads.
        let diff = units::change(
            &setting.root,
            &setting.environment,
            &unit,
            paths,
            &["--src-prefix=a/", "--dst-prefix=b/"],
        )?;
        if !diff.is_empty() {
            changing.push((unit, diff));
        }
    }
    Ok(changing)
}

/// The stage's job over `scope` run, its verdicts taken from and written
/// to `record`, what cargo-mutants said written to `log`: its outcome and
/// the lines that say it.
///
/// # Errors
///
/// What kept the job from running cargo-mutants.
fn judging(
    setting: &Setting,
    log: &File,
    scope: &Scope,
    cores: usize,
    record: Option<recorded::Gate<'_>>,
) -> Result<(Outcome, Vec<String>), Error> {
    let owned = listed(&setting.root)?;
    let paths: Vec<&str> = owned.iter().map(String::as_str).collect();
    let work = Work::made(Path::new("/var/tmp")).map_err(Error::NoWork)?;
    let root = &setting.root;
    let environment = &setting.environment;
    // The units and the changes of the core they hold: a block's each
    // commit, and what it has not committed; a landed range's the tree as
    // it stands, its change measured from the range's base, as one; the
    // whole core's and a part's the tree as it stands, as one.
    let mut judged = Vec::new();
    let mut lines = Vec::new();
    match scope {
        Scope::Changed { base, cut } => {
            let cut = match cut {
                Cut::Commits => units::units(root, environment, base, work.path())?,
                Cut::Range => vec![landed(setting, &work, base)?],
            };
            judged = changing(setting, cut, &paths)?;
            if judged.is_empty() {
                let said = format!("no line of the core changed since {base}");
                return Ok((Outcome::Passed, vec![said]));
            }
            if record.is_none() {
                lines.push(format!(
                    "the gate named no record of verdicts ({}): no unit is taken as judged \
                     already, and no verdict is kept",
                    recorded::RECORD
                ));
            }
        }
        Scope::Core | Scope::Part { .. } => {
            let commit = tree_commit(setting, &work)?;
            judged.push((
                units::Unit {
                    parent: commit.clone(),
                    commit,
                    said: scope.said(),
                },
                String::new(),
            ));
        }
    }
    let (tool, record) = pinned(root, record, &mut lines);
    // The gate's record as the run began: a verdict another unit writes
    // meanwhile is of another key.
    let kept = read_record(record.map(|gate| gate.path))?;
    let results = root.join(RESULTS);
    removed(&results)
        .and_then(|()| std::fs::create_dir_all(&results))
        .map_err(Error::NoResults)?;
    let parent = root.join(COPIES);
    anew(&parent)?;
    let (count, copies) = lanes(room(setting, &parent, cores)?, judged.len());
    let made = Copies::made(setting, &parent, copies)?;
    let came = side_by_side(
        setting,
        log,
        scope,
        (made.each(), count),
        judged.len(),
        &|index| {
            let (unit, diff) = &judged[index];
            Judging {
                index,
                unit,
                diff,
                results: &results,
                paths: &paths,
                work: &work,
                record: record.map(|gate| (gate, tool.as_str(), kept.as_slice())),
            }
        },
    );
    drop(made);
    let mut failed = Vec::new();
    for result in came.into_iter().flatten() {
        let (outcome, said) = result?;
        lines.extend(said);
        match outcome {
            Outcome::Passed => {}
            Outcome::Cancelled => return Ok((Outcome::Cancelled, lines)),
            other => failed.push(other.failure().unwrap_or_else(|| other.word().to_owned())),
        }
    }
    let why = match (scope, failed.as_slice()) {
        (_, []) => return Ok((Outcome::Passed, lines)),
        (
            Scope::Core
            | Scope::Part { .. }
            | Scope::Changed {
                cut: Cut::Range, ..
            },
            [why],
        ) => why.clone(),
        _ => format!(
            "{} of the {} commit(s) that changed the core failed: {}",
            failed.len(),
            judged.len(),
            failed.join("; ")
        ),
    };
    Ok((Outcome::Failed(why), lines))
}

/// The gate's record at `path` where it names one, the verdicts it holds:
/// none where it is not there yet.
///
/// # Errors
///
/// [`Error::Unrecorded`]: it is there and could not be read.
fn read_record(record: Option<&Path>) -> Result<Vec<recorded::Recorded>, Error> {
    let Some(path) = record else {
        return Ok(Vec::new());
    };
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(recorded::kept(&text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(source) => Err(Error::Unrecorded {
            path: path.to_owned(),
            source,
        }),
    }
}

/// What a unit came to: none where no lane began it.
type Came = Option<Result<(Outcome, Vec<String>), Error>>;

/// `units` units of `scope` judged side by side in `count` lanes, each its
/// share of `copies`, each lane taking the next unit not yet begun, the
/// unit at each place as `asked` hands it: what each came to, in the units'
/// order. A unit the job was asked to end in, or that could not be judged,
/// ends every lane: no unit is begun after it.
fn side_by_side<'a>(
    setting: &Setting,
    log: &File,
    scope: &Scope,
    (copies, count): (&[PathBuf], usize),
    units: usize,
    asked: &(dyn Fn(usize) -> Judging<'a> + Sync),
) -> Vec<Came> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let halted = AtomicBool::new(false);
    let came: Vec<std::sync::Mutex<Came>> =
        (0..units).map(|_| std::sync::Mutex::new(None)).collect();
    let judge = |copies: &[PathBuf]| {
        while !halted.load(Ordering::SeqCst) {
            let index = next.fetch_add(1, Ordering::SeqCst);
            if index >= units {
                return;
            }
            let result = judged_unit(setting, log, scope, copies, &asked(index));
            if !matches!(result, Ok((Outcome::Passed | Outcome::Failed(_), _))) {
                halted.store(true, Ordering::SeqCst);
            }
            // A lane that panicked is the scope's panic, never a slot's.
            *came[index]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
        }
    };
    std::thread::scope(|lanes| {
        for share in copies.chunks(copies.len().div_ceil(count.max(1)).max(1)) {
            lanes.spawn(|| judge(share));
        }
    });
    came.into_iter()
        .map(|slot| slot.into_inner().ok().flatten())
        .collect()
}

/// What a unit's judging is handed: the unit and its place among the
/// run's, its change of the core, where the run's results are gathered,
/// the core's files, the run's own directory and the gate's record.
#[derive(Debug, Clone, Copy)]
struct Judging<'a> {
    /// Its place among the run's units, from 0.
    index: usize,
    /// The unit.
    unit: &'a units::Unit,
    /// Its change of the core's files, as cargo-mutants reads it; empty for
    /// the whole core's and a part's.
    diff: &'a str,
    /// Where the run's results are gathered, each unit's in a directory
    /// of its own named by its place.
    results: &'a Path,
    /// The core's files.
    paths: &'a [&'a str],
    /// The run's own directory.
    work: &'a Work,
    /// The gate's record where it named one: where verdicts are written,
    /// and what it held as the run began.
    record: Option<(recorded::Gate<'a>, &'a str, &'a [recorded::Recorded])>,
}

/// What a unit of a block's change comes to before its mutants run.
enum Prepared {
    /// Judged already: the gate's record holds its verdict, it holds no
    /// mutant, or it holds more than its bound lets run.
    Judged(Outcome, Vec<String>),
    /// To run: its key -- none where what decides its mutants cannot be
    /// told, which no verdict is then written for --, how many mutants it
    /// holds, the time they may take, and what was said of it so far.
    Run(Option<recorded::Key>, usize, Duration, Vec<String>),
}

/// `asked`'s unit of a block's change, its copies `copies` turned to it,
/// made ready to run: its key told and the gate's record read at it, its
/// change written to `file` and its mutants counted and bounded.
///
/// # Errors
///
/// Its workspace or its key could not be read, its change could not be
/// written or its mutants counted.
fn prepared(
    setting: &Setting,
    scope: &Scope,
    copies: &[PathBuf],
    asked: &Judging<'_>,
    file: &Path,
) -> Result<Prepared, Error> {
    let Judging {
        unit,
        diff,
        paths,
        record,
        ..
    } = *asked;
    let root = &setting.root;
    let environment = &setting.environment;
    let first = copies.first().map_or(root, |copy| copy);
    let selection = units::selected(&units::change(
        root,
        environment,
        unit,
        paths,
        &["-U0", "--no-prefix"],
    )?)
    .map_err(units::Error::from)?;
    let workspace = crate::deps::metadata::asked(
        first,
        "the workspace",
        &setting
            .within(Program::cargo())
            .env_remove("CARGO_TARGET_DIR"),
        None,
    )?;
    let mut lines = Vec::new();
    let key = match units::deciding_trees(&units::closures(&workspace, first), &selection) {
        Ok(trees) => Some(units::key(
            root,
            environment,
            &unit.commit,
            &trees,
            &selection,
        )?),
        Err(undecided) => {
            lines.push(format!(
                "{}: {}: no verdict of the gate's record is taken and none is written -- run",
                unit.said,
                atomos_error::said(&undecided)
            ));
            None
        }
    };
    // A verdict is taken only at a key -- none is where what decides the
    // unit's mutants cannot be told -- and only from the gate's own record.
    // The key itself is never said.
    if let (Some(key), Some((_, tool, kept))) = (&key, record)
        && let Some(verdict) = recorded::at(kept, key, tool)
    {
        lines.push(format!(
            "{}: the gate's record holds its verdict at the key its tree gives: {} caught, {} by \
             running out of time, {} unviable -- not run again",
            unit.said, verdict.caught, verdict.timeout, verdict.unviable
        ));
        return Ok(Prepared::Judged(Outcome::Passed, lines));
    }
    std::fs::write(file, diff).map_err(Error::Unwritten)?;
    let mutants = counted(setting, first, scope, paths, file)?;
    if mutants == 0 {
        lines.push(format!("{}: no mutant to test", unit.said));
        return Ok(Prepared::Judged(Outcome::Passed, lines));
    }
    let needed = bound(mutants, copies.len());
    let within = scope.within();
    if needed > within {
        let why = format!(
            "{}: {mutants} mutants, which at {} copies need up to {} min, more than the {} min \
             its change may take: not judged, so not passed -- {}",
            unit.said,
            copies.len(),
            needed.as_secs() / 60,
            within.as_secs() / 60,
            match scope {
                Scope::Changed {
                    cut: Cut::Range, ..
                } => "the machine holds too few copies for a landed range",
                _ => "a commit whose change of the core is this large is cut into commits",
            }
        );
        lines.push(why.clone());
        return Ok(Prepared::Judged(Outcome::Failed(why), lines));
    }
    // A landed range's copies give way to gates, frozen, while the clock
    // runs on: its run waits the scope's bound, the sized one a fit only.
    let wait = match scope {
        Scope::Changed {
            cut: Cut::Range, ..
        } => within,
        _ => needed,
    };
    Ok(Prepared::Run(key, mutants, wait, lines))
}

/// `asked`'s unit of `scope` judged in `copies`, what cargo-mutants said
/// written to `log`: its verdict taken from the gate's record where it
/// holds one at the unit's key, else its mutants run and a verdict that
/// caught them all written there; its outcome and the lines that say it.
///
/// # Errors
///
/// What kept the unit from being judged: its copies could not be turned
/// to it, its workspace or its key could not be read, its change could not
/// be written or its mutants counted.
fn judged_unit(
    setting: &Setting,
    log: &File,
    scope: &Scope,
    copies: &[PathBuf],
    asked: &Judging<'_>,
) -> Result<(Outcome, Vec<String>), Error> {
    let Judging {
        index,
        unit,
        results,
        paths,
        work,
        record,
        ..
    } = *asked;
    // Its own file: units judged side by side share the run's directory.
    let file = work.path().join(format!("change-{index}.diff"));
    let (key, listed, within, mut lines) = match scope {
        Scope::Changed { .. } => {
            // The first copy alone, which the unit's workspace is read in:
            // a unit the gate's record holds the verdict of turns no other.
            let (first, rest) = copies.split_at(copies.len().min(1));
            turned(setting, first, &unit.commit)?;
            match prepared(setting, scope, copies, asked, &file)? {
                Prepared::Judged(outcome, lines) => return Ok((outcome, lines)),
                Prepared::Run(key, listed, within, lines) => {
                    turned(setting, rest, &unit.commit)?;
                    (key, Some(listed), within, lines)
                }
            }
        }
        Scope::Core | Scope::Part { .. } => {
            turned(setting, copies, &unit.commit)?;
            (None, None, WHOLE_WITHIN, Vec::new())
        }
    };
    // The unit's own directory of results, which each copy's is made in:
    // cargo-mutants makes the directory it is handed, never its parent.
    let results = &results.join(index.to_string());
    std::fs::create_dir_all(results).map_err(Error::NoResults)?;
    let outputs: Vec<PathBuf> = (0..copies.len())
        .map(|copy| results.join(copy.to_string()))
        .collect();
    let mut said = log;
    let _ = writeln!(
        said,
        "        {}: {} copies of the checkout, each its shard, within {} min",
        unit.said,
        copies.len(),
        within.as_secs() / 60
    );
    let asked = Asked {
        scope,
        paths,
        diff: &file,
        work,
        within,
    };
    // The second pass runs within the same time, counted from here.
    let began = Instant::now();
    let waited = mutated(setting, log, &asked, copies, &outputs);
    let gathered = gathered_whole(&outputs, results, log, &unit.said);
    // A unit's own mutants are named by its commit, never by the run's
    // whole scope.
    let named = match scope {
        Scope::Changed { .. } => format!("{}: its change of the core", unit.said),
        Scope::Core | Scope::Part { .. } => scope.said(),
    };
    let verdict = match concluded(waited, within, &named, &outputs) {
        Ok(verdict) => complete(verdict, listed),
        Err((outcome, more)) => {
            lines.extend(more);
            return Ok((outcome, lines));
        }
    };
    let verdict = match dependents::after(
        setting,
        log,
        &asked,
        (copies, results, gathered),
        verdict,
        began,
    )? {
        dependents::Retested::Judged(verdict, more) => {
            lines.extend(more);
            verdict
        }
        dependents::Retested::Ended(outcome, more) => {
            return Ok((outcome, [lines, more].concat()));
        }
    };
    marked(results, gathered, &verdict)?;
    let (outcome, more) = judged(&verdict, &named);
    lines.extend(more);
    if let (Verdict::Caught(tally), Some(key), Some((gate, tool, _))) = (&verdict, key, record) {
        lines.push(kept_in_record(tally, key, (gate, tool), &unit.said)?);
    }
    Ok((outcome, lines))
}

/// A unit's verdict -- every mutant caught, as `tally` counts them, under
/// `key`, by `tool` -- written to the gate's record `gate`: what is said of
/// the unit `said` for it.
///
/// # Errors
///
/// The record could not be written.
fn kept_in_record(
    tally: &Tally,
    key: recorded::Key,
    (gate, tool): (recorded::Gate<'_>, &str),
    said: &str,
) -> Result<String, Error> {
    let verdict = recorded::Recorded {
        key,
        caught: tally.caught,
        timeout: tally.timeout.len(),
        unviable: tally.unviable,
        tool: tool.to_owned(),
        run: gate.run.to_owned(),
    };
    recorded::written(gate.path, &verdict).map_err(|source| Error::Unrecorded {
        path: gate.path.to_owned(),
        source,
    })?;
    Ok(format!(
        "{said}: every mutant caught; its verdict is kept in the gate's record"
    ))
}

/// The mutation stage in `tier`, in the checkout `setting` names, on
/// `cores`, what it did written to `log`: the block's change measured from
/// the affected stage's base -- `named` (`ATOMOS_AFFECTED_BASE`) where it
/// is given ([`crate::base::resolved`]) -- its verdicts taken from and
/// written to the gate's `record` (`ATOMOS_MUTATION_RECORD`) where the
/// gate names one.
#[must_use]
pub fn stage(
    setting: &Setting,
    log: File,
    tier: Tier,
    cores: usize,
    (named, record): (Option<&str>, Option<recorded::Gate<'_>>),
) -> Outcome {
    let based =
        || crate::base::resolved(&setting.root, named).map(|base| base.compared().to_owned());
    match Scope::of(tier, based) {
        Ok(scope) => run(setting, log, &scope, cores, record),
        Err(error) => unbased(log, &error),
    }
}

/// How many units a run of the stage in `tier` in the checkout at `root`
/// judges at the most, for its deadline ([`crate::deadline::Work`]): each
/// commit since the base -- `named` where it is given
/// ([`crate::base::resolved`]) -- and the change not yet committed; one
/// in the release tier, and one where the base or its commits cannot be
/// told, which the stage itself then fails, saying why.
#[must_use]
pub fn units_at_most(root: &Path, tier: Tier, named: Option<&str>) -> u32 {
    let Ok(Scope::Changed {
        base,
        cut: Cut::Commits,
    }) = Scope::of(tier, || {
        crate::base::resolved(root, named).map(|base| base.compared().to_owned())
    })
    else {
        return 1;
    };
    crate::repository::asked(
        root,
        &["rev-list", "--count", &format!("{base}..HEAD")],
        None,
    )
    .ok()
    .and_then(|said| String::from_utf8_lossy(&said).trim().parse::<u32>().ok())
    .map_or(1, |commits| commits.saturating_add(1))
}

/// The stage's failure where the block's change has no base to be
/// measured from, written to `log`.
fn unbased(mut log: File, error: &crate::base::Baseless) -> Outcome {
    let why = format!(
        "where the block's change begins could not be told: {}",
        atomos_error::said(error)
    );
    let _ = writeln!(log, "  FAIL  {why}");
    Outcome::Failed(why)
}

#[cfg(test)]
mod tests;
