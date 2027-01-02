// SPDX-License-Identifier: Apache-2.0

//! The control groups of a run of acceptance tests: the tests and the
//! machines they boot weighed above the image builds beside them, and the
//! builds held below the whole machine, so that a machine that boots is
//! never measured against the builds.
//!
//! A run starts its tests side by side, and most of them build an image
//! before they boot it. A guest whose boot a test bounds in time --
//! the desktop's compositor serving within 30 s -- booted while twenty
//! other tests built theirs, and every step of its boot was three to forty
//! times slower than alone: its two processors were two threads among
//! hundreds, all at the same niceness, in one control group without a
//! processor controller (QA's two effect runs of 2026-12-22, the desktop at
//! 41.8 s and 39.9 s, and 8.1 s alone on an idle machine). The cure is the
//! kernel's own: control groups whose `cpu.weight` share the processors
//! between them when they are contended, and leave them to whoever wants
//! them when they are not.
//!
//! The weights hold only between siblings, so the work a booting guest
//! waits for and the builds of *every* other test must have siblings for
//! ancestors -- never one group a test, whose weight is every other test's.
//! The driver runs the whole run in one scope of the user's service
//! manager, delegated to it (`Delegate=yes`, systemd's control group
//! delegation), and lays this tree in it:
//!
//! ```text
//! atomos-acceptance-<shell>-<n>.scope  the run, delegated
//! |-- runner/                    the driver that runs the tests
//! |-- tests/   cpu.weight 1000   a group each test: the test's process,
//! |   `-- <test>/                the machines it boots itself, the
//! |                              stand-ins they reach, and all else it
//! |                              starts
//! `-- builds/  cpu.weight 100,   a group each test: the programs it runs
//!     |        cpu.max 3/4       to their end -- `atomos build`, above all
//!     `-- <test>/                -- and `atomos test`, with the machines
//!                                it boots (roadmap M0.410)
//! ```
//!
//! The machines `atomos test` boots belong under `tests/` as well, and are
//! not there yet: the command is a program the test runs to its end, so it
//! and every QEMU it starts are born in the test's group under `builds/`,
//! at a tenth of the weight and below the builds' ceiling. Roadmap M0.410
//! moves them.
//!
//! A test's program is born in its group under `tests/`: the run
//! ([`crate::admission`]) starts the driver for it, which enters the group
//! ([`enter`]) and becomes the program (`__control-groups enter`), so that
//! everything it starts is born there; the programs it runs to their end
//! through atomos-testkit's run module move themselves to its group under
//! `builds/` before they run, so that all they start is born there too;
//! the test is told the group in `ATOMOS_ACCEPTANCE_BUILDS`. When it ends,
//! whatever it left running in either group is killed and waited for
//! ([`end`]).
//!
//! Two settings, each for a cause measured (the effect run of 2026-12-22
//! on atomos-build2, its desktop booting beside nineteen builds):
//!
//! - **The weights**, [`TESTS_WEIGHT`] and [`BUILDS_WEIGHT`], a tenth
//!   apart: where both want every processor the run is given, the tests'
//!   groups -- the machines they boot themselves among them -- are given
//!   ten in eleven, and the
//!   builds one; where the tests want fewer, as they mostly do, the builds
//!   take the rest. Before, a booting machine's two processors were two
//!   threads among a build's hundreds, all at the same niceness; weighed
//!   above them (its QEMU alone, at the kernel's most against the builds'
//!   least), it waited for a processor in 1 to 4 % of its boot.
//! - **The builds' ceiling** (`cpu.max`), [`BUILDS_SHARE`] of the machine's
//!   processors. A machine that no longer waits for a processor still
//!   booted four times slower than alone on a machine the builds kept
//!   busy: its processors share their cores with the builds' threads
//!   (simultaneous multithreading), every page of its memory is given it by
//!   the host as it first touches it -- the kernel clears all of it at boot
//!   (`init_on_free`), eleven seconds that run -- and the host's own work
//!   for it, reclaiming and compacting memory, queues behind the builds.
//!   The ceiling keeps a quarter of the machine for that, whatever the
//!   builds want: with it, the desktop's compositor served at 25.0 s
//!   beside twenty tests and eighteen builds (atomos-build8, the same
//!   day), the clearing of its memory down from 11.6 s to 2.7 s; and at
//!   8.7 s, booting at a load of 416 on 64 processors, once every build
//!   was born in its group (atomos-build5).
//!
//! Against its siblings the run weighs as many units as it runs tests at
//! once (`CPUWeight=`, [`weight`]): the share its tests had before its
//! delegation turned the processor controller on among them. In the run's
//! own slice its siblings are the run's own units; against another gate on
//! the machine it is the runs' slices that weigh, each its own (the build
//! VMs' tools give each run one).
//!
//! The stage's shell asks the driver for the run (`cargo xtask
//! __control-groups scope`, [`SCOPE`], [`scope_asked`]), which asks the user's service
//! manager for the scope by `systemd-run --user --scope` (the words of
//! [`crate::plan::DELEGATED_SCOPE`]) and becomes it: the manager makes the
//! scope, delegated, in the slice the asking driver runs in
//! (`--slice-inherit`) -- the run's, whose bound then holds the machines;
//! asked without it, the manager made it in its `app.slice`, outside every
//! bound of the run (atomos-build12 and atomos-build23, 2026-12-26) -- and
//! starts the driver in it once the scope is active, which lays the tree
//! ([`lay`]) and runs the tests (`__control-groups laid`, [`LAID`],
//! [`crate::admission`]). Nothing is written outside the scope the run was
//! delegated: the tree is laid only in a scope named for a run
//! ([`SCOPE_PREFIXES`]) that holds the driver. Every group is found, made,
//! entered, weighed, emptied and read through the one module of control
//! groups, `atomos_syscall_process::control_group`
//! (decision 0200 as amended 2026-12-24, "one world with the product"):
//! a group of a fixed name -- the runner's, the tests', the builds', a
//! test's -- is made where it is not there and found where it is.
//!
//! The disks are not weighed: the user's service manager is delegated the
//! `cpu`, `memory` and `pids` controllers alone on Debian 13 (its
//! `user@.service`), never `io`, and the build machines' solid-state disks
//! run without a scheduler that honours an I/O weight (`none`, and
//! `io.cost` off). What a test's machines wait for on them is measured and
//! said on a red (atomos-testkit's `contention`).

use std::ffi::{OsStr, OsString};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_arguments::Invocation;
use atomos_output::Output;
use atomos_syscall_process::control_group::{self, Ceiling, Group, Hierarchy};
use atomos_task_grammar::control_groups::{LAID, SCOPE};

use crate::task::grammar;
use crate::task::{Misread, operand, operands};

/// How every scope a run is laid in is named: the acceptance tests', by
/// the stage's shell ([`SCOPE_PREFIX`]); the fuzz stage's runs of AFL, by
/// the driver that starts the job in it, `atomos-fuzz-<driver>.scope`
/// ([`crate::fuzzing::unit`]).
pub const SCOPE_PREFIXES: [&str; 2] = [SCOPE_PREFIX, "atomos-fuzz-"];

/// How every scope a run is laid in is named, by the stage's shell: its
/// unit is `atomos-acceptance-<shell>-<n>.scope`, the shell's process ID
/// and the count of its runs, which the shell stops once the run ends.
pub const SCOPE_PREFIX: &str = "atomos-acceptance-";

/// The ending of a scope unit's name.
const SCOPE_SUFFIX: &str = ".scope";

/// The names of the scopes a run is laid in, as a refusal says them.
fn scope_names() -> String {
    SCOPE_PREFIXES
        .map(|prefix| format!("{prefix}<n>{SCOPE_SUFFIX}"))
        .join(", ")
}

/// The group of the driver that runs the tests, a leaf: a group whose
/// controllers are handed down holds no process of its own (cgroup v2's
/// rule).
pub const RUNNER: &str = "runner";

/// The group of the tests, their machines and all else they start but the
/// programs they run to their end.
pub const TESTS: &str = "tests";

/// The group of the programs the tests run to their end: the builds.
pub const BUILDS: &str = "builds";

/// The controllers the run hands down: `cpu` for the weights, `memory`
/// for what each test holds, which the stage measures it by, and `pids`.
pub const CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];

/// The weight of the tests and their machines: ten times the default.
pub const TESTS_WEIGHT: u16 = 1_000;

/// The weight of the builds: the default, a tenth of the tests'.
pub const BUILDS_WEIGHT: u16 = 100;

/// The share of the machine's processors the builds may take at most, as
/// a fraction: three quarters, the rest kept for the tests' machines and
/// for the kernel's own work beside them.
pub const BUILDS_SHARE: (u64, u64) = (3, 4);

/// The period the kernel counts a group's processor time over
/// (`cpu.max`), its default: a tenth of a second, in microseconds.
pub const PERIOD: u64 = 100_000;

/// How long a test's groups are waited for to empty once killed: the
/// kernel's `SIGKILL` ends a process at once, and QEMU gives its guest's
/// memory back in a second or two.
pub const EMPTIED_WITHIN: Duration = Duration::from_mins(1);

/// How often a group is looked at while it empties.
const LOOKED_EVERY: Duration = Duration::from_millis(50);

/// A setting of the tree, written as it is laid, by the one module of
/// control groups (`atomos_syscall_process::control_group`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    /// [`CONTROLLERS`] handed down beneath the group.
    HandedDown {
        /// The group, under the scope; empty for the scope itself.
        group: &'static str,
    },
    /// The group's weight against its siblings.
    Weight {
        /// The group, under the scope.
        group: &'static str,
        /// Its `cpu.weight`.
        weight: u16,
    },
    /// What the group may take of the processor.
    Ceiling {
        /// The group, under the scope.
        group: &'static str,
        /// Its `cpu.max`.
        ceiling: Ceiling,
    },
}

/// Every setting of the tree on a machine of `processors`, in the order it
/// is written: the controllers handed to the scope's groups, the two
/// weights, the builds' ceiling -- [`BUILDS_SHARE`] of the processors, one
/// at the least, a [`PERIOD`] at a time -- and the controllers handed on to
/// each test's groups.
#[must_use]
pub fn settings(processors: NonZeroUsize) -> Vec<Setting> {
    let (part, whole) = BUILDS_SHARE;
    let processors = u64::try_from(processors.get()).unwrap_or(u64::MAX);
    let quota = processors.saturating_mul(part) / whole;
    vec![
        Setting::HandedDown { group: "" },
        Setting::Weight {
            group: TESTS,
            weight: TESTS_WEIGHT,
        },
        Setting::HandedDown { group: TESTS },
        Setting::Weight {
            group: BUILDS,
            weight: BUILDS_WEIGHT,
        },
        Setting::Ceiling {
            group: BUILDS,
            ceiling: Ceiling {
                quota: Some(quota.max(1).saturating_mul(PERIOD)),
                period: PERIOD,
            },
        },
        Setting::HandedDown { group: BUILDS },
    ]
}

atomos_error::error! {
    /// What went wrong with a run's control groups.
    #[derive(Debug)]
    pub enum Error {
        /// A group, a file of it or a process's list of groups met what the one
        /// module of control groups says.
        #[error(transparent)]
        Group(#[from] control_group::Error),
        /// The group is no scope of a run.
        #[error(
            "{} is no scope of an admitted run ({}), and nothing is laid in it",
            path.display(),
            scope_names()
        )]
        Foreign {
            /// The group.
            path: PathBuf,
        },
        /// A controller the run hands down was not delegated to its scope.
        #[error(
            "the scope {} was not delegated the {missing} controller (it has: {available}); the user's service manager hands it down where its user@.service delegates it",
            scope.display()
        )]
        Undelegated {
            /// The scope.
            scope: PathBuf,
            /// The controller.
            missing: &'static str,
            /// Those it was given.
            available: String,
        },
        /// The scope still holds processes of its own once the driver left it.
        #[error(
            "the scope {} still holds processes {pids} once its driver moved to {RUNNER}/, and no controller can be handed down past them",
            scope.display()
        )]
        Occupied {
            /// The scope.
            scope: PathBuf,
            /// The processes, as the scope lists them.
            pids: String,
        },
        /// A tree that was not laid.
        #[error("{} holds no tree of a run: no {TESTS}/ and {BUILDS}/ in it", scope.display())]
        Unlaid {
            /// The scope.
            scope: PathBuf,
        },
        /// A test entered again: its group under [`BUILDS`] is there already,
        /// and the kernel counts a group's memory and its kills from its making.
        #[error(
            "{} is there already: a test is entered once in a run, as its group's counts of memory and of kills run from the group's making",
            group.display()
        )]
        Entered {
            /// Its group under [`BUILDS`].
            group: PathBuf,
        },
        /// A test's group did not empty once its processes were killed.
        #[error(
            "{} still held processes {within:?} after they were killed",
            group.display()
        )]
        Unemptied {
            /// The group.
            group: PathBuf,
            /// How long it was waited for.
            within: Duration,
        },
    }
}

/// The slice a person's apps run in, directly in the person's service
/// manager (systemd.special(7)): where the manager lays a unit or a scope
/// it is not told a slice of -- a terminal's, a user service's. A program
/// that tells an app by its unit (`atomos_peer::unit`, decision 0227)
/// refuses a process there that runs as no app's, so no test runs there
/// ([`crate::reaper`], [`crate::flakes::groups::apart`]).
pub const APPS: &str = "app.slice";

/// Whether `group` lies in [`APPS`] of a person's service manager: the
/// group below a `user@<uid>.service` is that slice, and a slice named
/// like it deeper down is not.
#[must_use]
pub fn among_apps(group: &Path) -> bool {
    group
        .components()
        .map(|component| component.as_os_str().to_str().unwrap_or_default())
        .skip_while(|name| !(name.starts_with("user@") && name.ends_with(".service")))
        .nth(1)
        .is_some_and(|slice| slice == APPS)
}

/// The tree laid in the scope the driver, `own`, runs in: the driver
/// moved into [`RUNNER`], then every [`settings`] of a machine of
/// `processors` written, each group made before its first where it is not
/// there. The scope's path is answered, which the run hands every test.
///
/// # Errors
///
/// [`Error::Foreign`] where the scope is not a run's,
/// [`Error::Undelegated`] where a controller of [`CONTROLLERS`] was not
/// delegated to it, [`Error::Occupied`] where it still holds a process once
/// the driver moved, and what reading and writing its files met.
pub fn lay(hierarchy: &Hierarchy, own: u32, processors: NonZeroUsize) -> Result<PathBuf, Error> {
    let scope = hierarchy.group_of(own)?;
    let named = scope
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            SCOPE_PREFIXES.iter().any(|prefix| name.starts_with(prefix))
                && name.ends_with(SCOPE_SUFFIX)
        });
    if !named {
        return Err(Error::Foreign {
            path: scope.path().to_path_buf(),
        });
    }
    let given = scope.controllers()?;
    if let Some(missing) = CONTROLLERS
        .into_iter()
        .find(|controller| !given.iter().any(|named| named == controller))
    {
        return Err(Error::Undelegated {
            scope: scope.path().to_path_buf(),
            missing,
            available: given.join(" "),
        });
    }
    let leaf = scope.beneath(RUNNER)?;
    leaf.admit(own)?;
    let left = scope.processes()?;
    if !left.is_empty() {
        return Err(Error::Occupied {
            scope: scope.path().to_path_buf(),
            pids: left
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(" "),
        });
    }
    for setting in settings(processors) {
        applied(&scope, setting)?;
    }
    Ok(scope.path().to_path_buf())
}

/// `setting` written in the tree of `scope`, its group made where it is
/// not there.
fn applied(scope: &Group, setting: Setting) -> Result<(), Error> {
    let group = |name: &str| {
        if name.is_empty() {
            Ok(scope.clone())
        } else {
            scope.beneath(name)
        }
    };
    match setting {
        Setting::HandedDown { group: name } => group(name)?.hand_down_each(&CONTROLLERS)?,
        Setting::Weight {
            group: name,
            weight,
        } => group(name)?.weigh(weight)?,
        Setting::Ceiling {
            group: name,
            ceiling,
        } => group(name)?.limit(ceiling)?,
    }
    Ok(())
}

/// The weight a run of `jobs` tests at once asks its scope for against its
/// siblings (`CPUWeight=`): a unit's default, 100, for each test, one at
/// the least and the most a weight may be, 10000, at the most.
#[must_use]
pub fn weight(jobs: usize) -> usize {
    jobs.clamp(1, 100) * 100
}

/// The driver at `driver` asking the user's service manager for the scope
/// `unit` of a run of `jobs` tests at once and becoming it there
/// (`systemd-run --user --scope`, [`crate::plan::DELEGATED_SCOPE`]): the
/// unit `<unit>.scope`, delegated, in the slice the driver runs in, weighed
/// by [`weight`], left to the manager to collect once it ends, and the
/// driver started in it once it is active -- `__control-groups laid
/// <processors>` with `acceptance`'s words, `<memory> <tier> <jobs>
/// <directory> <binary> <results> [--ignored]` -- handed the caller's
/// variables whole, as the shell started it before.
#[must_use]
pub fn scope_asked(
    driver: &Path,
    (unit, jobs): (&str, usize),
    processors: NonZeroUsize,
    acceptance: &[String],
) -> crate::process::Program {
    let [manager, words @ ..] = crate::plan::DELEGATED_SCOPE;
    crate::process::Program::new(manager)
        .args(words)
        .arg(format!("--unit={unit}{SCOPE_SUFFIX}"))
        .arg(format!("--property=CPUWeight={}", weight(jobs)))
        .arg("--")
        .arg(driver)
        .args(["__control-groups", "laid"])
        .arg(processors.to_string())
        .args(acceptance)
        .with_the_caller_s_variables()
}

/// Test `test` of the run laid in `scope` entered: its group under
/// [`BUILDS`] made -- never one there already, as a test is entered once
/// in a run and what admission reads of its groups counts from their
/// making -- and `pid`, the driver that becomes the test's program, whose
/// every process is born there, moved into its group under [`TESTS`],
/// made where it is not there. The builds' group is answered.
///
/// # Errors
///
/// [`control_group::Error::Unnamed`] where `test` cannot name a group,
/// [`Error::Unlaid`] where `scope` holds no tree, [`Error::Entered`] where
/// its group under [`BUILDS`] is there already, and what making the groups
/// and moving the process met.
pub fn enter(scope: &Path, test: &str, pid: u32) -> Result<PathBuf, Error> {
    let name = control_group::named(test)?;
    let (tests, builds) = (scope.join(TESTS), scope.join(BUILDS));
    if !tests.is_dir() || !builds.is_dir() {
        return Err(Error::Unlaid {
            scope: scope.to_path_buf(),
        });
    }
    let group = builds.join(name);
    if group.exists() {
        return Err(Error::Entered { group });
    }
    let builds = Group::at(builds).made(name)?;
    // Found where it is there: the group a stand-in of the hierarchy lays
    // with the kernel's files beforehand, as no stand-in lays them at a
    // group's making; the kernel's is made here, the builds' group above
    // having proven the test new to the run.
    let own = Group::at(tests).beneath(name)?;
    own.admit(pid)?;
    Ok(builds.path().to_path_buf())
}

/// Test `test` of the run laid in `scope` ended: whatever is left in its
/// two groups -- a machine its test, killed at its deadline, could not
/// stop -- killed (`cgroup.kill`), and waited for until the groups are
/// empty, within `patience`, so that the memory the next test is admitted
/// by is free. The groups stay, empty, until the scope ends, which takes
/// them with it.
///
/// # Errors
///
/// [`control_group::Error::Unnamed`] where `test` cannot name a group,
/// [`Error::Unemptied`] where a group still holds a process after
/// `patience`, and what writing and reading their files met.
pub fn end(scope: &Path, test: &str, patience: Duration) -> Result<(), Error> {
    let name = control_group::named(test)?;
    let groups = [
        Group::at(scope.join(TESTS).join(name)),
        Group::at(scope.join(BUILDS).join(name)),
    ];
    for group in &groups {
        group.kill()?;
    }
    let until = Instant::now() + patience;
    for group in groups {
        while group.populated()? {
            if Instant::now() >= until {
                return Err(Error::Unemptied {
                    group: group.path().to_path_buf(),
                    within: patience,
                });
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/polls.tsv): a poll of the group's emptying every 50 ms until the patience is spent; the event would be the group's cgroup.events file, whose populated line the kernel changes and poll(2) reports as POLLPRI"
            )]
            std::thread::sleep(LOOKED_EVERY);
        }
    }
    Ok(())
}

/// A command of `__control-groups`, as the tree read it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Task {
    /// `scope UNIT PROCESSORS MEMORY TIER JOBS DIRECTORY BINARY RESULTS
    /// [--ignored]`.
    Scope {
        /// The scope's unit, without its ending.
        unit: String,
        /// The processors the run is given.
        processors: NonZeroUsize,
        /// The run's words of `__acceptance`, its scope aside.
        acceptance: Acceptance,
    },
    /// `laid PROCESSORS MEMORY TIER JOBS DIRECTORY BINARY RESULTS
    /// [--ignored]`.
    Laid {
        /// The processors the run is given.
        processors: NonZeroUsize,
        /// The run's words of `__acceptance`, its scope aside.
        acceptance: Acceptance,
    },
    /// `enter SCOPE TEST PROGRAM [ARGUMENT...]`.
    Enter {
        /// The run's scope.
        scope: PathBuf,
        /// The test.
        test: String,
        /// The program the driver becomes.
        program: OsString,
        /// What it is given.
        arguments: Vec<OsString>,
    },
}

/// What a run of `__acceptance` is asked, its scope aside: what `scope`
/// and `laid` hand on.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Acceptance {
    /// The history of what each test held.
    memory: PathBuf,
    /// The tier the history keeps the runs under.
    tier: String,
    /// How many tests may run at once.
    jobs: usize,
    /// The run's directory.
    directory: PathBuf,
    /// The test program.
    binary: PathBuf,
    /// Where each test's result is written.
    results: PathBuf,
    /// The ignored tests alone.
    ignored: bool,
}

impl Acceptance {
    /// The words read from `invocation`'s operands from `first` on, and
    /// its `--ignored`.
    fn read(invocation: &Invocation, first: usize) -> Result<Self, Misread> {
        Ok(Self {
            memory: operand(invocation, first)?,
            tier: operand(invocation, first + 1)?,
            jobs: operand(invocation, first + 2)?,
            directory: operand(invocation, first + 3)?,
            binary: operand(invocation, first + 4)?,
            results: operand(invocation, first + 5)?,
            ignored: invocation.flag(&grammar::IGNORED),
        })
    }

    /// Its words as `laid` takes them after the processors.
    fn words(&self) -> Vec<String> {
        let mut words = vec![
            self.memory.display().to_string(),
            self.tier.clone(),
            self.jobs.to_string(),
            self.directory.display().to_string(),
            self.binary.display().to_string(),
            self.results.display().to_string(),
        ];
        if self.ignored {
            words.push("--ignored".to_owned());
        }
        words
    }

    /// What `__acceptance` is asked of the run laid in `scope`.
    fn asked(&self, scope: &Path) -> crate::admission::Asked {
        crate::admission::Asked {
            memory: self.memory.clone(),
            tier: self.tier.clone(),
            jobs: self.jobs,
            scope: scope.display().to_string(),
            directory: self.directory.clone(),
            binary: self.binary.clone(),
            results: self.results.clone(),
            ignored: self.ignored,
        }
    }
}

/// The command `invocation` names, read.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
fn asked(invocation: &Invocation) -> Result<Task, Misread> {
    let command = invocation.command();
    Ok(if std::ptr::eq(command, &raw const SCOPE) {
        Task::Scope {
            unit: operand(invocation, 0)?,
            processors: operand(invocation, 1)?,
            acceptance: Acceptance::read(invocation, 2)?,
        }
    } else if std::ptr::eq(command, &raw const LAID) {
        Task::Laid {
            processors: operand(invocation, 0)?,
            acceptance: Acceptance::read(invocation, 1)?,
        }
    } else {
        Task::Enter {
            scope: operand(invocation, 0)?,
            test: operand(invocation, 1)?,
            program: operand(invocation, 2)?,
            arguments: operands(invocation, 3)?,
        }
    })
}

/// `cargo xtask __control-groups scope`, `laid` and `enter`: the stage's
/// step and the run's, each said on `output` in what it answers or why it
/// failed.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    Ok(answered(
        (&Hierarchy::system(), std::process::id()),
        asked(invocation)?,
        output,
        &crate::admission::acceptance,
    ))
}

/// `asked` done in `hierarchy`, the driver's own process `own`, the run
/// laid handed to `accepted` -- [`crate::admission::acceptance`].
fn answered(
    (hierarchy, own): (&Hierarchy, u32),
    asked: Task,
    output: &Output,
    accepted: &dyn Fn(&crate::admission::Asked, &Output) -> ExitCode,
) -> ExitCode {
    let failed = |error: &dyn std::error::Error| {
        output.error(&atomos_error::said(error));
        ExitCode::FAILURE
    };
    match asked {
        Task::Scope {
            unit,
            processors,
            acceptance,
        } => {
            if !unit.starts_with(SCOPE_PREFIX) {
                output.error(&format!(
                    "__control-groups scope: {unit} is no scope of a run of acceptance tests, \
                     whose unit begins {SCOPE_PREFIX}"
                ));
                return ExitCode::from(crate::task::USAGE);
            }
            // The driver's own program; where the kernel cannot say it, none,
            // which systemd-run refuses, saying so, as it refuses any other.
            let driver = std::env::current_exe().unwrap_or_default();
            failed(
                &scope_asked(
                    &driver,
                    (&unit, acceptance.jobs),
                    processors,
                    &acceptance.words(),
                )
                .replace(),
            )
        }
        Task::Laid {
            processors,
            acceptance,
        } => match lay(hierarchy, own, processors) {
            Ok(scope) => accepted(&acceptance.asked(&scope), output),
            Err(error) => failed(&error),
        },
        Task::Enter {
            scope,
            test,
            program,
            arguments,
        } => born(output, (&scope, &test, own), &program, &arguments),
    }
}

/// `program`, given `arguments`, born in the group of `test` under
/// [`TESTS`] of the run laid in `scope`: the driver, `own`, enters the
/// group ([`enter`]) and becomes the program, which is told its group under
/// [`BUILDS`] in [`crate::admission::BUILDS`], so that everything it starts
/// is born in its groups from its first instruction. It is handed the
/// variables the run set for it whole -- the broker's and the file it tells
/// its case in ([`crate::admission::CASE`]) among them, and what cargo
/// tells a program and the loader's path ([`crate::admission::handed_on`])
/// -- as the test would be started without a group. Answers only where it
/// could not: [`UNENTERED`] where the group could not be entered,
/// [`UNRUN`] where the program could not be run.
fn born(
    output: &Output,
    (scope, test, own): (&Path, &str, u32),
    program: &OsStr,
    arguments: &[OsString],
) -> ExitCode {
    match enter(scope, test, own) {
        Ok(builds) => {
            let error = crate::admission::handed_on(
                crate::process::Program::new(program)
                    .args(arguments)
                    .with_the_caller_s_variables(),
            )
            .env(crate::admission::BUILDS, builds)
            .replace();
            output.error(&atomos_error::said(&error));
            ExitCode::from(UNRUN)
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::from(UNENTERED)
        }
    }
}

/// What `__control-groups enter` ends with where its group could not be
/// entered: the status of a test program never started, one status of one
/// meaning in the program's table (CLI-007), which the base's 2 -- passed
/// in part -- was not.
pub const UNENTERED: u8 = crate::programs::stage::NOT_STARTED;

/// What `__control-groups enter` ends with where its program could not be
/// run: a shell's for a program it cannot run.
pub const UNRUN: u8 = atomos_task_grammar::control_groups::UNRUN_EXIT.status;

#[cfg(test)]
mod tests {
    //! The tree laid on a stand-in of the hierarchy, its groups laid with
    //! the files the kernel gives a group at its making (cgroup-v2.rst,
    //! "Core Interface Files"): the one module of control groups writes
    //! only files the kernel laid, and its own claims are its tests'.

    use std::ffi::OsString;
    use std::num::NonZeroUsize;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::time::Duration;

    use atomos_arguments::{Asked, Environment, Refusal};
    use atomos_error::said;
    use atomos_syscall_process::control_group::{self, Ceiling, Hierarchy};

    use super::{
        Acceptance, BUILDS, BUILDS_WEIGHT, Error, LOOKED_EVERY, PERIOD, RUNNER, Setting, TESTS,
        TESTS_WEIGHT, Task, answered, asked, end, enter, lay, scope_asked, settings, weight,
    };
    use crate::task::grammar::PROGRAM;

    /// `words`, after the program's name, read by the tree of `cargo
    /// xtask`: the command this module's handler reads of them, or the
    /// refusal.
    fn read_words(words: &[&str]) -> Result<Task, Refusal> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        match atomos_arguments::read(&PROGRAM, &words, &Environment::default()) {
            Ok(Asked::Run(invocation)) => {
                Ok(asked(&invocation)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))))
            }
            Ok(other) => panic!("{words:?} asked {other:?}"),
            Err(error) => {
                assert_eq!(error.status, PROGRAM.usage, "{words:?}");
                Err(error.refusal)
            }
        }
    }

    /// The words of `__acceptance` a run hands on, its scope aside, and
    /// what they read as.
    const ACCEPTANCE: [&str; 6] = ["memory.tsv", "commit", "3", "dir", "bin", "out"];

    /// [`ACCEPTANCE`] read, `ignored` or not.
    fn acceptance(ignored: bool) -> Acceptance {
        Acceptance {
            memory: "memory.tsv".into(),
            tier: "commit".to_owned(),
            jobs: 3,
            directory: "dir".into(),
            binary: "bin".into(),
            results: "out".into(),
            ignored,
        }
    }

    /// The scope a run is laid in, under the mount, as the user's service
    /// manager names it.
    const SCOPE: &str =
        "user.slice/user-1000.slice/user@1000.service/app.slice/atomos-acceptance-7-1.scope";

    /// The driver.
    const DRIVER: u32 = 4101;

    /// The processors of a build machine.
    const PROCESSORS: NonZeroUsize = NonZeroUsize::new(64).expect("64");

    /// The files the kernel gives every group but the root at its making,
    /// with what they say then, as the tree reads and writes them.
    const LAID: [(&str, &str); 6] = [
        ("cgroup.procs", ""),
        ("cgroup.subtree_control", ""),
        ("cgroup.events", "populated 0\nfrozen 0\n"),
        ("cgroup.kill", ""),
        ("cpu.weight", "100\n"),
        ("cpu.max", "max 100000\n"),
    ];

    /// A stand-in of the system's hierarchy and processes, in a directory of
    /// the test's own: the kernel's interface files written as it lists
    /// them.
    struct Stand {
        directory: tempfile::TempDir,
    }

    impl Stand {
        /// The driver in [`SCOPE`], delegated every controller, no process
        /// left in it once it moved, and its runner's, tests' and builds'
        /// groups laid as the kernel makes them.
        fn new() -> Self {
            let stand = Self {
                directory: tempfile::tempdir().expect("a directory of the test's own"),
            };
            let scope = stand.scope();
            laid(&scope);
            std::fs::write(scope.join("cgroup.controllers"), "cpu io memory pids\n")
                .expect("written");
            for group in [RUNNER, TESTS, BUILDS] {
                laid(&scope.join(group));
            }
            stand.listed(DRIVER, &format!("0::/{SCOPE}\n"));
            stand
        }

        fn hierarchy(&self) -> Hierarchy {
            Hierarchy {
                mount: self.directory.path().join("cgroup"),
                processes: self.directory.path().join("proc"),
            }
        }

        fn scope(&self) -> PathBuf {
            self.hierarchy().mount.join(SCOPE)
        }

        /// `pid`'s `cgroup` file, `listed`.
        fn listed(&self, pid: u32, listed: &str) {
            let process = self.hierarchy().processes.join(pid.to_string());
            std::fs::create_dir_all(&process).expect("the process");
            std::fs::write(process.join("cgroup"), listed).expect("written");
        }

        /// Test `test`'s two groups: the one under [`TESTS`] laid as the
        /// kernel makes it, the one under [`BUILDS`] left for
        /// [`super::enter`] to make; its files are laid once it is made
        /// ([`laid`]).
        fn test(&self, test: &str) -> [PathBuf; 2] {
            let tests = self.scope().join(TESTS).join(test);
            laid(&tests);
            [tests, self.scope().join(BUILDS).join(test)]
        }
    }

    /// The group `group` laid with [`LAID`].
    fn laid(group: &Path) {
        std::fs::create_dir_all(group).expect("the group");
        for (file, says) in LAID {
            std::fs::write(group.join(file), says).expect("written");
        }
    }

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).expect("written by the code under test")
    }

    /// Verifies: REQ-CI-490. Technique: partition and boundary (64, 16, 6
    /// and 1 processors). Oracle: the measurements of 2026-12-22 the
    /// module's documentation cites: the tests ten times the builds'
    /// weight, the builds three quarters of the machine, one processor's
    /// worth at the least.
    #[test]
    fn the_tests_weigh_ten_times_the_builds_which_take_three_quarters_of_the_machine_at_most() {
        let ceiling = |quota| Ceiling {
            quota: Some(quota),
            period: PERIOD,
        };
        assert_eq!(
            settings(PROCESSORS),
            [
                Setting::HandedDown { group: "" },
                Setting::Weight {
                    group: TESTS,
                    weight: 1_000
                },
                Setting::HandedDown { group: TESTS },
                Setting::Weight {
                    group: BUILDS,
                    weight: 100
                },
                Setting::Ceiling {
                    group: BUILDS,
                    ceiling: ceiling(4_800_000)
                },
                Setting::HandedDown { group: BUILDS },
            ]
        );
        assert_eq!(TESTS_WEIGHT, BUILDS_WEIGHT * 10);
        let ceiling_of = |processors: usize| {
            settings(NonZeroUsize::new(processors).expect("processors"))
                .into_iter()
                .find_map(|setting| match setting {
                    Setting::Ceiling { ceiling, .. } => Some(ceiling.line()),
                    _ => None,
                })
        };
        assert_eq!(ceiling_of(16).as_deref(), Some("1200000 100000"));
        assert_eq!(ceiling_of(6).as_deref(), Some("400000 100000"));
        assert_eq!(ceiling_of(1).as_deref(), Some("100000 100000"));
    }

    /// Verifies: REQ-CI-492. Technique: example. Oracle: specification --
    /// the driver moved into the leaf, the controllers handed down, the
    /// tests weighed ten times the builds and the builds held to three
    /// quarters of the processors.
    #[test]
    fn a_run_s_tree_is_laid_in_its_scope_with_the_driver_in_its_leaf() {
        let stand = Stand::new();
        let scope = lay(&stand.hierarchy(), DRIVER, PROCESSORS).expect("laid");
        assert_eq!(scope, stand.scope());
        // The kernel takes a process a write: the stand-in keeps the last.
        assert_eq!(read(&scope.join(RUNNER).join("cgroup.procs")), "4101");
        assert_eq!(
            read(&scope.join("cgroup.subtree_control")),
            "+cpu +memory +pids"
        );
        assert_eq!(read(&scope.join(TESTS).join("cpu.weight")), "1000");
        assert_eq!(read(&scope.join(BUILDS).join("cpu.weight")), "100");
        assert_eq!(read(&scope.join(BUILDS).join("cpu.max")), "4800000 100000");
        for group in [TESTS, BUILDS] {
            assert_eq!(
                read(&scope.join(group).join("cgroup.subtree_control")),
                "+cpu +memory +pids"
            );
        }
    }

    /// Verifies: REQ-CI-490. Technique: partition (a group the tree needs
    /// that is not there yet). Oracle: specification (mkdir(2) makes it,
    /// and the one module writes no file the kernel did not lay).
    #[test]
    fn a_group_of_the_tree_that_is_not_there_is_made_before_its_first_setting() {
        let stand = Stand::new();
        std::fs::remove_dir_all(stand.scope().join(TESTS)).expect("removed");
        let error = lay(&stand.hierarchy(), DRIVER, PROCESSORS).expect_err("unlaid");
        assert!(stand.scope().join(TESTS).is_dir(), "made");
        assert!(
            matches!(
                &error,
                Error::Group(control_group::Error::Io { path, what: "written", .. })
                    if *path == stand.scope().join(TESTS).join("cpu.weight")
            ),
            "{}",
            said(&error)
        );
    }

    /// Verifies: REQ-CI-492. Technique: partition (a scope that is no run's,
    /// one not delegated a controller, one holding a process beside the
    /// driver). Oracle: specification -- nothing is written outside a run's
    /// delegated scope.
    #[test]
    fn a_tree_is_laid_only_in_a_run_s_scope_that_holds_the_driver_and_was_delegated_its_controllers()
     {
        // A scope that is no run's: a person's terminal.
        let stand = Stand::new();
        let terminal = "user.slice/user-1000.slice/user@1000.service/app.slice/vte-spawn-1.scope";
        std::fs::create_dir_all(stand.hierarchy().mount.join(terminal)).expect("made");
        stand.listed(DRIVER, &format!("0::/{terminal}\n"));
        let error = lay(&stand.hierarchy(), DRIVER, PROCESSORS).expect_err("foreign");
        assert!(matches!(error, Error::Foreign { .. }), "{}", said(&error));
        assert!(
            said(&error).contains(
                "is no scope of an admitted run (atomos-acceptance-<n>.scope, \
                 atomos-fuzz-<n>.scope)"
            ),
            "{}",
            said(&error)
        );
        assert!(!stand.hierarchy().mount.join(terminal).join(RUNNER).exists());

        // The fuzz stage's scope: a run's as well, laid.
        let stand = Stand::new();
        let fuzzing =
            "user.slice/user-1000.slice/user@1000.service/app.slice/atomos-fuzz-7-1.scope";
        let scope = stand.hierarchy().mount.join(fuzzing);
        laid(&scope);
        std::fs::write(scope.join("cgroup.controllers"), "cpu io memory pids\n").expect("written");
        for group in [RUNNER, TESTS, BUILDS] {
            laid(&scope.join(group));
        }
        stand.listed(DRIVER, &format!("0::/{fuzzing}\n"));
        assert_eq!(
            lay(&stand.hierarchy(), DRIVER, PROCESSORS).expect("laid"),
            scope
        );

        // A run's scope without the processor's controller.
        let stand = Stand::new();
        std::fs::write(stand.scope().join("cgroup.controllers"), "memory pids\n").expect("written");
        let error = lay(&stand.hierarchy(), DRIVER, PROCESSORS).expect_err("undelegated");
        assert!(
            matches!(error, Error::Undelegated { missing: "cpu", .. }),
            "{}",
            said(&error)
        );
        assert!(
            said(&error).contains("(it has: memory pids)"),
            "{}",
            said(&error)
        );

        // A process left in the scope beside the driver.
        let stand = Stand::new();
        std::fs::write(stand.scope().join("cgroup.procs"), "4102\n4103\n").expect("written");
        let error = lay(&stand.hierarchy(), DRIVER, PROCESSORS).expect_err("occupied");
        assert!(
            matches!(&error, Error::Occupied { pids, .. } if pids == "4102 4103"),
            "{}",
            said(&error)
        );
        assert_eq!(read(&stand.scope().join(TESTS).join("cpu.weight")), "100\n");

        // A process in no group of the unified hierarchy, and one gone.
        let stand = Stand::new();
        stand.listed(DRIVER, "1:name=systemd:/\n");
        let error = lay(&stand.hierarchy(), DRIVER, PROCESSORS).expect_err("ungrouped");
        assert!(
            matches!(error, Error::Group(control_group::Error::Ungrouped { .. })),
            "{}",
            said(&error)
        );
        let error = lay(&stand.hierarchy(), 4199, PROCESSORS).expect_err("gone");
        assert!(
            matches!(error, Error::Group(control_group::Error::Io { .. })),
            "{}",
            said(&error)
        );
        assert!(said(&error).contains("4199/cgroup"), "{}", said(&error));
    }

    /// Verifies: REQ-CI-490. Technique: state transition (entered; entered
    /// again; a scope with no tree). Oracle: the module's documentation: a
    /// test's program is born in its group under `tests/`, told its group
    /// under `builds/`, made by its entry alone.
    #[test]
    fn a_test_enters_its_tests_group_and_is_answered_its_builds_group() {
        let stand = Stand::new();
        let scope = lay(&stand.hierarchy(), DRIVER, PROCESSORS).expect("laid");
        let test = "desktop::a_desktop_machine_boots";
        let [tests, builds] = stand.test(test);
        assert!(!builds.exists());
        assert_eq!(enter(&scope, test, 4200).expect("entered"), builds);
        assert!(builds.is_dir());
        assert_eq!(read(&tests.join("cgroup.procs")), "4200");
        // Entered again, its groups there and emptied or not.
        let error = enter(&scope, test, 4201).expect_err("twice");
        assert!(
            matches!(&error, Error::Entered { group } if *group == builds),
            "{}",
            said(&error)
        );
        assert_eq!(read(&tests.join("cgroup.procs")), "4200", "nothing moved");
        // A scope with no tree.
        let error = enter(&stand.directory.path().join("cgroup"), test, 4200).expect_err("unlaid");
        assert!(matches!(error, Error::Unlaid { .. }), "{}", said(&error));
        // Groups not there yet: both made, and the process moved by the
        // kernel's file in the one under `tests/`.
        let error = enter(&scope, "a_new_test", 4202).expect_err("made, no files");
        assert!(scope.join(TESTS).join("a_new_test").is_dir());
        assert!(scope.join(BUILDS).join("a_new_test").is_dir());
        assert!(
            matches!(
                error,
                Error::Group(control_group::Error::Io {
                    what: "written",
                    ..
                })
            ),
            "{}",
            said(&error)
        );
    }

    /// Verifies: REQ-CI-490. Technique: boundary (a name of 255 bytes and
    /// of 256) and partition (names no path's step takes). Oracle:
    /// specification (mkdir(2), `NAME_MAX`).
    #[test]
    fn a_name_that_is_no_step_of_a_path_names_no_group() {
        let stand = Stand::new();
        let scope = lay(&stand.hierarchy(), DRIVER, PROCESSORS).expect("laid");
        let long = "a".repeat(256);
        for name in ["", ".", "..", "a/b", "a\nb", "a\0b", long.as_str()] {
            let error = enter(&scope, name, 4200).expect_err(name);
            assert!(
                matches!(error, Error::Group(control_group::Error::Unnamed { .. })),
                "{name:?}: {}",
                said(&error)
            );
            let error = end(&scope, name, Duration::ZERO).expect_err(name);
            assert!(
                matches!(error, Error::Group(control_group::Error::Unnamed { .. })),
                "{name:?}: {}",
                said(&error)
            );
        }
        // The longest the kernel takes.
        let longest = "a".repeat(255);
        stand.test(&longest);
        enter(&scope, &longest, 4200).expect("a name of 255 bytes");
    }

    /// Verifies: REQ-CI-490. Technique: state transition (emptied; still
    /// held past the patience; never entered; events unread). Oracle: the
    /// module's documentation: what a test left is killed and waited for.
    #[test]
    fn an_ended_test_s_groups_are_killed_and_waited_for_until_they_are_empty() {
        let stand = Stand::new();
        let scope = lay(&stand.hierarchy(), DRIVER, PROCESSORS).expect("laid");
        let test = "a_test";
        let groups = stand.test(test);
        enter(&scope, test, 4200).expect("entered");
        laid(&groups[1]);
        end(&scope, test, Duration::ZERO).expect("ended");
        for group in &groups {
            assert_eq!(read(&group.join("cgroup.kill")), "1");
        }
        // A machine that does not go: said once the patience is spent,
        // looked at again in between.
        std::fs::write(groups[0].join("cgroup.events"), "populated 1\nfrozen 0\n")
            .expect("written");
        let patience = LOOKED_EVERY * 3;
        let error = end(&scope, test, patience).expect_err("unemptied");
        assert!(
            matches!(&error, Error::Unemptied { group, within } if *group == groups[0] && *within == patience),
            "{}",
            said(&error)
        );
        // A test never entered: no group to kill.
        let error = end(&scope, "another_test", Duration::ZERO).expect_err("unentered");
        assert!(
            matches!(
                error,
                Error::Group(control_group::Error::Io {
                    what: "written",
                    ..
                })
            ),
            "{}",
            said(&error)
        );
        // A group whose events cannot be read.
        std::fs::remove_file(groups[0].join("cgroup.events")).expect("removed");
        let error = end(&scope, test, Duration::ZERO).expect_err("unread");
        assert!(
            matches!(
                error,
                Error::Group(control_group::Error::Io { what: "read", .. })
            ),
            "{}",
            said(&error)
        );
    }

    /// Verifies: REQ-CI-492, CLI-006. Technique: example (each command's
    /// words, with and without `--ignored`) and partition (a count of
    /// processors that is none, nought, too few words, a former spelling).
    /// Oracle: specification -- the tree reads `scope`, `laid` and `enter`
    /// as their statics declare them, and refuses the rest at the usage
    /// status.
    #[test]
    fn each_command_reads_its_words_by_the_tree() {
        for ignored in [false, true] {
            let with = |words: &[&str]| {
                let mut words = words.to_vec();
                words.extend(ACCEPTANCE);
                if ignored {
                    words.push("--ignored");
                }
                read_words(&words).expect("read")
            };
            assert_eq!(
                with(&["__control-groups", "scope", "atomos-acceptance-7-1", "64"]),
                Task::Scope {
                    unit: "atomos-acceptance-7-1".to_owned(),
                    processors: PROCESSORS,
                    acceptance: acceptance(ignored),
                }
            );
            assert_eq!(
                with(&["__control-groups", "laid", "64"]),
                Task::Laid {
                    processors: PROCESSORS,
                    acceptance: acceptance(ignored),
                }
            );
            assert_eq!(acceptance(ignored).words().len(), 6 + usize::from(ignored));
        }
        assert_eq!(
            read_words(&[
                "__control-groups",
                "enter",
                "/s",
                "a_test",
                "/bin/true",
                "--flag",
                "x"
            ]),
            Ok(Task::Enter {
                scope: "/s".into(),
                test: "a_test".to_owned(),
                program: "/bin/true".into(),
                arguments: vec!["--flag".into(), "x".into()],
            })
        );
        for refused in [
            &[
                "__control-groups",
                "laid",
                "none",
                "m",
                "commit",
                "3",
                "d",
                "b",
                "r",
            ][..],
            &[
                "__control-groups",
                "laid",
                "0",
                "m",
                "commit",
                "3",
                "d",
                "b",
                "r",
            ],
            &[
                "__control-groups",
                "laid",
                "64",
                "m",
                "commit",
                "many",
                "d",
                "b",
                "r",
            ],
            &["__control-groups", "laid", "64", "m", "commit"],
            &["__control-groups", "scope", "atomos-acceptance-1-1", "64"],
            &["__control-groups", "enter", "/s", "a_test"],
            &["__control-groups"],
            &["control-groups", "laid", "64"],
            &["setup", "control-groups"],
        ] {
            assert!(read_words(refused).is_err(), "{refused:?}");
        }
    }

    /// Verifies: REQ-CI-492. Technique: example (acceptance's words with
    /// and without `--ignored`). Oracle: specification -- `laid` lays the
    /// tree with the driver in its leaf and hands acceptance its words with
    /// the scope laid.
    #[test]
    fn the_command_line_lays_the_run_and_hands_it_on() {
        for ignored in [false, true] {
            let stand = Stand::new();
            let (output, _) = atomos_output::Output::kept(false);
            let handed = std::cell::RefCell::new(None);
            let accepted = |asked: &crate::admission::Asked, _: &atomos_output::Output| {
                handed.replace(Some((
                    asked.scope.clone(),
                    asked.memory.clone(),
                    asked.jobs,
                    asked.ignored,
                )));
                ExitCode::from(7)
            };
            let laid = Task::Laid {
                processors: PROCESSORS,
                acceptance: acceptance(ignored),
            };
            assert_eq!(
                answered((&stand.hierarchy(), DRIVER), laid, &output, &accepted),
                ExitCode::from(7),
                "acceptance's own status"
            );
            let scope = stand.scope();
            assert_eq!(
                read(&scope.join(RUNNER).join("cgroup.procs")),
                DRIVER.to_string()
            );
            assert_eq!(read(&scope.join(BUILDS).join("cpu.max")), "4800000 100000");
            assert_eq!(
                handed.into_inner(),
                Some((
                    scope.display().to_string(),
                    PathBuf::from("memory.tsv"),
                    3,
                    ignored
                ))
            );
        }
    }

    /// Verifies: REQ-CI-492. Technique: partition (a scope that is no
    /// run's, a unit named for no run). Oracle: specification -- what
    /// cannot be laid is said and runs nothing; a unit named for no run
    /// asks the service manager for no scope and is refused at the usage
    /// status.
    #[test]
    fn the_command_line_says_why_it_laid_nothing() {
        let (output, kept) = atomos_output::Output::kept(false);
        // Acceptance's stand-in says 7, so that a failure is the lay's.
        let accepted = |_: &crate::admission::Asked, _: &atomos_output::Output| ExitCode::from(7);
        // This test's own process lies in no run's scope.
        assert_eq!(
            answered(
                (&Hierarchy::system(), std::process::id()),
                Task::Laid {
                    processors: PROCESSORS,
                    acceptance: acceptance(false),
                },
                &output,
                &accepted
            ),
            ExitCode::FAILURE
        );
        assert_eq!(
            answered(
                (&Hierarchy::system(), std::process::id()),
                Task::Scope {
                    unit: "sshd".to_owned(),
                    processors: PROCESSORS,
                    acceptance: acceptance(false),
                },
                &output,
                &accepted
            ),
            ExitCode::from(crate::task::USAGE)
        );
        let shown = kept.status();
        assert!(shown.contains("is no scope of an admitted run"), "{shown}");
        assert!(
            shown.contains("sshd is no scope of a run of acceptance tests, whose unit begins atomos-acceptance-"),
            "{shown}"
        );
    }

    /// Verifies: REQ-CI-492. Technique: example over the driver's words and
    /// boundary (a weight of one test, of a hundred and past it). Oracle:
    /// systemd-run(1) and systemd.resource-control(5) -- `--slice-inherit`
    /// lays the scope in the slice of the unit the asking driver runs in,
    /// the run's, whose bound then holds the machines, and a `--slice=`
    /// would take it out of the run's slices; with neither, the manager
    /// laid it in its `app.slice`, outside every bound of the run
    /// (atomos-build12 and atomos-build23, 2026-12-26). `CPUWeight=` takes
    /// 1 to 10000.
    #[test]
    fn the_run_s_scope_is_asked_for_in_the_slice_its_driver_runs_in_weighed_by_its_tests() {
        let asked = scope_asked(
            Path::new("/bin/atomos-xtask"),
            ("atomos-acceptance-7-1", 3),
            PROCESSORS,
            &acceptance(true).words(),
        )
        .said();
        assert_eq!(
            asked,
            "systemd-run --user --scope --slice-inherit --quiet --collect --property=Delegate=yes \
             --unit=atomos-acceptance-7-1.scope --property=CPUWeight=300 -- /bin/atomos-xtask \
             __control-groups laid 64 memory.tsv commit 3 dir bin out --ignored"
        );
        assert!(!asked.contains("--slice="), "{asked}");
        assert_eq!(
            [weight(0), weight(1), weight(3), weight(100), weight(101)],
            [100, 100, 300, 10_000, 10_000]
        );
    }

    /// Verifies: REQ-CI-490. Technique: partition (the system's
    /// hierarchy). Oracle: specification (cgroups(7): a process's group
    /// lists it).
    #[test]
    fn a_process_s_group_is_the_one_the_unified_hierarchy_lists() {
        let hierarchy = Hierarchy::system();
        // This test's own process: a group of the hierarchy, which holds it.
        let own = hierarchy.group_of(std::process::id()).expect("its group");
        assert!(
            own.processes()
                .expect("its processes")
                .contains(&std::process::id()),
            "{}",
            own.path().display()
        );
    }
}
