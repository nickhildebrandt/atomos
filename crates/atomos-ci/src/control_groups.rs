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
//! ([`SCOPE_PREFIX`]) that holds the driver.
//!
//! The disks are not weighed: the user's service manager is delegated the
//! `cpu`, `memory` and `pids` controllers alone on Debian 13 (its
//! `user@.service`), never `io`, and the build machines' solid-state disks
//! run without a scheduler that honours an I/O weight (`none`, and
//! `io.cost` off). What a test's machines wait for on them is measured and
//! said on a red (atomos-testkit's `contention`).

use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::io::Write as _;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_arguments::{Argument, Arity, Command, Exit, Invocation, Kind, Operand, Order};
use atomos_output::Output;

use crate::task::grammar::{self, DONE, FAILED, TASK_EXITS, UNSTARTED, USAGE};
use crate::task::{Misread, operand, operands};

/// The processors a run of acceptance tests is given, the operand of
/// `scope` and `laid`.
const PROCESSORS: Operand = Operand::new(
    Argument::new("PROCESSORS", Kind::Number).read_as::<NonZeroUsize>(),
    Arity::One,
    "the processors the run is given, at least one, which the builds' ceiling is drawn from",
);

/// `__acceptance`'s words after its scope, which `scope` and `laid` hand
/// on ([`crate::admission::ACCEPTANCE`]): what each test held.
const MEMORY: Operand = Operand::new(
    Argument::new("MEMORY", Kind::Path),
    Arity::One,
    "the history of what each test held",
);

/// The tier the history keeps the runs under.
const TIER: Operand = Operand::new(
    Argument::new("TIER", Kind::Text).read_as::<String>(),
    Arity::One,
    "the tier the history keeps the runs under",
);

/// How many tests may run at once.
const JOBS: Operand = Operand::new(
    Argument::new("JOBS", Kind::Number).read_as::<usize>(),
    Arity::One,
    "how many tests may run at once",
);

/// The run's directory.
const DIRECTORY: Operand = Operand::new(
    Argument::new("DIRECTORY", Kind::Path),
    Arity::One,
    "the run's directory",
);

/// The test program.
const BINARY: Operand = Operand::new(
    Argument::new("BINARY", Kind::Path),
    Arity::One,
    "the test program",
);

/// Where each test's result is written.
const RESULTS: Operand = Operand::new(
    Argument::new("RESULTS", Kind::Path),
    Arity::One,
    "where each test's result is written",
);

/// `__control-groups scope`: the run asked for in a delegated scope of its
/// own.
pub static SCOPE: Command = Command {
    description: "Asks the user's service manager for the scope UNIT, delegated, in the slice \
                  the driver runs in and weighed by JOBS, and becomes it there as \
                  __control-groups laid, handed the same words: the run of acceptance tests \
                  in a scope of its own. Its status is the run's.",
    flags: &[&grammar::IGNORED],
    operands: &[
        Operand::new(
            Argument::new("UNIT", Kind::Text).read_as::<String>(),
            Arity::One,
            "the scope's unit, without .scope, a run's: atomos-acceptance-<shell>-<n>",
        ),
        PROCESSORS,
        MEMORY,
        TIER,
        JOBS,
        DIRECTORY,
        BINARY,
        RESULTS,
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "scope",
        "Run acceptance tests in a delegated scope of their own",
    )
};

/// `__control-groups laid`: the run's tree laid in its scope, and the run.
pub static LAID: Command = Command {
    description: "Lays the control groups of a run of acceptance tests in the scope of the \
                  user's service manager the driver runs in, which must be a run's and \
                  delegated: the driver moved into its runner/ group, the tests' and the \
                  builds' groups made, weighed, and the builds held below the ceiling of a \
                  machine of PROCESSORS; then runs the tests as __acceptance, handed the \
                  scope. Its status is the run's.",
    flags: &[&grammar::IGNORED],
    operands: &[PROCESSORS, MEMORY, TIER, JOBS, DIRECTORY, BINARY, RESULTS],
    exits: TASK_EXITS,
    ..Command::named(
        "laid",
        "Lay a run's control groups and run its tests in them",
    )
};

/// Where the program `__control-groups enter` was to become could not be
/// run.
pub static UNRUN_EXIT: Exit = Exit {
    status: UNRUN,
    meaning: "if the program could not be run, the driver left in its group",
};

/// `__control-groups enter`: a test's program born in its groups.
pub static ENTER: Command = Command {
    description: "Makes the groups of TEST under tests/ and builds/ of the run laid in SCOPE, \
                  enters the first and becomes PROGRAM, given its arguments and every variable \
                  the driver was, and told its builds' group in ATOMOS_ACCEPTANCE_BUILDS: \
                  everything it starts is born in its groups. Its status is the program's; \
                  the driver's own only where it could not.",
    order: Order::RequireOrder,
    operands: &[
        Operand::new(
            Argument::new("SCOPE", Kind::Path),
            Arity::One,
            "the run's scope, as __control-groups laid laid it",
        ),
        Operand::new(
            Argument::new("TEST", Kind::Text).read_as::<String>(),
            Arity::One,
            "the test, by its name, which names its groups",
        ),
        Operand::new(
            Argument::new("PROGRAM", Kind::Path),
            Arity::One,
            "the test's program, which the driver becomes",
        ),
        Operand::new(
            Argument::new("ARGUMENT", Kind::Text),
            Arity::Any,
            "what the program is given, word for word",
        ),
    ],
    exits: &[&DONE, &FAILED, &USAGE, &UNSTARTED, &UNRUN_EXIT],
    ..Command::named("enter", "Bear a test's program in its control groups")
};

/// `__control-groups`: the control groups of a run of acceptance tests, as
/// the stage asks.
pub static CONTROL_GROUPS: Command = Command {
    shown: false,
    commands: &[&SCOPE, &LAID, &ENTER],
    ..Command::named(
        "__control-groups",
        "Run acceptance tests in control groups of their own",
    )
};

/// How every scope a run is laid in is named, by the stage's shell: its
/// unit is `atomos-acceptance-<shell>-<n>.scope`, the shell's process ID
/// and the count of its runs, which the shell stops once the run ends.
pub const SCOPE_PREFIX: &str = "atomos-acceptance-";

/// The ending of a scope unit's name.
const SCOPE_SUFFIX: &str = ".scope";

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
pub const BUILDS_SHARE: (usize, usize) = (3, 4);

/// The period the kernel counts a group's processor time over
/// (`cpu.max`), its default: a tenth of a second, in microseconds.
pub const PERIOD: usize = 100_000;

/// How long a test's groups are waited for to empty once killed: the
/// kernel's `SIGKILL` ends a process at once, and QEMU gives its guest's
/// memory back in a second or two.
pub const EMPTIED_WITHIN: Duration = Duration::from_mins(1);

/// How often a group is looked at while it empties.
const LOOKED_EVERY: Duration = Duration::from_millis(50);

/// A file of a group written as the tree is laid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// The group, under the scope; empty for the scope itself.
    pub group: &'static str,
    /// The file.
    pub file: &'static str,
    /// What is written.
    pub value: String,
}

/// Every setting of the tree on a machine of `processors`, in the order it
/// is written: the controllers handed to the scope's groups, the two
/// weights, the builds' ceiling -- [`BUILDS_SHARE`] of the processors, one
/// at the least, a [`PERIOD`] at a time -- and the controllers handed on to
/// each test's groups.
#[must_use]
pub fn settings(processors: NonZeroUsize) -> Vec<Setting> {
    let handed = CONTROLLERS
        .iter()
        .map(|controller| format!("+{controller}"))
        .collect::<Vec<_>>()
        .join(" ");
    let (part, whole) = BUILDS_SHARE;
    let ceiling = (processors.get() * part / whole).max(1) * PERIOD;
    let setting = |group, file, value: String| Setting { group, file, value };
    vec![
        setting("", "cgroup.subtree_control", handed.clone()),
        setting(TESTS, "cpu.weight", TESTS_WEIGHT.to_string()),
        setting(TESTS, "cgroup.subtree_control", handed.clone()),
        setting(BUILDS, "cpu.weight", BUILDS_WEIGHT.to_string()),
        setting(BUILDS, "cpu.max", format!("{ceiling} {PERIOD}")),
        setting(BUILDS, "cgroup.subtree_control", handed),
    ]
}

/// What went wrong with a run's control groups.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file of the hierarchy, or a process's, could not be read.
    #[error("{} could not be read", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A file of a group could not be written.
    #[error("{} could not be written", path.display())]
    Write {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A group could not be made.
    #[error("the group {} could not be made", path.display())]
    Made {
        /// The group.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A word that names no process.
    #[error("{word:?} is no process's ID")]
    Unparsed {
        /// The word.
        word: String,
    },
    /// A process is in no group of the unified hierarchy.
    #[error("process {pid} is in no group of the unified hierarchy (cgroup v2)")]
    Ungrouped {
        /// The process.
        pid: u32,
    },
    /// The group is no scope of a run.
    #[error(
        "{} is no scope of a run of acceptance tests ({SCOPE_PREFIX}<n>{SCOPE_SUFFIX}), and nothing is laid in it",
        path.display()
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
    /// A test's name that cannot name a group.
    #[error("{name:?} names no group: a name of a test is one path's step, of up to 255 bytes")]
    Unnamed {
        /// The name.
        name: String,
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

/// Where the unified hierarchy is mounted, and where the processes are
/// listed: the system's, or a test's stand-ins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hierarchy {
    /// The unified hierarchy's mount, `/sys/fs/cgroup`.
    pub mount: PathBuf,
    /// The processes, `/proc`.
    pub processes: PathBuf,
}

impl Hierarchy {
    /// The system's.
    #[must_use]
    pub fn system() -> Self {
        Self {
            mount: PathBuf::from("/sys/fs/cgroup"),
            processes: PathBuf::from("/proc"),
        }
    }

    /// The group process `pid` is in, by its line of the unified hierarchy
    /// (`0::/path`) in its `cgroup` file.
    ///
    /// # Errors
    ///
    /// [`Error::Read`] where its file cannot be read, [`Error::Ungrouped`]
    /// where it has no such line.
    pub fn group_of(&self, pid: u32) -> Result<PathBuf, Error> {
        let path = self.processes.join(pid.to_string()).join("cgroup");
        let listed = read(&path)?;
        atomos_syscall_process::control_group::listed_group(&listed)
            .map(|group| self.mount.join(group.trim_start_matches('/')))
            .ok_or(Error::Ungrouped { pid })
    }
}

/// The tree laid in the scope the driver, `own`, runs in: the driver
/// moved into [`RUNNER`], then every [`settings`] of a machine of
/// `processors` written, each group made before its first. The scope's
/// path is answered, which the run hands every test.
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
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with(SCOPE_PREFIX) && name.ends_with(SCOPE_SUFFIX));
    if !named {
        return Err(Error::Foreign { path: scope });
    }
    let available = read(&scope.join("cgroup.controllers"))?;
    let given: Vec<&str> = available.split_whitespace().collect();
    if let Some(missing) = CONTROLLERS
        .into_iter()
        .find(|controller| !given.contains(controller))
    {
        return Err(Error::Undelegated {
            scope,
            missing,
            available: available.trim().to_owned(),
        });
    }
    let leaf = made(&scope.join(RUNNER))?;
    moved(&leaf, own)?;
    let left = read(&scope.join("cgroup.procs"))?;
    if !left.trim().is_empty() {
        return Err(Error::Occupied {
            scope,
            pids: left.split_whitespace().collect::<Vec<_>>().join(" "),
        });
    }
    for setting in settings(processors) {
        let group = scope.join(setting.group);
        if !group.is_dir() {
            made(&group)?;
        }
        written(&group.join(setting.file), &setting.value)?;
    }
    Ok(scope)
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

/// Test `test` of the run laid in `scope` entered: its two groups made,
/// under [`TESTS`] and [`BUILDS`], and `pid` -- the driver that becomes
/// the test's program, whose every process is born there -- moved into the
/// first. The builds' group is answered.
///
/// # Errors
///
/// [`Error::Unnamed`] where `test` cannot name a group, [`Error::Unlaid`]
/// where `scope` holds no tree, and what making the groups and moving the
/// process met: [`Error::Made`] for a test entered twice.
pub fn enter(scope: &Path, test: &str, pid: u32) -> Result<PathBuf, Error> {
    let name = named(test)?;
    let (tests, builds) = (scope.join(TESTS), scope.join(BUILDS));
    if !tests.is_dir() || !builds.is_dir() {
        return Err(Error::Unlaid {
            scope: scope.to_path_buf(),
        });
    }
    let own = made(&tests.join(name))?;
    let builds = made(&builds.join(name))?;
    moved(&own, pid)?;
    Ok(builds)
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
/// [`Error::Unnamed`] where `test` cannot name a group, [`Error::Unemptied`]
/// where a group still holds a process after `patience`, and what writing
/// and reading their files met.
pub fn end(scope: &Path, test: &str, patience: Duration) -> Result<(), Error> {
    let name = named(test)?;
    let groups = [scope.join(TESTS).join(name), scope.join(BUILDS).join(name)];
    for group in &groups {
        written(&group.join("cgroup.kill"), "1")?;
    }
    let until = Instant::now() + patience;
    for group in groups {
        while populated(&group)? {
            if Instant::now() >= until {
                return Err(Error::Unemptied {
                    group,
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

/// Every process of `group` and of the groups below it, as their
/// `cgroup.procs` list them: a process whose parent ended stays in its
/// group, where a walk of its parents' children loses it.
///
/// # Errors
///
/// [`Error::Read`] where a group's `cgroup.procs` or the group itself
/// cannot be read, and [`Error::Unparsed`] where a line names no process.
pub fn processes(group: &Path) -> Result<Vec<u32>, Error> {
    let mut found = Vec::new();
    let mut groups = vec![group.to_path_buf()];
    while let Some(group) = groups.pop() {
        let entries = std::fs::read_dir(&group).map_err(|source| Error::Read {
            path: group.clone(),
            source,
        })?;
        for line in read(&group.join("cgroup.procs"))?.lines() {
            found.push(pid(line)?);
        }
        groups.extend(
            entries
                .filter_map(Result::ok)
                .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                .map(|entry| entry.path()),
        );
    }
    Ok(found)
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
pub const UNRUN: u8 = 127;

/// A process's ID as a list of a group's processes names it.
fn pid(word: &str) -> Result<u32, Error> {
    word.parse().map_err(|_| Error::Unparsed {
        word: word.to_owned(),
    })
}

/// `test` as a group's name: one step of a path, `.` and `..` aside, of up
/// to 255 bytes, as the kernel takes a name. A test's own name is one --
/// `module::a_test_s_name` -- and names its groups, so that a look at the
/// tree says which test is where.
fn named(test: &str) -> Result<&str, Error> {
    let fits = !test.is_empty()
        && test.len() <= 255
        && test != "."
        && test != ".."
        && !test.contains(['/', '\0', '\n']);
    if fits {
        Ok(test)
    } else {
        Err(Error::Unnamed {
            name: test.to_owned(),
        })
    }
}

/// Whether `group` holds a process, as its `cgroup.events` says.
fn populated(group: &Path) -> Result<bool, Error> {
    Ok(read(&group.join("cgroup.events"))?
        .lines()
        .any(|line| line == "populated 1"))
}

/// `path` read.
fn read(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })
}

/// `value` written to the file `path` of a group.
fn written(path: &Path, value: &str) -> Result<(), Error> {
    std::fs::write(path, value).map_err(|source| Error::Write {
        path: path.to_path_buf(),
        source,
    })
}

/// The group `path` made, answered.
fn made(path: &Path) -> Result<PathBuf, Error> {
    std::fs::create_dir(path).map_err(|source| Error::Made {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(path.to_path_buf())
}

/// Process `pid` moved into `group`: a write of its ID each, appended, as
/// the kernel takes one process a write. The file is the group's own, there
/// from the group's making; opened to be made where it is not, so that a
/// test's stand-in of the hierarchy keeps every ID written.
#[expect(
    clippy::disallowed_methods,
    reason = "a process moved into a control group by a write the kernel's cgroup.procs takes as an append: no file of atomos's (§5d rule 52)"
)]
fn moved(group: &Path, pid: u32) -> Result<(), Error> {
    let path = group.join("cgroup.procs");
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .and_then(|mut file| file.write_all(format!("{pid}\n").as_bytes()))
        .map_err(|source| Error::Write { path, source })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::num::NonZeroUsize;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::time::Duration;

    use atomos_arguments::{Asked, Environment, Refusal};
    use atomos_error::said;

    use super::{
        Acceptance, BUILDS, BUILDS_WEIGHT, Error, Hierarchy, LOOKED_EVERY, RUNNER, Setting, TESTS,
        TESTS_WEIGHT, Task, answered, asked, end, enter, lay, moved, scope_asked, settings, weight,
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

    /// A stand-in of the system's hierarchy and processes, in a directory of
    /// the test's own: the kernel's interface files written as it lists
    /// them, and a group's made where the code under test writes them.
    struct Stand {
        directory: tempfile::TempDir,
    }

    impl Stand {
        /// The driver in [`SCOPE`], delegated every controller, and no
        /// process left in it once it moved.
        fn new() -> Self {
            let stand = Self {
                directory: tempfile::tempdir().expect("a directory of the test's own"),
            };
            let scope = stand.scope();
            std::fs::create_dir_all(&scope).expect("the scope");
            std::fs::write(scope.join("cgroup.controllers"), "cpu io memory pids\n")
                .expect("written");
            std::fs::write(scope.join("cgroup.procs"), "").expect("written");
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
    }

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).expect("written by the code under test")
    }

    #[test]
    fn the_tests_weigh_ten_times_the_builds_which_take_three_quarters_of_the_machine_at_most() {
        let setting = |group, file, value: &str| Setting {
            group,
            file,
            value: value.to_owned(),
        };
        assert_eq!(
            settings(PROCESSORS),
            [
                setting("", "cgroup.subtree_control", "+cpu +memory +pids"),
                setting(TESTS, "cpu.weight", "1000"),
                setting(TESTS, "cgroup.subtree_control", "+cpu +memory +pids"),
                setting(BUILDS, "cpu.weight", "100"),
                setting(BUILDS, "cpu.max", "4800000 100000"),
                setting(BUILDS, "cgroup.subtree_control", "+cpu +memory +pids"),
            ]
        );
        assert_eq!(TESTS_WEIGHT, BUILDS_WEIGHT * 10);
        // The ceiling by the machine: three quarters, rounded down, and one
        // processor's worth at the least.
        let ceiling = |processors: usize| {
            settings(NonZeroUsize::new(processors).expect("processors"))
                .into_iter()
                .find(|setting| setting.file == "cpu.max")
                .map(|setting| setting.value)
        };
        assert_eq!(ceiling(16).as_deref(), Some("1200000 100000"));
        assert_eq!(ceiling(6).as_deref(), Some("400000 100000"));
        assert_eq!(ceiling(1).as_deref(), Some("100000 100000"));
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
        assert_eq!(read(&scope.join(RUNNER).join("cgroup.procs")), "4101\n");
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
        assert!(!stand.hierarchy().mount.join(terminal).join(RUNNER).exists());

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
        assert!(!stand.scope().join(TESTS).exists());

        // A process in no group of the unified hierarchy, and one gone.
        let stand = Stand::new();
        stand.listed(DRIVER, "1:name=systemd:/\n");
        let error = lay(&stand.hierarchy(), DRIVER, PROCESSORS).expect_err("ungrouped");
        assert!(
            matches!(error, Error::Ungrouped { pid: DRIVER }),
            "{}",
            said(&error)
        );
        let error = lay(&stand.hierarchy(), 4199, PROCESSORS).expect_err("gone");
        assert!(matches!(error, Error::Read { .. }), "{}", said(&error));
        assert!(said(&error).contains("4199/cgroup"), "{}", said(&error));
    }

    #[test]
    fn a_test_enters_its_tests_group_and_is_answered_its_builds_group() {
        let stand = Stand::new();
        let scope = lay(&stand.hierarchy(), DRIVER, PROCESSORS).expect("laid");
        let test = "desktop::a_desktop_machine_boots";
        let builds = enter(&scope, test, 4200).expect("entered");
        assert_eq!(builds, scope.join(BUILDS).join(test));
        assert!(builds.is_dir());
        assert_eq!(
            read(&scope.join(TESTS).join(test).join("cgroup.procs")),
            "4200\n"
        );
        // Entered twice: its groups are there already.
        let error = enter(&scope, test, 4201).expect_err("twice");
        assert!(matches!(error, Error::Made { .. }), "{}", said(&error));
        // A scope with no tree.
        let error = enter(&stand.directory.path().join("cgroup"), test, 4200).expect_err("unlaid");
        assert!(matches!(error, Error::Unlaid { .. }), "{}", said(&error));
    }

    #[test]
    fn a_name_that_is_no_step_of_a_path_names_no_group() {
        let stand = Stand::new();
        let scope = lay(&stand.hierarchy(), DRIVER, PROCESSORS).expect("laid");
        let long = "a".repeat(256);
        for name in ["", ".", "..", "a/b", "a\nb", "a\0b", long.as_str()] {
            let error = enter(&scope, name, 4200).expect_err(name);
            assert!(
                matches!(error, Error::Unnamed { .. }),
                "{name:?}: {}",
                said(&error)
            );
            let error = end(&scope, name, Duration::ZERO).expect_err(name);
            assert!(
                matches!(error, Error::Unnamed { .. }),
                "{name:?}: {}",
                said(&error)
            );
        }
        // The longest the kernel takes.
        let longest = "a".repeat(255);
        enter(&scope, &longest, 4200).expect("a name of 255 bytes");
    }

    #[test]
    fn an_ended_test_s_groups_are_killed_and_waited_for_until_they_are_empty() {
        let stand = Stand::new();
        let scope = lay(&stand.hierarchy(), DRIVER, PROCESSORS).expect("laid");
        let test = "a_test";
        enter(&scope, test, 4200).expect("entered");
        let groups = [scope.join(TESTS).join(test), scope.join(BUILDS).join(test)];
        for group in &groups {
            std::fs::write(group.join("cgroup.events"), "populated 0\nfrozen 0\n")
                .expect("written");
        }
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
        assert!(matches!(error, Error::Write { .. }), "{}", said(&error));
        // A group whose events cannot be read.
        std::fs::remove_file(groups[0].join("cgroup.events")).expect("removed");
        let error = end(&scope, test, Duration::ZERO).expect_err("unread");
        assert!(matches!(error, Error::Read { .. }), "{}", said(&error));
    }

    /// Verifies: REQ-CI-641. Technique: partition (a group's own
    /// processes, those of a group below it, a group with none, a line
    /// that names none). Oracle: specification: every process of the group
    /// and of those below it, as `cgroup.procs` lists them.
    #[test]
    fn a_group_s_processes_are_its_own_and_those_of_the_groups_below_it() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let group = at.path().join("test");
        let below = group.join("machine.scope");
        std::fs::create_dir_all(below.join("empty")).expect("made");
        std::fs::write(group.join("cgroup.procs"), "41\n").expect("written");
        std::fs::write(below.join("cgroup.procs"), "52\n53\n").expect("written");
        std::fs::write(below.join("empty/cgroup.procs"), "").expect("written");
        let mut found = super::processes(&group).expect("read");
        found.sort_unstable();
        assert_eq!(found, vec![41, 52, 53]);
        std::fs::write(below.join("cgroup.procs"), "fifty\n").expect("written");
        assert!(matches!(
            super::processes(&group),
            Err(Error::Unparsed { word }) if word == "fifty"
        ));
        let gone = at.path().join("gone");
        assert!(matches!(
            super::processes(&gone),
            Err(Error::Read { path, .. }) if path == gone
        ));
        let bare = at.path().join("bare");
        std::fs::create_dir(&bare).expect("made");
        assert!(matches!(
            super::processes(&bare),
            Err(Error::Read { path, .. }) if path == bare.join("cgroup.procs")
        ));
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
                format!("{DRIVER}\n")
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
        assert!(
            shown.contains("is no scope of a run of acceptance tests"),
            "{shown}"
        );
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

    #[test]
    fn a_group_that_is_not_there_takes_no_process_and_its_file_is_said() {
        let stand = Stand::new();
        let gone = stand.scope().join("gone");
        let error = moved(&gone, DRIVER).expect_err("no group");
        assert!(
            matches!(&error, Error::Write { path, .. } if *path == gone.join("cgroup.procs")),
            "{}",
            said(&error)
        );
    }

    #[test]
    fn a_process_s_group_is_the_one_the_unified_hierarchy_lists() {
        let hierarchy = Hierarchy::system();
        assert_eq!(hierarchy.mount, Path::new("/sys/fs/cgroup"));
        assert_eq!(hierarchy.processes, Path::new("/proc"));
        // This test's own process: a group of the hierarchy, which holds it.
        let own = hierarchy.group_of(std::process::id()).expect("its group");
        let held = read(&own.join("cgroup.procs"));
        assert!(
            held.lines()
                .any(|pid| pid == std::process::id().to_string()),
            "{}: {held}",
            own.display()
        );
    }
}
