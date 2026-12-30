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
//! The stage's shell runs the whole run in one scope of the user's service
//! manager, delegated to it (`Delegate=yes`, systemd's control group
//! delegation), and lays this tree in it:
//!
//! ```text
//! atomos-acceptance-<shell>-<n>.scope  the run, delegated
//! |-- runner/                    the stage's shell that starts the tests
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
//! Against the user's other work -- another checkout's gate -- the run
//! weighs as many of the user's units as it runs tests at once, which the
//! shell asks its scope for: the share its tests had before its delegation
//! turned the processor controller on among the user's units.
//!
//! The shell asks for the scope and lays the tree through
//! `cargo xtask setup control-groups` ([`lay`], [`SETUP_CONTROL_GROUPS`]).
//! Nothing is written outside
//! the scope the run was delegated: the tree is laid only in a scope named
//! for a run ([`SCOPE_PREFIX`]) that holds the shell that asked.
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

use atomos_arguments::{Argument, Arity, Command, Exit, Flag, Invocation, Kind, Operand, Order};
use atomos_output::Output;

use crate::task::grammar::{DONE, DRY_RUN, FAILED, TASK_EXITS, UNSTARTED, USAGE};
use crate::task::{Misread, operand, operands, required};

/// `--shell`: the stage's shell that lays its run's control groups.
static SHELL: Flag = Flag::long(
    "shell",
    "the process ID of the stage's shell that asks, which the run's scope must hold",
)
.takes(Argument::new("ID", Kind::Number).read_as::<u32>());

/// `--processors`: the processors a run of acceptance tests is given.
static PROCESSORS: Flag = Flag::long(
    "processors",
    "the processors the run is given, at least one, which the builds' ceiling is drawn from",
)
.takes(Argument::new("COUNT", Kind::Number).read_as::<NonZeroUsize>());

/// `setup control-groups`: the run's tree laid in its scope.
pub static SETUP_CONTROL_GROUPS: Command = Command {
    description: "Lays the control groups of a run of acceptance tests in the scope of the \
                  user's service manager the driver runs in, which must be a run's, delegated, \
                  and hold the stage's shell --shell: both moved into its runner/ group, the \
                  tests' and the builds' groups made, weighed, and the builds held below the \
                  ceiling of a machine of --processors. The scope's path is answered. With \
                  -n every check is made, and the move and each setting said, not done.",
    flags: &[&DRY_RUN, &SHELL, &PROCESSORS],
    relations: &[
        atomos_arguments::Relation::AtLeastOne(&[&SHELL]),
        atomos_arguments::Relation::AtLeastOne(&[&PROCESSORS]),
    ],
    examples: &[atomos_arguments::Example {
        line: "cargo xtask setup control-groups --shell 4100 --processors 64",
        says: "the tree of a run on 64 processors, laid in the scope the driver and the shell \
               4100 run in",
    }],
    exits: TASK_EXITS,
    reach: atomos_arguments::Reach::Beyond,
    ..Command::named(
        "control-groups",
        "Lay the control groups of a run of acceptance tests",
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
            "the run's scope, as setup control-groups answered it",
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
/// the run asks.
pub static CONTROL_GROUPS: Command = Command {
    shown: false,
    commands: &[&ENTER],
    ..Command::named(
        "__control-groups",
        "Bear a test's program in the control groups of its run",
    )
};

/// How every scope a run is laid in is named, by the stage's shell: its
/// unit is `atomos-acceptance-<shell>-<n>.scope`, the shell's process ID
/// and the count of its runs.
pub const SCOPE_PREFIX: &str = "atomos-acceptance-";

/// The ending of a scope unit's name.
const SCOPE_SUFFIX: &str = ".scope";

/// The group of the stage's shell, a leaf: a group whose controllers are
/// handed down holds no process of its own (cgroup v2's rule).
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
    /// The shell that asked is not in the driver's group.
    #[error(
        "the shell {runner} is in {}, not in the scope the driver runs in, {}: the tree is laid only in the scope of the shell that asks",
        its.display(),
        scope.display()
    )]
    Apart {
        /// The shell.
        runner: u32,
        /// Its group.
        its: PathBuf,
        /// The driver's.
        scope: PathBuf,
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
    /// The scope still holds processes of its own once the shell left it.
    #[error(
        "the scope {} still holds processes {pids} once its shell moved to {RUNNER}/, and no controller can be handed down past them",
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
    /// A file of a group does not say what the kernel always says in it.
    #[error("{} does not say {what}", path.display())]
    Unsaid {
        /// The file.
        path: PathBuf,
        /// What it does not say.
        what: &'static str,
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

/// The tree laid in the scope the driver, `own`, runs in, which must hold
/// `runner`, the stage's shell that asked: both moved into [`RUNNER`],
/// then every [`settings`] of a machine of `processors` written, each group
/// made before its first. The scope's path is answered, which the shell
/// hands every test.
///
/// # Errors
///
/// [`Error::Apart`] where the shell is elsewhere, [`Error::Foreign`] where
/// the scope is not a run's, [`Error::Undelegated`] where a controller of
/// [`CONTROLLERS`] was not delegated to it, [`Error::Occupied`] where it
/// still holds a process once the two moved, and what reading and writing
/// its files met.
pub fn lay(
    hierarchy: &Hierarchy,
    (runner, own): (u32, u32),
    processors: NonZeroUsize,
) -> Result<PathBuf, Error> {
    let scope = checked(hierarchy, (runner, own))?;
    let leaf = made(&scope.join(RUNNER))?;
    moved(&leaf, runner)?;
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

/// The scope the driver, `own`, runs in, held to what [`lay`] needs of it:
/// it holds `runner`, it is a run's, and every controller of
/// [`CONTROLLERS`] was delegated to it.
///
/// # Errors
///
/// As [`lay`]'s, but [`Error::Occupied`].
fn checked(hierarchy: &Hierarchy, (runner, own): (u32, u32)) -> Result<PathBuf, Error> {
    let scope = hierarchy.group_of(own)?;
    let its = hierarchy.group_of(runner)?;
    if its != scope {
        return Err(Error::Apart { runner, its, scope });
    }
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
    Ok(scope)
}

/// What [`lay`] would do, said and not done (`setup control-groups
/// --dry-run`, CLI-060): every check it makes made -- the scope's, and that
/// it holds no process but the two it would move -- then the move and each
/// setting of a machine of `processors`, a line each, in its order.
/// Nothing is made, moved or written.
///
/// # Errors
///
/// As [`lay`]'s: [`Error::Occupied`] where the scope holds a process
/// besides `runner` and `own`.
pub fn rehearsed(
    hierarchy: &Hierarchy,
    (runner, own): (u32, u32),
    processors: NonZeroUsize,
) -> Result<Vec<String>, Error> {
    let scope = checked(hierarchy, (runner, own))?;
    let held = read(&scope.join("cgroup.procs"))?;
    let (runner_word, own_word) = (runner.to_string(), own.to_string());
    let left: Vec<&str> = held
        .split_whitespace()
        .filter(|pid| *pid != runner_word && *pid != own_word)
        .collect();
    if !left.is_empty() {
        return Err(Error::Occupied {
            scope,
            pids: left.join(" "),
        });
    }
    let mut said = vec![format!(
        "would move {runner} and {own} into {}",
        scope.join(RUNNER).display()
    )];
    for setting in settings(processors) {
        said.push(format!(
            "would write {} to {}",
            setting.value,
            scope.join(setting.group).join(setting.file).display()
        ));
    }
    Ok(said)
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

/// How many processes of `group` and the groups below it the kernel's
/// out-of-memory killer killed (`memory.events`' `oom_kill`, counted up
/// the hierarchy): where the run's bound is reached, the kernel kills in
/// the run's own groups, and a machine killed so ends without a word.
///
/// # Errors
///
/// [`Error::Read`] where the group's `memory.events` cannot be read, and
/// [`Error::Unsaid`] where it holds no count of `oom_kill`.
pub fn killed_for_memory(group: &Path) -> Result<u64, Error> {
    let path = group.join("memory.events");
    read(&path)?
        .lines()
        .find_map(|line| line.strip_prefix("oom_kill ")?.parse().ok())
        .ok_or(Error::Unsaid {
            path,
            what: "oom_kill, a count",
        })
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

/// A command of `setup control-groups` and `__control-groups`, as the tree
/// read it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Task {
    /// `setup control-groups --shell SHELL --processors PROCESSORS
    /// [--dry-run]`: rehearsed only, where the last is true.
    Lay(u32, NonZeroUsize, bool),
    /// `__control-groups enter SCOPE TEST PROGRAM [ARGUMENT...]`.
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

/// The command `invocation` names, read.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
fn asked(invocation: &Invocation) -> Result<Task, Misread> {
    Ok(
        if std::ptr::eq(invocation.command(), &raw const SETUP_CONTROL_GROUPS) {
            Task::Lay(
                required(invocation, &SHELL)?,
                required(invocation, &PROCESSORS)?,
                invocation.flag(&DRY_RUN),
            )
        } else {
            Task::Enter {
                scope: operand(invocation, 0)?,
                test: operand(invocation, 1)?,
                program: operand(invocation, 2)?,
                arguments: operands(invocation, 3)?,
            }
        },
    )
}

/// `cargo xtask setup control-groups` and `__control-groups enter`: the
/// stage's shell's step and the run's, each said on `output` in what it
/// answers or why it failed.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    Ok(answered(
        &Hierarchy::system(),
        std::process::id(),
        asked(invocation)?,
        output,
    ))
}

/// `asked` done in `hierarchy`, the driver's own process `own`.
fn answered(hierarchy: &Hierarchy, own: u32, asked: Task, output: &Output) -> ExitCode {
    let done = match asked {
        Task::Lay(runner, processors, true) => {
            return match rehearsed(hierarchy, (runner, own), processors) {
                Ok(said) => {
                    for line in said {
                        output.answer(&format!("{line}\n"));
                    }
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    output.error(&atomos_error::said(&error));
                    ExitCode::FAILURE
                }
            };
        }
        Task::Lay(runner, processors, false) => lay(hierarchy, (runner, own), processors),
        Task::Enter {
            scope,
            test,
            program,
            arguments,
        } => return born(output, (&scope, &test, own), &program, &arguments),
    };
    match done {
        Ok(scope) => {
            output.answer(&format!("{}\n", scope.display()));
            ExitCode::SUCCESS
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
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

/// A process's ID as a line of `cgroup.procs` names it.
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

    use atomos_arguments::{Asked, Environment, Refusal, Why};
    use atomos_error::said;

    use super::{
        BUILDS, BUILDS_WEIGHT, Error, Hierarchy, LOOKED_EVERY, RUNNER, Setting, TESTS,
        TESTS_WEIGHT, Task, answered, asked, end, enter, lay, moved, settings,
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

    /// The scope a run is laid in, under the mount, as the user's service
    /// manager names it.
    const SCOPE: &str =
        "user.slice/user-1000.slice/user@1000.service/app.slice/atomos-acceptance-7-1.scope";

    /// The stage's shell.
    const SHELL: u32 = 4100;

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
        /// The shell and the driver both in [`SCOPE`], delegated every
        /// controller, and no process left in it once they moved.
        fn new() -> Self {
            let stand = Self {
                directory: tempfile::tempdir().expect("a directory of the test's own"),
            };
            let scope = stand.scope();
            std::fs::create_dir_all(&scope).expect("the scope");
            std::fs::write(scope.join("cgroup.controllers"), "cpu io memory pids\n")
                .expect("written");
            std::fs::write(scope.join("cgroup.procs"), "").expect("written");
            stand.listed(SHELL, &format!("0::/{SCOPE}\n"));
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

    #[test]
    fn a_run_s_tree_is_laid_in_its_scope_with_the_shell_and_the_driver_in_their_leaf() {
        let stand = Stand::new();
        let scope = lay(&stand.hierarchy(), (SHELL, DRIVER), PROCESSORS).expect("laid");
        assert_eq!(scope, stand.scope());
        assert_eq!(
            read(&scope.join(RUNNER).join("cgroup.procs")),
            "4100\n4101\n"
        );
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

    /// Verifies: CLI-060 as amended for `cargo xtask` (2026-12-29).
    /// Technique: scenario -- a rehearsal in a scope that holds the two
    /// processes alone, in one that holds a third, and in a shell's scope
    /// it is not -- through the command's own answer. Oracle: specification
    /// (every check made, the move and each setting said in order, nothing
    /// made, moved or written; a check that fails fails the rehearsal).
    #[test]
    fn a_rehearsal_makes_every_check_and_says_each_step_without_one_done() {
        let stand = Stand::new();
        let scope = stand.scope();
        std::fs::write(scope.join("cgroup.procs"), "4100\n4101\n").expect("written");
        let lines =
            super::rehearsed(&stand.hierarchy(), (SHELL, DRIVER), PROCESSORS).expect("rehearsed");
        let mut expected = vec![format!(
            "would move 4100 and 4101 into {}",
            scope.join(RUNNER).display()
        )];
        expected.extend(settings(PROCESSORS).iter().map(|setting| {
            format!(
                "would write {} to {}",
                setting.value,
                scope.join(setting.group).join(setting.file).display()
            )
        }));
        assert_eq!(lines, expected);
        assert!(!scope.join(RUNNER).exists());
        assert!(!scope.join(TESTS).exists());
        assert!(!scope.join("cgroup.subtree_control").exists());
        // Through the command's answer: each line answered, 0.
        let (output, kept) = atomos_output::Output::kept(false);
        assert_eq!(
            answered(
                &stand.hierarchy(),
                DRIVER,
                Task::Lay(SHELL, PROCESSORS, true),
                &output
            ),
            ExitCode::SUCCESS
        );
        assert_eq!(kept.answered(), expected.join("\n") + "\n");
        assert!(!scope.join(RUNNER).exists());
        // A third process the scope holds: refused, as the laying would be.
        std::fs::write(scope.join("cgroup.procs"), "4100\n4101\n4102\n").expect("written");
        let error = super::rehearsed(&stand.hierarchy(), (SHELL, DRIVER), PROCESSORS)
            .expect_err("occupied");
        assert!(
            matches!(&error, Error::Occupied { pids, .. } if pids == "4102"),
            "{}",
            said(&error)
        );
        // A shell the scope does not hold: the check fails, said.
        assert_eq!(
            answered(
                &stand.hierarchy(),
                DRIVER,
                Task::Lay(4999, PROCESSORS, true),
                &output
            ),
            ExitCode::FAILURE
        );
        assert!(kept.status().contains("error: "), "{}", kept.status());
    }

    #[test]
    fn a_tree_is_laid_only_in_a_run_s_scope_that_holds_the_shell_and_was_delegated_its_controllers()
    {
        // The shell elsewhere: the driver's scope is not its.
        let stand = Stand::new();
        stand.listed(
            SHELL,
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/gate.service\n",
        );
        let error = lay(&stand.hierarchy(), (SHELL, DRIVER), PROCESSORS).expect_err("apart");
        assert!(
            matches!(error, Error::Apart { runner: SHELL, .. }),
            "{}",
            said(&error)
        );
        assert!(said(&error).contains("gate.service"), "{}", said(&error));

        // A scope that is no run's: a person's terminal.
        let stand = Stand::new();
        let terminal = "user.slice/user-1000.slice/user@1000.service/app.slice/vte-spawn-1.scope";
        std::fs::create_dir_all(stand.hierarchy().mount.join(terminal)).expect("made");
        stand.listed(SHELL, &format!("0::/{terminal}\n"));
        stand.listed(DRIVER, &format!("0::/{terminal}\n"));
        let error = lay(&stand.hierarchy(), (SHELL, DRIVER), PROCESSORS).expect_err("foreign");
        assert!(matches!(error, Error::Foreign { .. }), "{}", said(&error));
        assert!(!stand.hierarchy().mount.join(terminal).join(RUNNER).exists());

        // A run's scope without the processor's controller.
        let stand = Stand::new();
        std::fs::write(stand.scope().join("cgroup.controllers"), "memory pids\n").expect("written");
        let error = lay(&stand.hierarchy(), (SHELL, DRIVER), PROCESSORS).expect_err("undelegated");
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

        // A process the shell left in the scope.
        let stand = Stand::new();
        std::fs::write(stand.scope().join("cgroup.procs"), "4102\n4103\n").expect("written");
        let error = lay(&stand.hierarchy(), (SHELL, DRIVER), PROCESSORS).expect_err("occupied");
        assert!(
            matches!(&error, Error::Occupied { pids, .. } if pids == "4102 4103"),
            "{}",
            said(&error)
        );
        assert!(!stand.scope().join(TESTS).exists());

        // A process in no group of the unified hierarchy, and one gone.
        let stand = Stand::new();
        stand.listed(DRIVER, "1:name=systemd:/\n");
        let error = lay(&stand.hierarchy(), (SHELL, DRIVER), PROCESSORS).expect_err("ungrouped");
        assert!(
            matches!(error, Error::Ungrouped { pid: DRIVER }),
            "{}",
            said(&error)
        );
        let error = lay(&stand.hierarchy(), (4199, 4199), PROCESSORS).expect_err("gone");
        assert!(matches!(error, Error::Read { .. }), "{}", said(&error));
        assert!(said(&error).contains("4199/cgroup"), "{}", said(&error));
    }

    #[test]
    fn a_test_enters_its_tests_group_and_is_answered_its_builds_group() {
        let stand = Stand::new();
        let scope = lay(&stand.hierarchy(), (SHELL, DRIVER), PROCESSORS).expect("laid");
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
        let scope = lay(&stand.hierarchy(), (SHELL, DRIVER), PROCESSORS).expect("laid");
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
        let scope = lay(&stand.hierarchy(), (SHELL, DRIVER), PROCESSORS).expect("laid");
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

    /// Verifies: REQ-CI-641. Technique: equivalence classes of a group's
    /// `memory.events` (kills counted, none, no count, unread). Oracle:
    /// specification (the kernel's cgroup v2 documentation): the
    /// `oom_kill` count, and a file without one named.
    #[test]
    fn a_group_s_kills_for_want_of_memory_are_its_events_oom_kill() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let group = at.path();
        let events = group.join("memory.events");
        std::fs::write(
            &events,
            "low 0\nhigh 0\nmax 9\noom 2\noom_kill 2\noom_group_kill 0\n",
        )
        .expect("written");
        assert_eq!(super::killed_for_memory(group).expect("read"), 2);
        std::fs::write(&events, "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n").expect("written");
        assert_eq!(super::killed_for_memory(group).expect("read"), 0);
        std::fs::write(&events, "low 0\noom_group_kill 3\n").expect("written");
        assert_eq!(
            super::killed_for_memory(group).map_err(|error| said(&error)),
            Err(format!(
                "{} does not say oom_kill, a count",
                events.display()
            ))
        );
        std::fs::remove_file(&events).expect("removed");
        let error = super::killed_for_memory(group).expect_err("unread");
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

    /// Verifies: CLI-006, CLI-020. Technique: syntax, partition of each
    /// command's words -- all, a flag missing, an operand too few, a number
    /// that is none, the boundary of the processors at nought, the program's
    /// own flags after it -- and the former spellings. Oracle: specification
    /// (the tree: `setup control-groups --shell ID --processors COUNT`,
    /// `__control-groups enter SCOPE TEST PROGRAM [ARGUMENT...]` read in
    /// POSIX's order, a process's ID a `u32`, the processors at least one).
    #[test]
    fn each_command_reads_its_words_by_the_tree() {
        let laid = |shell: &str, processors: &str| {
            read_words(&[
                "setup",
                "control-groups",
                "--shell",
                shell,
                "--processors",
                processors,
            ])
        };
        assert_eq!(laid("4100", "64"), Ok(Task::Lay(SHELL, PROCESSORS, false)));
        assert_eq!(
            laid("4100", "1"),
            Ok(Task::Lay(SHELL, NonZeroUsize::MIN, false))
        );
        assert_eq!(
            read_words(&[
                "setup",
                "control-groups",
                "-n",
                "--shell",
                "4100",
                "--processors",
                "64",
            ]),
            Ok(Task::Lay(SHELL, PROCESSORS, true))
        );
        assert_eq!(
            read_words(&[
                "__control-groups",
                "enter",
                "/s",
                "a_test",
                "/bin/test",
                "--exact",
                "--",
                "a_test",
            ]),
            Ok(Task::Enter {
                scope: PathBuf::from("/s"),
                test: "a_test".to_owned(),
                program: OsString::from("/bin/test"),
                arguments: ["--exact", "--", "a_test"].map(OsString::from).to_vec(),
            }),
            "the program's own flags are its, word for word"
        );
        for (shell, processors, of) in [
            ("nought", "64", "--shell"),
            ("1", "none", "--processors"),
            ("1", "0", "--processors"),
            ("4294967296", "1", "--shell"),
        ] {
            assert!(
                matches!(
                    laid(shell, processors),
                    Err(Refusal::InvalidArgument { of: ref named, why: Why::Unreadable(_), .. })
                        if named == of
                ),
                "{shell} {processors}"
            );
        }
        assert!(matches!(
            read_words(&["setup", "control-groups", "--shell", "1"]),
            Err(Refusal::Missing(_))
        ));
        assert_eq!(
            read_words(&["__control-groups", "enter", "/s", "a_test"]),
            Err(Refusal::MissingOperand("PROGRAM"))
        );
        assert_eq!(
            read_words(&["__control-groups"]),
            Err(Refusal::MissingCommand)
        );
        for former in [
            &["control-groups", "lay", "1", "1"][..],
            &[
                "__control-groups",
                "exec",
                "/s",
                "a_test",
                "--",
                "/bin/test",
            ][..],
        ] {
            assert!(
                matches!(read_words(former), Err(Refusal::UnknownCommand { .. })),
                "{former:?}"
            );
        }
    }

    /// Verifies: CLI-006. Technique: scenario through each command, in a
    /// stand-in of the hierarchy, and through the driver's one entry.
    /// Oracle: specification (each step answers what it made, or fails
    /// saying why; a command line the tree refuses ends with its usage
    /// status, nothing done).
    #[test]
    fn the_command_line_answers_each_step_or_says_why_it_failed() {
        let stand = Stand::new();
        let (output, kept) = atomos_output::Output::kept(false);
        assert_eq!(
            answered(
                &stand.hierarchy(),
                DRIVER,
                Task::Lay(SHELL, PROCESSORS, false),
                &output
            ),
            ExitCode::SUCCESS
        );
        let scope = stand.scope();
        assert_eq!(
            read(&scope.join(RUNNER).join("cgroup.procs")),
            format!("{SHELL}\n{DRIVER}\n")
        );
        assert_eq!(read(&scope.join(BUILDS).join("cpu.max")), "4800000 100000");
        let place = scope.display().to_string();
        assert_eq!(kept.answered(), format!("{}\n", scope.display()));
        // A shell the scope does not hold: no tree laid, why said.
        assert_eq!(
            answered(
                &stand.hierarchy(),
                DRIVER,
                Task::Lay(4999, PROCESSORS, false),
                &output
            ),
            ExitCode::FAILURE
        );
        assert!(kept.status().contains("error: "), "{}", kept.status());
        // `enter` becomes another program in this process, which std's
        // exec leaves with SIGPIPE's default even where it fails: a test of
        // the driver as a program of its own holds it (atomos-xtask's
        // tests/ci/listing.rs). Here, what the tree refuses before it.
        let driven = |words: &[&str]| {
            crate::task::dispatch(
                ["xtask"].iter().chain(words).map(Into::into).collect(),
                &output,
            )
        };
        assert_eq!(
            driven(&["__control-groups", "enter", &place, "a_test"]),
            ExitCode::from(crate::task::USAGE)
        );
        assert_eq!(
            driven(&[
                "setup",
                "control-groups",
                "--shell",
                "nought",
                "--processors",
                "64"
            ]),
            ExitCode::from(crate::task::USAGE)
        );
        assert_eq!(
            driven(&["setup", "control-groups", "--shell", "1"]),
            ExitCode::from(crate::task::USAGE)
        );
        assert!(
            !scope.join(TESTS).join("a_test").exists(),
            "nothing entered of a refused command line"
        );
    }

    #[test]
    fn a_group_that_is_not_there_takes_no_process_and_its_file_is_said() {
        let stand = Stand::new();
        let gone = stand.scope().join("gone");
        let error = moved(&gone, SHELL).expect_err("no group");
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
