// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask schedule` and `validate schedule`: the CI's
//! scheduled jobs, declared for the tree; the driver runs them
//! (`atomos_ci::schedule`).

use atomos_arguments::{Argument, Arity, Command, Example, Flag, Kind, Operand, Reach, Relation};

use crate::adopted::UPSTREAM;
use crate::grammar::{DRY_RUN, INTO, RELEASE, TASK_EXITS};

/// `--checkout`: a checkout of the repository, whose adopted code the
/// advisory snapshot keeps the index entries of, or whose schedule code
/// this program is held to.
pub static CHECKOUT: Flag = Flag::long(
    "checkout",
    "the checkout whose adopted code the advisory snapshot keeps, or whose schedule code this program is held to",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// The CI's scheduled jobs, by their names, in the order of the driver's
/// `JOBS`, each its `Job::name`, which a test of its holds.
pub const JOB_WORDS: [&str; 14] = [
    "fuzzing",
    "mutation",
    "after-landing",
    "after-landing-bisect",
    "sanitizers",
    "budgets-judged",
    "steps-compared",
    "advisory-snapshot",
    "toolchain-snapshot",
    "upstream-watch",
    "jobs-read",
    "release-build",
    "release-signature",
    "release-signer",
];

/// Each job's name as a value's one word, in [`JOB_WORDS`]'s order.
pub const JOB_NAMES: [&[&str]; JOB_WORDS.len()] = crate::grammar::choices(&JOB_WORDS);

/// A scheduled job, by its name, one of [`JOB_WORDS`].
pub const JOB: Argument = Argument::new("JOB", Kind::Choice(&JOB_NAMES));

/// `schedule list`: the table of `docs/ci.md`'s "Scheduled jobs".
pub static LIST: Command = Command {
    description: "The table docs/ci.md says under \"Scheduled jobs\": each job, the command it \
                  runs, when, what it needs and where.",
    examples: &[Example {
        line: "cargo xtask schedule list",
        says: "every scheduled job of the CI, and when it runs",
    }],
    exits: TASK_EXITS,
    ..Command::named("list", "List the CI's scheduled jobs and when each runs")
};

/// `schedule show`: the files of the schedule's own code.
pub static SHOW: Command = Command {
    description: "Each file a change to which makes another schedule: what decides what the \
                  jobs do, what they read of a checkout, and the units they are installed as.",
    exits: TASK_EXITS,
    ..Command::named(
        "show",
        "Say the files of the schedule's own code, a path a line",
    )
};

/// `schedule run`: a job run here and now.
pub static RUN: Command = Command {
    description: "Runs the job in the working directory, as its timer would: a snapshot \
                  refreshed, a stage no tier runs started as cargo xtask test STAGE, the upstream \
                  watch run. The release's steps run by their own units and \
                  are refused here. With --checkout, the advisory snapshot's refresh also \
                  records and keeps the index entries of the crates that checkout's adopted \
                  code follows, fetched with the Rust release it pins; a checkout whose \
                  manifests or pin cannot be read fails it. With -n what the job would do is \
                  said, and nothing is run.",
    flags: &[&DRY_RUN, &CHECKOUT],
    operands: &[Operand::new(JOB, Arity::One, "the job, by its name")],
    examples: &[
        Example {
            line: "cargo xtask schedule run toolchain-snapshot",
            says: "the toolchain snapshot refreshed now",
        },
        Example {
            line: "cargo xtask schedule run --checkout . advisory-snapshot",
            says: "the advisory snapshot refreshed, keeping what this checkout's adopted code needs",
        },
    ],
    exits: TASK_EXITS,
    reach: Reach::Beyond,
    ..Command::named("run", "Run a scheduled job here and now")
};

/// `validate schedule`: a job's snapshot and timer, a release's installed
/// toolchain, or this program, held to what they must be.
pub static VALIDATE_SCHEDULE: Command = Command {
    description: "With a JOB: whether the snapshot it keeps is current and in the form this \
                  program reads, and its timer runs a program built from this one's schedule \
                  code, by the record the install laid beside it; with --checkout too, whether the advisory snapshot keeps the \
                  index entry of every release that checkout's adopted code follows, each \
                  named. With steps-compared: whether the guard of repeatable image steps \
                  kept its last run in this machine's history less than 48 hours ago, and \
                  found every repeated step alike in it. With toolchain-snapshot and --release, as the installed copy, \
                  ~/.local/libexec/atomos/atomos-xtask, runs it -- never in a checkout that \
                  pins the release: whether the toolchain rustup installed here for the \
                  release is, artefact by artefact, the one its signed manifest names, by the \
                  record the snapshot keeps or the manifest believed now; it is not where it \
                  is not installed, or holds a target or component the record does not speak \
                  for (reinstall it with the pin's alone). With --checkout alone: whether \
                  this program is built from the schedule's code the checkout holds, each \
                  file that differs named. Exit 1 where any of it does not hold.",
    flags: &[&CHECKOUT, &RELEASE],
    operands: &[Operand::new(
        JOB,
        Arity::Optional,
        "the job whose snapshot and timer are held",
    )],
    examples: &[
        Example {
            line: "cargo xtask validate schedule advisory-snapshot",
            says: "whether the advisory snapshot is current and its timer runs this program",
        },
        Example {
            line: "cargo xtask validate schedule --release 1.101.0 toolchain-snapshot",
            says: "whether the toolchain rustup installed for Rust 1.101.0 is the one its \
                   signed manifest names, asked of the installed copy in a checkout that pins \
                   another release",
        },
        Example {
            line: "cargo xtask validate schedule --checkout ~/atomos",
            says: "whether this program is the schedule of that checkout",
        },
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "schedule",
        "Hold a job's snapshot, a toolchain or this program to the schedule",
    )
};

/// `--home`: the home of another account, where what `schedule install
/// --into` lays is moved to and run from.
pub static HOME: Flag = Flag::long(
    "home",
    "the home of the account the laid copy is moved into and run from, which its units name",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `--drop-ins`: the drop-ins alone that record each judged job's runs,
/// beside services another wrote.
pub static DROP_INS: Flag = Flag::long(
    "drop-ins",
    "write the drop-ins alone that record each judged job's runs beside services another wrote, \
     the program copied and no timer started",
);

/// `schedule install`: this machine's jobs, installed.
pub static INSTALL: Command = Command {
    description: "Copies this task program and the toolchain snapshot's verifier, built here, \
                  to ~/.local/libexec/atomos, so that no checkout need stay in place, writes \
                  each gate machine's job of times as a systemd user service and timer, and \
                  enables the timers; the schedule's code the program was built from is \
                  recorded beside it. Beside the service of every job whose liveness the \
                  upstream watch judges, of this machine's place or another's, it writes the \
                  drop-in that records each run's start and end (__schedule began, \
                  __schedule ended). With --drop-ins it copies the program and writes the drop-ins of \
                  the jobs of no gate machine alone, beside services another wrote, and starts \
                  no timer: the router's VM, which holds no gate machine's job. With --into \
                  and --home, both absolute, what the install writes is laid beneath --into as \
                  beneath a home, its units naming the copy in \
                  --home, where it is to be moved, and no timer is started (docs/ci.md, \"A \
                  gate host's accounts\"). With -n each file it would write or remove and each \
                  command it would run is said, and nothing is done.",
    flags: &[&DRY_RUN, &INTO, &HOME, &DROP_INS],
    relations: &[
        Relation::Requires(&INTO, &HOME),
        Relation::Requires(&HOME, &INTO),
        Relation::Conflicts(&DROP_INS, &INTO),
    ],
    examples: &[
        Example {
            line: "cargo xtask schedule install --into /tmp/laid --home /var/lib/atomos/advisories",
            says: "what the install writes, laid in /tmp/laid for the account whose home is \
                   /var/lib/atomos/advisories, and nothing started",
        },
        Example {
            line: "cargo xtask schedule install --drop-ins",
            says: "the drop-ins that record each run of the jobs of no gate machine, beside \
                   their services, and no timer",
        },
    ],
    exits: TASK_EXITS,
    reach: Reach::Beyond,
    ..Command::named(
        "install",
        "Install this machine's jobs as systemd user timers",
    )
};

/// `__schedule began`: a run's start recorded, as its service's
/// `ExecCondition=` starts it.
pub static BEGAN: Command = Command {
    description: "Records the start of the job's run in ~/.local/state/atomos-jobs: the run's \
                  invocation and the journal's cursor before anything of the run, after which \
                  its end reads the run's own lines. Run by systemd as the service's \
                  ExecCondition=, where alone it runs; it says nothing where it records, so \
                  that no line of its own stands among the run's. Exit 1 where it is not run \
                  there or the record cannot be written.",
    operands: &[Operand::new(JOB, Arity::One, "the job, by its name")],
    examples: &[Example {
        line: "cargo xtask __schedule began mutation",
        says: "the start of the mutation job's run recorded, as its service starts it",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "began",
        "Record the start of a job's run, as systemd starts it",
    )
};

/// `__schedule ended`: a run's end recorded, as its service's
/// `ExecStopPost=` starts it.
pub static ENDED: Command = Command {
    description: "Records the end of the job's run in ~/.local/state/atomos-jobs, as systemd \
                  says it to the service's ExecStopPost=, where alone it runs -- after a clean \
                  end, a failure and a stop at the machine's shutdown alike: its result, how \
                  its main process ended, and where it did not end well the last line the run \
                  said after its start's cursor, never another run's. Exit 1 where it is not \
                  run there or the record cannot be written.",
    operands: &[Operand::new(JOB, Arity::One, "the job, by its name")],
    examples: &[Example {
        line: "cargo xtask __schedule ended mutation",
        says: "the end of the mutation job's run recorded, as its service stops",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "ended",
        "Record the end of a job's run, as systemd stops it",
    )
};

/// `build units`: a job's systemd user units written into a directory, for
/// the place it runs on to install.
pub static UNITS_BUILT: Command = Command {
    description: "Writes the job's systemd user units into the directory --into names, for the \
                  place it runs on to install, each bounded in time and memory by its measured \
                  run. A gate machine's job, whose units schedule install lays with the \
                  program, and one the schedule writes no units of are refused.",
    flags: &[&INTO],
    operands: &[Operand::new(JOB, Arity::One, "the job, by its name")],
    relations: &[Relation::AtLeastOne(&[&INTO])],
    examples: &[Example {
        line: "cargo xtask build units --into /tmp/units upstream-watch",
        says: "the upstream watch's units, for the router's VM to install",
    }],
    exits: TASK_EXITS,
    ..Command::named("units", "Write a scheduled job's units into a directory")
};

/// The noun `schedule`.
pub static SCHEDULE: Command = Command {
    description: "Every scheduled job of the CI is defined once (decision 0200): the systemd \
                  user units a machine installs and the table of docs/ci.md are written from \
                  the one definition; cargo xtask validate schedule holds a job's snapshot \
                  and timer to what they must be.",
    commands: &[&LIST, &SHOW, &RUN, &INSTALL],
    ..Command::named("schedule", "The CI's scheduled jobs, each defined once")
};

/// `__schedule`: what the drop-in beside a judged job's service starts,
/// systemd's alone, no person's.
pub static RUNS_RECORDED: Command = Command {
    shown: false,
    commands: &[&BEGAN, &ENDED],
    ..Command::named(
        "__schedule",
        "Record a scheduled job's runs, as systemd starts and stops them",
    )
};

/// `component confirm`: an item of the upstream watch said read.
pub static CONFIRM: Command = Command {
    description: "Says the upstream watch's item of a crate's directory or lock, an upstream \
                  and a release read by you today, in the watch's state beneath your home: an \
                  urgent item is to be read within two days of the day it was found urgent. \
                  The watch's program is built from the working directory's checkout and \
                  started there; exit 1 where the watch keeps no such item. With -n what it \
                  would say read, and where, is said, and nothing is run.",
    flags: &[&DRY_RUN, &DIRECTORY, &UPSTREAM, &RELEASE],
    relations: &[
        Relation::AtLeastOne(&[&DIRECTORY]),
        Relation::AtLeastOne(&[&UPSTREAM]),
        Relation::AtLeastOne(&[&RELEASE]),
    ],
    examples: &[Example {
        line: "cargo xtask component confirm --directory Cargo.lock --upstream syn --release 2.0.1",
        says: "the watch's item of syn 2.0.1, which Cargo.lock pins, said read today",
    }],
    exits: TASK_EXITS,
    reach: Reach::Beyond,
    ..Command::named(
        "confirm",
        "Say an item of the upstream watch read by you today",
    )
};

/// `--directory`: the crate's directory, or the lock, an item of the
/// upstream watch is of.
pub static DIRECTORY: Flag = Flag::long(
    "directory",
    "the crate's directory, or the lock, whose upstream the item is of, as the watch says it",
)
.takes(Argument::new("PATH", atomos_arguments::Kind::Text).read_as::<String>());
