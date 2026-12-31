// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask __control-groups`: the control groups of a
//! run of acceptance tests, declared for the tree; the driver runs them
//! (`atomos_ci::control_groups`).

use std::num::NonZeroUsize;

use atomos_arguments::{Argument, Arity, Command, Exit, Kind, Operand, Order};

use crate::grammar::{self, DONE, FAILED, TASK_EXITS, UNSTARTED, USAGE};

/// The processors a run of acceptance tests is given, the operand of
/// `scope` and `laid`.
pub const PROCESSORS: Operand = Operand::new(
    Argument::new("PROCESSORS", Kind::Number).read_as::<NonZeroUsize>(),
    Arity::One,
    "the processors the run is given, at least one, which the builds' ceiling is drawn from",
);

/// `__acceptance`'s words after its scope, which `scope` and `laid` hand
/// on ([`crate::admission::ACCEPTANCE`]): what each test held.
pub const MEMORY: Operand = Operand::new(
    Argument::new("MEMORY", Kind::Path),
    Arity::One,
    "the history of what each test held",
);

/// The tier the history keeps the runs under.
pub const TIER: Operand = Operand::new(
    Argument::new("TIER", Kind::Text).read_as::<String>(),
    Arity::One,
    "the tier the history keeps the runs under",
);

/// How many tests may run at once.
pub const JOBS: Operand = Operand::new(
    Argument::new("JOBS", Kind::Number).read_as::<usize>(),
    Arity::One,
    "how many tests may run at once",
);

/// The run's directory.
pub const DIRECTORY: Operand = Operand::new(
    Argument::new("DIRECTORY", Kind::Path),
    Arity::One,
    "the run's directory",
);

/// The test program.
pub const BINARY: Operand = Operand::new(
    Argument::new("BINARY", Kind::Path),
    Arity::One,
    "the test program",
);

/// Where each test's result is written.
pub const RESULTS: Operand = Operand::new(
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
    status: 127,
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
