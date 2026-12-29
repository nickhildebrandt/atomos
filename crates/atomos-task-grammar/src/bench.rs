// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask scenario` and `budget`: atomos's builds and
//! tests measured by phase, and the absolute budgets, declared for the
//! tree; the driver runs them (`atomos_ci::bench`).

use atomos_arguments::{Argument, Arity, Command, Flag, Kind, Operand, Relation};

use crate::grammar::{BEFORE, CANDIDATE, DONE, FAILED, FOUND, INTO, TASK_EXITS, USAGE};

/// `--rounds`: the runs a version of each scenario of minutes, or a scale of
/// the synthetic project -- the fewest the driver's `ROUNDS` allows where it is
/// not given.
pub static ROUNDS_FLAG: Flag = Flag::long(
    "rounds",
    "runs a version of each scenario of minutes, or runs a scale of the synthetic project, an \
     even count from 6 to 50, so that each goes first as often; a scenario takes more, up to \
     50, where its wall time's noise asks for them",
)
.takes(Argument::new("COUNT", Kind::Number).read_as::<usize>())
.default("6");

/// `--warm-rounds`: the runs a version of each scenario of seconds --
/// twice the least, as a run of seconds is noisier and cheap.
pub static WARM_ROUNDS: Flag = Flag::long(
    "warm-rounds",
    "runs a version of each scenario of seconds, an even count from 6 to 50",
)
.takes(Argument::new("COUNT", Kind::Number).read_as::<usize>())
.default("12");

/// The scenarios' names, in the order the driver's `scenario::ALL` holds
/// them, each its `Scenario::name`, which a test of its holds.
pub const SCENARIO_NAMES: [&str; 12] = [
    "office-cold",
    "office-kernel-update",
    "office-archive-move",
    "office-warm",
    "office-test",
    "laptop-cold",
    "laptop-warm",
    "lobby-cold",
    "lobby-warm",
    "lobby-test",
    "studio-cold",
    "studio-warm",
];

/// `--scenario`'s choice: a scenario by its name.
pub static SCENARIOS: [&[&str]; SCENARIO_NAMES.len()] = crate::grammar::choices(&SCENARIO_NAMES);

/// `--scenario`: a scenario measured alone.
pub static SCENARIO_FLAG: Flag = Flag::long(
    "scenario",
    "this scenario alone; named again, these alone; every scenario where none is named",
)
.takes(Argument::new("NAME", Kind::Choice(&SCENARIOS)).read_as::<String>())
.repeated();

/// `--base`: the commit something is held against as its base -- the
/// release before, which a shift the candidate's table of budgets accepts
/// for one release names, or the base a pin's translations are held to
/// (`validate fold`), or the base a change is read since (`__machine-tests`):
/// one name, one definition (CLI-035).
pub static BASE: Flag = Flag::long(
    "base",
    "the commit meant as the base: the bench's, the release before's in full, which a shift the \
     candidate's ci/budgets.tsv accepts for one release names; validate fold's, the base a pin's \
     translations are held to; __machine-tests's, the base the change is read since",
)
.takes(Argument::new("COMMIT", Kind::Text).read_as::<String>());

/// `--seed-room`: the room one seed is counted as, a project's cache with
/// everything fetched and its images, and so a run's copy of it: 13 GB
/// held four seeds -- the studio and the office, each version's -- on
/// atomos-build5 on 2026-12-23, when they filled a system disk of 32 GB.
/// Six gibibytes by default, with room to spare for a project that grows.
pub static SEED_ROOM: Flag = Flag::long(
    "seed-room",
    "the room a seed is counted as, a project's cache with everything fetched and its images, \
     in GiB from 0 to 1024: the bench refuses a directory whose file system cannot hold each \
     seed and a run's copy",
)
.takes(Argument::new("GIB", Kind::Number))
.default("6");

/// `--atomos`: the `atomos` whose plan of the synthetic project is
/// measured.
pub static ATOMOS: Flag = Flag::long(
    "atomos",
    "the atomos program whose validate --plan the synthetic project is measured by",
)
.takes(Argument::new("PROGRAM", Kind::Path));

/// `--scale`: the synthetic project's scale.
pub static SCALE: Flag = Flag::long(
    "scale",
    "the synthetic project's scale, 1 to 64: sixteen machines a scale",
)
.takes(Argument::new("SCALE", Kind::Number).read_as::<usize>());

/// `scenario verify`: two versions' builds and tests measured in turn, and
/// judged by the candidate's table of budgets.
pub static SCENARIO_VERIFY: Command = Command {
    description: "Each version is a checkout whose target/release holds the programs a release \
                  ships, built as a release builds them; the same checkout as --before and \
                  --candidate measures the bench's own noise. Everything -- the runs, their \
                  logs, timelines and caches -- goes into the directory --into names, which is \
                  not there yet or is empty: a directory on the machine's large disk. Each \
                  scenario's processor time and wall time are each judged by their rows of the \
                  candidate's ci/budgets.tsv; one slower is measured again and fails only \
                  where the same time is slower twice, and one not compared, or whose wall \
                  time is not resolved, is written to left-out.tsv with why. Where every \
                  scenario is asked, the candidate's validate is counted and judged too, by \
                  validate-instructions-reference, validate-instructions-many, \
                  validate-instructions-a-machine and validate-peak-many.",
    flags: &[
        &BEFORE,
        &CANDIDATE,
        &INTO,
        &ROUNDS_FLAG,
        &WARM_ROUNDS,
        &SCENARIO_FLAG,
        &BASE,
        &SEED_ROOM,
    ],
    relations: &[
        Relation::AtLeastOne(&[&BEFORE]),
        Relation::AtLeastOne(&[&CANDIDATE]),
        Relation::AtLeastOne(&[&INTO]),
    ],
    examples: &[atomos_arguments::Example {
        line: "cargo xtask scenario verify --before ../atomos-base --candidate . --into \
               /srv/work/bench/myblock --scenario office-cold",
        says: "one scenario of the release before and the candidate, in turn",
    }],
    exits: VERIFY_EXITS,
    ..Command::named(
        "verify",
        "Measure the scenarios of two versions in turn, judged by their budgets",
    )
};

/// `scenario why`: the commit the release tier's bench compares a
/// candidate with, and why.
pub static SCENARIO_WHY: Command = Command {
    description: "The commit the release tier's bench compares the candidate in --candidate's \
                  checkout with, written alone on its line on standard output, and why on \
                  standard error: the release before, main -- the checkout's, else fetched from \
                  the repository it was cloned from -- or, where no release is, the base \
                  ci/bench-base.tsv pins. Where there is none, or the one there is cannot be \
                  built as it was released, it says why and exits 1.",
    flags: &[&CANDIDATE],
    relations: &[Relation::AtLeastOne(&[&CANDIDATE])],
    examples: &[atomos_arguments::Example {
        line: "cargo xtask scenario why --candidate .",
        says: "the base this checkout is compared with, and why",
    }],
    exits: &[&DONE, &FAILED, &USAGE],
    ..Command::named(
        "why",
        "Say the commit the bench compares the candidate with, and why",
    )
};

/// `scenario list`: the scenarios, what each measures and what any waits
/// for.
pub static SCENARIO_LIST: Command = Command {
    exits: &[&DONE, &USAGE],
    ..Command::named(
        "list",
        "List the scenarios, what each measures and what any waits for",
    )
};

/// The noun `scenario`.
pub static SCENARIO: Command = Command {
    commands: &[&SCENARIO_LIST, &SCENARIO_VERIFY, &SCENARIO_WHY],
    ..Command::named("scenario", "The scenarios the bench measures")
};

/// The rows of `ci/budgets.tsv` one of the bench's instruments measures
/// alone, by their ids -- the driver's `instructions::ROW`,
/// `synthetic::ROW` and the rows of `engine::ROWS`, which a test of its
/// holds.
pub const BUDGET_ROWS: [&str; 5] = [
    "validate-instructions-reference",
    "synthetic-processor-exponent",
    "engine-instructions-firewall",
    "engine-instructions-networkmanager",
    "engine-instructions-site-page",
];

/// `budget verify`'s choice: a row by its id.
pub static BUDGET_CHOICES: [&[&str]; BUDGET_ROWS.len()] = crate::grammar::choices(&BUDGET_ROWS);

/// `budget verify`: a row of the table of budgets measured, and judged
/// where it is a gate.
pub static BUDGET_VERIFY: Command = Command {
    description: "engine-instructions-<template>: the instructions one render of the template \
                  executes in the template engine, the atomos-manual-build of --candidate's \
                  target/release, built as a release builds it, rendering it 20 times and 40 \
                  under Valgrind's callgrind in --into's directory, judged by the checkout's own \
                  row. validate-instructions-reference: the instructions the atomos of --candidate's \
                  target/release, built as a release builds it, executes over a copy of the \
                  checkout's docs/schema/reference made in --into's directory, counted by \
                  Valgrind's callgrind and judged by the checkout's own row; beside it the same \
                  count of the reference grown by 64 classes of desks and what a machine more \
                  costs, judged by validate-instructions-many and \
                  validate-instructions-a-machine, and the most bytes of the heap it holds at \
                  once there, counted by Valgrind's DHAT and judged by validate-peak-many -- a \
                  row holds its figure where the figure is \
                  within its bound and the bound no more than twice the bench's margin of 0.5 % \
                  above it; each count's own part said beside it, never judged: the \
                  instructions of the atomos object itself and the calls of memcpy, malloc, \
                  calloc, realloc and free. synthetic-processor-exponent: the synthetic heavy \
                  user project at scales 1, 2, 4 and 8 written into --into's directory and \
                  planned by --atomos's \
                  validate --plan --rounds times a scale, the scales in turn: each scale's \
                  steps and processor time, and the exponents of their growth, said -- a \
                  measurement, never judged. --into names a directory not there yet.",
    flags: &[&CANDIDATE, &ATOMOS, &INTO, &ROUNDS_FLAG],
    operands: &[Operand::new(
        Argument::new("ROW", Kind::Choice(&BUDGET_CHOICES)).read_as::<String>(),
        Arity::One,
        "the row of ci/budgets.tsv measured",
    )],
    relations: &[
        Relation::AtLeastOne(&[&CANDIDATE, &ATOMOS]),
        Relation::Conflicts(&CANDIDATE, &ATOMOS),
        Relation::Requires(&ROUNDS_FLAG, &ATOMOS),
        Relation::AtLeastOne(&[&INTO]),
    ],
    examples: &[
        atomos_arguments::Example {
            line: "cargo xtask budget verify validate-instructions-reference --candidate . \
                   --into /srv/work/count",
            says: "validate's instructions over the reference and over it grown by desks, \
                   held to their rows",
        },
        atomos_arguments::Example {
            line: "cargo xtask budget verify synthetic-processor-exponent --atomos \
                   target/release/atomos --into /srv/work/synthetic",
            says: "the synthetic project's growth, said",
        },
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "verify",
        "Measure a row of the budgets the bench's instruments measure alone",
    )
};

/// The noun `budget`.
pub static BUDGET: Command = Command {
    commands: &[&BUDGET_VERIFY],
    ..Command::named(
        "budget",
        "A bound of ci/budgets.tsv, measured by the bench's instruments",
    )
};

/// `build synthetic`: the synthetic heavy user project written.
pub static BUILD_SYNTHETIC: Command = Command {
    description: "The synthetic heavy user project, a pure function of its scale, written into \
                  --into's directory, which is not there yet.",
    flags: &[&SCALE, &INTO],
    relations: &[
        Relation::AtLeastOne(&[&SCALE]),
        Relation::AtLeastOne(&[&INTO]),
    ],
    examples: &[atomos_arguments::Example {
        line: "cargo xtask build synthetic --scale 4 --into /srv/work/synthetic4",
        says: "the project at scale 4, sixty-four machines",
    }],
    exits: TASK_EXITS,
    ..Command::named("synthetic", "Write the synthetic heavy user project")
};

/// What `scenario verify` exits with: 0 nothing slower, 1 something slower or
/// failed, 3 the command line refused, and 4 (the driver's `LEFT_OUT_STATUS`)
/// nothing slower with something not compared or a wall time not resolved.
pub static VERIFY_EXITS: &[&atomos_arguments::Exit] = &[&DONE, &FAILED, &USAGE, &FOUND];
