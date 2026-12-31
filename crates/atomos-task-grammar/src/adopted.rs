// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask component` and `__adopted`: adopted code's
//! record and the advisories against it, declared for the tree; the driver
//! runs them (`atomos_ci::adopted`).

use atomos_arguments::{Argument, Arity, Command, Example, Flag, Kind, Operand, Relation};

use crate::grammar::PARTLY_EXITS;

/// `--upstream`: an upstream crate adopted code follows, by its name.
pub static UPSTREAM: Flag = Flag::long(
    "upstream",
    "the upstream meant, by its name: component verify's, the crate whose kept files are held, as \
     ci/adopted/NAME.sha256 names it; component confirm's, the upstream of the watch's item",
)
.takes(Argument::new("NAME", Kind::Text).read_as::<String>());

/// `--checksums`: an upstream release's files and their sums.
pub static CHECKSUMS: Flag = Flag::long(
    "checksums",
    "the upstream release's files and their SHA-256 sums, as sha256sum writes them over its tree",
)
.takes(Argument::new("FILE", Kind::Path));

/// `component verify`: an upstream release's files held to those kept.
pub static VERIFY: Command = Command {
    description: "In the repository found upward from the working directory: each file \
                  ci/adopted/NAME.sha256 keeps that the release changed or lacks, a line FAIL \
                  each, and a line NOTE saying how many are as kept. Exit 1 where one is not, \
                  2 where either record cannot be read or names a path outside the upstream's \
                  root.",
    flags: &[&UPSTREAM, &CHECKSUMS],
    relations: &[
        Relation::AtLeastOne(&[&UPSTREAM]),
        Relation::AtLeastOne(&[&CHECKSUMS]),
    ],
    examples: &[Example {
        line: "cargo xtask component verify --upstream rustix --checksums rustix-1.1.8.sha256",
        says: "whether rustix 1.1.8 changed a file atomos follows",
    }],
    exits: PARTLY_EXITS,
    ..Command::named(
        "verify",
        "Hold the files adopted code follows to an upstream release's",
    )
};

/// The noun `component`.
pub static COMPONENT: Command = Command {
    description: "Adopted code is another project's code taken into a crate of atomos's own \
                  and held to the whole standard there (decisions 0125 and 0149); what it \
                  follows is a fact of its manifest alone.",
    commands: &[&crate::schedule::CONFIRM, &VERIFY],
    ..Command::named(
        "component",
        "Foreign code atomos builds in, and the releases it follows",
    )
};

/// The tree whose adopted code is judged.
pub const ROOT: Operand = Operand::new(
    Argument::new("ROOT", Kind::Path),
    Arity::One,
    "the tree whose adopted code is judged",
);

/// `__adopted lock`: the releases judged by, as a lock.
pub static LOCK: Command = Command {
    operands: &[ROOT],
    exits: PARTLY_EXITS,
    ..Command::named(
        "lock",
        "Write a lock of the releases adopted code is judged by",
    )
};

/// `__adopted unjudged`: what the run's advisory snapshot cannot judge.
pub static UNJUDGED: Command = Command {
    operands: &[
        ROOT,
        Operand::new(
            Argument::new("INDEX", Kind::Path),
            Arity::Optional,
            "the current advisory snapshot's registry, where one is",
        ),
    ],
    exits: PARTLY_EXITS,
    ..Command::named(
        "unjudged",
        "Name what the run's advisory snapshot cannot judge",
    )
};

/// `__adopted advisories`: cargo audit's report judged.
pub static ADVISORIES: Command = Command {
    operands: &[
        ROOT,
        Operand::new(
            Argument::new("REPORT", Kind::Path),
            Arity::One,
            "cargo audit's JSON report on the lock",
        ),
    ],
    exits: PARTLY_EXITS,
    ..Command::named("advisories", "Judge cargo audit's report on adopted code")
};

/// `__adopted`: the `deps` stage's questions.
pub static ADOPTED: Command = Command {
    shown: false,
    commands: &[&LOCK, &UNJUDGED, &ADVISORIES],
    ..Command::named(
        "__adopted",
        "Answer the deps stage's questions of adopted code",
    )
};
