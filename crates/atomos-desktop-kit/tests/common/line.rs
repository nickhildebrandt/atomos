// SPDX-License-Identifier: Apache-2.0

//! The command line of the kit's test programs: the program alone, with
//! `--help` and `--version`, as an app that takes no word of its own
//! declares it. A module apart from `common`, so that a target that names
//! no program compiles none of it (CONTRIBUTING 5d rule 30).

use atomos_arguments::{Command, FAILURE, Program, SUCCESS, USAGE};

/// The tree's root: the program.
static ROOT: Command = Command {
    exits: &[&SUCCESS, &FAILURE, &USAGE],
    ..Command::named("atomos-kit-test", "a program of the kit's tests")
};

/// The kit's test programs' command line.
pub(crate) static LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &[&SUCCESS, &FAILURE, &USAGE],
};
