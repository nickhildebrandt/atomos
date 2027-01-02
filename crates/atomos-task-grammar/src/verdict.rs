// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask __verdict`: the tests of a test job judged
//! as its run ran them, declared for the tree; the driver runs them
//! (`atomos_ci::verdict::program`).

use std::ffi::OsStr;
use std::time::Duration;

use atomos_arguments::{Argument, Arity, Command, FromArgument, Kind, Operand, Unreadable};

use crate::grammar::TASK_EXITS;

/// `__verdict`: a test job's tests judged as its program ends, as the run
/// starts it (`atomos_ci::run`).
pub static VERDICT: Command = Command {
    description: "The tests of the test job JOB of the run whose directory is RUN judged, in \
                  the repository ROOT, within SHARE seconds of the job's deadline; the verdict \
                  written beside the job's log. Ends 128 and the signal's number where a signal \
                  ended the repetitions, and writes no verdict then.",
    shown: false,
    operands: &[
        Operand::new(
            Argument::new("JOB", Kind::Text).read_as::<String>(),
            Arity::One,
            "the job, as the run's plan names it",
        ),
        Operand::new(
            Argument::new("ROOT", Kind::Path),
            Arity::One,
            "the repository whose ci/quarantine.tsv is read",
        ),
        Operand::new(
            Argument::new("RUN", Kind::Path),
            Arity::One,
            "the run's directory",
        ),
        Operand::new(
            Argument::new("SHARE", Kind::Duration).read_as::<Share>(),
            Arity::One,
            "the seconds of the job's deadline the repetitions may take",
        ),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "__verdict",
        "Judge a test job's tests when its program ends",
    )
};

/// The repetitions' share of a job's deadline, as the command line names
/// it: seconds, a decimal fraction among them, as the run writes it, or a
/// duration by its unit as every duration of a command line is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Share(pub Duration);

impl FromArgument for Share {
    const KIND: Kind = Kind::Duration;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .and_then(|text| text.parse::<f64>().ok())
            .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
            .or_else(|| Duration::from_argument(word).ok())
            .map(Self)
            .ok_or_else(|| Unreadable::because("write a duration, such as 12.5 or 61s"))
    }
}
