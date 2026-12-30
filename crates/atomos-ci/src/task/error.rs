// SPDX-License-Identifier: Apache-2.0

//! Why a task could not start or go on ([`Error`]), and the usage errors of
//! `ci`, `setup` and `workspaces` ([`Misused`]).

use std::path::PathBuf;

use crate::base;
use crate::history;
use crate::inputs;
use crate::machine;
use crate::oracle_tools;
use crate::process;
use crate::times;
use crate::tools;

/// Why a run could not start, or not go on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The directory the driver was started in could not be read.
    #[error("the working directory could not be read")]
    Unplaced(#[source] std::io::Error),
    /// The signals that ask a job of the driver's own to end could not be
    /// noted.
    #[error("the signals that end the job could not be noted")]
    Unnoted(#[source] atomos_syscall_process::Errno),
    /// Standard output could not be taken as a job's log.
    #[error("standard output could not be taken as the job's log")]
    Unlogged(#[source] std::io::Error),
    /// The repository could not be read.
    #[error(transparent)]
    Repository(#[from] crate::repository::Error),
    /// The machine could not be measured.
    #[error(transparent)]
    Machine(#[from] machine::Error),
    /// The list of the host's tools could not be read.
    #[error(transparent)]
    Tools(#[from] tools::Error),
    /// The machine's packages, or the oracle groups held to them, could
    /// not be read.
    #[error(transparent)]
    OracleTools(#[from] oracle_tools::Error),
    /// The history could not be found or kept.
    #[error(transparent)]
    History(#[from] history::Error),
    /// The repository's merge drivers could not be read or written.
    #[error(transparent)]
    Fold(#[from] crate::fold::Error),
    /// A program of the run's own could not be started or waited for: the
    /// revision's statement.
    #[error(transparent)]
    Program(#[from] process::Error),
    /// A directory or file of the run could not be made.
    #[error("{} could not be made", path.display())]
    Unmade {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The change `cargo xtask fix` writes has no base to compare with.
    #[error("the change has no base to compare with")]
    Unbased(#[source] base::Baseless),
    /// rustfmt could not format a file the fix put in order.
    #[error("rustfmt could not format {path} as the fix put it in order: {why}")]
    Unformatted {
        /// The file.
        path: String,
        /// What rustfmt, or starting it, said.
        why: String,
    },
    /// A path named to the fix names nothing in the working tree.
    #[error("{path} names nothing in the working tree")]
    Unnamed {
        /// The path, as it was named.
        path: String,
    },
    /// A path named to the fix lies outside the repository.
    #[error("{path} lies outside the repository at {}", root.display())]
    Outside {
        /// The path, as it was named.
        path: String,
        /// The repository's root.
        root: PathBuf,
    },
    /// Symbolic links stand among the working tree's Rust, which the fix
    /// writes nothing beside and starts no rustfmt over: each the
    /// finding of the `unsafe` rule.
    #[error(
        "the working tree holds symbolic links among its Rust, which rustfmt follows to whatever they point at: {}",
        .0.iter().map(|finding| finding.path.as_str()).collect::<Vec<_>>().join(", ")
    )]
    Linked(Vec<atomos_conformance::Finding>),
    /// A file of the repository could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The width table could not be generated from the files of the
    /// Unicode Character Database the working tree holds.
    #[error("the width table could not be generated from the Unicode Character Database")]
    Table(#[source] atomos_conformance::character_database::Error),
    /// The build directories could not be held against a sweep.
    #[error("the build directories could not be held for the run")]
    Unheld(#[source] crate::sweep::Unheld),
    /// The revision the run builds could not be stated.
    #[error("the revision this run builds could not be stated (decision 0068): {why}")]
    Unstated {
        /// What `ci/revision.py` said.
        why: String,
    },
    /// No jobserver could be made.
    #[error("no jobserver could be made for the run")]
    Jobserver(#[source] std::io::Error),
    /// The run's jobs could not be started, followed or written down.
    #[error("the run could not go on")]
    Run(#[source] std::io::Error),
    /// What the run leaves out by `ci/obsolete.tsv` could not be said.
    #[error("what the run leaves out could not be said")]
    Obsolete(#[from] crate::obsolete::Error),
    /// The directories of the runs before could not be pruned.
    #[error("the runs' directories under {} could not be pruned", path.display())]
    Unpruned {
        /// Where they are.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A job of the driver's own was started outside a run: a variable the
    /// run sets is not set, or is out of its form.
    #[error("a job of the driver's own runs within a run, which sets {0}")]
    Unrun(&'static str),
    /// The driver's own program could not be found, which jobs of its own
    /// run as.
    #[error("the driver's own program could not be found (/proc/self/exe)")]
    Unfound(#[source] std::io::Error),
    /// Stage 1's bound could not be read from the index.
    #[error("stage 1's bound could not be read")]
    Unbounded(#[from] times::Unbounded),
    /// The table of budgets, which holds stage 1's bound, is not in the
    /// index.
    #[error(
        "stage 1's bound, the row {} of {}, is not in the index",
        times::STAGE_ONE,
        atomos_conformance::budgets::LIST
    )]
    Unwritten,
    /// How much work a job of the driver's own did could not be said in
    /// the file its run hands it ([`crate::inputs::WORK`]).
    #[error("how much work it did, {count}, could not be said in {}", inputs::WORK)]
    Unsaid {
        /// The units of work it did.
        count: u64,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The driver was asked to end before its jobs started: while it waited
    /// for the run lock, or in the statement of the revision.
    #[error("the run was ended by signal {0} before its jobs started")]
    Interrupted(i32),
}

impl Error {
    /// The signal the run was asked to end by, where that is what ended it.
    pub(super) fn signal(&self) -> Option<i32> {
        match self {
            Self::Interrupted(signal)
            | Self::Program(process::Error::Interrupted { signal, .. }) => Some(*signal),
            _ => None,
        }
    }
}

/// A usage error of `ci`, `setup` or `workspaces`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// A tier that is none.
    #[error(transparent)]
    Tier(#[from] crate::model::Untiered),
    /// `--tier` with nothing after it.
    #[error("--tier names no tier (expected commit, feature, after-landing or release)")]
    NoTier,
    /// `--part` with nothing after it.
    #[error("--part names no part (expected <index>/<count>, as 1/2)")]
    NoPart,
    /// A part that is none.
    #[error(transparent)]
    Part(#[from] crate::partition::Unparted),
    /// `--part` beside another stage than the effect stage, or none.
    #[error("--part runs a part of the effect stage, named alone: ci --part 1/2 effect")]
    Parted,
    /// An option that is none.
    #[error("unknown option: {0}")]
    Option(String),
    /// A stage that is none.
    #[error(transparent)]
    Stage(#[from] crate::model::Unstaged),
    /// `setup --for` with nothing after it.
    #[error("--for names no stage (a stage, or all, compile, workspace or tests)")]
    NoScope,
    /// A word `setup` does not take, or takes once.
    #[error("setup takes [--check] [--for <stage>[,...]], not {0}")]
    Setup(String),
    /// `--write-gaps` with another stage than the coverage stage, or a
    /// tier: a gate never writes what it judges.
    #[error(
        "--write-gaps writes the list of gaps from the coverage stage named alone, and takes no \
         other stage and no tier: a gate never writes what it judges"
    )]
    WriteGaps,
    /// `workspaces` without one user ID, a number: what it was given.
    #[error("workspaces takes one user ID, a number, not {0:?}")]
    Workspaces(Vec<String>),
}
