// SPDX-License-Identifier: Apache-2.0

//! The command line of `cargo xtask` and of `atomos-manual-build`, declared
//! once as data in the model of `atomos-arguments`, atomos's one reader of
//! command lines (decision 0285, roadmap M3.221): the one tree both
//! programs read their words by, so that neither takes a word the other
//! refuses -- its root and verbs ([`grammar`]), each command of a module of
//! the CI's driver in the module of the same name here, the manual's tasks
//! ([`manual`]), the words its choices take, the types its arguments are
//! read as, and the reading of an invocation by it, its version and its
//! refusals said as both programs say them.
//!
//! It holds the grammar and its words alone, none of the work: the driver,
//! `atomos-ci`, runs what the tree names and the tasks that link the
//! product, `atomos-manual-build`, run theirs, each by its own reading of
//! the same tree. So the manual's builder, a program the release builds,
//! links the tree without the driver and the repository's rules beneath it,
//! which are never shipped (the coordinator's ruling of 2026-12-31). A
//! registry of the driver's whose words a choice takes -- the stages, the
//! suites, the scheduled jobs, the bench's scenarios -- is held to the
//! words here, word for word in its order, by a test of the driver's.
//!
//! ```
//! use std::ffi::OsString;
//!
//! use atomos_arguments::{Asked, Environment};
//! use atomos_task_grammar::{grammar, manual, path_of};
//!
//! let words: Vec<OsString> = ["build", "manual"].map(OsString::from).to_vec();
//! let environment = Environment::default();
//! let Ok(Asked::Run(invocation)) = atomos_arguments::read(&grammar::PROGRAM, &words, &environment)
//! else {
//!     panic!("the tree takes build manual");
//! };
//! assert!(std::ptr::eq(invocation.command(), &manual::BUILD_MANUAL));
//! assert_eq!(path_of(&invocation), "cargo xtask build manual");
//! ```

#![forbid(unsafe_code)]

pub mod admission;
pub mod adopted;
pub mod affected;
pub mod after_landing;
pub mod base;
pub mod bench;
pub mod binding;
pub mod bless;
pub mod claims;
pub mod continuous;
pub mod control_groups;
pub mod coverage;
pub mod derive;
pub mod features;
pub mod flakes;
pub mod fold;
pub mod frametrace;
pub mod generate;
pub mod grammar;
pub mod hardware;
pub mod judging;
pub mod landing;
pub mod machine_tests;
pub mod manual;
pub mod model;
pub mod partition;
pub mod programs;
pub mod recipes;
pub mod release;
pub mod restructure;
pub mod schedule;
pub mod selection;
pub mod suites;
pub mod sysroot;
pub mod tablets;
pub mod tools;
pub mod unicode;
pub mod verdict;

use std::ffi::OsStr;
use std::process::ExitCode;

use atomos_arguments::{FromArgument, Invocation, Unreadable};
use atomos_output::Output;

/// The answer to `--version`, said through `output`: the one line every
/// program of atomos's says ([`atomos_version::Identity`], decision 0068),
/// named as the tree is, and success. `atomos-manual-build` answers so too,
/// as it reads the same tree.
pub fn versioned(output: &Output) -> ExitCode {
    output.answer(&format!(
        "{}\n",
        atomos_version::Identity::of(grammar::NAME)
    ));
    ExitCode::SUCCESS
}

/// A command line the tree refuses, said through `output` as GNU's programs
/// say it -- the refusal, then the pointer to the help of the command
/// reached: the usage status. A former spelling is refused as any unknown
/// word: before 1.0 nothing is read or warned of as former (decision 0082).
/// `atomos-manual-build` says its own refusals so, as it reads the same
/// tree.
pub fn refused(error: &atomos_arguments::Error, output: &Output) -> ExitCode {
    output.relayed(error.report(OsStr::new(grammar::NAME)));
    ExitCode::from(error.status)
}

atomos_error::error! {
    /// Why a command could not read what its tree declares for it: a fault of
    /// the program, never of its command line, which the reader checked by the
    /// same reading.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Misread {
        /// An argument the reader took that the command's own reading refuses:
        /// the tree and the command read it as different types.
        #[error("{of} is declared as one type and read as another ({why}): a fault of cargo xtask")]
        Unreadable {
            /// The flag or operand.
            of: String,
            /// What the reading said.
            why: String,
        },
        /// A flag the tree requires, absent.
        #[error("{0} is required by the tree, and absent: a fault of cargo xtask")]
        Absent(String),
    }
}

impl Misread {
    /// The misreading of `of`, for `error`.
    fn of(of: String) -> impl FnOnce(Unreadable) -> Self {
        move |error| Self::Unreadable {
            of,
            why: error.to_string(),
        }
    }
}

/// The argument of the last `flag` given, else its default, as `T`.
///
/// # Errors
///
/// [`Misread::Unreadable`]: the tree declares another type for it.
pub fn optional<T: FromArgument>(
    invocation: &Invocation,
    flag: &atomos_arguments::Flag,
) -> Result<Option<T>, Misread> {
    invocation.value(flag).map_err(Misread::of(flag.spelled()))
}

/// The argument of `flag`, which the tree requires (a relation of the
/// command's), as `T`.
///
/// # Errors
///
/// [`Misread`]: the tree declares another type for it, or does not require
/// it.
pub fn required<T: FromArgument>(
    invocation: &Invocation,
    flag: &atomos_arguments::Flag,
) -> Result<T, Misread> {
    optional(invocation, flag)?.ok_or_else(|| Misread::Absent(flag.spelled()))
}

/// Every argument given to `flag`, in order, as `T`.
///
/// # Errors
///
/// [`Misread::Unreadable`]: the tree declares another type for it.
pub fn every<T: FromArgument>(
    invocation: &Invocation,
    flag: &atomos_arguments::Flag,
) -> Result<Vec<T>, Misread> {
    invocation.values(flag).map_err(Misread::of(flag.spelled()))
}

/// The words the command's declared operand at `place` took, as `T`.
///
/// # Errors
///
/// [`Misread::Unreadable`]: the tree declares another type for it.
pub fn operands<T: FromArgument>(invocation: &Invocation, place: usize) -> Result<Vec<T>, Misread> {
    let name = invocation
        .command()
        .operands
        .get(place)
        .map_or("an operand", |operand| operand.argument.name);
    invocation
        .operand(place)
        .map_err(Misread::of(name.to_owned()))
}

/// The one word the command's declared operand at `place` took, as `T`.
///
/// # Errors
///
/// [`Misread`]: the tree declares another type for it, or the operand took
/// no word.
pub fn operand<T: FromArgument>(invocation: &Invocation, place: usize) -> Result<T, Misread> {
    let name = invocation
        .command()
        .operands
        .get(place)
        .map_or("an operand", |operand| operand.argument.name);
    operands(invocation, place)?
        .into_iter()
        .next()
        .ok_or_else(|| Misread::Absent(name.to_owned()))
}

/// The words of the command `invocation` names, from the program's name:
/// `cargo xtask fold merge`.
#[must_use]
pub fn path_of(invocation: &Invocation) -> String {
    let mut words = vec![grammar::NAME];
    words.extend(invocation.path.iter().skip(1).map(|command| command.name));
    words.join(" ")
}

/// A command whose tree and reading disagree, said: a fault of the
/// program's, which fails.
pub fn misread(output: &Output, error: &Misread) -> ExitCode {
    output.error(&atomos_error::said(error));
    ExitCode::FAILURE
}
