// SPDX-License-Identifier: Apache-2.0

//! The resolution phase: everything is looked up once, before anything is built.
//!
//! §14b in one file. A build starts by resolving every variable — a literal, a
//! file of the project (read beneath its directory, D-20261224-1424-2), a
//! command run on the build machine — and the configuration is
//! read with the values put in where `${name}` stands (`atomos_config`'s
//! `substitution`, decision 0282). What comes out has nothing left to look up,
//! and everything after it only executes.
//!
//! ## Who runs a command (R139-7)
//!
//! Only whoever builds an image: `atomos build`, `atomos test`, `atomos
//! install` and `atomos publish` -- and `atomos lock update` only for a value
//! it fetches with itself. A resolution runs a command only with the build's
//! [`Granted`], which atomos-cli's build module alone makes, held there by
//! `ci/owners.tsv`; every other
//! reading -- `validate`, `diff`, `doc`, the editor -- is handed
//! [`Commands::NotRun`], starts no process, and fills a command's variable
//! with a stand-in that names it ([`StandIn`]), said as "a command's value,
//! not run here". In a project several administrators share, a `command:`
//! one of them writes would otherwise run with another's rights at their next
//! `validate`. The type and the owners fence are the proof: `ran_within`,
//! the one spawn, takes a [`Granted`], and its one constructor is called
//! from the files the fence grants alone.
//!
//! ## Why it is a phase and not a convenience
//!
//! A value resolved late is a value that can be resolved differently twice in one
//! build: two modules reading the same variable would write two different files,
//! and nothing in the build would say which one the machine got. Resolving once,
//! at the start, makes that impossible rather than unlikely.
//!
//! It also settles the cache without any special handling. The variables are part
//! of what the configuration *is*, so a changed value changes the configuration
//! read, which changes the inputs of every step derived from it, which changes
//! their keys (§13). Nothing has to remember that a field held a variable.
//!
//! ## This is the one file that runs a command
//!
//! §15.7 grants exactly this and its conditions are the contract of this module:
//!
//! - **Never through a shell.** A program and an explicit argument list. The
//!   program is an absolute path, which the check step enforces, so which program
//!   ran does not depend on the `PATH` the build happened to have.
//! - **On the build machine**, in the configuration's own directory unless the
//!   declaration names another — the values an operator wants are the revision a
//!   source tree is at or the name of a branch, and neither exists in an image.
//! - **In a fixed environment**, so that what a command prints does not depend on
//!   the locale of the machine the build ran on.
//! - **In the build log**, by name and arguments: a value that came from
//!   somewhere is a value somebody will want to trace, and a command's output is
//!   an *input* recorded like a package version rather than a third exception to
//!   byte identity (§13).
//! - **Never on the target machine.** Nothing here runs at boot.
//! - **Only for a build**, with its [`Granted`]: a reading that builds no
//!   image starts no process ([`Commands`]).
//!
//! A command's output and a file's contents are **text, unless they are a
//! number** written the canonical way ([`detected`]), or a list or a table
//! read with `parse: yaml`. What this module does not do is put a value
//! anywhere: that is the configuration's reader's, which knows no process and
//! no filesystem.

use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration;

use atomos_config::error::Location;
use atomos_config::schema::at;
use atomos_config::schema::variables::{Datum, From as Source, Variable, detected};
use atomos_config::substitution::Values;
use atomos_journal::entry::FieldName;
use atomos_syscall_process::{Errno, bounded};
use atomos_yaml::Spanned;

use crate::sandbox::COMMAND;

/// The environment every command runs in.
///
/// Fixed for the same reason the package module fixes one: what a program prints
/// must not depend on the machine the build ran on. `PATH` is here even though
/// the program itself is named absolutely, because a program may start another.
const ENVIRONMENT: &[(&str, &str)] = &[
    ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
    ("LC_ALL", "C.UTF-8"),
    ("LANG", "C.UTF-8"),
    // Nothing interactive, for anything that reads it: `git` in particular.
    ("GIT_TERMINAL_PROMPT", "0"),
];

/// The debug line of a variable's command run: the variable
/// ([`VARIABLE`]), the command ([`COMMAND`]) and the directory it runs in
/// ([`DIRECTORY`]).
const VARIABLE_COMMAND_RUN: &str = "a variable's command run";

/// A variable, by its name.
const VARIABLE: FieldName = FieldName::new("ATOMOS_VARIABLE");

/// The directory a command runs in.
const DIRECTORY: FieldName = FieldName::new("ATOMOS_DIRECTORY");

/// What a variable was filled from, for the build log and the manifest.
#[derive(Debug, Clone, PartialEq)]
pub struct Filled {
    /// The variable's name.
    pub name: String,
    /// Where the value came from, in the words a person would want: `a literal`,
    /// a path, or the command with its arguments.
    pub from: String,
    /// The value, exactly as it was put into the configuration: said
    /// in no line, as a value may be anything ([`resolve`]).
    pub value: Datum,
    /// The SHA-256 of the file a file's variable read, which the record
    /// names it by in place of its value ([`written`]); none for a literal
    /// and a command's.
    pub sha256: Option<[u8; 32]>,
    /// How the value was had.
    pub had: Had,
    /// For a command's variable, its declaration whole, in words -- its
    /// program and arguments, where it runs, how long it may, and how what
    /// it prints is read (`declared`): what `atomos diff` compares of a
    /// command not run on either side. None for a literal and a file.
    pub declared: Option<String>,
}

/// How a variable's value was had, as the build log and the summary say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Had {
    /// Written in the configuration, a literal.
    Written,
    /// Read from its file.
    Read,
    /// Printed by its command, run.
    Ran,
    /// For a build from a record: read from its file, and held to the
    /// SHA-256 the record names.
    Held,
    /// For a build from a record: taken from the record, its command not
    /// run.
    Taken,
    /// For a reading that builds no image: its command not run, the value
    /// its stand-in ([`StandIn`]).
    NotRun,
}

impl Filled {
    /// How the value was had, as the log line and the summary row say it:
    /// where it came from and how, and never the value, which may be
    /// anything (REQ-BUILD-717).
    #[must_use]
    pub fn said(&self) -> String {
        let from = &self.from;
        match self.had {
            Had::Written => from.clone(),
            Had::Read => format!("read from {from}"),
            Had::Ran => format!("printed by {from}"),
            Had::Held => format!("read from {from}, held to the record's SHA-256"),
            Had::Taken => format!("taken from the record, as {from} printed it"),
            Had::NotRun => format!("{NOT_RUN}: {from}"),
        }
    }
}

/// How a variable whose command a reading did not run is said: by the
/// summary's row of it, and by every refusal and step that waits for it.
pub const NOT_RUN: &str = "a command's value, not run here";

/// The right to run a variable's command (R139-7): what a resolution is
/// handed to start one ([`Commands::Run`]), and what `ran_within`, the
/// one place a command starts, takes.
///
/// Whoever builds an image holds it, and nobody else -- held by the type
/// and the owners fence together: Rust's privacy cannot hold a constructor
/// to one module of another crate, so [`Granted::to_the_build`] is public,
/// and the row of `ci/owners.tsv` that writes the workspace's
/// `disallowed-methods` holds its callers to atomos-cli's build module --
/// the one maker the commands that build are given it by -- and this
/// crate's tests of a build's resolution; a lift of that refusal in any
/// other file fails the `lint` stage. The type keeps every other way out:
/// outside this crate it is made by that constructor alone, never by its
/// field:
///
/// ```compile_fail
/// let granted = atomos_engine::variables::Granted(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Granted(());

impl Granted {
    /// The grant, for a build. Called by atomos-cli's build module alone
    /// (`clippy.toml`'s `disallowed-methods`; R139-7): a reading of a
    /// configuration that builds no image never runs what it names.
    #[must_use]
    pub const fn to_the_build() -> Self {
        Self(())
    }
}

/// What a resolution does with a variable's command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Commands {
    /// Runs each, as a build does, with the build's grant.
    Run(Granted),
    /// Runs none: each is filled with its stand-in of this form and said
    /// as not run here ([`Had::NotRun`]).
    NotRun(StandIn),
}

/// The stand-in a reading that runs no command puts in where a command's
/// value stands: text that names the variable, so that a field of text
/// still reads, and that no command prints by chance.
///
/// Two forms, alike in all but their brackets: what a value not run feeds
/// -- a step's key, a part of an image `atomos diff` compares -- is what
/// differs between a reading with the one and a reading with the other.
/// A stand-in is never written to a record ([`written`]), a cache key or
/// an image: only a build, which runs every command, makes those.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StandIn {
    /// `<name: a command's value, not run here>`: what a reading says.
    First,
    /// `[name: a command's value, not run here]`: the second reading's.
    Second,
}

impl StandIn {
    /// The stand-in of the variable `name`, in this form.
    #[must_use]
    pub fn of(self, name: &str) -> String {
        let (open, close) = match self {
            Self::First => ('<', '>'),
            Self::Second => ('[', ']'),
        };
        format!("{open}{name}: {NOT_RUN}{close}")
    }
}

/// Where a literal's value comes from, in the words [`Filled::from`] says
/// it.
pub const LITERAL: &str = "a literal";

/// A variable as a record writes it, declared in `file` as the project
/// names it: a literal's and a command's value whole, in JSON's kind of it
/// ([`recorded`]), and a file's by the SHA-256 of the file alone -- what a
/// file holds is the project's source, a key as like as not, and travels
/// with no image. None for a command not run: its stand-in is no value,
/// and no record holds it.
#[must_use]
pub fn written(file: &str, filled: &Filled) -> Option<crate::manifest::Variable> {
    let value = match (filled.had, filled.sha256) {
        (Had::NotRun, _) => return None,
        (_, Some(_)) => atomos_json::Value::Null,
        (_, None) => recorded(&filled.value),
    };
    Some(crate::manifest::Variable {
        file: file.to_owned(),
        name: filled.name.clone(),
        from: filled.from.clone(),
        value,
        sha256: filled.sha256.map(atomos_hexadecimal::encode),
    })
}

/// A value as a record writes it: JSON's own kind for each -- a string, a
/// number, `true` or `false`, an array, an object -- so that it reads back
/// as the very value ([`recalled`]).
#[must_use]
pub fn recorded(value: &Datum) -> atomos_json::Value {
    match value {
        Datum::Text(text) => atomos_json::Value::String(text.clone()),
        Datum::Number(number) => atomos_json::Value::from(*number),
        Datum::Decimal(number) => atomos_json::Number::from_f64(*number)
            .map_or(atomos_json::Value::Null, atomos_json::Value::Number),
        Datum::Truth(truth) => atomos_json::Value::Bool(*truth),
        Datum::List(values) => atomos_json::Value::Array(values.iter().map(recorded).collect()),
        Datum::Table(values) => atomos_json::Value::Object(
            values
                .iter()
                .map(|(name, value)| (name.clone(), recorded(value)))
                .collect(),
        ),
    }
}

/// The value a record wrote ([`recorded`]), read back: a whole number for a
/// JSON number that is one, a decimal for any other. None for what no
/// variable holds -- `null`, which no variable's value is.
#[must_use]
pub fn recalled(written: &atomos_json::Value) -> Option<Datum> {
    Some(match written {
        atomos_json::Value::Null => return None,
        atomos_json::Value::Bool(truth) => Datum::Truth(*truth),
        // A whole number beyond what a variable holds is none.
        atomos_json::Value::Number(number) if !(number.is_i64() || number.is_u64()) => {
            Datum::Decimal(number.as_f64()?)
        }
        atomos_json::Value::Number(number) => Datum::Number(number.as_i64()?),
        atomos_json::Value::String(text) => Datum::Text(text.clone()),
        atomos_json::Value::Array(values) => {
            Datum::List(values.iter().map(recalled).collect::<Option<_>>()?)
        }
        atomos_json::Value::Object(values) => Datum::Table(
            values
                .iter()
                .map(|(name, value)| Some((name.clone(), recalled(value)?)))
                .collect::<Option<_>>()?,
        ),
    })
}

/// Every variable, resolved.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Resolved {
    /// Name to value, for the configuration's reader.
    pub values: Values,
    /// What each one came from, in the order they are declared, for the log.
    pub how: Vec<Filled>,
}

/// What can go wrong resolving a variable.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file a variable reads could not be read.
    #[error(
        "the variable {name:?} reads {path}, which cannot be read: {because}\n  \
         expected: a file of the project, by its path from the configuration's directory, \
         no link on its way leading out of it\n  \
         it is read before anything is built (§14b); a secret is no variable's but the \
         vault's"
    )]
    Unreadable {
        /// The variable.
        name: String,
        /// The path, as resolved against the configuration's directory.
        path: String,
        /// What the operating system said.
        because: String,
    },

    /// A command could not be started.
    #[error(
        "the variable {name:?} runs {argv}, which could not be started: {because}\n  \
         expected: a program at that exact path, since §15.7 forbids a PATH lookup\n  \
         check the path, or install what it names"
    )]
    Unstartable {
        /// The variable.
        name: String,
        /// The command, as it was written.
        argv: String,
        /// What the operating system said.
        because: String,
    },

    /// A command was to run in a directory that is not one.
    #[error(
        "the variable {name:?} runs in {directory}, which is not a directory\n  \
         a command runs in the configuration's own directory unless `working_directory` \
         names another"
    )]
    Nowhere {
        /// The variable.
        name: String,
        /// The directory, as resolved against the configuration's.
        directory: String,
    },

    /// A command took longer than its variable gave it.
    #[error(
        "the variable {name:?} runs {argv}, which had not finished after {seconds} seconds \
         and was stopped\n  \
         a command that needs longer says so with `timeout:` on the variable -- `5min`, or \
         `unlimited` for no limit; one that waits on a network or a person belongs before the \
         build, writing a file the variable reads"
    )]
    Slow {
        /// The variable.
        name: String,
        /// The command, as it was written.
        argv: String,
        /// How long it was given.
        seconds: u64,
    },

    /// A command ran and failed.
    #[error(
        "the variable {name:?} ran {argv}, which failed: {status}\n  \
         it said: {said}\n  \
         a variable is resolved before anything is built, so nothing was built"
    )]
    Refused {
        /// The variable.
        name: String,
        /// The command, as it was written.
        argv: String,
        /// How it exited.
        status: String,
        /// What it wrote on standard error, trimmed and shortened.
        said: String,
    },

    /// Output that was asked to be read as YAML and is not.
    #[error(
        "the variable {name:?} reads what {from} gave as YAML, and it is not: {why}\n  \
         `parse: yaml` reads YAML and JSON; for text, leave it out"
    )]
    Unparsable {
        /// The variable.
        name: String,
        /// The command or the file, as the log names it.
        from: String,
        /// What the parser said.
        why: atomos_config::schema::variables::Unstructured,
    },

    /// More than any value a configuration holds.
    #[error(
        "the variable {name:?} reads {from}, which gave more than {} MiB. A value a \
         configuration holds is a version, a list, a table; this is not one, and reading on \
         would hold whatever it gives",
        LARGEST >> 20
    )]
    TooMuch {
        /// The variable.
        name: String,
        /// The file or the command, as the log names it.
        from: String,
    },

    /// A value that is not one a variable can hold.
    #[error("the variable {name:?} is {what}")]
    Unusable {
        /// The variable.
        name: String,
        /// What is wrong with it, in words.
        what: String,
    },

    /// A build from a record: the variable is declared now, and the record
    /// has none of its name.
    #[error(
        "the variable {name:?} is declared now, and the record has none of that name: a build \
         from a record takes no input it does not name (Q-328)"
    )]
    Unrecorded {
        /// The variable.
        name: String,
    },

    /// A build from a record: the variable is filled from elsewhere now
    /// than the record's was.
    #[error(
        "the variable {name:?} is filled from {now} now, and the record's from {then}: a \
         build from a record takes its inputs as they were recorded (Q-328)"
    )]
    Elsewhere {
        /// The variable.
        name: String,
        /// Where it is filled from now.
        now: String,
        /// Where the record's was.
        then: String,
    },

    /// A build from a record: what the record names as the variable's value
    /// is no value. Not said, as no value is ([`resolve`]).
    #[error(
        "the variable {name:?} has no value in the record that a variable holds -- `null`, or \
         a whole number past 64 bits, somewhere in it"
    )]
    Unvalued {
        /// The variable.
        name: String,
    },

    /// A build from a record: the file a variable reads is not the file
    /// the record's build read.
    #[error(
        "the variable {name:?} reads {path}, whose SHA-256 is {now} now, and the record's \
         build read one of {then}: a build from a record takes its inputs as they were recorded \
         (Q-328)"
    )]
    Altered {
        /// The variable.
        name: String,
        /// The file, as resolved against the configuration's directory.
        path: String,
        /// Its SHA-256 now, as hexadecimal.
        now: String,
        /// The record's, as it names it.
        then: String,
    },

    /// A value with a private key's form, which every build refuses: a
    /// literal's and a command's value is written whole into the record
    /// ([`written`]).
    #[error(
        "the variable {name:?}, from {from}, holds a private key ({kind}): a literal's and a \
         command's value is written whole into the record \
         the image carries and every version published of it keeps, and a key is not. A key \
         belongs in the project's vault, `atomos vault set <entry>`, named where it is used as \
         `vault:<entry>`"
    )]
    Keyed {
        /// The variable.
        name: String,
        /// Where its value came from.
        from: String,
        /// The kind of the first key the value holds.
        kind: atomos_secret_patterns::Kind,
    },
}

/// A variable that could not be filled, and where it is written.
///
/// Where, as every other error says it (§6): the file, the line and the column
/// of the thing that failed -- the path a file was read from, the program a
/// command ran -- so that the person reading it can go there.
#[derive(Debug, thiserror::Error)]
#[error("{path}:{at}: {error}")]
pub struct Unresolved {
    /// The configuration.
    pub path: String,
    /// Where in it.
    pub at: Location,
    /// What happened. Boxed, because it is four strings for the command that
    /// failed and the error travels the whole way out.
    pub error: Box<Error>,
}

/// What a reading takes of a record (Q-328), where it takes one: of the
/// record's variables of the file it reads.
#[derive(Debug, Clone, Copy)]
pub enum Taking<'r> {
    /// A build from the record: every variable as the record names it -- a
    /// command's value taken, a file's held to its digest.
    Whole(&'r [crate::manifest::Variable]),
    /// A raise of the lock list (D-20261230-0800): a command's value taken
    /// from the record, and every other variable read as it is now -- a
    /// literal as written, a file as it holds. A command's value the
    /// record does not name, or names as another command's, is refused as
    /// a build from it refuses it.
    Commands(&'r [crate::manifest::Variable]),
}

/// Resolve every variable, in the directory the configuration at `path` lives
/// in -- or, for a build from a record (Q-328), as the record's variables
/// `recorded` of this file name them ([`Taking::Whole`]), and for a raise of
/// the lock list, a command's alone ([`Taking::Commands`]).
///
/// A build from a record runs nothing: a variable a command fills takes the
/// value the record names, its command not run. A variable a file fills
/// reads the file, which is the project's source as the configuration is,
/// and holds it to the SHA-256 the record names, the one thing a record
/// names it by ([`written`]). A literal is part of the configuration, read
/// as it is written and held to the record with it. A variable a file or a
/// command fills that the record does not name, or names as filled from
/// elsewhere -- another file, another command, a literal -- is refused at
/// its declaration before anything is read or run; every other difference
/// -- a literal the record does not name or names otherwise, a variable
/// the record names that is not declared now -- is refused with the plan
/// ([`crate::recorded`]), before anything is fetched.
///
/// Every build refuses a literal's or a command's value that holds a
/// private key ([`Error::Keyed`]), as the record writes those whole. And
/// no value is said in any line: the log names each variable, where it
/// came from and how it was had.
///
/// A command runs only where `commands` grants it ([`Commands::Run`]); a
/// reading that builds no image is handed [`Commands::NotRun`] and starts
/// no process -- each command's variable is filled with its stand-in and
/// said as not run here, whatever its program, so that a program that is
/// not there is the build's to refuse.
///
/// # Errors
///
/// [`Unresolved`] naming the variable, what it was asked to do, what happened,
/// and where in `path` it is written.
pub fn resolve(
    path: &str,
    variables: &[Spanned<Variable>],
    beside: &Path,
    recorded: Option<Taking<'_>>,
    commands: Commands,
) -> Result<Resolved, Unresolved> {
    let mut resolved = Resolved::default();

    for variable in variables {
        let name = &variable.value.name.value;
        let started = std::time::Instant::now();
        let unresolved = |error: Error| Unresolved {
            path: path.to_owned(),
            at: where_it_failed(variable, &error),
            error: Box::new(error),
        };
        let filled =
            filled_as(name, &variable.value, beside, (recorded, commands)).map_err(unresolved)?;
        if filled.sha256.is_none()
            && let Some(kind) = keyed(&filled.value)
        {
            return Err(unresolved(Error::Keyed {
                name: name.clone(),
                from: filled.from,
                kind,
            }));
        }
        let (said, took) = (filled.said(), started.elapsed());
        atomos_journal::event!(
            Info,
            &atomos_journal::message::build::VARIABLE_RESOLVED,
            "the variable {name}: {said}, in {took:.0?}"
        );
        resolved.values.insert(name.clone(), filled.value.clone());
        resolved.how.push(filled);
    }

    Ok(resolved)
}

/// The variable `name`, declared as `variable` in a file in `beside`,
/// filled as `commands` grants -- for a build from a record, or a raise,
/// as the record's variables `recorded` name it ([`resolve`]).
fn filled_as(
    name: &str,
    variable: &Variable,
    beside: &Path,
    (recorded, commands): (Option<Taking<'_>>, Commands),
) -> Result<Filled, Error> {
    let source = source_of(name, variable)?;
    let (recorded, whole) = match recorded {
        None => return filled(name, variable, source, beside, (None, commands)),
        Some(Taking::Whole(recorded)) => (recorded, true),
        Some(Taking::Commands(recorded)) => (recorded, false),
    };
    match source {
        Source::Literal(_) => filled(name, variable, source, beside, (None, commands)),
        Source::File(_) if !whole => filled(name, variable, source, beside, (None, commands)),
        Source::Command { .. } => {
            let then = recorded_as(name, &source, recorded)?;
            let value = recalled(&then.value).ok_or_else(|| Error::Unvalued {
                name: name.to_owned(),
            })?;
            Ok(Filled {
                name: name.to_owned(),
                from: then.from.clone(),
                value,
                sha256: None,
                had: Had::Taken,
                declared: declared(&source, variable.parse.is_some()),
            })
        }
        Source::File(_) => {
            let then = recorded_as(name, &source, recorded)?;
            filled(name, variable, source, beside, (Some(then), commands))
        }
    }
}

/// The record's variable `name`, of the variables `recorded` of the file
/// that declares it, filled from `source` as the record's was.
fn recorded_as<'r>(
    name: &str,
    source: &Source,
    recorded: &'r [crate::manifest::Variable],
) -> Result<&'r crate::manifest::Variable, Error> {
    let then = recorded
        .iter()
        .find(|then| then.name == name)
        .ok_or_else(|| Error::Unrecorded {
            name: name.to_owned(),
        })?;
    let now = origin(source);
    if now != then.from {
        return Err(Error::Elsewhere {
            name: name.to_owned(),
            now,
            then: then.from.clone(),
        });
    }
    Ok(then)
}

/// The kind of the first private key `value` holds, in the order a list
/// and a table hold their values; `None` where it holds none: a text the
/// one judgement of one takes for a key's
/// ([`atomos_secret_patterns::private_key()`]) -- an armour whose label ends
/// `PRIVATE KEY`, OpenPGP's secret key, an age identity, `PuTTY`'s key file.
fn keyed(value: &Datum) -> Option<atomos_secret_patterns::Kind> {
    match value {
        Datum::Text(text) => atomos_secret_patterns::private_key(text.as_bytes()),
        Datum::List(values) => values.iter().find_map(keyed),
        Datum::Table(values) => values.values().find_map(keyed),
        Datum::Number(_) | Datum::Decimal(_) | Datum::Truth(_) => None,
    }
}

/// Where a variable's value comes from, in the words [`Filled::from`] says
/// it: `a literal`, `the file <path>`, or the command and its arguments.
fn origin(source: &Source) -> String {
    match source {
        Source::Literal(_) => LITERAL.to_owned(),
        Source::File(path) => format!("the file {path}"),
        Source::Command { argv, .. } => argv.join(" "),
    }
}

/// The one source a variable has.
fn source_of(name: &str, variable: &Variable) -> Result<Source, Error> {
    // A variable with no source, or two, is refused by the check step; a
    // caller that skipped it gets the same refusal rather than a guess.
    variable.from().ok_or_else(|| Error::Unusable {
        name: name.to_owned(),
        what: "a variable without exactly one source, which the check step refuses".to_owned(),
    })
}

/// The place in the file to send somebody to: the part of the variable that
/// failed when it has one of its own, and the variable when it does not.
fn where_it_failed(variable: &Spanned<Variable>, error: &Error) -> Location {
    let declared = &variable.value;
    let program = || declared.command.as_ref().and_then(|argv| argv.first());
    let part = match error {
        Error::Unreadable { .. } | Error::Altered { .. } => declared.file.as_ref().map(at),
        Error::TooMuch { .. } | Error::Elsewhere { .. } | Error::Keyed { .. } => {
            declared.file.as_ref().or_else(program).map(at)
        }
        Error::Nowhere { .. } => declared.working_directory.as_ref().map(at),
        Error::Unparsable { .. } => declared.parse.as_ref().map(at),
        Error::Unstartable { .. }
        | Error::Slow { .. }
        | Error::Refused { .. }
        | Error::Unusable { .. } => program().map(at),
        Error::Unrecorded { .. } | Error::Unvalued { .. } => None,
    };
    part.unwrap_or_else(|| at(variable))
}

/// One variable `name`, declared as `variable`, filled from its `source`:
/// its value, what it came from in the words the log uses, and the
/// SHA-256 of a file it read -- for a build from a record, a file held to
/// the SHA-256 of the record's variable `held_to` before its text is
/// parsed, so that a file changed in any way is refused as another file
/// than the record's (REQ-BUILD-708), whether it still parses or not. A
/// command runs only where `commands` grants it; else its value is its
/// stand-in, and nothing is started.
fn filled(
    name: &str,
    variable: &Variable,
    source: Source,
    beside: &Path,
    (held_to, commands): (Option<&crate::manifest::Variable>, Commands),
) -> Result<Filled, Error> {
    let from = origin(&source);

    let structured = variable.parse.is_some();
    let declaration = declared(&source, structured);
    let read = |text: &str, from: &str| -> Result<Datum, Error> {
        if !structured {
            return Ok(detected(text));
        }
        atomos_config::schema::variables::structured(text).map_err(|why| Error::Unparsable {
            name: name.to_owned(),
            from: from.to_owned(),
            why,
        })
    };

    let (value, sha256, had) = match source {
        Source::Literal(datum) => (datum, None, Had::Written),
        Source::File(path) => {
            // Without a leading `./`, which beside a configuration named
            // without a directory would read `././VERSION` in the message.
            let within = path.strip_prefix("./").unwrap_or(&path);
            let read_text = text_of(name, (beside, Path::new(within)), &from)?;
            let sha256 = atomos_cryptography::digest::content(read_text.as_bytes());
            let had = match held_to {
                None => Had::Read,
                Some(then) => {
                    let now = atomos_hexadecimal::encode(sha256);
                    if then.sha256.as_deref() != Some(now.as_str()) {
                        return Err(Error::Altered {
                            name: name.to_owned(),
                            path: from,
                            now,
                            then: then.sha256.clone().unwrap_or_else(|| "none".to_owned()),
                        });
                    }
                    Had::Held
                }
            };
            (read(&read_text, &from)?, Some(sha256), had)
        }
        Source::Command {
            argv,
            working_directory,
            seconds,
        } => match commands {
            Commands::Run(granted) => {
                let directory = working_directory
                    .as_ref()
                    .map_or_else(|| beside.to_path_buf(), |named| beside.join(named));
                let printed = ran_within(
                    granted,
                    name,
                    &argv,
                    &directory,
                    seconds.map(Duration::from_secs),
                )?;
                (read(&printed, &from)?, None, Had::Ran)
            }
            Commands::NotRun(stand_in) => (Datum::Text(stand_in.of(name)), None, Had::NotRun),
        },
    };
    Ok(Filled {
        name: name.to_owned(),
        from,
        value,
        sha256,
        had,
        declared: declaration,
    })
}

/// A command's declaration, `source`, whole in words -- its program and
/// arguments, the directory it runs in, how long it may run, and whether
/// what it prints is read as YAML (`structured`): none for a literal and a
/// file.
fn declared(source: &Source, structured: bool) -> Option<String> {
    let Source::Command {
        argv,
        working_directory,
        seconds,
    } = source
    else {
        return None;
    };
    let directory = working_directory.as_deref().map_or_else(
        || "the file's directory".to_owned(),
        |named| format!("{named:?}"),
    );
    let limit = seconds.map_or_else(
        || "no time limit".to_owned(),
        |seconds| format!("{seconds} s"),
    );
    let read = if structured {
        "read as YAML"
    } else {
        "read as text"
    };
    Some(format!(
        "{}, in {directory}, {limit}, {read}",
        argv.join(" ")
    ))
}

/// The most a file or a command may give a variable: far past any version,
/// list or table a configuration holds, and far short of what hurts the
/// machine a build runs on. A command printing without end, or `/dev/zero`,
/// would otherwise be held until the memory runs out.
const LARGEST: u64 = 16 << 20;

/// What the file `within` of the configuration's directory `beside` holds,
/// as text, if it is a file and not too large to be a value: read through
/// the one bounded read (`atomos_syscall_process::bounded`) to [`LARGEST`].
///
/// Its links resolved by the one rule every reader of a project's file holds
/// (`atomos_config::inputs::inside`): a link on its way that leads out of
/// the project is refused where it leads, as level one refuses an absolute
/// path and a `..` -- a configuration takes no file from the build machine
/// (D-20261224-1424-2, R68-10) -- and a link that stays in the project is
/// followed. The path it resolves to is then opened beneath `beside` name by
/// name, following no link (`atomos_syscall::fs::open_beneath`), so that a
/// link put on the way since it was resolved leads nowhere.
///
/// Opened without waiting: a named pipe opened for reading waits for
/// somebody to write, which may be never. And refused unless it is a regular
/// file, because a device or a pipe is read for as long as it gives.
fn text_of(name: &str, (beside, within): (&Path, &Path), from: &str) -> Result<String, Error> {
    use atomos_syscall::fs::{Mode, OFlags};

    let unreadable = |because: String| Error::Unreadable {
        name: name.to_owned(),
        path: beside.join(within).display().to_string(),
        because,
    };
    let failed = |error: std::io::Error| unreadable(error.to_string());
    // `beside` is the configuration's directory, `.` for one named
    // without a directory (`atomos-cli`'s `directory_of`).
    let directory =
        atomos_syscall::fs::open(beside, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())
            .map_err(|error| failed(error.into()))?;
    let below = atomos_config::inputs::below(beside, within, true)
        .map_err(|outside| unreadable(outside_because(&outside)))?;
    // A path that resolves to the configuration's directory itself names
    // no file below it, and the opener takes no empty name: that directory
    // is judged as it is already open, and refused as no file.
    let file = if below.as_os_str().is_empty() {
        std::fs::File::from(directory)
    } else {
        opened_below(&directory, &below).map_err(|errno| failed(errno.into()))?
    };
    let is_a_file = file.metadata().map_err(failed)?.is_file();
    if !is_a_file {
        return Err(unreadable(
            "it is not a file but a device or a pipe, which gives for as long as it likes"
                .to_owned(),
        ));
    }
    let bytes = match bounded::read(file, LARGEST) {
        Err(bounded::Error::Longer { .. }) => {
            return Err(Error::TooMuch {
                name: name.to_owned(),
                from: from.to_owned(),
            });
        }
        read => read.map_err(|error| failed(error.into()))?,
    };
    String::from_utf8(bytes).map_err(|_| unreadable("it is not UTF-8 text".to_owned()))
}

/// Why a file a variable names is no file of the project, as
/// [`Error::Unreadable`] says it.
fn outside_because(outside: &atomos_config::inputs::Outside) -> String {
    use atomos_config::inputs::Outside;

    match outside {
        Outside::Rooted { .. } | Outside::Absolute { .. } | Outside::Above { .. } => {
            "a link on its way leads out of the project, or names an absolute path, which \
             depends on where the project lies: a configuration takes no file from the build \
             machine"
                .to_owned()
        }
        other => atomos_error::said(other),
    }
}

/// The file `below` the configuration's directory `directory`, resolved by
/// `atomos_config::inputs::below`, opened to be read without waiting, name
/// by name following no link (`atomos_syscall::fs::open_beneath`): a link
/// put on its way since it was resolved is refused, never followed.
fn opened_below(directory: &OwnedFd, below: &Path) -> Result<std::fs::File, Errno> {
    use std::os::unix::ffi::OsStrExt as _;

    use atomos_syscall::fs::{Mode, OFlags};

    atomos_syscall::fs::open_beneath(
        directory,
        below.as_os_str().as_bytes(),
        OFlags::RDONLY | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map(std::fs::File::from)
}

/// The debug line of the command that fills the variable `name`, `argv`,
/// run in `directory` ([`VARIABLE_COMMAND_RUN`]).
fn said_run(name: &str, argv: &[String], directory: &Path) {
    atomos_journal::event!(
        Debug,
        fields = &[
            (VARIABLE, name),
            (COMMAND, argv.join(" ").as_str()),
            (DIRECTORY, directory.display().to_string().as_str()),
        ],
        VARIABLE_COMMAND_RUN
    );
}

/// Run one command and take what it printed, given this long -- or, with
/// `None`, as long as it takes, which only a variable's `timeout: unlimited`
/// asks for. It runs as a variable's command runs: in the fixed environment,
/// its input closed, both its pipes read as it writes them -- [`LARGEST`] of
/// each at most -- in a process group of its own, so that what it starts, a
/// helper in the background, say, is ended with it rather than outliving the
/// build, and a helper that holds its output open long after it ended is
/// waited for within the same bound (`atomos_syscall_process::supervision`).
///
/// The one place a variable's command starts, and only with the build's
/// [`Granted`] (R139-7): a reading without it has no way here.
fn ran_within(
    _granted: Granted,
    name: &str,
    argv: &[String],
    directory: &Path,
    patience: Option<Duration>,
) -> Result<String, Error> {
    use atomos_syscall_process::supervision::{self as supervision, Bound, Environment, Program};

    let (program, arguments) = argv.split_first().ok_or_else(|| Error::Unstartable {
        name: name.to_owned(),
        argv: String::new(),
        because: "an empty command, which the check step refuses".to_owned(),
    })?;

    // Said as what it is: a directory that is not there would otherwise be the
    // program that "could not be started".
    if !directory.is_dir() {
        return Err(Error::Nowhere {
            name: name.to_owned(),
            directory: directory.display().to_string(),
        });
    }
    said_run(name, argv, directory);

    // Nothing inherited: not the locale, not a variable somebody exported, not
    // the terminal. What a build does must not depend on the shell it started
    // in. Its input closed rather than inherited, so a command that would ask a
    // question reads end-of-file and stops instead of waiting for somebody who
    // is not there. Its answer is all the build wants of it: what it started
    // ends with it, however it ends.
    #[expect(
        clippy::disallowed_methods,
        reason = "a variable's command, run by the engine in the sandbox's environment, a product's program and no test's"
    )]
    let command = Program::new(program, Environment::only(ENVIRONMENT.iter().copied()))
        .args(arguments)
        .current_dir(directory)
        .capped(LARGEST)
        .ends_its_group();
    let bound = patience.map_or(Bound::Unlimited, Bound::Within);
    let finished = match command.output(bound, None) {
        Ok(finished) => finished,
        // Asked once everything is read, whether the command was stopped or
        // ended: one that printed past the bound is cut off -- not an
        // answer, and refused for that before its exit status is looked at.
        Err(supervision::Error::Excess { .. }) => {
            return Err(Error::TooMuch {
                name: name.to_owned(),
                from: argv.join(" "),
            });
        }
        Err(supervision::Error::Overran { .. }) => {
            return Err(Error::Slow {
                name: name.to_owned(),
                argv: argv.join(" "),
                seconds: patience.map_or(0, |patience| patience.as_secs()),
            });
        }
        // Not started, not followed to its end, or ended for a signal this
        // process noted: said by what the kernel said, where it said it.
        Err(error) => {
            let source = std::error::Error::source(&error);
            let because = source.map_or_else(|| error.to_string(), ToString::to_string);
            return Err(Error::Unstartable {
                name: name.to_owned(),
                argv: argv.join(" "),
                because,
            });
        }
    };

    if !finished.exit.success() {
        let said = String::from_utf8_lossy(&finished.errors)
            .trim()
            .chars()
            .take(400)
            .collect::<String>();
        return Err(Error::Refused {
            name: name.to_owned(),
            argv: argv.join(" "),
            status: finished.exit.to_string(),
            said: if said.is_empty() {
                "nothing".to_owned()
            } else {
                said
            },
        });
    }

    String::from_utf8(finished.output).map_err(|_| Error::Unusable {
        name: name.to_owned(),
        what: "not text: the command printed bytes that are not UTF-8".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::{Error, Granted, opened_below, ran_within};

    #[test]
    fn a_file_that_cannot_be_read_to_its_end_is_unreadable_and_says_why() {
        // A regular file by what the system says of it, and one whose first
        // byte is no byte: this process's memory at address zero.
        let Err(error) = super::text_of(
            "memory",
            (Path::new("/proc/self"), Path::new("mem")),
            "/proc/self/mem",
        ) else {
            panic!("address zero is mapped by nobody");
        };
        assert!(
            matches!(&error, Error::Unreadable { because, .. } if because.contains("error")),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_command_that_does_not_finish_is_stopped_and_named() {
        let started = std::time::Instant::now();
        let Err(error) = ran_within(
            Granted(()),
            "release",
            &["/usr/bin/sleep".to_owned(), "30".to_owned()],
            Path::new("/"),
            Some(Duration::from_millis(200)),
        ) else {
            panic!("thirty seconds is past two hundred milliseconds");
        };
        assert!(
            matches!(error, Error::Slow { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "and it was stopped rather than waited for"
        );
    }

    #[test]
    fn a_helper_that_holds_the_output_open_is_stopped_with_the_command() {
        // The command ends at once; what it left in the background keeps its
        // output open for half a minute, and the bound is on that too.
        let started = std::time::Instant::now();
        let Err(error) = ran_within(
            Granted(()),
            "release",
            &[
                "/usr/bin/sh".to_owned(),
                "-c".to_owned(),
                "/usr/bin/sleep 30 & echo 1.0".to_owned(),
            ],
            Path::new("/"),
            Some(Duration::from_millis(300)),
        ) else {
            panic!("its output was not finished within the bound");
        };
        assert!(
            matches!(error, Error::Slow { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn what_a_command_started_does_not_outlive_it() {
        use atomos_syscall::fs::{CWD, FileType, Mode, OFlags};
        let temporary = tempfile::Builder::new()
            .prefix("atomos-helper-")
            .tempdir()
            .expect("a directory of the test's own");
        // A named pipe whose write end the helper holds for as long as it
        // lives: its reader, opened before any writer, hears the last one
        // go as the pipe hanging up.
        let held = temporary.path().join("held");
        atomos_syscall::fs::mknodat(CWD, &held, FileType::Fifo, Mode::from_raw_mode(0o600), 0)
            .expect("a named pipe");
        let reader =
            atomos_syscall::fs::open(&held, OFlags::RDONLY | OFlags::NONBLOCK, Mode::empty())
                .expect("its reader");
        let said = ran_within(
            Granted(()),
            "release",
            &[
                "/usr/bin/sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "exec 3>{}; /usr/bin/sleep 30 >/dev/null 2>&1 & echo 1.0",
                    held.display()
                ),
            ],
            Path::new("/"),
            Some(Duration::from_secs(10)),
        )
        .expect("the command itself finished");
        assert_eq!(said.trim(), "1.0");
        // Ended with the command's group: the helper's end of the pipe gone
        // with it.
        assert!(
            atomos_testkit::peers::hung_up(&reader, Timeout::Answer),
            "the helper is still running"
        );
    }

    #[test]
    fn a_command_that_says_a_lot_is_read_to_the_end() {
        // More than a pipe holds, on both streams: read only after the command
        // finished, it would never finish.
        let said = ran_within(
            Granted(()),
            "loud",
            &[
                "/usr/bin/sh".to_owned(),
                "-c".to_owned(),
                "/usr/bin/yes x | /usr/bin/head -c 1000000; \
                 /usr/bin/yes y | /usr/bin/head -c 1000000 >&2"
                    .to_owned(),
            ],
            Path::new("/"),
            Some(Duration::from_secs(30)),
        )
        .expect("it finishes");
        assert_eq!(said.len(), 1_000_000);
    }

    #[test]
    fn a_command_given_no_limit_is_waited_for() {
        // `timeout: unlimited`: the operator said so, and the command takes its time.
        let said = ran_within(
            Granted(()),
            "slow",
            &[
                "/usr/bin/sh".to_owned(),
                "-c".to_owned(),
                "/usr/bin/sleep 0.3; echo done".to_owned(),
            ],
            Path::new("/"),
            None,
        )
        .expect("it finishes");
        assert_eq!(said.trim(), "done");
    }

    /// Verifies: REQ-BUILD-717. Technique: equivalence partitioning over the
    /// key a text holds -- each private key's PEM label, OpenSSH's,
    /// OpenPGP's secret key, an age identity; a public key, a certificate,
    /// OpenPGP's public key, an SSH public key, a label cut short -- and over
    /// where it is: in text, in a table in a list, after another key. Oracle:
    /// RFC 7468 §10, OpenSSH's `PROTOCOL.key`, RFC 9580 §6.2, age's format --
    /// a private key is known wherever in the value it is, by its kind, the
    /// first one's where there are two, and nothing else is taken for one
    /// (what in a text counts as a key: `atomos_secret_patterns`'s tests).
    #[test]
    fn a_private_key_s_form_is_known_wherever_it_is_and_a_public_one_is_not() {
        use atomos_config::schema::variables::Datum;
        use atomos_secret_patterns::Kind;
        let text = |text: &str| Datum::Text(text.to_owned());
        let armour = |label: &str| {
            let (begin, end) = ("-----BEGIN", "-----END");
            format!("before\n{begin} {label}-----\nAAAA\n{end} {label}-----\n")
        };
        let age = ["AGE-SECRET", "-KEY-1", &"Q".repeat(58)].concat();
        for (key, kind) in [
            (armour("PRIVATE KEY"), Kind::Pkcs8),
            (armour("RSA PRIVATE KEY"), Kind::Rsa),
            (armour("EC PRIVATE KEY"), Kind::Ec),
            (armour("DSA PRIVATE KEY"), Kind::Dsa),
            (armour("ENCRYPTED PRIVATE KEY"), Kind::EncryptedPkcs8),
            (armour("OPENSSH PRIVATE KEY"), Kind::OpenSsh),
            (armour("PGP PRIVATE KEY BLOCK"), Kind::OpenPgp),
            (format!("key = \"{age}\""), Kind::Age),
        ] {
            assert_eq!(super::keyed(&text(&key)), Some(kind), "{key}");
            assert_eq!(
                super::keyed(&Datum::List(vec![
                    Datum::Number(1),
                    Datum::Table([("key".to_owned(), text(&key))].into()),
                    text(&armour("PRIVATE KEY")),
                ])),
                Some(kind),
                "{key}, in a table in a list, before another key"
            );
        }
        for not in [
            armour("PUBLIC KEY"),
            armour("CERTIFICATE"),
            armour("PGP PUBLIC KEY BLOCK"),
            "ssh-ed25519 AAAA somebody".to_owned(),
            ["-----BEGIN ", "PRIVATE KEY"].concat(),
            ["PRIVATE KEY", "-----"].concat(),
        ] {
            assert_eq!(super::keyed(&text(&not)), None, "{not}");
        }
        assert_eq!(super::keyed(&Datum::Truth(true)), None);
        assert_eq!(super::keyed(&Datum::Decimal(1.5)), None);
    }

    /// A project of the test's own, opened as `text_of` opens the
    /// configuration's directory, and a folder beside it outside.
    fn a_project_and_outside() -> (tempfile::TempDir, std::os::fd::OwnedFd) {
        let scratch = tempfile::tempdir().expect("a scratch");
        std::fs::create_dir_all(scratch.path().join("project/sub")).expect("the project");
        std::fs::create_dir_all(scratch.path().join("elsewhere/sub")).expect("outside");
        std::fs::write(scratch.path().join("project/sub/REAL"), "1.2.3\n").expect("inside");
        std::fs::write(scratch.path().join("elsewhere/sub/REAL"), "9.9.9\n").expect("outside");
        let directory = atomos_syscall::fs::open(
            scratch.path().join("project"),
            atomos_syscall::fs::OFlags::RDONLY | atomos_syscall::fs::OFlags::DIRECTORY,
            atomos_syscall::fs::Mode::empty(),
        )
        .expect("the project opened");
        (scratch, directory)
    }

    /// What `within` of the project holds, read by `text_of`, or why not.
    fn read_by_the_one_rule(scratch: &Path, within: &str) -> Result<String, String> {
        super::text_of(
            "version",
            (&scratch.join("project"), Path::new(within)),
            "its file",
        )
        .map_err(|error| atomos_error::said(&error))
    }

    /// Verifies: REQ-RESOURCE-84. Technique: partition -- a link within the
    /// project, one that leads out, a `..` that climbs out, a link naming an
    /// absolute path, one into the project among them, a link that never
    /// ends, and the configuration's directory itself. Oracle:
    /// D-20261224-1424-2 (a configuration takes no file from the build
    /// machine; a link that stays in the project is followed), the one rule
    /// of `atomos_config::inputs::inside`.
    #[test]
    fn a_link_within_the_project_is_followed_and_every_way_out_refused() {
        let (scratch, _directory) = a_project_and_outside();
        let root = scratch.path();
        std::os::unix::fs::symlink("sub/REAL", root.join("project/in")).expect("a link inside");
        std::os::unix::fs::symlink("../elsewhere/sub/REAL", root.join("project/out"))
            .expect("a link out");
        std::os::unix::fs::symlink(root.join("project/sub/REAL"), root.join("project/inward"))
            .expect("an absolute link into the project");
        assert_eq!(read_by_the_one_rule(root, "in"), Ok("1.2.3\n".to_owned()));
        assert_eq!(
            read_by_the_one_rule(root, "sub/../sub/REAL"),
            Ok("1.2.3\n".to_owned())
        );
        // The configuration's directory itself, however it is named, is no
        // file, and is said so -- never as an argument the opener refused.
        for itself in [".", "sub/.."] {
            let why = read_by_the_one_rule(root, itself).expect_err(itself);
            assert!(why.contains("it is not a file"), "{itself}: {why}");
        }
        // A link that never ends is no way out, and is said as what it is.
        std::os::unix::fs::symlink("loop", root.join("project/loop")).expect("a loop");
        let why = read_by_the_one_rule(root, "loop").expect_err("a loop");
        assert!(why.contains("links"), "{why}");
        for refused in ["out", "../elsewhere/sub/REAL", "inward", "/etc/hostname"] {
            let why = read_by_the_one_rule(root, refused).expect_err(refused);
            assert!(why.contains("leads out of the project"), "{refused}: {why}");
        }
    }

    /// Verifies: REQ-RESOURCE-84. Technique: state transition -- a folder on
    /// the way swapped for a link to a folder outside between the path's
    /// resolution and its opening, the seam between the two steps. Oracle:
    /// open(2): the opening follows no link (`O_NOFOLLOW | O_DIRECTORY`,
    /// `ENOTDIR`), so the swap gives the refusal, never the outside file's
    /// content.
    #[test]
    fn a_folder_swapped_for_a_link_after_resolution_gives_the_refusal() {
        let (scratch, directory) = a_project_and_outside();
        let root = scratch.path();
        let below =
            atomos_config::inputs::below(&root.join("project"), Path::new("sub/REAL"), true)
                .expect("inside");
        atomos_syscall_process::replacement::moved(
            atomos_syscall_process::replacement::Name::path(&root.join("project/sub")),
            atomos_syscall_process::replacement::Name::path(&root.join("project/moved")),
            atomos_syscall_process::replacement::Existing::Refused,
        )
        .expect("moved");
        std::os::unix::fs::symlink(root.join("elsewhere/sub"), root.join("project/sub"))
            .expect("a link swapped in");
        assert_eq!(
            opened_below(&directory, &below).map(drop),
            Err(Errno::NOTDIR)
        );
    }
}
