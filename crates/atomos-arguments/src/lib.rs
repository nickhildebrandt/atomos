// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's one reader of command lines (the owner, 2026-12-23,
//! D-20261223-0659-4: one way to read options in all of atomos, and it is
//! GNU's): glibc's `getopt_long` exactly, beneath a command tree declared
//! as data.
//!
//! - The scanner, [`Scanner`]: `getopt_long` over a table -- clusters,
//!   arguments in a letter's word or the next, unambiguous prefixes of long
//!   names, permutation, `--`, POSIX's order where a program asks for it or
//!   `POSIXLY_CORRECT` is set, and glibc's diagnostics byte for byte.
//! - The model: a [`Program`], its [`Command`]s in their [`Group`]s,
//!   [`Flag`]s and [`Operand`]s and their [`Relation`]s, each value of a
//!   [`Kind`] of a closed list, as `static` items -- nothing is built when
//!   the program starts, and a flag several commands take is one item.
//!   [`faults`] says what is wrong with a tree; every program holds its tree
//!   to it in a test.
//! - The reader, [`read`]: the tree read level by level, command words
//!   whole, a flag that confirms what cannot be undone taken only whole,
//!   each argument checked where it stands through [`FromArgument`], a
//!   choice by gnulib's `argmatch`, operands given out by count, refusals
//!   in GNU's words with GNU's pointer to `--help`.
//! - What is written from the same tree: the help, one [`Document`] per
//!   command rendered for the terminal ([`help`]) and for the manual
//!   ([`manual`]); the completion's answers and the three shells' scripts
//!   ([`answer`], [`script`]); and the surface ([`surface`]).
//! - What a program does with its command line before its work,
//!   [`invocation`]: the help and the version answered on the output it is
//!   handed, a refusal said on the error stream it is handed with the usage
//!   status, the rest handed on to run; [`called`], the process's own words.
//!   The process's streams are atomos-output's to hand it
//!   (`atomos_output::invoked`).
//!
//! The words a program reads are bytes, as `argv` is: every word is an
//! [`OsString`](std::ffi::OsString), and what is said of one is the bytes
//! it is.

#![forbid(unsafe_code)]

mod completion;
mod grammar;
mod help;
mod invocation;
mod reader;
mod scan;
mod surface;
mod value;

pub use completion::{Answer, COMPLETE, Candidate, Deferred, Shell, answer, script};
pub use grammar::{
    Abbreviation, Argument, Arity, Command, Example, Exit, Flag, Group, Heading, Kind, Operand,
    Pair, Program, Reach, Relation, Repeat, Scope, Tier, Value, faults,
};
pub use help::{Document, Part, Row, Section, document, help, manual, terminal};
pub use invocation::{FAILURE, SUCCESS, USAGE, called, invocation};
pub use reader::{
    APP_SERVICE, APP_SERVICE_NAME, Asked, Environment, Error, Given, HELP, Invocation, Refusal,
    Source, VERSION, Why, quoted, read,
};
pub use scan::{Item, Letter, Named, Order, Refused, Scanner, Switch, Takes, scan};
pub use surface::surface;
pub use value::{Bounded, Choice, FromArgument, Lasting, Matched, Seconds, Unreadable, argmatch};
