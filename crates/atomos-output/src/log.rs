// SPDX-License-Identifier: Apache-2.0

//! The log: what every part of atomos says about itself.
//!
//! Every module and every part of the software can say a line, through
//! atomos's events (`atomos_journal::event`), at whatever priority suits it;
//! the command line hands each to the display ([`crate::Output::log`]),
//! which links no part of the product (decision 0200). What is seen of it
//! is one switch: with `--verbose`, every line, laid out between the steps
//! -- when, how loud, where from, what, the catalogue's name of its message
//! in brackets before it; without it, the errors, as the message says them.
//! Either way the newest line below an error is what the running step shows
//! it is doing, so that a package step that takes a minute says which
//! package it is on.

use std::fmt::Write as _;
use std::time::Duration;

use crate::look::{self, Look};

/// How loud a line of the log is, by the word the display says it under:
/// an entry's priority, of syslog's eight, told apart as far as a person at
/// a terminal tells them apart -- the four most urgent each an error, a
/// notice as information, and debugging its own. A warning is no word of
/// the log's: atomos's own are the configuration's catalogue's, said at the
/// end (decision 0042).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Said whatever is asked for, under `error:`.
    Error,
    /// Said with `--verbose`.
    Info,
    /// Said with `--verbose`: what only whoever looks for a fault needs.
    Debug,
}

/// A line something said: the catalogue's name of its message, its message
/// and its other fields, each as it was given, until the line is said
/// ([`Record::said`], [`Record::named`]).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Record<'a> {
    /// The catalogue's name of its message, where it is an instance of one:
    /// what `--verbose` shows in brackets before it.
    pub(crate) name: Option<&'a str>,
    /// The message, as its bytes: a program's line need not be UTF-8.
    pub(crate) message: &'a [u8],
    /// The other fields, each its name and its value, in the order they
    /// were given.
    pub(crate) fields: &'a [(&'a str, &'a str)],
}

impl Record<'_> {
    /// The line as the display says it: its message, and each field as
    /// `<name>=<value>` after it, every text in it escaped by the one
    /// escape -- the message in the form that keeps its lines, and a value
    /// quoted unless it is a word of letters, digits and `_-.:/+@%,` alone,
    /// so that each value ends where the next field begins.
    pub(crate) fn said(&self) -> String {
        let mut said = crate::escaped(self.message);
        for (name, value) in self.fields {
            if !said.is_empty() {
                said.push(' ');
            }
            let bytes = value.as_bytes();
            let value = if is_a_word(bytes) {
                crate::escaped(bytes)
            } else {
                atomos_terminal_text::Foreign::new(bytes).quoted()
            };
            let _ = write!(said, "{}={value}", crate::escaped(name.as_bytes()));
        }
        said
    }

    /// The line as `--verbose` lays it out: as it is said
    /// ([`Record::said`]), the catalogue's name of its message in brackets
    /// before it, escaped, where it has one -- as its text on a stream
    /// reads.
    pub(crate) fn named(&self) -> String {
        let said = self.said();
        match self.name {
            Some(name) => format!("[{}] {said}", crate::escaped(name.as_bytes())),
            None => said,
        }
    }
}

/// Whether `bytes` are a word that needs no quotes to end where the next
/// field begins: one or more letters, digits and `_-.:/+@%,`.
fn is_a_word(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-.:/+@%,".contains(byte))
}

#[cfg(test)]
impl<'a> Record<'a> {
    /// A line of `message` alone, as a test says one.
    pub(crate) fn of(message: &'a str) -> Self {
        Self {
            name: None,
            message: message.as_bytes(),
            fields: &[],
        }
    }
}

/// A logged line as `--verbose` shows it: when, since the command started;
/// how loud; which part of atomos; what. A message of several lines keeps
/// its later lines under its first.
pub(crate) fn laid_out(
    look: Look,
    since: Duration,
    level: Level,
    module: &str,
    message: &str,
) -> String {
    let when = format!("{:>9.3}", since.as_secs_f64());
    let (loud, coloured) = match level {
        Level::Error => ("error", look.bad("error")),
        Level::Info => ("info", look.good("info")),
        Level::Debug => ("debug", look.dim("debug")),
    };
    // atomos's own parts without the name every one of them starts with, and
    // in a column of their own, so that the messages start under each other.
    let part = format!("{:<16}", module.strip_prefix("atomos_").unwrap_or(module));
    let padding = " ".repeat(5 - loud.len());
    let head = format!(
        "   {} {coloured}{padding} {} ",
        look.dim(&when),
        look.dim(&part)
    );
    let indent = " ".repeat(look::width(&head));
    let message = message.trim_end().replace('\n', &format!("\n{indent}"));
    format!("{head}{message}")
}
