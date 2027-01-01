// SPDX-License-Identifier: Apache-2.0

//! An entry of the register: what its writer logs as a leaf of the log --
//! the act, signed, with the time the writer logged it and the alerts and
//! alarms the velocity brake raised (decision 0379 item 11), so that every
//! reader of the register sees each act a `full` administrator made past a
//! limit, and the writer counts its windows from its own entries alone.
//!
//! ```text
//! atomos-register-entry
//! logged 1798206842000
//! alarm device_locks actor hour 6 5
//! alert device_locks actor day 6 10
//! atomos-statement
//! namespace atomos-register/lock
//! ...
//! ```
//!
//! The time is the writer's: an acceptor holds it as written and judges
//! the act alone, which reads no clock.

use std::fmt::Write as _;

use atomos_brake::class::Class;
use atomos_brake::limits::{Scope, Window};

use crate::act::{self, Signed};
use crate::brake::{Alarm, Over};

/// Its first line.
pub const FIRST_LINE: &str = "atomos-register-entry";

/// The most alarm and alert lines an entry carries: a class's four counts
/// and the infrastructure machines' one.
pub const ALARMS: usize = 5;

/// The most bytes of an entry, its own lines and its act's: what one entry
/// of the register's log holds (`atomos_ledger::bundle::LONGEST`), the one
/// bound of a signed statement too (`atomos_statement::LONGEST`).
pub const LARGEST: usize = atomos_ledger::bundle::LONGEST;

/// An entry: an act as the writer logged it.
#[derive(Debug, Clone)]
pub struct Entry {
    /// When the writer logged it, in milliseconds since the epoch.
    pub logged: u64,
    /// The brake's counts at half a limit or past it, in the order the
    /// brake made them.
    pub alarms: Vec<Alarm>,
    /// The act.
    pub act: Signed,
}

impl Entry {
    /// It written out, as [`read`] reads it.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = format!("{FIRST_LINE}\nlogged {}\n", self.logged);
        for alarm in &self.alarms {
            let _ = writeln!(text, "{alarm}");
        }
        text.push_str(&self.act.text());
        text
    }
}

atomos_error::error! {
    /// Why an entry does not read.
    #[derive(Debug)]
    pub enum Error {
        /// Longer than an entry is.
        #[error("the entry is {size} bytes, and an entry is at most {LARGEST}")]
        Large {
            /// Its size.
            size: usize,
        },
        /// A line that is not the one expected there.
        #[error("line {line} of the entry is not {expected}")]
        Line {
            /// Its number, from one.
            line: usize,
            /// What was expected there.
            expected: &'static str,
        },
        /// Its act does not read.
        #[error("the entry's act does not read")]
        Act(#[source] act::Error),
    }
}

/// A count in decimal, its one writing.
fn decimal(written: &str) -> Option<u64> {
    written
        .parse::<u64>()
        .ok()
        .filter(|count| count.to_string() == written)
}

/// The alarm or alert a line says.
fn alarm_of(line: &str) -> Option<Alarm> {
    let mut words = line.split(' ');
    let (Some(_), Some(over), Some(scope), Some(window), Some(with), Some(limit), None) = (
        words.next(),
        words.next(),
        words.next(),
        words.next(),
        words.next(),
        words.next(),
        words.next(),
    ) else {
        return None;
    };
    let over = if over == "infrastructure_locks" {
        (scope == "actor" && window == "day").then_some(Over::InfrastructureLocks)?
    } else {
        Over::Class(
            over.parse::<Class>().ok()?,
            Scope::ALL.into_iter().find(|known| known.word() == scope)?,
            Window::ALL
                .into_iter()
                .find(|known| known.word() == window)?,
        )
    };
    let alarm = Alarm {
        over,
        with: decimal(with)?,
        limit: decimal(limit)?,
    };
    // The word says what the numbers are: past the limit, or at half.
    (alarm.to_string() == line).then_some(alarm)
}

/// The entry `bytes` hold.
///
/// # Errors
///
/// [`Error`] for anything that is not its first line, the time it was
/// logged in decimal milliseconds, at most [`ALARMS`] alarm or alert lines
/// each in its one writing, and an act [`act::read`] reads, the whole at
/// most [`LARGEST`] bytes.
pub fn read(bytes: &[u8]) -> Result<Entry, Error> {
    if bytes.len() > LARGEST {
        return Err(Error::Large { size: bytes.len() });
    }
    let mut lines = bytes.split_inclusive(|byte| *byte == b'\n');
    let mut number = 0;
    let mut offset = 0;
    let mut line = |expected: &'static str| {
        number += 1;
        let refused = Error::Line {
            line: number,
            expected,
        };
        let line = lines.next().ok_or(refused)?;
        let begins = offset;
        offset += line.len();
        let text = line
            .strip_suffix(b"\n")
            .and_then(|line| std::str::from_utf8(line).ok())
            .ok_or(Error::Line {
                line: number,
                expected,
            })?;
        Ok::<(usize, &str, usize), Error>((begins, text, number))
    };
    let first = "the format's name, `atomos-register-entry`";
    let (_, text, _) = line(first)?;
    if text != FIRST_LINE {
        return Err(Error::Line {
            line: 1,
            expected: first,
        });
    }
    let expected = "the time it was logged, `logged <milliseconds since the epoch>`";
    let (_, text, at) = line(expected)?;
    let logged = text
        .strip_prefix("logged ")
        .and_then(decimal)
        .ok_or(Error::Line { line: at, expected })?;
    let mut alarms = Vec::new();
    let expected = "an alarm or an alert, `alarm|alert <class> <scope> <window> <count> <limit>`, \
                    or the act, `atomos-statement`";
    let start = loop {
        let (begins, text, at) = line(expected)?;
        if text == atomos_statement::FIRST_LINE {
            break begins;
        }
        let alarm = alarm_of(text)
            .filter(|_| alarms.len() < ALARMS)
            .ok_or(Error::Line { line: at, expected })?;
        alarms.push(alarm);
    };
    let act = act::read(&bytes[start..]).map_err(Error::Act)?;
    Ok(Entry {
        logged,
        alarms,
        act,
    })
}
