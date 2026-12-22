// SPDX-License-Identifier: Apache-2.0

//! An entry for the journal: its [`Priority`], named as `sd-daemon(3)`
//! names the prefixes a program writes before a line on its standard error,
//! its catalogue's [`message`], its fields and its place. An error said
//! with every cause under it is `atomos_error::said`'s, beneath this crate,
//! which the CI's driver reaches without it (decision 0200).
//!
//! ## Why it is a crate of its own
//!
//! Every program inside an image says its entries through one function of
//! its own, `say(Priority, ...)` (§5d rule 27), and that function says them
//! through this crate (decision 0256): [`say`] and [`record`] for the
//! process, a [`Journal`] where a program hands its journal through its
//! code. An entry carries its priority, the caller's place, its
//! [`message`] of the catalogue and fields of its own ([`entry`]); it goes
//! to journald by its native protocol where the program's standard error is
//! journald's stream, and as `<N>` text on standard error elsewhere -- a
//! person's terminal, a test -- each line of the source held to a [`limit`].
//! `atomos-init` alone writes the kernel's log, before journald runs. The
//! crate depends on nothing of this project but atomos-error, whose `said` a
//! serving loop's failure is said by; besides the entries it writes only
//! what a service tells systemd: [`notify`], of the same `sd-daemon(3)`.
//!
//! A serving loop's failures to accept are said the same way in every
//! program that serves a socket, and waited out the same way: [`accepting`].
//!
//! The journal's files are read by one reader of their format, [`file`](mod@file):
//! the verifier of a sealed journal holds a file whole, and the shipper of a
//! machine's journal reads one journald is still writing, an object at a
//! time; both are held to the checks systemd makes before it trusts a byte.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod accepting;
pub mod entry;
pub mod file;
pub mod limit;
pub mod message;
pub mod notify;
mod system;

pub use system::{Journal, Process, SOCKET, System, keep_the_stream, record, say};

/// How much a line matters, as syslog and the journal count it: the prefix
/// `sd-daemon(3)` names, written before the line as `<N>`. The priorities a
/// program of atomos says; the others are added when one does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priority {
    /// `SD_CRIT`: something a person has to act on, now.
    Critical = 2,
    /// `SD_ERR`: something did not work.
    Error = 3,
    /// `SD_WARNING`: something did not work, and the program goes on without
    /// it.
    Warning = 4,
    /// `SD_NOTICE`: something worth knowing was done of the program's own
    /// accord.
    Notice = 5,
    /// `SD_INFO`: what was done.
    Info = 6,
}

impl Priority {
    /// The number syslog counts it by, from 0, the most urgent.
    #[must_use]
    pub fn level(self) -> u8 {
        self as u8
    }
}

impl std::fmt::Display for Priority {
    /// The prefix before a line: `<4>`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "<{}>", self.level())
    }
}

#[cfg(test)]
mod tests {
    use super::Priority;

    #[test]
    fn each_priority_is_the_prefix_sd_daemon_names() {
        let written: Vec<String> = [
            Priority::Critical,
            Priority::Error,
            Priority::Warning,
            Priority::Notice,
            Priority::Info,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(written, ["<2>", "<3>", "<4>", "<5>", "<6>"]);
        assert_eq!(Priority::Warning.level(), 4);
    }
}
