// SPDX-License-Identifier: Apache-2.0

//! A line for the journal: its [`Priority`], named as `sd-daemon(3)` names
//! the prefixes a program writes before a line on its standard error. An
//! error said with every cause under it is `atomos_error::said`'s, beneath
//! this crate, which the CI's driver reaches without it (decision 0200).
//!
//! ## Why it is a crate of its own
//!
//! Each program inside an image writes its lines through one function of its
//! own, `say(Priority, ...)` (§5d rule 27) -- `atomos-init` into the kernel's
//! log, `atomos-keyring` and `atomos-dyndns` on their standard error, which
//! journald reads -- and they share the priorities, which were digits written
//! into each line by hand (§5d rule 28). It depends on nothing of this
//! project but atomos-error, whose `said` a serving loop's failure is said
//! by, and writes nothing itself but what a service tells systemd: [`notify`], of the same
//! `sd-daemon(3)`.

//!
//! A serving loop's failures to accept are said the same way in every
//! program that serves a socket, and waited out the same way: [`accepting`].
//!
//! The journal's files are read by one reader of their format,
//! [`file`](mod@file), held to the checks systemd makes before it trusts a
//! byte, and through it by the [`reader`], which reads a file where it lies
//! -- one journald may still be writing -- an object at a time: the shipper
//! of a machine's journal its entries, the time service's retention each
//! file's first entry and the few entries holding one field, found through
//! the file's hash table.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod accepting;
pub mod file;
pub mod notify;
pub mod reader;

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
