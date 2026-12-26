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
//! A test reads what a program said by its messages' identities through a
//! [`Recording`], the one journal that keeps what it is told, or hears it
//! from another thread as it is said through a [`Sending`].
//! `atomos-init` alone writes the kernel's log, before journald runs. The
//! crate depends on nothing of this project but atomos-error, whose `said` a
//! serving loop's failure is said by; besides the entries it writes only
//! what a service tells systemd: [`notify`], of the same `sd-daemon(3)`.
//!
//! A serving loop's failures to accept are said the same way in every
//! program that serves a socket, and waited out the same way, its
//! connections bounded the same way: [`accepting`]. An instance started for
//! one connection (`Accept=yes`) ends the same way in every program: with
//! success for what its peer caused, failed only for a fault of its own
//! ([`per_connection`]). A program whose threads share its journal shares
//! one [`shared::Shared`]. The programs known to end before journald reads
//! their last datagram, which a reader asks by their identifier as well as
//! their unit, are listed once: [`ending`].
//!
//! The journal's files are read by one reader of their format,
//! [`file`](mod@file), held to the checks systemd makes before it trusts a
//! byte, and through it by the [`reader`], which reads a file where it lies
//! -- one journald may still be writing -- an object at a time: the shipper
//! of a machine's journal its entries, the time service's retention each
//! file's first entry and the few entries holding one field, found through
//! the file's hash table.

#![forbid(unsafe_code)]

pub mod accepting;
pub mod ending;
pub mod entry;
pub mod file;
pub mod limit;
pub mod message;
pub mod notify;
pub mod per_connection;
pub mod reader;
mod recording;
pub mod shared;
mod system;

pub use recording::{Recorded, Recording, Sending};
pub use system::{Journal, Process, SOCKET, Stream, System, keep_the_stream, record, say, say_to};

/// How much a line matters, as syslog and the journal count it: the prefix
/// `sd-daemon(3)` names, written before the line as `<N>`, and the name
/// `journalctl --priority` and a test's `severity` read it by. All eight of
/// syslog's: a program of atomos says six of them, and a test may ask a
/// unit's lines at any.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    /// `SD_EMERG`: the system cannot be used.
    Emergency = 0,
    /// `SD_ALERT`: something has to be done at once.
    Alert = 1,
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
    /// `SD_DEBUG`: what only whoever looks for a fault needs.
    Debug = 7,
}

impl Priority {
    /// Every priority, from the most severe.
    pub const ALL: [Self; 8] = [
        Self::Emergency,
        Self::Alert,
        Self::Critical,
        Self::Error,
        Self::Warning,
        Self::Notice,
        Self::Info,
        Self::Debug,
    ];

    /// The number syslog counts it by, from 0, the most urgent.
    #[must_use]
    pub fn level(self) -> u8 {
        self as u8
    }

    /// The name syslog and `journalctl --priority` give it: `emerg`,
    /// `alert`, `crit`, `err`, `warning`, `notice`, `info`, `debug`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Emergency => "emerg",
            Self::Alert => "alert",
            Self::Critical => "crit",
            Self::Error => "err",
            Self::Warning => "warning",
            Self::Notice => "notice",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }

    /// The priority of that [word](Self::word), or none: one spelling each,
    /// never `error`, `warn` or `panic`, which `journalctl` takes beside them.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|priority| priority.word() == word)
    }

    /// OCSF's `severity_id` of the priority: the one pairing of the
    /// journal's priorities with OCSF's severities, which a finding's
    /// rating (`atomos_scan`'s `Rating::mapped`) and a security event
    /// shipped to a SIEM (`atomos_node::security`) both read -- `emerg`, a
    /// machine that cannot go on, fatal (6); `alert` and `crit` critical
    /// (5); `err` high (4); `warning` medium (3); `notice` low (2); `info`
    /// and `debug` informational (1).
    #[must_use]
    pub fn ocsf_severity(self) -> u8 {
        match self {
            Self::Emergency => 6,
            Self::Alert | Self::Critical => 5,
            Self::Error => 4,
            Self::Warning => 3,
            Self::Notice => 2,
            Self::Info | Self::Debug => 1,
        }
    }

    /// The priority of that level, `0` to `7`, as the journal's `PRIORITY`
    /// field writes it, or none.
    #[must_use]
    pub fn of_level(level: u8) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|priority| priority.level() == level)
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
            Priority::Alert,
            Priority::Critical,
            Priority::Error,
            Priority::Warning,
            Priority::Notice,
            Priority::Info,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(written, ["<1>", "<2>", "<3>", "<4>", "<5>", "<6>"]);
        assert_eq!(Priority::Warning.level(), 4);
    }

    /// Specification: OCSF 1.10's `severity_id` (0 Unknown to 6 Fatal), no
    /// priority Unknown and the order kept: a more urgent priority is
    /// never a lesser severity.
    #[test]
    fn every_priority_is_an_ocsf_severity_in_its_order() {
        let paired: Vec<u8> = Priority::ALL
            .iter()
            .map(|priority| priority.ocsf_severity())
            .collect();
        assert_eq!(paired, [6, 5, 5, 4, 3, 2, 1, 1]);
    }

    /// Specification: syslog's levels (RFC 5424, section 6.2.1, table 2)
    /// and the names `journalctl --priority` reads (journalctl(1)), each
    /// level its one name and back, in order from the most severe.
    #[test]
    fn every_level_has_the_name_journalctl_reads_and_is_found_by_it() {
        let names: Vec<(u8, &str)> = Priority::ALL
            .iter()
            .map(|priority| (priority.level(), priority.word()))
            .collect();
        assert_eq!(
            names,
            [
                (0, "emerg"),
                (1, "alert"),
                (2, "crit"),
                (3, "err"),
                (4, "warning"),
                (5, "notice"),
                (6, "info"),
                (7, "debug"),
            ]
        );
        for priority in Priority::ALL {
            assert_eq!(Priority::of_word(priority.word()), Some(priority));
            assert_eq!(Priority::of_level(priority.level()), Some(priority));
        }
        assert!(
            Priority::Emergency < Priority::Debug,
            "the more severe first"
        );
    }

    /// Equivalence partition: the names journalctl takes beside syslog's own
    /// and levels past seven are none -- one spelling each.
    #[test]
    fn a_second_spelling_and_a_level_past_seven_name_no_priority() {
        for other in ["error", "warn", "panic", "ERR", "", "8"] {
            assert_eq!(Priority::of_word(other), None, "{other:?}");
        }
        assert_eq!(Priority::of_level(8), None);
    }
}
