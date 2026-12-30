// SPDX-License-Identifier: Apache-2.0

//! An entry for the journal: its [`Priority`], named as `sd-daemon(3)`
//! names the prefixes a program writes before a line on its standard error,
//! its catalogue's [`message`], its fields and its place. An error said
//! with every cause under it is `atomos_error::said`'s, beneath this crate,
//! which the CI's driver reaches without it (decision 0200); an error of a
//! foreign library's, which names a person's file in its text, is said by
//! its code alone, [`foreign`].
//!
//! ## Why it is a crate of its own
//!
//! Every program inside an image says its entries through this crate's one
//! `say` (§5d rule 27, decision 0256): [`say`] for the process, and
//! `say` of a [`Journal`] a program hands through its code, each with the
//! priority named and the catalogue's [`message`] the entry is an instance
//! of; [`record`] for an entry with fields of its own. An entry carries its
//! priority, the caller's place, its message and fields of its own
//! ([`entry`]); it goes to journald by its native protocol where the
//! program's standard error is journald's stream, and as `<N>` text on
//! standard error elsewhere -- a person's terminal, a test -- each line of
//! the source held to a [`limit`]. An entry without fields of its own goes
//! by the stream from when the program tells systemd it stops, as its last words do
//! ([`notify::last_words`]), so that journald keeps its unit though the
//! program ends at once. Only this crate writes a priority's
//! digits: a [`Priority`] is a word and a level, never a prefix. A program
//! not yet converted to the catalogue says its free text as an
//! [`Entry::unidentified`](entry::Entry::unidentified), which Clippy
//! refuses beyond the debts
//! `ci/journal-unidentified.tsv` lists, a list that only shrinks; a test
//! reads what a program said by its messages' identities through a
//! [`Recording`], the one journal that keeps what it is told, or hears it
//! from another thread as it is said through a [`Sending`]. A reader of the
//! journal finds an entry's message by one function, [`identity`](mod@identity):
//! by its `MESSAGE_ID`, or by the name a program of atomos's wrote at the
//! head of its text on a stream. `atomos-init` alone writes the kernel's
//! log, before journald runs.
//!
//! The build side says the same entries, messages of the same catalogue at
//! the same priorities, to whoever listens -- a person's display, a test's
//! capture -- rather than to a journal: its [`event`](mod@event)s, a line
//! and the spans of the work it times, said by [`event!`] and [`span!`]
//! (decision 0023 as amended 2026-12-28).
//!
//! The crate depends on nothing of this project but atomos-error,
//! atomos-syscall, and atomos-programs, whose table tells a program of
//! atomos's from a foreign one; besides the entries it writes only what a
//! service tells systemd: [`notify`], of the same `sd-daemon(3)`.
//!
//! An instance started for one connection (`Accept=yes`) ends the same way
//! in every program: with success for what its peer caused, failed only
//! for a fault of its own ([`per_connection`]).
//! The programs known to end before journald reads their last datagram,
//! which a reader asks by their identifier as well as their unit, are listed
//! once: [`ending`].
//!
//! The journal's files are read by one reader of their format,
//! [`file`](mod@file), held to the checks systemd makes before it trusts a
//! byte, and through it by the [`reader`], which reads a file where it lies
//! -- one journald may still be writing -- an object at a time: the shipper
//! of a machine's journal its entries, the time service's retention each
//! file's first entry and the few entries holding one field, found through
//! the file's hash table. What `journalctl --output=export` writes is read
//! by the one reader of the Journal Export Format, a leaf of its own that
//! the CI's driver reaches too: atomos-journal-export.
//!
//! The room the journal's dataset keeps on a pool is reckoned once,
//! [`room::reservation`]: the configuration's claims and the program that
//! sets the reservation call the one function.

#![forbid(unsafe_code)]

pub mod ending;
pub mod entry;
pub mod event;
pub mod file;
pub mod foreign;
pub mod identity;
mod life;
pub mod limit;
pub mod message;
pub mod notify;
pub mod per_connection;
pub mod reader;
mod recording;
pub mod room;
mod system;

pub use recording::{Recorded, Recording, Sending};
pub use system::{
    Journal, Lines, Process, SOCKET, STREAM, Stream, System, command_line_refusals, failed_if,
    failure, keep_the_stream, record, say, say_to,
};

/// An entry to say, held until it is said: its priority, the message of the
/// catalogue it is an instance of and its text -- what a part that cannot
/// reach the journal hands the part that can (a serving loop's
/// lines, atomos-serving's; a source of the event loop's).
pub type Said = (Priority, &'static message::Message, String);

/// How much a line matters, as syslog and the journal count it: its level,
/// which the journal's `PRIORITY` field and the prefix `sd-daemon(3)` names
/// write, and the name `journalctl --priority` and a test's `severity` read
/// it by. All eight of syslog's: a program of atomos says six of them, and a
/// test may ask a unit's lines at any. It has no prefix of its own to show:
/// only an [`entry`] writes `<N>`, so that a line said past this crate
/// cannot carry a priority.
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

    /// `text` as one record of the kernel's log, `/dev/kmsg`: the
    /// priority's digits `<N>` before it, as `dev-kmsg` reads a record's
    /// level. How a program that runs before journald -- `atomos-init`, a
    /// generator -- says a line (decision 0256 §1); every other line is an
    /// [`entry`].
    #[must_use]
    pub fn kernel_log_record(self, text: &str) -> String {
        format!("<{}>{text}", self.level())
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

#[cfg(test)]
mod tests {
    use super::Priority;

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

    /// Specification: the kernel's `dev-kmsg` ABI
    /// (Documentation/ABI/testing/dev-kmsg): a record written is its level
    /// as `<N>`, then its text.
    #[test]
    fn a_record_of_the_kernel_s_log_begins_with_its_level() {
        assert_eq!(
            Priority::Warning.kernel_log_record("atomos-init: slow"),
            "<4>atomos-init: slow"
        );
        assert_eq!(Priority::Emergency.kernel_log_record(""), "<0>");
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
